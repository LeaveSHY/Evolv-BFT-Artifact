package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	libp2pnetwork "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"go.dedis.ch/kyber/v3"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/trust"
	"evolvbft/evolvbft/types"
)

type gbcReadView struct {
	store *gbc.Log
}

// validateDurableSafetyPath keeps every file that participates in startup
// reconciliation under the node-level lease. A caller may choose a custom
// path, but it cannot move one journal outside the directory whose ownership
// was established before any state was opened.
func validateDurableSafetyPath(nodeRoot, candidate string) error {
	if strings.TrimSpace(nodeRoot) == "" {
		return errors.New("durable safety node root is empty")
	}
	if strings.TrimSpace(candidate) == "" {
		return errors.New("durable safety path is empty")
	}
	root, err := filepath.Abs(filepath.Clean(nodeRoot))
	if err != nil {
		return fmt.Errorf("resolve durable safety node root: %w", err)
	}
	path, err := filepath.Abs(filepath.Clean(candidate))
	if err != nil {
		return fmt.Errorf("resolve durable safety path: %w", err)
	}
	// Lexical containment is insufficient on Windows: a junction/reparse point
	// below the lease root can redirect a not-yet-created journal outside the
	// node's ownership boundary.  Resolve the root and the deepest existing
	// ancestor of the candidate before comparing them.  The unresolved suffix
	// is then appended without allowing it to introduce another path traversal.
	root, err = resolveDurableSafetyCandidate(root)
	if err != nil {
		return fmt.Errorf("resolve durable safety node root links: %w", err)
	}
	resolvedPath, err := resolveDurableSafetyCandidate(path)
	if err != nil {
		return fmt.Errorf("resolve durable safety path links: %w", err)
	}
	rel, err := filepath.Rel(root, resolvedPath)
	if err != nil {
		return fmt.Errorf("compare durable safety path with node root: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("durable safety path %q is outside node lease %q", candidate, nodeRoot)
	}
	return nil
}

func isAccessDenied(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	if strings.Contains(err.Error(), "Access is denied") {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == 5 || errno == syscall.Errno(0x5)) {
		return true
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		if errors.Is(pathErr.Err, os.ErrPermission) || strings.Contains(pathErr.Error(), "Access is denied") {
			return true
		}
		if errors.As(pathErr.Err, &errno) && (errno == 5 || errno == syscall.Errno(0x5)) {
			return true
		}
	}
	return false
}

func resolveSymlinksSafely(path string) string {
	cur := filepath.Clean(path)
	for depth := 0; depth < 32; depth++ {
		fi, err := os.Lstat(cur)
		if err != nil {
			parent := filepath.Dir(cur)
			if parent == cur || isAccessDenied(err) {
				return cur
			}
			resolvedParent := resolveSymlinksSafely(parent)
			if resolvedParent != parent {
				cur = filepath.Join(resolvedParent, filepath.Base(cur))
				continue
			}
			return cur
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(cur)
			if err != nil {
				return cur
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			continue
		}
		parent := filepath.Dir(cur)
		if parent == cur || isAccessDenied(err) {
			return cur
		}
		resolvedParent := resolveSymlinksSafely(parent)
		if resolvedParent != parent {
			cur = filepath.Join(resolvedParent, filepath.Base(cur))
			continue
		}
		return cur
	}
	return cur
}

// resolveDurableSafetyCandidate resolves every existing path component.  It
// also handles the normal startup case where the journal file or one of its
// parent directories has not been created yet by appending the missing suffix
// to the resolved deepest ancestor.
func resolveDurableSafetyCandidate(path string) (string, error) {
	path = filepath.Clean(path)
	missing := make([]string, 0, 4)
	for cursor := path; ; cursor = filepath.Dir(cursor) {
		if _, err := os.Lstat(cursor); err == nil {
			resolved, err := filepath.EvalSymlinks(cursor)
			if err != nil {
				if isAccessDenied(err) {
					resolved = resolveSymlinksSafely(cursor)
				} else {
					return "", err
				}
			}
			for index := len(missing) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, missing[index])
			}
			return filepath.Clean(resolved), nil
		} else if isAccessDenied(err) {
			resolved := resolveSymlinksSafely(cursor)
			for index := len(missing) - 1; index >= 0; index-- {
				resolved = filepath.Join(resolved, missing[index])
			}
			return filepath.Clean(resolved), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cursor)
		if parent == cursor {
			return "", errors.New("durable safety path has no existing ancestor")
		}
		missing = append(missing, filepath.Base(cursor))
	}
}

func newGBCReadView(store *gbc.Log) *gbcReadView {
	return &gbcReadView{store: store}
}

// buildExperimentDomainSecurityContext adapts the reproducible manifest's
// embedded Ed25519 key into the production-facing ConsensusSigner boundary.
// Embedded private keys remain an Artifact-only bootstrap mechanism; an HSM,
// TEE, or remote signer can replace this adapter without entering consensus
// code. Successor domains are never synthesized from this key: reconfiguration
// must install a certified fresh signer before voting can resume.
func buildExperimentDomainSecurityContext(nodeID uint64, keypair *types.Keypair, validators map[uint64]*types.Validator, domain types.SigningDomain) (crypto.ConsensusSigner, *crypto.KeyRegistry, error) {
	if keypair == nil {
		return nil, nil, errors.New("missing local experiment keypair")
	}
	registry := crypto.NewKeyRegistry(nil)
	for id, validator := range validators {
		if validator == nil {
			return nil, nil, fmt.Errorf("validator %d is nil", id)
		}
		if err := registry.InstallGenesis(id, domain, validator.PublicKey); err != nil {
			return nil, nil, fmt.Errorf("install data-plane domain key %d: %w", id, err)
		}
	}
	signer, err := crypto.NewEd25519ConsensusSigner(nodeID, domain, keypair.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	registered, _, ok := registry.ResolvePublicKey(nodeID, domain)
	if !ok || !bytes.Equal(registered, signer.PublicKey()) {
		return nil, nil, fmt.Errorf("embedded experiment key does not match validator identity %d", nodeID)
	}
	return signer, registry, nil
}

// buildManifestDomainSecurityContext is the production bootstrap boundary.
// It never derives a lane key from the libp2p/node key: every identity must
// have an explicit manifest key for the exact signing domain.
func buildManifestDomainSecurityContext(manifest *bootstrap.GenesisManifest, nodeID uint64, validators map[uint64]*types.Validator, domain types.SigningDomain, providers ...crypto.ConsensusSignerProvider) (crypto.ConsensusSigner, *crypto.KeyRegistry, error) {
	if manifest == nil {
		return nil, nil, errors.New("missing genesis manifest")
	}
	if err := domain.Validate(); err != nil {
		return nil, nil, err
	}
	ids := sortedValidatorIDs(validators)
	publicKeys, err := manifest.ConsensusPublicKeys(domain, ids)
	if err != nil {
		return nil, nil, err
	}
	registry := crypto.NewKeyRegistry(nil)
	for id, publicKey := range publicKeys {
		if err := registry.InstallGenesis(id, domain, publicKey); err != nil {
			return nil, nil, fmt.Errorf("install domain key %d: %w", id, err)
		}
	}
	var signer crypto.ConsensusSigner
	if len(providers) > 0 && providers[0] != nil {
		registered, _, ok := registry.ResolvePublicKey(nodeID, domain)
		if !ok {
			return nil, nil, fmt.Errorf("manifest has no certified public key for identity %d", nodeID)
		}
		var signerErr error
		signer, signerErr = providers[0].SignerFor(nodeID, domain, registered)
		if signerErr != nil {
			return nil, nil, fmt.Errorf("resolve consensus signer for identity %d: %w", nodeID, signerErr)
		}
		if signer == nil || signer.IdentityID() != nodeID || !signer.Domain().Equal(domain) || !bytes.Equal(signer.PublicKey(), registered) {
			return nil, nil, fmt.Errorf("consensus signer provider returned a mismatched signer for identity %d", nodeID)
		}
	} else {
		// Compatibility-only path for hand-authored experiment manifests.  The
		// certified runtime always supplies a provider from -consensus-signer-bundle
		// and therefore never reaches this fallback.
		localKey, err := manifest.ConsensusKeypair(nodeID, domain)
		if err != nil || localKey == nil || len(localKey.PrivateKey) != ed25519.PrivateKeySize {
			if err == nil {
				err = errors.New("local consensus private key is unavailable")
			}
			return nil, nil, err
		}
		var signerErr error
		signer, signerErr = crypto.NewEd25519ConsensusSigner(nodeID, domain, ed25519.PrivateKey(localKey.PrivateKey))
		if signerErr != nil {
			return nil, nil, signerErr
		}
	}
	registered, _, ok := registry.ResolvePublicKey(nodeID, domain)
	if !ok || !bytes.Equal(registered, signer.PublicKey()) {
		return nil, nil, fmt.Errorf("manifest key does not match validator identity %d", nodeID)
	}
	return signer, registry, nil
}

func (v *gbcReadView) LatestCheckpoint() (gbc.Checkpoint, bool, error) {
	if v == nil {
		return gbc.Checkpoint{}, false, nil
	}
	return gbc.GetLatestCheckpoint(v.store)
}

func main() {
	args := os.Args[1:]
	if !hasInstancesFlag(args) {
		// Number of parallel consensus instances (default 10 for 1000-node throughput targets)
		args = append(args, "-instances=10")
	}

	cfg, err := bootstrap.ParseEngineConfig(args)
	if err != nil {
		log.Fatal(err)
	}

	// One process owns the complete durable state root for a node.  The lease
	// is acquired before any manifest, WAL, signer, or network recovery so a
	// second process cannot load the same prefixes into independent in-memory
	// consumers and race the first process's append path.
	stateRoot := filepath.Join("data", fmt.Sprintf("node-%d", cfg.NodeID))
	stateLease, leaseErr := hotstuff.AcquireNodeStateLease(stateRoot, cfg.NodeID)
	if leaseErr != nil {
		log.Fatalf("failed to acquire node state lease: %v", leaseErr)
	}
	defer func() {
		if err := stateLease.Close(); err != nil {
			log.Printf("warning: failed to release node state lease: %v", err)
		}
	}()
	// Resolve all defaulted safety-critical paths under the leased root. An
	// operator may still provide explicit paths, but the defaults must not sit
	// outside the directory whose ownership was established above.
	if cfg.GBCStatePath == "" {
		cfg.GBCStatePath = filepath.Join(stateRoot, "gbc", "state.jsonl")
	}
	if cfg.GBCAuthoritySeedPath == "" {
		cfg.GBCAuthoritySeedPath = filepath.Join(stateRoot, "gbc", "authority-seeds.json")
	}
	if cfg.ConsensusSafetyStateDir == "" {
		cfg.ConsensusSafetyStateDir = filepath.Join(stateRoot, "hotstuff")
	}
	if cfg.ActivationStatePath == "" {
		cfg.ActivationStatePath = filepath.Join(stateRoot, "activation", "state.jsonl")
	}
	if cfg.StateSnapshotStatePath == "" {
		cfg.StateSnapshotStatePath = filepath.Join(stateRoot, "state-sync")
	}
	if cfg.HandoffFenceStatePath == "" {
		cfg.HandoffFenceStatePath = filepath.Join(stateRoot, "activation", "handoff-fence.jsonl")
	}
	startupDecisionPath := filepath.Join(stateRoot, "startup", "decision.jsonl")
	for name, path := range map[string]string{
		"GBC state":              cfg.GBCStatePath,
		"GBC authority seeds":    cfg.GBCAuthoritySeedPath,
		"consensus safety state": cfg.ConsensusSafetyStateDir,
		"activation state":       cfg.ActivationStatePath,
		"state-sync state":       cfg.StateSnapshotStatePath,
		"handoff fence state":    cfg.HandoffFenceStatePath,
		"startup decision state": startupDecisionPath,
	} {
		if err := validateDurableSafetyPath(stateRoot, path); err != nil {
			log.Fatalf("%s path is outside the node lease: %v", name, err)
		}
	}

	fmt.Printf("Starting Evolv-BFT Node %d on port %d (HTTP %d), instances=%d, batch=%d, timeout_ms=%d\n", cfg.NodeID, cfg.Port, cfg.HTTPPort, cfg.Instances, cfg.BatchTxs, cfg.TimeoutMs)

	manifest, err := loadManifest(cfg)
	if err != nil {
		log.Fatal(err)
	}
	typesKp, initialValidators, peerMap, err := loadBootstrapState(cfg, manifest)
	if err != nil {
		log.Fatal(err)
	}
	var deploymentVersion uint64
	var deploymentConfigVersion uint64
	var genesisDomains map[uint64]types.SigningDomain
	certifiedDeployment := false
	if manifest != nil && !cfg.ExperimentMode {
		certificate, certificateErr := manifest.BuildDeploymentFaultCertificate()
		if certificateErr != nil {
			log.Fatalf("certified signing domains unavailable: %v", certificateErr)
		}
		deploymentVersion = certificate.DeploymentVersion
		deploymentConfigVersion = certificate.ConfigVersion
		if uint64(len(certificate.Pipelines)) != cfg.Instances {
			log.Fatal("pipeline count does not match the signed deployment manifest")
		}
		genesisDomains = make(map[uint64]types.SigningDomain, cfg.Instances)
		for _, pipeline := range certificate.Pipelines {
			if pipeline.InstanceID >= cfg.Instances {
				log.Fatalf("unexpected pipeline %d in deployment manifest", pipeline.InstanceID)
			}
			genesisDomains[pipeline.InstanceID] = types.SigningDomain{
				DeploymentVersion: deploymentVersion, ConfigID: deploymentConfigVersion,
				Epoch: deploymentConfigVersion, Lane: pipeline.InstanceID,
			}
		}
		certifiedDeployment = true
	} else if cfg.ExperimentMode {
		log.Printf("WARNING: experiment mode enabled; legacy VRF/bootstrap keys are not a certified production security boundary")
	}
	vrfPriv, vrfPub, vrfPubKeys, err := loadManifestVRFState(cfg, manifest)
	if err != nil {
		log.Fatal(err)
	}

	memberMgr := membership.NewMembershipManager(initialValidators)

	ctx := context.Background()
	newNetwork := libp2p.NewP2PNetwork
	if cfg.LoopbackOnly {
		newNetwork = libp2p.NewLoopbackNetwork
	}
	net, err := newNetwork(ctx, cfg.Port, typesKp.PrivateKey)
	if err != nil {
		log.Fatalf("Failed to initialize libp2p network: %v", err)
	}
	defer net.Close()
	net.SetNodeAddressBook(peerMap)
	net.SetupStreamHandler()
	net.ConnectBootstrapPeers()
	net.StartConnectionMonitor()
	_, _ = net.SubscribeGlobal(cfg.ConsensusTopic, cfg.InboundMsgQueue)
	reconfigInbound, err := net.SubscribeReconfig(cfg.ConsensusTopic, cfg.InboundMsgQueue)
	if err != nil {
		log.Fatalf("Failed to subscribe certified reconfiguration transport: %v", err)
	}

	// Initialize Hydra dynamic membership manager
	hydraNet := hydra.NewNetworkAdapter(net, cfg.NodeID)
	hydraValidators := make(map[uint64]*types.Validator, len(initialValidators))
	for id, v := range initialValidators {
		hydraValidators[id] = &types.Validator{
			ID:        v.ID,
			PublicKey: v.PublicKey,
			Power:     v.Power,
			IsActive:  v.IsActive,
		}
	}
	hydraMgr, err := hydra.NewHydraManager(cfg.NodeID, hydraValidators, hydraNet)
	if err != nil {
		log.Fatalf("Failed to initialize Hydra manager: %v", err)
	}

	// All runtime lanes use a checksummed block WAL.  In-memory storage is
	// intentionally not used by the node process: after a crash, proposal
	// parents and committed prefixes must be reconstructed from the same
	// durable source that the safety journal and activation coordinator use.
	stores := make([]*storage.StorageManager, 0, cfg.Instances)
	blockStateDir := filepath.Join(stateRoot, "blocks")
	currentConfig := memberMgr.GetCurrentConfig()
	if currentConfig == nil {
		log.Fatal("initial membership configuration is unavailable")
	}
	var certifiedVotingGroup *hotstuff.CertifiedVotingGroup
	if certifiedDeployment {
		if currentConfig.ID != deploymentConfigVersion {
			log.Fatal("initial membership does not match the certified configuration version")
		}
		// Bind every strict lane to one process-wide group before any engine is
		// constructed.  Startup preflight can therefore remain fully read-only;
		// only the later commit may publish the recovered release state.
		certifiedVotingGroup = hotstuff.NewCertifiedVotingGroup()
	}
	for i := uint64(0); i < cfg.Instances; i++ {
		blockPath := filepath.Join(blockStateDir, fmt.Sprintf("lane-%d.wal", i))
		var laneStore *storage.StorageManager
		if certifiedDeployment {
			laneStore, err = storage.NewDurableStorageManager(cfg.NodeID*100000+i, blockPath, genesisDomains[i])
		} else {
			laneStore, err = storage.NewDurableStorageManager(cfg.NodeID*100000+i, blockPath)
		}
		if err != nil {
			log.Fatalf("failed to recover lane %d block WAL: %v", i, err)
		}
		stores = append(stores, laneStore)
	}
	defer func() {
		for _, s := range stores {
			_ = s.Close()
		}
	}()

	outputChan := make(chan hotstuff.InstanceOutput, 4096)
	barTimeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	ordererPath := filepath.Join(stateRoot, "orderer", "state.jsonl")
	ordererStore, err := hotstuff.NewFileGlobalOrdererStore(ordererPath)
	if err != nil {
		log.Fatalf("failed to recover global orderer WAL: %v", err)
	}
	// The ACK contract is fixed before WAL replay.  Production must never
	// replay a legacy journal and tighten the requirement after the fact.
	orderer, err := hotstuff.OpenGlobalOrderer(hotstuff.GlobalOrdererOptions{
		NumInstances:    cfg.Instances,
		BarTimeout:      cfgTimeout(cfg),
		MaxPending:      cfg.OrdererPendingCap,
		Store:           ordererStore,
		AckContractMode: hotstuff.AckContractDurableV3,
	})
	if err != nil {
		log.Fatalf("failed to recover strict durable global orderer WAL: %v", err)
	}
	defer orderer.Stop()
	var startupDecisionStore *hotstuff.FileStartupDecisionStore
	startupPermitVerified := !certifiedDeployment
	startupDecisionPersisted := false
	startupCoordinatorRecovered := !certifiedDeployment
	var startupVector hotstuff.StartupRecoveryVector
	var startupReleasePermit hotstuff.StartupReleasePermit
	if certifiedDeployment {
		startupDecisionStore, err = hotstuff.NewFileStartupDecisionStore(startupDecisionPath)
		if err != nil {
			log.Fatalf("failed to recover startup decision journal: %v", err)
		}
	}
	metricsCollector := hotstuff.NewGlobalConfirmedMetrics(barTimeout)
	gbcLog := gbc.NewLog()
	var gbcNode *gbc.Node
	receiptPath := filepath.Join(stateRoot, "executor", "receipts.jsonl")
	receiptStore, err := hotstuff.NewFileReceiptStore(receiptPath)
	if err != nil {
		log.Fatalf("failed to recover executor receipt journal: %v", err)
	}
	defer receiptStore.Close()
	applicationPath := filepath.Join(stateRoot, "application", "receipts.jsonl")
	durableApplication, originalApplication, applicationErr := openRuntimeDurableApplication(applicationPath, cfg, manifest, deploymentVersion, deploymentConfigVersion)
	if applicationErr != nil {
		log.Fatalf("failed to recover durable application journal: %v", applicationErr)
	}
	defer durableApplication.Close()
	// The constructor receives a non-nil sealed wrapper immediately.  The
	// wrapper fails closed until the coordinator-backed implementation below is
	// installed, so no ordered reconfiguration can race startup wiring.
	var certifiedInstallationAuthority hotstuff.CertifiedInstallationAuthority
	strictInstallationAuthority := hotstuff.CertifiedInstallationAuthority(func(block *types.Block, activationRank uint64, newValSet *types.ValidatorSet, transitions []*types.EpochTransition) error {
		if certifiedInstallationAuthority == nil {
			return hotstuff.ErrCertifiedInstallationAuthorityRequired
		}
		return certifiedInstallationAuthority(block, activationRank, newValSet, transitions)
	})
	var exec *hotstuff.Executor
	var applicationExecErr error
	if originalApplication != nil {
		exec, applicationExecErr = hotstuff.NewFreshBatchExecutor(memberMgr.GetCurrentConfig().ToValidatorSet(), receiptStore, originalApplication, strictInstallationAuthority)
	} else if certifiedDeployment {
		exec, applicationExecErr = hotstuff.NewMultiPipelineExecutor(currentConfig.ToValidatorSet(), receiptStore, durableApplication, genesisDomains, strictInstallationAuthority)
	} else {
		exec, applicationExecErr = hotstuff.NewProductionExecutor(memberMgr.GetCurrentConfig().ToValidatorSet(), receiptStore, durableApplication, strictInstallationAuthority)
	}
	if applicationExecErr != nil {
		log.Fatalf("failed to initialize production executor: %v", applicationExecErr)
	}
	if exec.RecoveryFenced() {
		log.Fatalf("executor receipt journal recovered in fenced state: %v", exec.RecoveryFenceError())
	}
	engines := make([]*hotstuff.Engine, 0, cfg.Instances)
	laneRegistries := make(map[uint64]*crypto.KeyRegistry, cfg.Instances)
	laneSigners := make(map[uint64]crypto.ConsensusSigner, cfg.Instances)
	var consensusSignerProvider crypto.ConsensusSignerProvider
	if certifiedDeployment {
		signerPath := strings.TrimSpace(cfg.ConsensusSignerBundlePath)
		if signerPath == "" {
			log.Fatal("certified deployment requires -consensus-signer-bundle; refusing manifest-embedded consensus private keys")
		}
		fenceStatePath := strings.TrimSpace(cfg.HandoffFenceStatePath)
		consensusSignerProvider, err = crypto.NewDurableFileConsensusSignerProvider(signerPath, fenceStatePath)
		if err != nil {
			log.Fatalf("failed to load consensus signer bundle and durable handoff fence: %v", err)
		}
	}

	for i := uint64(0); i < cfg.Instances; i++ {
		engineOpts := hotstuff.DefaultEngineOptions()
		engineOpts.PacemakerTimeoutMs = int64(cfg.TimeoutMs)
		engineOpts.ConsensusBuffer = cfg.InboundMsgQueue
		engineOpts.Mempool.MaxBatchTxs = cfg.BatchTxs
		engineOpts.Mempool.MaxQueueLen = cfg.InboundTxQueue
		engineOpts.Mempool.NetworkBuffer = cfg.InboundTxQueue
		engineOpts.Mempool.Topic = fmt.Sprintf("%s/lane/%d", engineOpts.Mempool.Topic, i)
		if certifiedDeployment {
			domain := genesisDomains[i]
			signer, registry, securityErr := buildManifestDomainSecurityContext(manifest, cfg.NodeID, initialValidators, domain, consensusSignerProvider)
			if securityErr != nil {
				log.Fatalf("Failed to initialize certified data-plane signing domain: %v", securityErr)
			}
			engineOpts.DeploymentVersion = deploymentVersion
			engineOpts.ConsensusSigner = signer
			engineOpts.KeyRegistry = registry
			safetyStateDir := strings.TrimSpace(cfg.ConsensusSafetyStateDir)
			if safetyStateDir == "" {
				safetyStateDir = cfg.ConsensusSafetyStateDir
			}
			safetyStore, safetyStoreErr := hotstuff.NewFileConsensusSafetyStore(filepath.Join(safetyStateDir, fmt.Sprintf("lane-%d-safety.jsonl", i)))
			if safetyStoreErr != nil {
				log.Fatalf("Failed to initialize lane %d HotStuff safety journal: %v", i, safetyStoreErr)
			}
			engineOpts.ConsensusSafetyStore = safetyStore
			engineOpts.AllowLegacyExperimentKeys = false
			engineOpts.VotingGroup = certifiedVotingGroup
			laneRegistries[i] = registry
			laneSigners[i] = signer
		} else {
			// The local compatibility runtime still exercises timeout voting and
			// view changes.  Give it a process-local safety store so the smoke
			// path remains runnable without claiming durable certified evidence.
			engineOpts.AllowLegacyExperimentKeys = true
			engineOpts.ConsensusSafetyStore = hotstuff.NewMemoryConsensusSafetyStore()
		}
		// Certified data-plane QCs always use the full validator quorum. The
		// previous sampled-VRF threshold lacked QC-carried eligibility proofs.
		engineOpts.CommitteeSize = 0
		proposalIntervalMs := cfg.TimeoutMs / 2
		if proposalIntervalMs <= 0 {
			proposalIntervalMs = 1
		}
		engineOpts.Mempool.ProposalInterval = time.Duration(proposalIntervalMs) * time.Millisecond
		engine := hotstuff.NewEngineWithInstanceAndOptions(cfg.NodeID, typesKp, memberMgr.GetCurrentConfig().ToValidatorSet(), net, stores[i], i, cfg.Instances, cfg.ConsensusTopic, outputChan, engineOpts)
		if certifiedDeployment && !engine.ConsensusSafetyReady() {
			log.Fatalf("Failed to recover lane %d HotStuff safety journal: %v", i, engine.ConsensusSafetyError())
		}
		if vrfPriv != nil {
			engine.SetLocalVRFKeypair(vrfPriv, vrfPub)
		}
		for validatorID, pubKey := range vrfPubKeys {
			engine.RegisterVRFPubKey(validatorID, pubKey)
		}
		engine.SetHydraManager(hydraMgr)
		engines = append(engines, engine)
	}
	// The command process uses one Executor for the interleaved global order.
	// Bind it to every lane's mempool before startup reconciliation or ordered
	// delivery can run; otherwise payload certificates would be silently
	// skipped whenever the global executor sees a non-empty block.
	exec.SetVertexResolver(&multiLaneVertexResolver{engines: engines})
	originalRuntime, err := newOriginalBatchRuntime(originalApplication, exec, laneSigners, memberMgr.GetCurrentConfig().ToValidatorSet(), filepath.Join(stateRoot, "original-signatures"))
	if err != nil {
		log.Fatalf("failed to bind original batch execution signers: %v", err)
	}
	// A certified process is an observer until every durable authority has been
	// recovered and all consumers agree on the installed rank.  In particular,
	// genesis construction is not permission to vote: a corrupt GBC/activation
	// journal must never fall back to the predecessor signer on restart.
	if certifiedDeployment {
		applyCertifiedStartupVotingGate(engines, false, nil)
	}
	var gbcCommittee gbc.GBCCommitteeConfig
	var gbcPublicKeys map[uint64]ed25519.PublicKey
	var gbcPrivateKey ed25519.PrivateKey
	var gbcSignerProvider crypto.ConsensusSignerProvider
	var gbcAuthoritySeeds []gbc.CertifiedRotationAuthoritySeedV1
	var gbcSignerProviderErr error
	gbcSetupErr := error(nil)
	if manifest != nil {
		if consensusSignerProvider != nil {
			gbcSignerProvider = consensusSignerProvider
		} else if manifest.GBCCommittee != nil && isGBCMember(cfg.NodeID, manifest.GBCCommittee.MemberIDs) {
			gbcSignerProviderErr = errors.New("certified GBC members require a domain-specific signer bundle")
		}
		gbcCommittee, gbcSetupErr = genesisGBCCommittee(manifest)
		if gbcSetupErr == nil {
			gbcDomain := types.SigningDomain{DeploymentVersion: deploymentVersion, ConfigID: gbcCommittee.Version, Epoch: deploymentConfigVersion, Lane: gbc.GBCLane}
			gbcPublicKeys, gbcSetupErr = manifest.ConsensusPublicKeys(gbcDomain, gbcCommittee.MemberIDs)
		}
		if gbcSetupErr == nil {
			gbcSetupErr = bindGBCPublicKeysFromMap(&gbcCommittee, gbcPublicKeys)
		}
		if gbcSetupErr == nil && gbcSignerProvider == nil && isGBCMember(cfg.NodeID, gbcCommittee.MemberIDs) {
			// Certified deployments must resolve the exact GBC-domain key from
			// the external signer boundary.  Do not fall back to a nested
			// manifest private_key_hex field; generated runtime manifests
			// intentionally scrub that field.
			gbcSetupErr = errors.New("certified GBC member has no external domain signer")
		}
		if gbcSetupErr == nil && !certifiedDeployment {
			gbcSetupErr = errors.New("signed deployment fault certificate is unavailable")
		}
		if gbcSetupErr == nil && gbcSignerProviderErr != nil {
			gbcSetupErr = gbcSignerProviderErr
		}
		if gbcSetupErr == nil {
			gbcAuthoritySeeds, gbcSetupErr = loadRuntimeCertifiedRotationAuthoritySeeds(cfg.GBCAuthoritySeedPath)
		}
		if gbcSetupErr != nil {
			log.Printf("Warning: explicit genesis GBC committee unavailable; freezing ordered activation: %v", gbcSetupErr)
		} else {
			_, gbcSetupErr = currentGBCPrimaries(gbcCommittee, initialValidators)
			if gbcSetupErr != nil {
				log.Printf("Warning: explicit genesis GBC member set unavailable; freezing ordered activation: %v", gbcSetupErr)
			} else {
				// Every deployment node gets a verified GBC read view. Committee
				// members can propose/attest; non-members are read-only observers
				// and therefore do not create a second voting authority.
				gbcNode, gbcSetupErr = newRuntimeGBCNodeWithKeyMaterial(cfg.NodeID, typesKp.PrivateKey, initialValidators, gbcCommittee, deploymentVersion, deploymentConfigVersion, cfg.GBCStatePath, net, cfg.ConsensusTopic, cfg.InboundMsgQueue, gbcRuntimeKeyMaterial{PublicKeys: gbcPublicKeys, PrivateKey: gbcPrivateKey, SignerProvider: gbcSignerProvider, CertifiedRotationAuthoritySeeds: gbcAuthoritySeeds, RequireExternalSigner: true})
			}
		}
	} else {
		gbcSetupErr = errors.New("no explicit genesis GBC committee manifest")
	}
	if gbcSetupErr != nil {
		log.Printf("Warning: certified GBC unavailable; freezing ordered activation until the independent GBC recovers: %v", gbcSetupErr)
	} else {
		gbcLog = gbcNode.Log()
		if !gbcNode.IsCommitteeMember() {
			log.Printf("Certified GBC observer active: local node %d is read-only outside the committee", cfg.NodeID)
		}
	}
	var deploymentLedger *adaptive.DeploymentFaultLedger
	var deploymentLedgerErr error
	var runtimeActivation *runtimeActivationAuthority
	var recoveredSet *types.ValidatorSet
	var recoveredDomains map[uint64]types.SigningDomain
	var recoveredRecord reconfig.ClusterActivationRecord
	var recoveredPermit reconfig.CertifiedInstallPermit
	var recovered bool
	if manifest != nil && gbcSetupErr == nil {
		ledger, ledgerBuildErr := buildDeploymentFaultLedger(manifest, initialValidators, cfg.Instances, gbcCommittee)
		if ledgerBuildErr != nil {
			deploymentLedgerErr = ledgerBuildErr
			log.Printf("Warning: deployment identity ledger unavailable; freezing membership installation: %v", ledgerBuildErr)
		} else {
			deploymentLedger = &ledger
			certificate, certificateErr := manifest.BuildDeploymentFaultCertificate()
			if certificateErr != nil {
				deploymentLedgerErr = certificateErr
			} else {
				runtimeActivation, deploymentLedgerErr = newRuntimeActivationAuthority(cfg, manifest, certificate, deploymentLedger, gbcCommittee, gbcNode, laneRegistries, consensusSignerProvider, reconfigInbound, memberMgr, engines, net, cfg.ConsensusTopic, hydraMgr, exec)
				// Coordinator recovery may invoke its normal runtime unfence hook after
				// reconciling consumers.  Startup still has one more authority mirror
				// (Executor) to verify, so keep every lane fenced until that check passes.
				if certifiedDeployment {
					applyCertifiedStartupVotingGate(engines, false, nil)
				}
				if deploymentLedgerErr != nil {
					log.Printf("Warning: certified activation coordinator unavailable; freezing membership installation: %v", deploymentLedgerErr)
				} else {
					// Read the durable successor without publishing voting. Completed
					// original tasks may restore consumers under their sealed recovery
					// capability below. Other consumer mutations wait for the durable
					// startup release permit.
					var recoveryErr error
					recoveredSet, recoveredDomains, recoveredRecord, recoveredPermit, recovered, recoveryErr = runtimeActivation.coordinator.CertifiedRecoveryStateForExecutor()
					if recoveryErr != nil {
						deploymentLedgerErr = fmt.Errorf("executor recovery state unavailable: %w", recoveryErr)
					} else if memberMgr.GetCurrentConfig() == nil {
						deploymentLedgerErr = errors.New("recovered membership configuration is unavailable")
					}
					if deploymentLedgerErr == nil {
						// Cross-journal reconciliation is the final startup authority. It
						// compares activation history, executor receipts, orderer ACKs,
						// lane committed prefixes, HotStuff safety frames, and the GBC
						// metadata prefix before any voting fence can be cleared.
						activationHistory, historyErr := runtimeActivation.coordinator.DurableActivationHistory()
						if historyErr != nil {
							deploymentLedgerErr = fmt.Errorf("startup activation history reconciliation failed: %w", historyErr)
						} else {
							ordererSnapshot, ordererSnapshotErr := orderer.RecoverySnapshotWithError()
							startupVector = hotstuff.StartupRecoveryVector{
								RequireComplete:    true,
								RequireApplication: true,
								ActivationHistory:  activationHistory,
								Orderer:            ordererSnapshot,
							}
							if ordererSnapshotErr != nil {
								deploymentLedgerErr = fmt.Errorf("startup orderer WAL reconciliation failed: %w", ordererSnapshotErr)
							} else if applicationSnapshot, applicationSnapshotErr := durableApplication.RecoverySnapshotV1(); applicationSnapshotErr != nil {
								deploymentLedgerErr = fmt.Errorf("startup application receipt reconciliation failed: %w", applicationSnapshotErr)
							} else {
								startupVector.Application = applicationSnapshot
							}
							if deploymentLedgerErr != nil {
								// Keep the process fenced and persist the negative decision below.
							} else if receipts, receiptErr := exec.ExecutorReceipts(); receiptErr != nil {
								deploymentLedgerErr = fmt.Errorf("startup executor receipt reconciliation failed: %w", receiptErr)
							} else {
								startupVector.ExecutorReceipts = receipts
								for _, engine := range engines {
									if engine == nil {
										deploymentLedgerErr = errors.New("startup reconciliation encountered a nil lane engine")
										break
									}
									prefix, prefixErr := engine.CommittedPrefix()
									if prefixErr != nil {
										deploymentLedgerErr = fmt.Errorf("startup lane prefix reconciliation failed: %w", prefixErr)
										break
									}
									startupVector.LanePrefixes = append(startupVector.LanePrefixes, prefix)
									safety, safetyErr := engine.ConsensusSafetySnapshot()
									if safetyErr != nil {
										deploymentLedgerErr = fmt.Errorf("startup safety journal reconciliation failed: %w", safetyErr)
										break
									}
									startupVector.SafetyStates = append(startupVector.SafetyStates, safety)
								}
								if deploymentLedgerErr == nil && gbcNode != nil {
									startupVector.GBCPrefix, historyErr = gbcNode.DurablePrefix()
									if historyErr != nil {
										deploymentLedgerErr = fmt.Errorf("startup GBC prefix reconciliation failed: %w", historyErr)
									} else if gbcNode.Log() != nil {
										startupVector.GBCEntries = gbcNode.Log().Entries()
									}
								}
							}
							if deploymentLedgerErr == nil {
								if repaired, repairErr := exec.RecoverCertifiedStartupApplicationWithInstallation(startupVector, runtimeActivation.RecoverStartupApplication); repairErr != nil {
									deploymentLedgerErr = fmt.Errorf("startup completed application reconciliation failed: %w", repairErr)
								} else if repaired {
									startupVector.ExecutorReceipts, deploymentLedgerErr = exec.ExecutorReceipts()
									if deploymentLedgerErr == nil {
										startupVector.ActivationHistory, deploymentLedgerErr = runtimeActivation.coordinator.DurableActivationHistory()
									}
									if deploymentLedgerErr == nil {
										recoveredSet, recoveredDomains, recoveredRecord, recoveredPermit, recovered, deploymentLedgerErr = runtimeActivation.coordinator.CertifiedRecoveryStateForExecutor()
									}
									if deploymentLedgerErr == nil {
										startupVector.LanePrefixes = nil
										startupVector.SafetyStates = nil
										for _, engine := range engines {
											prefix, prefixErr := engine.CommittedPrefix()
											if prefixErr != nil {
												deploymentLedgerErr = prefixErr
												break
											}
											safety, safetyErr := engine.ConsensusSafetySnapshot()
											if safetyErr != nil {
												deploymentLedgerErr = safetyErr
												break
											}
											startupVector.LanePrefixes = append(startupVector.LanePrefixes, prefix)
											startupVector.SafetyStates = append(startupVector.SafetyStates, safety)
										}
									}
									if deploymentLedgerErr == nil {
										startupVector.GBCPrefix, deploymentLedgerErr = gbcNode.DurablePrefix()
										startupVector.GBCEntries = gbcNode.Log().Entries()
									}
								}
							}
							if deploymentLedgerErr == nil {
								decision := hotstuff.ReconcileCertifiedStartup(startupVector)
								if decision.Ready && decision.RecoveredAck != nil {
									if ackErr := orderer.Ack(*decision.RecoveredAck); ackErr != nil {
										// A failed repair is itself durable evidence that this
										// startup attempt must remain fenced.
										fence := hotstuff.StartupRecoveryDecision{FenceCode: "startup.recovered-ack", Cause: ackErr}
										if _, fenceErr := persistAndVerifyCertifiedStartupDecision(startupDecisionStore, startupVector, fence); fenceErr != nil {
											deploymentLedgerErr = fmt.Errorf("startup recovered ACK failed (%v); unable to persist fence: %w", ackErr, fenceErr)
										} else {
											startupDecisionPersisted = true
											deploymentLedgerErr = fmt.Errorf("startup recovered ACK cannot be durably appended: %w", ackErr)
										}
									} else {
										// Reconcile again using the orderer's freshly reloaded
										// ACK prefix. Never issue a permit from the pre-ACK vector.
										refreshedOrderer, refreshedOrdererErr := orderer.RecoverySnapshotWithError()
										startupVector.Orderer = refreshedOrderer
										if refreshedOrdererErr != nil {
											deploymentLedgerErr = fmt.Errorf("startup orderer WAL reload after recovered ACK failed: %w", refreshedOrdererErr)
										} else {
											decision = hotstuff.ReconcileCertifiedStartup(startupVector)
										}
									}
								}
								// The task-bound restoration above retains voting fences.
								// Remaining consumer recovery and voting publication require the
								// complete vector's durable startup permit.
								if deploymentLedgerErr == nil {
									if !certifiedDeployment {
										if !decision.Ready {
											deploymentLedgerErr = fmt.Errorf("startup cross-journal fence [%s]: %w", decision.FenceCode, decision.Cause)
										}
									} else {
										ready, permitErr := persistAndVerifyCertifiedStartupDecision(startupDecisionStore, startupVector, decision)
										if permitErr == nil {
											startupDecisionPersisted = true
										}
										if permitErr != nil {
											deploymentLedgerErr = permitErr
										} else if !ready {
											deploymentLedgerErr = fmt.Errorf("startup cross-journal fence [%s]: %w", decision.FenceCode, decision.Cause)
										} else {
											startupPermitVerified = true
											startupReleasePermit, permitErr = hotstuff.NewStartupReleasePermit(startupDecisionStore, startupVector)
											if permitErr != nil {
												startupPermitVerified = false
												deploymentLedgerErr = fmt.Errorf("construct durable startup release permit: %w", permitErr)
											} else if recovered {
												// The Executor mirror is a capability mutation.  It is
												// intentionally performed only after the startup decision
												// was appended, fsynced, reloaded, and revalidated into
												// the opaque release permit.
												if restoreErr := exec.RestoreCertifiedInstalledStateWithPermit(recoveredRecord, recoveredPermit, recoveredSet, recoveredDomains); restoreErr != nil {
													startupPermitVerified = false
													deploymentLedgerErr = fmt.Errorf("executor certified recovery mirror rejected installed configuration: %w", restoreErr)
												}
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if runtimeActivation != nil {
		defer runtimeActivation.Close()
	}
	// Only the certified GBC path is wired into safety-critical execution. A
	// local log remains available for diagnostics/read-only tests, but it cannot
	// authorize membership activation.
	for _, engine := range engines {
		if gbcNode != nil {
			engine.SetGBCNode(gbcNode)
		}
	}

	// Hydra receives network traffic before its manager is started.  Install
	// the handlers early so the topic/stream resources are deterministic, but
	// keep every state-changing dispatch behind the same durable startup gate
	// used by the consensus engines.  This prevents a fenced process from
	// mutating discovery, auto-transition, or the reconfiguration mempool.
	hydraStartupGate := newRuntimeStartupUnfenceGate()
	hydraStartupGate.SetReleased(!certifiedDeployment)
	wireHydraAutoLeaveInjectionWhenReady(hydraMgr, memberMgr, engines, hydraStartupGate.Released)
	hydraSetupErr := setupHydraNetworkingWhenReady(net, hydraMgr, hydraStartupGate.Released)
	if hydraSetupErr != nil {
		log.Printf("Warning: failed to setup Hydra networking: %v", hydraSetupErr)
	}
	// Even construction/recovery failures that prevent a complete vector must
	// leave a durable negative decision.  This record is never a release permit;
	// it makes the startup outcome auditable and prevents an in-memory fence from
	// disappearing across restart.
	if certifiedDeployment && !startupPermitVerified && !startupDecisionPersisted && startupDecisionStore != nil {
		fenceCause := gbcSetupErr
		if fenceCause == nil {
			fenceCause = deploymentLedgerErr
		}
		if fenceCause == nil {
			fenceCause = hydraSetupErr
		}
		if fenceCause == nil {
			fenceCause = errors.New("certified startup release was not verified")
		}
		if fenceErr := ensureCertifiedStartupFence(startupDecisionStore, startupVector, false, fenceCause); fenceErr != nil {
			log.Printf("Warning: unable to persist certified startup fence: %v", fenceErr)
		} else {
			startupDecisionPersisted = true
		}
	}
	// A certified process remains an observer until every durable authority has
	// been reconciled and all executor callbacks have been sealed.  The release
	// block is intentionally placed after callback wiring below; otherwise a
	// component could observe a released engine while its executor still has
	// replaceable authority hooks.
	// This is the pre-recovery wiring gate.  A certified process may seal its
	// callbacks and engines before consumer recovery, but it cannot publish
	// voting until the recovery pass below succeeds under the durable permit.
	startupReady := !certifiedDeployment || (startupPermitVerified && gbcSetupErr == nil && hydraSetupErr == nil && deploymentLedgerErr == nil && runtimeActivation != nil && runtimeActivation.coordinator != nil)
	// The ordered block must be interpreted identically by every replica.  A
	// local Hydra pending-intent map is admission bookkeeping only and is not a
	// safety authority: using it here would let two replicas accept/reject the
	// same globally ordered transaction differently.  The production callback
	// therefore checks only the transaction-bound fields; the certified
	// activation coordinator remains the authority that validates identities,
	// successor keys, budget, and the independent GBC anchor.
	var startupConfigurationErr error
	if err := exec.SetReconfigAuthorizer(func(data *types.ReconfigData) bool {
		return reconfigAuthorizedByOrderedIntent(data)
	}); err != nil {
		startupConfigurationErr = fmt.Errorf("install executor reconfiguration authorizer: %w", err)
	}
	// A single executor-level authority authenticates the exact ordered block
	// and performs the only production membership installation.  Direct
	// CommitReconfigs callers traverse this same callback; wrapper-level checks
	// cannot be bypassed.
	certifiedInstallationAuthority = func(block *types.Block, activationRank uint64, newValSet *types.ValidatorSet, transitions []*types.EpochTransition) error {
		if deploymentLedgerErr != nil {
			return fmt.Errorf("membership installation blocked: certified authority unavailable: %w", deploymentLedgerErr)
		}
		if runtimeActivation == nil || runtimeActivation.coordinator == nil {
			return errors.New("membership installation blocked: certified activation coordinator is unavailable")
		}
		if block == nil || len(block.Hash) == 0 {
			return errors.New("ordered activation blocked: committed block hash unavailable")
		}
		current := memberMgr.GetCurrentConfig()
		if current == nil {
			return errors.New("membership installation blocked: current configuration unavailable")
		}
		oldMembers := make([]uint64, 0, len(current.Validators))
		for id, validator := range current.Validators {
			if validator != nil && validator.IsActive {
				oldMembers = append(oldMembers, id)
			}
		}
		sort.Slice(oldMembers, func(i, j int) bool { return oldMembers[i] < oldMembers[j] })
		lanes := make([]uint64, 0, len(engines))
		for _, engine := range engines {
			if engine != nil {
				lanes = append(lanes, engine.GetInstanceID())
			}
		}
		sort.Slice(lanes, func(i, j int) bool { return lanes[i] < lanes[j] })
		request, err := reconfig.BuildActivationRequest(block, activationRank, newValSet, transitions, lanes, oldMembers)
		if err != nil {
			return err
		}
		return runtimeActivation.coordinator.AuthorizeAndInstall(request)
	}
	if err := exec.SetCertifiedInstallationAuthority(strictInstallationAuthority); err != nil && startupConfigurationErr == nil {
		startupConfigurationErr = fmt.Errorf("install executor certified installation authority: %w", err)
	}
	// GBC is consulted only for a decoded membership transition, but that
	// transition is an ordered execution barrier.  If GBC stalls at the barrier,
	// the old voting configuration remains safe while later ordered application
	// effects are held; skipping the barrier would change deterministic state and
	// is not claimed as an availability guarantee.
	if err := exec.SetCertifiedActivationBarrier(func(block *types.Block, activationRank uint64) error {
		if originalApplication != nil {
			return errors.New("original batch activation requires an authenticated successor execution contract")
		}
		if gbcNode == nil {
			return errors.New("dynamic activation blocked: independent GBC is unavailable")
		}
		return publishOrderedCheckpoint(gbcLog, gbcNode, false, hotstuff.InstanceOutput{
			Block:       block,
			BlockHash:   block.Hash,
			LocalHeight: block.Height,
			Rank:        activationRank,
		})
	}); err != nil && startupConfigurationErr == nil {
		startupConfigurationErr = fmt.Errorf("install executor certified activation barrier: %w", err)
	}
	// A certified process remains an observer until every durable authority has
	// been reconciled and all executor callbacks have been sealed.  The release
	// block is intentionally after callback wiring: a released engine must never
	// observe a still-replaceable executor authority hook.
	if startupConfigurationErr != nil {
		startupReady = false
		if deploymentLedgerErr == nil {
			deploymentLedgerErr = startupConfigurationErr
		}
	}
	if certifiedDeployment && startupReady {
		if err := exec.SealStartupConfiguration(startupReleasePermit); err != nil {
			startupReady = false
			deploymentLedgerErr = fmt.Errorf("seal global executor startup configuration: %w", err)
		} else {
			for lane, engine := range engines {
				if engine == nil {
					startupReady = false
					deploymentLedgerErr = fmt.Errorf("seal lane %d startup configuration: nil engine", lane)
					break
				}
				if err := engine.SealStartupConfiguration(startupReleasePermit); err != nil {
					startupReady = false
					deploymentLedgerErr = fmt.Errorf("seal lane %d startup configuration: %w", lane, err)
					break
				}
			}
		}
	}
	// The durable V2 permit is now bound to all startup dependencies and every
	// replaceable Executor/Engine callback is sealed.  Only at this point may
	// coordinator recovery install a durable successor into Membership, Hydra,
	// key registries, and the engines.  Its Unfence callback is still checked
	// through the runtime gate so a void callback cannot hide a failed group
	// preflight.
	if certifiedDeployment && startupReady && runtimeActivation != nil && runtimeActivation.coordinator != nil {
		runtimeActivation.SetStartupReleasePermit(startupReleasePermit)
		if recoverErr := runtimeActivation.coordinator.Recover(); recoverErr != nil {
			startupCoordinatorRecovered = false
			startupReady = false
			deploymentLedgerErr = fmt.Errorf("startup certified consumer recovery failed: %w", recoverErr)
		} else if gateErr := runtimeActivation.startupGate.UnfenceError(); gateErr != nil {
			startupCoordinatorRecovered = false
			startupReady = false
			deploymentLedgerErr = fmt.Errorf("startup certified voting release during consumer recovery failed: %w", gateErr)
		} else {
			startupCoordinatorRecovered = true
		}
	}
	if certifiedDeployment {
		// Recover's UnfenceWithError callback commits the one-use release plan.
		// Verify its result here without attempting a second publication.
		startupReady = startupReady && startupCoordinatorRecovered && deploymentLedgerErr == nil &&
			runtimeActivation != nil && runtimeActivation.coordinator != nil &&
			!runtimeActivation.coordinator.IsFenced() && allEnginesReleased(engines)
		if !startupReady {
			_ = applyCertifiedStartupVotingGate(engines, false, nil)
			if runtimeActivation != nil {
				runtimeActivation.SetStartupReleasePermit(nil)
			}
		}
		hydraStartupGate.SetReleased(startupReady)
		if !startupReady {
			log.Printf("Warning: certified startup recovery/configuration is incomplete; protocol engines and ordered consumers remain stopped")
		}
	}
	if startupReady {
		if gbcNode != nil {
			gbcNode.Start()
			defer gbcNode.Stop()
		}
		hydraMgr.Start()
		defer hydraMgr.Stop()
	}
	// Instantiate paper-grade Bayesian trust estimator (§III-D, Eq. 5–6).
	// W=50 matches the paper's Appendix hyperparameter table.
	trustEstimator := trust.NewBayesianEstimator(trust.BayesianConfig{
		WindowSize:   50,
		MinSamples:   3,
		MaxLatencyMs: float64(cfg.TimeoutMs),
		Weights: trust.ClassifierWeights{
			W: [5]float64{2.0, 3.0, 1.5, 1.0, 0.5}, // calibrated via MARL training
			B: -1.0,
		},
	})

	adaptiveRuntime := &evolvbftAdaptiveRuntime{
		nodeID:           cfg.NodeID,
		keypair:          typesKp,
		engines:          engines,
		memberMgr:        memberMgr,
		orderer:          orderer,
		metrics:          metricsCollector,
		net:              net,
		hydraMgr:         hydraMgr,
		trustEst:         trustEstimator,
		trustAgg:         trust.NewAggregator(),
		trustDecay:       trust.NewTrustDecay(trust.DefaultDecayConfig()),
		deploymentLedger: deploymentLedger,
		ledgerAuthority: func() *adaptive.DeploymentFaultLedgerAuthority {
			if runtimeActivation == nil {
				return nil
			}
			return runtimeActivation.ledger
		}(),
		rejectStats: func() map[string]uint64 {
			return aggregateRejectedStats(engines, net)
		},
	}
	gbcReadPath := newGBCReadView(gbcLog)
	// Engine commit callbacks only enqueue an output.  The strict orderer
	// adapter below records it in the durable submitted WAL; it never advances
	// the global prefix by itself.  Delivery is single-in-flight and remains
	// pending until the Executor (and, when needed, the activation coordinator)
	// has durably completed the rank.
	if startupReady {
		go func() {
			for out := range outputChan {
				for {
					if err := orderer.SubmitCommitted(out); err == nil {
						break
					} else if errors.Is(err, hotstuff.ErrGlobalOrdererPendingLimit) {
						time.Sleep(10 * time.Millisecond)
						continue
					} else {
						log.Printf("global orderer rejected committed output rank=%d: %v; stopping submitter", out.Rank, err)
						return
					}
				}
			}
		}()
		go func() {
			for {
				delivery, err := orderer.NextDelivery(ctx)
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					log.Printf("global orderer delivery unavailable: %v", err)
					time.Sleep(100 * time.Millisecond)
					continue
				}
				out := delivery.InstanceOutput
				// Commit the metadata entry first. The executor may install a
				// successor configuration only after this GBC quorum certificate is
				// observed, so rollback/view-change cannot expose two voting views.
				// The strict orderer remains single-in-flight while the barrier waits.
				appliedOut, applyErr := applyOrderedOutput(out, exec)
				if applyErr != nil {
					if errors.Is(applyErr, hotstuff.ErrOrderedBlockOutsideInstalledDomain) && out.Block != nil {
						// A predecessor tail that survives a cut is a deterministic
						// no-op.  Persist an application-owned terminal no-op receipt
						// before acknowledging the rank; do not fabricate an executor
						// rejection whose application digest is missing.  The no-op
						// output deliberately carries a canonical no-op hash, while the
						// ACK retains delivery.Hash as the original committed identity.
						noOpOutput := predecessorTailNoOpOutput(out)
						noOp, noOpErr := exec.ApplyOrderedNoOp(noOpOutput, predecessorTailNoOpReason)
						if noOpErr != nil {
							_ = orderer.FenceRecovery(delivery, noOpErr)
							log.Printf("executor rejected predecessor tail but could not persist no-op rank=%d: %v", out.Rank, noOpErr)
							return
						}
						ack := buildPredecessorTailNoOpAck(delivery, out, noOp)
						if ackErr := orderer.Ack(ack); ackErr != nil {
							_ = orderer.FenceRecovery(delivery, ackErr)
							return
						}
						continue
					}
					class := reconfig.Classify(applyErr)
					switch class {
					case reconfig.TransientUnavailable:
						if retryErr := orderer.RetryTransient(delivery, applyErr); retryErr != nil {
							_ = orderer.FenceRecovery(delivery, retryErr)
							return
						}
						continue
					case reconfig.DeterministicReject:
						ack, buildErr := buildDurableOrderedAck(delivery, out, exec, nil)
						if buildErr != nil {
							_ = orderer.FenceRecovery(delivery, buildErr)
							log.Printf("deterministic ordered rejection lacks durable ACK metadata at rank=%d: %v", out.Rank, buildErr)
							return
						}
						if ackErr := orderer.Ack(ack); ackErr != nil {
							_ = orderer.FenceRecovery(delivery, ackErr)
							return
						}
						continue
					default:
						_ = orderer.FenceRecovery(delivery, applyErr)
						log.Printf("ordered rank=%d entered recovery fence: %v", out.Rank, applyErr)
						return
					}
				}

				// A successful transition is the only point at which the orderer can
				// atomically cut buffered predecessor-lane outputs.  With fixed lane
				// count, the successor global rank begins one round later.
				if len(appliedOut.EpochTransitions) > 0 {
					delivery.CutRank = delivery.Rank + cfg.Instances
					if fenceErr := orderer.BeginActivationFence(delivery); fenceErr != nil {
						_ = orderer.FenceRecovery(delivery, fenceErr)
						log.Printf("ordered activation fence failed at rank=%d: %v", out.Rank, fenceErr)
						return
					}
				}
				ack, ackBuildErr := buildDurableOrderedAck(delivery, appliedOut, exec, func() (*reconfig.CertifiedActivationCoordinator, error) {
					if runtimeActivation == nil || runtimeActivation.coordinator == nil {
						return nil, errors.New("activation ACK metadata requires the certified coordinator")
					}
					return runtimeActivation.coordinator, nil
				})
				if ackBuildErr != nil {
					_ = orderer.FenceRecovery(delivery, ackBuildErr)
					log.Printf("ordered rank=%d lacks durable cross-journal ACK metadata: %v", out.Rank, ackBuildErr)
					return
				}
				if signErr := originalRuntime.SignRank(appliedOut); signErr != nil {
					_ = orderer.FenceRecovery(delivery, signErr)
					log.Printf("original execution signature unavailable at rank=%d: %v", out.Rank, signErr)
					return
				}
				if ackErr := orderer.Ack(ack); ackErr != nil {
					_ = orderer.FenceRecovery(delivery, ackErr)
					log.Printf("durable orderer ACK failed at rank=%d: %v", out.Rank, ackErr)
					return
				}
				// Publication and metrics follow the durable ACK.  A crash before
				// this point therefore redelivers the rank instead of exposing an
				// externally visible output that the journal does not contain.
				metricsCollector.ObserveGlobalConfirmed(appliedOut, time.Now())
				adaptiveRuntime.recordOrderedOutput(appliedOut)
				if payload, err := json.Marshal(appliedOut); err == nil {
					_ = net.PublishGlobal(cfg.ConsensusTopic, payload)
				}
			}
		}()
	}
	if startupReady {
		for _, engine := range engines {
			go engine.Start()
		}
	}
	adaptiveController := buildAdaptiveController(cfg, adaptiveRuntime)
	if adaptiveController != nil && startupReady {
		adaptiveRuntime.ctrl = adaptiveController // back-reference for epoch gate
		adaptiveController.Start()
		defer adaptiveController.Stop()
	}

	if startupReady {
		go startMetricsLogLoop(metricsCollector, orderer, engines, net)
	}
	adminPublicKey, err := loadAdminCapabilityPublicKey(cfg.AdminCapabilityPublicKeyPath)
	if err != nil {
		log.Fatal(err)
	}
	adminReplayPath := strings.TrimSpace(cfg.AdminCapabilityReplayPath)
	if len(adminPublicKey) != 0 && adminReplayPath == "" {
		adminReplayPath = filepath.Join(stateRoot, "admin", "replay.jsonl")
	}
	if adminReplayPath != "" {
		if err := validateDurableSafetyPath(stateRoot, adminReplayPath); err != nil {
			log.Fatalf("admin capability replay path is outside the node lease: %v", err)
		}
	}
	adminAuthorizer, err := newAdminRequestAuthorizer(cfg.NodeID, adminPublicKey, adminReplayPath)
	if err != nil {
		log.Fatal(err)
	}
	if startupReady {
		go startAdminServer(cfg.HTTPListenAddr, cfg.HTTPPort, cfg.NodeID, typesKp, engines[0], memberMgr, engines, orderer, metricsCollector, net, hydraMgr, adaptiveController, adaptiveRuntime, gbcReadPath, cfg.AdminPprofEnabled, adminAuthorizer, originalRuntime)
	} else {
		log.Printf("Warning: admin mutation server remains stopped while certified startup is fenced")
	}

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c

	fmt.Println("\nShutting down...")
}

func loadManifest(cfg *bootstrap.EngineConfig) (*bootstrap.GenesisManifest, error) {
	if cfg == nil {
		return nil, fmt.Errorf("engine config is nil")
	}
	if cfg.Manifest == "" {
		return nil, nil
	}
	manifest, err := bootstrap.LoadGenesisManifest(cfg.Manifest)
	if err != nil {
		return nil, err
	}
	if err := manifest.ValidateRuntimeBootstrap(cfg.NodeID, cfg.ExperimentMode); err != nil {
		return nil, err
	}
	return manifest, nil
}

func loadBootstrapState(cfg *bootstrap.EngineConfig, manifest *bootstrap.GenesisManifest) (*types.Keypair, map[uint64]*types.Validator, map[uint64]peer.AddrInfo, error) {
	if cfg == nil {
		return nil, nil, nil, fmt.Errorf("engine config is nil")
	}
	if manifest != nil {
		keypair, err := manifest.LocalKeypair(cfg.NodeID)
		if err != nil {
			return nil, nil, nil, err
		}
		validators, err := manifest.BuildValidators()
		if err != nil {
			return nil, nil, nil, err
		}
		peerMap, err := manifest.BuildPeerMap()
		if err != nil {
			return nil, nil, nil, err
		}
		return keypair, validators, peerMap, nil
	}
	if !cfg.ExperimentMode {
		return nil, nil, nil, fmt.Errorf("ephemeral bootstrap is experiment-only; pass -experiment-mode explicitly")
	}
	if cfg.RequiresManifest() {
		return nil, nil, nil, fmt.Errorf("refusing ephemeral bootstrap for total-nodes=%d: supply -manifest with stable validator identities", cfg.TotalNodes)
	}

	kp, err := crypto.GenerateKeyPair()
	if err != nil {
		return nil, nil, nil, err
	}
	typesKp := &types.Keypair{
		PublicKey:  kp.PublicKey,
		PrivateKey: kp.PrivateKey,
	}

	initialValidators := make(map[uint64]*types.Validator)
	for i := uint64(0); i < cfg.InitialValidators; i++ {
		dummyKey, _ := crypto.GenerateKeyPair()
		initialValidators[i] = &types.Validator{
			ID:        i,
			PublicKey: dummyKey.PublicKey,
			Power:     1,
			IsActive:  true,
		}
	}
	if val, ok := initialValidators[cfg.NodeID]; ok {
		val.PublicKey = kp.PublicKey
	}

	peerMap, err := cfg.BuildPeerMap()
	if err != nil {
		return nil, nil, nil, err
	}
	return typesKp, initialValidators, peerMap, nil
}

func loadManifestVRFState(cfg *bootstrap.EngineConfig, manifest *bootstrap.GenesisManifest) (kyber.Scalar, kyber.Point, map[uint64]kyber.Point, error) {
	if cfg == nil {
		return nil, nil, nil, fmt.Errorf("engine config is nil")
	}
	if manifest == nil {
		return nil, nil, nil, nil
	}
	if !cfg.ExperimentMode {
		// Certified data-plane consensus uses the full installed validator quorum
		// and domain-specific Ed25519 signers. Legacy VRF material is neither read
		// nor registered in this mode.
		return nil, nil, nil, nil
	}
	vrfPriv, vrfPub, err := manifest.LocalVRFKeypair(cfg.NodeID)
	if err != nil {
		return nil, nil, nil, err
	}
	vrfPubKeys, err := manifest.BuildVRFPublicKeys()
	if err != nil {
		return nil, nil, nil, err
	}
	return vrfPriv, vrfPub, vrfPubKeys, nil
}

func hasInstancesFlag(args []string) bool {
	for _, arg := range args {
		if arg == "-instances" || arg == "--instances" {
			return true
		}
		if strings.HasPrefix(arg, "-instances=") || strings.HasPrefix(arg, "--instances=") {
			return true
		}
	}
	return false
}

const (
	adminMaxTxBodyBytes              = 1 << 20
	adminMaxAdaptiveContextBodyBytes = 8 << 10
	maxScenarioJitterMs              = 60000
	adminReadHeaderTimeout           = 5 * time.Second
	adminReadTimeout                 = 10 * time.Second
	adminWriteTimeout                = 15 * time.Second
	adminIdleTimeout                 = 60 * time.Second
)

func methodGuard(method string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != method {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func validateScenarioContext(ctx adaptive.ScenarioContext) error {
	scores := []struct {
		name  string
		value float64
	}{
		{name: "heterogeneity_score", value: ctx.HeterogeneityScore},
		{name: "churn_rate", value: ctx.ChurnRate},
		{name: "adversary_score", value: ctx.AdversaryScore},
		{name: "ai_load_score", value: ctx.AILoadScore},
	}
	for _, score := range scores {
		if math.IsNaN(score.value) || math.IsInf(score.value, 0) {
			return fmt.Errorf("%s must be finite", score.name)
		}
		if score.value < 0 || score.value > 1 {
			return fmt.Errorf("%s must be within [0,1]", score.name)
		}
	}
	if math.IsNaN(ctx.NetworkJitterMs) || math.IsInf(ctx.NetworkJitterMs, 0) {
		return errors.New("network_jitter_ms must be finite")
	}
	if ctx.NetworkJitterMs < 0 {
		return errors.New("network_jitter_ms must be >= 0")
	}
	if ctx.NetworkJitterMs > maxScenarioJitterMs {
		return fmt.Errorf("network_jitter_ms must be <= %d", maxScenarioJitterMs)
	}
	return nil
}

func rejectDuplicateScenarioContextKeys(raw []byte) error {
	var payload map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&payload); err != nil {
		return nil
	}
	seen := make(map[string]struct{}, len(payload))
	keyDec := json.NewDecoder(strings.NewReader(string(raw)))
	for {
		tok, err := keyDec.Token()
		if err != nil {
			break
		}
		delim, ok := tok.(json.Delim)
		if !ok || delim != '{' {
			break
		}
		for keyDec.More() {
			keyToken, err := keyDec.Token()
			if err != nil {
				return nil
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate field %q", key)
			}
			seen[key] = struct{}{}
			var discard json.RawMessage
			if err := keyDec.Decode(&discard); err != nil {
				return nil
			}
		}
		break
	}
	return nil
}

func decodeScenarioContext(body io.Reader) (adaptive.ScenarioContext, error) {
	const maxDuplicateCheckBytes = adminMaxAdaptiveContextBodyBytes + 1
	rawBody, err := io.ReadAll(io.LimitReader(body, maxDuplicateCheckBytes))
	if err != nil {
		return adaptive.ScenarioContext{}, err
	}
	if err := rejectDuplicateScenarioContextKeys(rawBody); err != nil {
		return adaptive.ScenarioContext{}, err
	}
	type scenarioContextInput struct {
		HeterogeneityScore *float64 `json:"heterogeneity_score"`
		ChurnRate          *float64 `json:"churn_rate"`
		AdversaryScore     *float64 `json:"adversary_score"`
		NetworkJitterMs    *float64 `json:"network_jitter_ms"`
		AILoadScore        *float64 `json:"ai_load_score"`
	}
	var input scenarioContextInput
	dec := json.NewDecoder(strings.NewReader(string(rawBody)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return adaptive.ScenarioContext{}, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		if err == nil {
			return adaptive.ScenarioContext{}, errors.New("request body must contain exactly one JSON object")
		}
		return adaptive.ScenarioContext{}, errors.New("request body must contain exactly one JSON object")
	}
	required := []struct {
		name  string
		value *float64
	}{
		{name: "heterogeneity_score", value: input.HeterogeneityScore},
		{name: "churn_rate", value: input.ChurnRate},
		{name: "adversary_score", value: input.AdversaryScore},
		{name: "network_jitter_ms", value: input.NetworkJitterMs},
		{name: "ai_load_score", value: input.AILoadScore},
	}
	for _, field := range required {
		if field.value == nil {
			return adaptive.ScenarioContext{}, fmt.Errorf("%s is required", field.name)
		}
	}
	ctx := adaptive.ScenarioContext{
		HeterogeneityScore: *input.HeterogeneityScore,
		ChurnRate:          *input.ChurnRate,
		AdversaryScore:     *input.AdversaryScore,
		NetworkJitterMs:    *input.NetworkJitterMs,
		AILoadScore:        *input.AILoadScore,
	}
	if err := validateScenarioContext(ctx); err != nil {
		return adaptive.ScenarioContext{}, err
	}
	return ctx, nil
}

func buildAdminMux(nodeID uint64, kp *types.Keypair, engine *hotstuff.Engine, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, orderer *hotstuff.GlobalOrderer, metricsCollector *hotstuff.GlobalConfirmedMetrics, net *libp2p.P2PNetwork, hydraMgr *hydra.HydraManager, adaptiveController *adaptive.Controller, adaptiveRuntime *evolvbftAdaptiveRuntime, gbcReadPath *gbcReadView, adminPprofEnabled bool, authorizers ...*adminRequestAuthorizer) *http.ServeMux {
	mux := http.NewServeMux()
	var authorizer *adminRequestAuthorizer
	if len(authorizers) > 0 {
		authorizer = authorizers[0]
	}
	if authorizer == nil {
		authorizer, _ = newAdminRequestAuthorizer(nodeID, nil, "")
	}

	mux.HandleFunc("/join", methodGuard(http.MethodPost, authorizer.guard(func(w http.ResponseWriter, r *http.Request) {
		if err := submitLocalJoinIntent(nodeID, kp, engine, memberMgr, hydraMgr); err != nil {
			http.Error(w, fmt.Sprintf("Failed to process join request: %v", err), http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "Join intent processed for Node %d", nodeID)
	})))

	mux.HandleFunc("/leave", methodGuard(http.MethodPost, authorizer.guard(func(w http.ResponseWriter, r *http.Request) {
		if err := submitLocalLeaveIntent(nodeID, kp, engine, memberMgr, hydraMgr); err != nil {
			http.Error(w, fmt.Sprintf("Failed to process leave request: %v", err), http.StatusInternalServerError)
			return
		}
		fmt.Fprintf(w, "Leave intent processed for Node %d", nodeID)
	})))

	mux.HandleFunc("/tx", methodGuard(http.MethodPost, authorizer.guard(func(w http.ResponseWriter, r *http.Request) { // Added for benchmarking
		r.Body = http.MaxBytesReader(w, r.Body, adminMaxTxBodyBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			status := http.StatusBadRequest
			var maxBytesErr *http.MaxBytesError
			if errors.As(err, &maxBytesErr) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, err.Error(), status)
			return
		}
		// Pick a random instance to submit to load balance
		idx := rand.Intn(len(engines))
		var submitErr error
		if r.Header.Get("Content-Type") == "application/vnd.evolvbft.tx-batch+json" {
			var payloads [][]byte
			decoder := json.NewDecoder(bytes.NewReader(body))
			if decoder.Decode(&payloads) != nil || decoder.Decode(new(any)) != io.EOF || len(payloads) == 0 || len(payloads) > 8192 {
				http.Error(w, "invalid transaction batch", http.StatusBadRequest)
				return
			}
			txs := make([]*types.Transaction, len(payloads))
			for i, payload := range payloads {
				txs[i] = &types.Transaction{Type: types.TxTypeNormal, Payload: payload}
			}
			submitErr = engines[idx].AddTransactionBatch(txs)
		} else {
			submitErr = engines[idx].AddTransaction(&types.Transaction{Type: types.TxTypeNormal, Payload: body})
		}
		if submitErr != nil {
			http.Error(w, submitErr.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})))

	mux.HandleFunc("/config", methodGuard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		type configResp struct {
			Epoch      uint64 `json:"epoch"`
			Validators uint64 `json:"validators"`
			QuorumSize uint64 `json:"quorum_size"`
			Hash       string `json:"hash"`
		}
		cfg := memberMgr.GetCurrentConfig()
		resp := configResp{
			Epoch:      cfg.ID,
			Validators: uint64(len(cfg.Validators)),
			QuorumSize: cfg.QuorumSize,
			Hash:       fmt.Sprintf("%x", cfg.Hash()),
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))

	mux.HandleFunc("/metrics", methodGuard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		rejectStats := aggregateRejectedStats(engines, net)
		snapshot := metricsCollector.Snapshot(orderer, rejectStats)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snapshot)
	}))

	mux.HandleFunc("/network", methodGuard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		type networkResp struct {
			Connection libp2p.ConnectionStats `json:"connection"`
			Resources  libp2p.ResourceMetrics `json:"resources"`
			Network    libp2p.NetworkStats    `json:"network"`
			PropP50Ms  float64                `json:"propagation_p50_ms"`
			PropP95Ms  float64                `json:"propagation_p95_ms"`
			PropP99Ms  float64                `json:"propagation_p99_ms"`
		}
		p50, p95, p99 := net.GetPropagationStats()
		resp := networkResp{
			Connection: net.GetConnectionStats(),
			Resources:  net.GetResourceMetrics(),
			Network:    net.GetNetworkStats(),
			PropP50Ms:  p50,
			PropP95Ms:  p95,
			PropP99Ms:  p99,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))

	mux.HandleFunc("/hydra", methodGuard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		type hydraResp struct {
			Enabled              bool   `json:"enabled"`
			CanParticipate       bool   `json:"can_participate"`
			ConfigID             uint64 `json:"config_id"`
			HighestKnownConfigID uint64 `json:"highest_known_config_id"`
			Validators           int    `json:"validators"`
			QuorumSize           int    `json:"quorum_size"`
			LSetSize             int    `json:"lset_size"`
			PendingJoins         int    `json:"pending_joins"`
			PendingLeaves        int    `json:"pending_leaves"`
		}
		resp := hydraResp{Enabled: hydraMgr != nil}
		if hydraMgr != nil {
			resp.CanParticipate = hydraMgr.CanParticipate()
			if config := memberMgr.GetCurrentConfig(); config != nil {
				resp.ConfigID = config.ID
				resp.Validators = len(config.Validators)
				resp.QuorumSize = int(config.QuorumSize)
			}
			if config := hydraMgr.GetHighestKnownConfiguration(); config != nil {
				resp.HighestKnownConfigID = config.ID
			}
			if hydraMgr.LSetManager != nil {
				resp.LSetSize = len(hydraMgr.LSetManager.GetLSet())
			}
			if hydraMgr.TempConfigManager != nil {
				resp.PendingJoins = len(hydraMgr.TempConfigManager.GetPendingJoins())
				resp.PendingLeaves = len(hydraMgr.TempConfigManager.GetPendingLeaves())
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))

	mux.HandleFunc("/adaptive", methodGuard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		type adaptiveResp struct {
			Enabled               bool                           `json:"enabled"`
			SchemaVersion         string                         `json:"schema_version"`
			Schema                map[string]any                 `json:"schema"`
			HasLastDecision       bool                           `json:"has_last_decision"`
			LastDecision          adaptive.Decision              `json:"last_decision"`
			ClaimBoundary         string                         `json:"claim_boundary"`
			OrganizationSemantics adaptive.OrganizationSemantics `json:"organization_semantics"`
			Context               adaptive.ScenarioContext       `json:"context"`
		}
		resp := adaptiveResp{
			Enabled:       adaptiveController != nil,
			SchemaVersion: adaptive.SchemaVersion,
			Schema:        adaptive.SchemaSnapshot(),
			ClaimBoundary: adaptive.AdminClaimBoundary,
			OrganizationSemantics: adaptive.OrganizationSemantics{
				Status:        adaptive.OrganizationSemanticsAbsent,
				ClaimBoundary: adaptive.OrganizationSemanticsBoundary,
			},
		}
		if adaptiveController != nil {
			resp.HasLastDecision = adaptiveController.HasLastDecision()
			resp.LastDecision = adaptiveController.LastDecision()
		}
		if adaptiveRuntime != nil {
			resp.Context = adaptiveRuntime.GetScenarioContext()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))

	mux.HandleFunc("/gbc/checkpoint/latest", methodGuard(http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		if gbcReadPath == nil {
			http.Error(w, "gbc read path unavailable", http.StatusServiceUnavailable)
			return
		}
		checkpoint, ok, err := gbcReadPath.LatestCheckpoint()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.Error(w, "latest checkpoint not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(checkpoint)
	}))

	mux.HandleFunc("/adaptive/context", func(w http.ResponseWriter, r *http.Request) {
		if adaptiveRuntime == nil {
			http.Error(w, "adaptive runtime unavailable", http.StatusServiceUnavailable)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(adaptiveRuntime.GetScenarioContext())
		case http.MethodPost:
			if err := authorizer.authorize(r); err != nil {
				status := http.StatusUnauthorized
				if errors.Is(err, errAdminRemoteDisabled) {
					status = http.StatusForbidden
				}
				http.Error(w, "admin mutation unauthorized", status)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, adminMaxAdaptiveContextBodyBytes)
			ctx, err := decodeScenarioContext(r.Body)
			if err != nil {
				status := http.StatusBadRequest
				if strings.Contains(err.Error(), "http: request body too large") {
					status = http.StatusRequestEntityTooLarge
				}
				http.Error(w, err.Error(), status)
				return
			}
			adaptiveRuntime.SetScenarioContext(ctx)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(adaptiveRuntime.GetScenarioContext())
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	if adminPprofEnabled {
		mux.HandleFunc("/debug/pprof/", authorizer.guard(pprof.Index))
		mux.HandleFunc("/debug/pprof/cmdline", authorizer.guard(pprof.Cmdline))
		mux.HandleFunc("/debug/pprof/profile", authorizer.guard(pprof.Profile))
		mux.HandleFunc("/debug/pprof/symbol", authorizer.guard(pprof.Symbol))
		mux.HandleFunc("/debug/pprof/trace", authorizer.guard(pprof.Trace))
	}

	// gc endpoint for manual GC trigger and memory stats
	mux.HandleFunc("/debug/gc", methodGuard(http.MethodPost, authorizer.guard(func(w http.ResponseWriter, r *http.Request) {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		resp := map[string]interface{}{
			"alloc_mb":       float64(m.Alloc) / 1024 / 1024,
			"total_alloc_mb": float64(m.TotalAlloc) / 1024 / 1024,
			"sys_mb":         float64(m.Sys) / 1024 / 1024,
			"num_gc":         m.NumGC,
			"goroutines":     runtime.NumGoroutine(),
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})))

	return mux
}

func newAdminHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: adminReadHeaderTimeout,
		ReadTimeout:       adminReadTimeout,
		WriteTimeout:      adminWriteTimeout,
		IdleTimeout:       adminIdleTimeout,
	}
}

func startAdminServer(listenAddr string, port int, nodeID uint64, kp *types.Keypair, engine *hotstuff.Engine, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, orderer *hotstuff.GlobalOrderer, metricsCollector *hotstuff.GlobalConfirmedMetrics, net *libp2p.P2PNetwork, hydraMgr *hydra.HydraManager, adaptiveController *adaptive.Controller, adaptiveRuntime *evolvbftAdaptiveRuntime, gbcReadPath *gbcReadView, adminPprofEnabled bool, authorizer *adminRequestAuthorizer, originals ...*originalBatchRuntime) {
	mux := buildAdminMux(nodeID, kp, engine, memberMgr, engines, orderer, metricsCollector, net, hydraMgr, adaptiveController, adaptiveRuntime, gbcReadPath, adminPprofEnabled, authorizer)
	if len(originals) > 0 && originals[0] != nil {
		originals[0].register(mux)
	}
	addr := fmt.Sprintf("%s:%d", listenAddr, port)
	log.Printf("Admin server listening on %s", addr)
	srv := newAdminHTTPServer(addr, mux)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("admin server stopped: %v", err)
	}
}

func reconfigAuthorizedByHydraPendingIntent(data *types.ReconfigData, hydraMgr *hydra.HydraManager) bool {
	if data == nil || hydraMgr == nil || hydraMgr.TempConfigManager == nil {
		return false
	}
	switch data.Type {
	case types.ReconfigJoin:
		for _, req := range hydraMgr.TempConfigManager.GetPendingJoins() {
			if req == nil || req.ID != data.NodeID {
				continue
			}
			if !bytes.Equal(req.PublicKey, data.PublicKey) {
				return false
			}
			power := req.Power
			if power == 0 {
				power = 1
			}
			dataPower := data.Power
			if dataPower == 0 {
				dataPower = 1
			}
			return power == dataPower
		}
		return false
	case types.ReconfigLeave:
		for _, req := range hydraMgr.TempConfigManager.GetPendingLeaves() {
			if req != nil && req.ID == data.NodeID {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// reconfigAuthorizedByOrderedIntent is deliberately replica-local-state free.
// It is a deterministic structural admission check for a globally ordered
// transaction; all identity/fault-budget/GBC authority checks happen later in
// CertifiedActivationCoordinator.  In particular, never consult Hydra's
// process-local pending maps from the executor path.
func reconfigAuthorizedByOrderedIntent(data *types.ReconfigData) bool {
	if data == nil || data.TargetEpoch == 0 || data.TargetEpoch != data.Epoch+1 {
		return false
	}
	switch data.Type {
	case types.ReconfigJoin:
		return len(data.PublicKey) == ed25519.PublicKeySize
	case types.ReconfigLeave:
		return len(data.PublicKey) == ed25519.PublicKeySize
	default:
		return false
	}
}

func aggregateRejectedStats(engines []*hotstuff.Engine, net *libp2p.P2PNetwork) map[string]uint64 {
	agg := make(map[string]uint64)
	for _, engine := range engines {
		if engine == nil {
			continue
		}
		stats := engine.GetRejectedStats()
		for reason, count := range stats {
			agg[reason] += count
		}
	}
	if net != nil {
		for reason, count := range net.GetPubSubValidatorStats() {
			agg[reason] += count
		}
	}
	return agg
}

func startMetricsLogLoop(metricsCollector *hotstuff.GlobalConfirmedMetrics, orderer *hotstuff.GlobalOrderer, engines []*hotstuff.Engine, net *libp2p.P2PNetwork) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		rejectStats := aggregateRejectedStats(engines, net)
		snapshot := metricsCollector.Snapshot(orderer, rejectStats)
		netStats := net.GetNetworkStats()
		connStats := net.GetConnectionStats()
		p50, p95, p99 := net.GetPropagationStats()
		log.Printf("global-confirmed total=%d nil=%d tps=%.2f latency_ms(p50/p95/p99)=%.2f/%.2f/%.2f recovery_ms(p50/p95/p99)=%.2f/%.2f/%.2f backlog(pending/missing)=%d/%d reject_total=%d net(peers=%d/%d sent=%d recv=%d reconn=%d/%d) prop_ms(p50/p95/p99)=%.2f/%.2f/%.2f",
			snapshot.GlobalConfirmedTotal,
			snapshot.GlobalConfirmedNil,
			snapshot.ThroughputTPS,
			snapshot.LatencyP50Ms,
			snapshot.LatencyP95Ms,
			snapshot.LatencyP99Ms,
			snapshot.RecoveryP50Ms,
			snapshot.RecoveryP95Ms,
			snapshot.RecoveryP99Ms,
			snapshot.BacklogPending,
			snapshot.BacklogMissing,
			snapshot.RejectTotal,
			connStats.ConnectedPeers,
			connStats.KnownPeers,
			netStats.TotalBytesSent,
			netStats.TotalBytesRecv,
			netStats.ReconnectAttempts,
			netStats.ReconnectSuccess,
			p50, p95, p99,
		)
	}
}

// multiLaneVertexResolver projects the lane-local mempools behind the single
// production Executor that consumes the global interleaved order.  A vertex
// certificate is accepted only if one of the owning lanes can resolve the
// exact hash; missing vertices therefore remain a deterministic execution
// error instead of becoming an empty block.
type multiLaneVertexResolver struct {
	engines []*hotstuff.Engine
}

func (r *multiLaneVertexResolver) GetVertex(hash types.Hash) *types.Vertex {
	if r == nil {
		return nil
	}
	for _, engine := range r.engines {
		if vertex := engine.GetVertex(hash); vertex != nil {
			return vertex
		}
	}
	return nil
}

func applyOrderedOutput(out hotstuff.InstanceOutput, exec *hotstuff.Executor) (hotstuff.InstanceOutput, error) {
	if exec == nil {
		if out.IsNil || out.Block == nil {
			return out, errors.New("ordered no-op requires a durable executor")
		}
		return out, nil
	}
	if out.IsNil || out.Block == nil {
		// A nil/predecessor-tail output is still a globally ordered event.  It
		// must obtain an application-owned terminal no-op receipt before the
		// orderer can acknowledge the rank; the call is idempotent across
		// retries and executor restart.
		if _, err := exec.ApplyOrderedNoOp(out, "ordered.nil-output"); err != nil {
			return out, err
		}
		return out, nil
	}
	transitions, err := exec.ApplyOrderedBlock(out.Block, out.Rank)
	if err != nil {
		return out, err
	}
	out.EpochTransitions = append(out.EpochTransitions, transitions...)
	return out, nil
}

const predecessorTailNoOpReason = "ordered.block.outside-installed-domain"

// predecessorTailNoOpOutput strips the predecessor block identity before it
// enters the durable no-op application path.  The original block identity is
// retained by the delivery/ACK wrapper, never by the application receipt.
func predecessorTailNoOpOutput(out hotstuff.InstanceOutput) hotstuff.InstanceOutput {
	return hotstuff.InstanceOutput{
		InstanceID:  out.InstanceID,
		LocalHeight: out.LocalHeight,
		Rank:        out.Rank,
		IsNil:       true,
	}
}

// buildPredecessorTailNoOpAck binds two identities without conflating them:
// delivery.Hash is the committed block being retired, whereas NoOpReceipt's
// NoOpHash is the canonical application-owned deterministic no-op identity.
func buildPredecessorTailNoOpAck(delivery hotstuff.OrderedDelivery, delivered hotstuff.InstanceOutput, noOp hotstuff.OrderedNoOpReceipt) hotstuff.OrderedAckReceipt {
	ack := noOp.AckReceipt()
	deliveredHash := append([]byte(nil), delivery.Hash...)
	if len(deliveredHash) == 0 {
		deliveredHash = append([]byte(nil), delivery.BlockHash...)
	}
	ack.Hash = append([]byte(nil), deliveredHash...)
	ack.OutputHash = append([]byte(nil), deliveredHash...)
	ack.Digest = append([]byte(nil), deliveredHash...)
	ack.BlockHash = append([]byte(nil), deliveredHash...)
	ack.DeliveryID = delivery.DeliveryID
	ack.ReceiptID = delivery.ReceiptID
	ack.InstanceOutput = delivered
	ack.Output = delivered
	if ack.NoOpReceipt != nil {
		ack.NoOpReceipt.DeliveredBlockHash = append([]byte(nil), deliveredHash...)
	}
	return ack
}

// buildDurableOrderedAck binds the orderer ACK to the exact executor receipt
// and, for a successful activation, to the coordinator's durable cluster
// record and complete lane-cut digest.  The callback is evaluated only when
// the output contains a transition; non-activation outputs do not need a
// coordinator journal entry.  Missing production metadata is a recovery
// failure, never an implicitly accepted legacy ACK.
func buildDurableOrderedAck(delivery hotstuff.OrderedDelivery, output hotstuff.InstanceOutput, exec *hotstuff.Executor, coordinator func() (*reconfig.CertifiedActivationCoordinator, error)) (hotstuff.OrderedAckReceipt, error) {
	ack := delivery.AckReceipt()
	ack.InstanceOutput = output
	ack.Output = output
	if output.IsNil || output.Block == nil {
		if exec == nil {
			return hotstuff.OrderedAckReceipt{}, errors.New("ordered no-op ACK has no executor receipt authority")
		}
		// Re-read the exact terminal no-op receipt after application handling.
		// ApplyOrderedNoOp is idempotent, so this also repairs the ACK path after
		// a crash between application persistence and executor receipt persistence.
		noOp, err := exec.ApplyOrderedNoOp(output, "ordered.nil-output")
		if err != nil {
			return hotstuff.OrderedAckReceipt{}, err
		}
		ack = noOp.AckReceipt()
		ack.DeliveryID = delivery.DeliveryID
		ack.ReceiptID = delivery.ReceiptID
		ack.InstanceOutput = output
		ack.Output = output
		return ack, nil
	}
	if exec == nil {
		return hotstuff.OrderedAckReceipt{}, errors.New("ordered ACK has no executor receipt authority")
	}
	receipt, ok := exec.ReceiptForRank(delivery.Rank)
	if !ok || len(receipt.ReceiptDigest) == 0 {
		return hotstuff.OrderedAckReceipt{}, fmt.Errorf("ordered ACK rank %d lacks a durable executor receipt", delivery.Rank)
	}
	ack.ExecutorReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	ack.Disposition = string(receipt.Disposition)
	ack.ReceiptDisposition = string(receipt.Disposition)
	ack.ExecutorReceiptDisposition = string(receipt.Disposition)
	if len(output.EpochTransitions) == 0 {
		return ack, nil
	}
	if coordinator == nil {
		return hotstuff.OrderedAckReceipt{}, errors.New("activation ACK lacks coordinator digest provider")
	}
	coord, err := coordinator()
	if err != nil {
		return hotstuff.OrderedAckReceipt{}, err
	}
	if coord == nil {
		return hotstuff.OrderedAckReceipt{}, errors.New("activation ACK coordinator is nil")
	}
	// Bind the ACK to the exact ordered activation, never to whichever
	// transition happens to be latest in the coordinator journal.  A later
	// transition may already be durable while this delivery is still in
	// flight; using the latest record would create a cross-transition ACK.
	blockHash := delivery.Hash
	if len(blockHash) == 0 {
		blockHash = delivery.BlockHash
	}
	digests, err := coord.DurableActivationDigestsFor(delivery.Rank, blockHash)
	if err != nil {
		return hotstuff.OrderedAckReceipt{}, err
	}
	if len(digests.ActivationRecordDigest) == 0 || len(digests.LaneCutDigest) == 0 || len(digests.GBCCommitDigest) == 0 || len(digests.TransitionDigest) == 0 {
		return hotstuff.OrderedAckReceipt{}, errors.New("activation ACK lacks a durable record or complete lane-cut digest")
	}
	if digests.Rank != delivery.Rank || !bytes.Equal(digests.BlockHash, blockHash) {
		return hotstuff.OrderedAckReceipt{}, errors.New("activation ACK digest lookup returned a different rank or block hash")
	}
	ack.ActivationRecordDigest = append([]byte(nil), digests.ActivationRecordDigest...)
	ack.LaneCutDigest = append([]byte(nil), digests.LaneCutDigest...)
	ack.GBCCommitDigest = append([]byte(nil), digests.GBCCommitDigest...)
	ack.TransitionDigest = append([]byte(nil), digests.TransitionDigest...)
	return ack, nil
}

func publishOrderedCheckpoint(logStore *gbc.Log, node *gbc.Node, allowLocalFallback bool, out hotstuff.InstanceOutput) error {
	if logStore == nil || out.IsNil || out.Block == nil {
		return nil
	}
	blockHash := out.Block.Hash
	if len(blockHash) == 0 {
		blockHash = out.BlockHash
	}
	if len(blockHash) == 0 {
		return errors.New("ordered checkpoint missing block hash")
	}
	blockHashHex := hex.EncodeToString(blockHash)
	if hasCertifiedCheckpoint(logStore, blockHashHex) || (node == nil && allowLocalFallback && hasCheckpointPayload(logStore, blockHashHex)) {
		return nil
	}
	payload, err := json.Marshal(map[string]any{
		"instance_id":      out.InstanceID,
		"local_height":     out.LocalHeight,
		"rank":             out.Rank,
		"epoch":            out.Block.Epoch,
		"is_nil":           out.IsNil,
		"transition_count": len(out.EpochTransitions),
		"block_hash_hex":   hex.EncodeToString(blockHash),
	})
	if err != nil {
		return err
	}
	if node != nil {
		_, _, err := node.ProposeAndWait(gbc.EntryCheckpoint, payload, 2*time.Second)
		if gbc.IsNotProposer(err) {
			return waitForCertifiedCheckpoint(logStore, hex.EncodeToString(blockHash), 2*time.Second)
		}
		return err
	}
	if !allowLocalFallback {
		return nil
	}
	return logStore.Publish(gbc.Entry{
		Height:  logStore.Height(),
		Type:    gbc.EntryCheckpoint,
		Payload: payload,
	})
}

// hasCheckpointPayload is deliberately restricted to explicitly enabled
// local test/simulation fallback. It deduplicates diagnostics but must never be
// used as an activation certificate.
func hasCheckpointPayload(logStore *gbc.Log, blockHashHex string) bool {
	if logStore == nil || blockHashHex == "" {
		return false
	}
	for height := uint64(1); height < logStore.Height(); height++ {
		entry, ok := logStore.Retrieve(height)
		if !ok || entry.Type != gbc.EntryCheckpoint {
			continue
		}
		var payload struct {
			BlockHashHex string `json:"block_hash_hex"`
		}
		if json.Unmarshal(entry.Payload, &payload) == nil && payload.BlockHashHex == blockHashHex {
			return true
		}
	}
	return false
}

// waitForCertifiedCheckpoint is used by non-proposers.  Returning only after
// the committed entry is visible in the local replicated log prevents a node
// from applying a membership block merely because another node was the GBC
// proposer.
func waitForCertifiedCheckpoint(logStore *gbc.Log, blockHashHex string, timeout time.Duration) error {
	if logStore == nil {
		return errors.New("gbc: certified log unavailable")
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if hasCertifiedCheckpoint(logStore, blockHashHex) {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("gbc: timeout waiting for certified checkpoint %s", blockHashHex)
}

func hasCertifiedCheckpoint(logStore *gbc.Log, blockHashHex string) bool {
	if logStore == nil || blockHashHex == "" {
		return false
	}
	for height := uint64(1); height < logStore.Height(); height++ {
		entry, ok := logStore.Retrieve(height)
		if !ok || entry.Type != gbc.EntryCheckpoint {
			continue
		}
		// Log.Publish also stores a proposal before the independent GBC
		// committee has formed a quorum certificate.  Payload equality alone
		// therefore cannot authorize a membership installation: a non-proposer
		// may already have the proposal in its local log while the proposal is
		// still uncommitted.  Re-verify the exact stored entry with the log's
		// committee, identity, lane, signature, and quorum policy before using it
		// as the activation anchor.
		if err := logStore.VerifyEntry(entry, true); err != nil {
			continue
		}
		var payload struct {
			BlockHashHex string `json:"block_hash_hex"`
		}
		if json.Unmarshal(entry.Payload, &payload) == nil && payload.BlockHashHex == blockHashHex {
			return true
		}
	}
	return false
}

func wireHydraAutoLeaveInjection(hydraMgr *hydra.HydraManager, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine) {
	wireHydraAutoLeaveInjectionWhenReady(hydraMgr, memberMgr, engines, func() bool { return true })
}

// wireHydraAutoLeaveInjectionWhenReady installs the callback before the
// network handlers are started, but makes the startup release decision an
// explicit prerequisite for injecting any reconfiguration transaction.
func wireHydraAutoLeaveInjectionWhenReady(hydraMgr *hydra.HydraManager, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, ready func() bool) {
	if hydraMgr == nil || hydraMgr.AutoTransitionManager == nil {
		return
	}
	hydraMgr.AutoTransitionManager.OnTransition(func(config *hydra.Configuration, proof *hydra.TransitionProof) {
		if ready != nil && !ready() {
			return
		}
		injectHydraAutoLeaves(config, proof, memberMgr, engines)
	})
}

func injectHydraAutoLeaves(config *hydra.Configuration, proof *hydra.TransitionProof, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine) {
	if config == nil || memberMgr == nil || proof == nil {
		return
	}
	currentConfig := memberMgr.GetCurrentConfig()
	if currentConfig == nil {
		return
	}
	engine := selectHydraInjectionEngine(engines)
	if engine == nil {
		return
	}
	if len(proof.Leaves) == 0 {
		return
	}
	logger := log.Printf
	logger("Hydra ATM transition candidate observed (ID=%d, validators=%d); injecting ReconfigAutoLeave transactions via engine instance %d",
		config.ID, len(config.Validators), engine.GetInstanceID())

	proofLeaves := append([]uint64(nil), proof.Leaves...)
	authorizedLeaves := make([]uint64, 0, len(proofLeaves))
	for _, id := range proofLeaves {
		if _, exists := currentConfig.Validators[id]; exists {
			authorizedLeaves = append(authorizedLeaves, id)
		}
	}
	if len(authorizedLeaves) == 0 {
		return
	}
	proofVotes := make(map[uint64]*types.HydraAutoVote, len(proof.AutoVotes))
	for voterID, vote := range proof.AutoVotes {
		if vote == nil {
			continue
		}
		proofVotes[voterID] = &types.HydraAutoVote{
			SenderID:  vote.SenderID,
			Signature: append([]byte(nil), vote.Signature...),
			Digest:    append([]byte(nil), vote.Digest...),
		}
	}
	reconfigData := types.ReconfigData{
		Type:        types.ReconfigAutoLeave,
		NodeID:      authorizedLeaves[0],
		Epoch:       currentConfig.ID,
		TargetEpoch: currentConfig.ID + 1,
		AutoLeaveProof: &types.HydraTransitionProof{
			View:        proof.View,
			NewConfigID: proof.NewConfigID,
			Leaves:      append([]uint64(nil), authorizedLeaves...),
			BlockHash:   append([]byte(nil), proof.BlockHash...),
			AutoVotes:   proofVotes,
		},
	}
	payload, err := json.Marshal(reconfigData)
	if err != nil {
		log.Printf("Failed to marshal auto-leave reconfig for nodes %v: %v", authorizedLeaves, err)
		return
	}
	tx := &types.Transaction{Type: types.TxTypeReconfig, Payload: payload}
	if err := engine.AddTransaction(tx); err != nil {
		log.Printf("Failed to inject auto-leave reconfig for nodes %v: %v", authorizedLeaves, err)
		return
	}
	log.Printf("Injected ReconfigAutoLeave for nodes %v (epoch %d -> %d, hydra_config_id=%d) via engine instance %d", authorizedLeaves, currentConfig.ID, currentConfig.ID+1, proof.NewConfigID, engine.GetInstanceID())
}

func selectHydraInjectionEngine(engines []*hotstuff.Engine) *hotstuff.Engine {
	for _, engine := range engines {
		if engine != nil {
			return engine
		}
	}
	return nil
}

func uint64SlicesEqual(a []uint64, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func setupHydraNetworking(net *libp2p.P2PNetwork, hydraMgr *hydra.HydraManager) error {
	return setupHydraNetworkingWhenReady(net, hydraMgr, func() bool { return true })
}

func setupHydraNetworkingWhenReady(net *libp2p.P2PNetwork, hydraMgr *hydra.HydraManager, ready func() bool) error {
	if net == nil || hydraMgr == nil {
		return nil
	}

	hydraTopicChan, err := net.SubscribeTopic(hydra.HydraTopicName, 256)
	if err != nil {
		return err
	}
	go func() {
		for data := range hydraTopicChan {
			if err := handleHydraMessageBytesWhenReady(data, hydraMgr, ready); err != nil {
				log.Printf("Hydra topic message handling error: %v", err)
			}
		}
	}()

	net.SetStreamHandler(hydra.HydraProtocolID, func(stream libp2pnetwork.Stream) {
		defer stream.Close()
		data, err := io.ReadAll(io.LimitReader(stream, 1<<20))
		if err != nil || len(data) == 0 {
			return
		}
		if err := handleHydraMessageBytesWhenReady(data, hydraMgr, ready); err != nil {
			log.Printf("Hydra stream message handling error: %v", err)
		}
	})

	return nil
}

func handleHydraMessageBytes(data []byte, hydraMgr *hydra.HydraManager) error {
	return handleHydraMessageBytesWhenReady(data, hydraMgr, func() bool { return true })
}

// handleHydraMessageBytesWhenReady is the read-only ingress gate used during
// certified startup. A fenced process may receive and discard bytes for
// diagnostics, but no Hydra manager handler is allowed to mutate state until
// the durable startup release permit has been verified.
func handleHydraMessageBytesWhenReady(data []byte, hydraMgr *hydra.HydraManager, ready func() bool) error {
	if hydraMgr == nil || len(data) == 0 {
		return nil
	}
	if ready != nil && !ready() {
		return nil
	}

	var atMsg hydra.AutoTransitionMessage
	if err := json.Unmarshal(data, &atMsg); err == nil && atMsg.View > 0 {
		return hydraMgr.HandleMessage(&atMsg)
	}

	var disReq hydra.DiscoveryRequest
	if err := json.Unmarshal(data, &disReq); err == nil && !disReq.Timestamp.IsZero() && disReq.Type == hydra.DiscoveryRequest_ {
		return hydraMgr.HandleMessage(&disReq)
	}

	var disResp hydra.DiscoveryResponseMessage
	if err := json.Unmarshal(data, &disResp); err == nil && !disResp.Timestamp.IsZero() && disResp.Type == hydra.DiscoveryResponse {
		return hydraMgr.HandleMessage(&disResp)
	}

	return nil
}
