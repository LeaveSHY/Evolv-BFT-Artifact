// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"go.dedis.ch/kyber/v3"

	"evolvbft/evolvbft/consensus/beacon"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/mempool"
	"evolvbft/evolvbft/consensus/pacemaker"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/consensus/viewchange"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

// Engine is the main consensus engine
type Engine struct {
	mu                   sync.RWMutex
	parameterMu          sync.Mutex
	parameterV2          *parameterBoundaryV2
	notificationCursor   int
	notificationSweepEnd int

	nodeID            uint64
	keypair           *types.Keypair
	deploymentVersion uint64
	consensusSigner   crypto.ConsensusSigner
	keyRegistry       *crypto.KeyRegistry
	// allowLegacyExperimentKeys is true only for compatibility constructors and
	// old in-process tests. Production runtime wiring must provide a signer and
	// registry and set this false so consensus code never falls back to a raw key.
	allowLegacyExperimentKeys bool
	instanceID                uint64
	numInstances              uint64
	consensusTopic            string
	consensusBuf              int
	timeoutMs                 int64
	outputChan                chan<- InstanceOutput
	rankState                 *RankState

	// State
	currentEpoch uint64
	valSet       *types.ValidatorSet // Current active validator set

	// Components
	blockTree  *BlockTree
	pacemaker  *pacemaker.Pacemaker
	vcm        *viewchange.ViewChangeManager // View change / TC aggregation manager
	network    *libp2p.P2PNetwork            // Updated to Libp2p
	storage    *storage.StorageManager
	executor   *Executor
	mempool    *mempool.Mempool
	beacon     *beacon.RandomBeacon
	reputation *LeaderReputation
	hydra      *hydra.HydraManager // Hydra dynamic membership manager (optional)
	gbcLog     *gbc.Log            // Global Beacon Chain log (optional, §III-C)
	gbcNode    *gbc.Node           // GBC Node for attestation protocol (optional, G4)

	// VRF committee selection keys (Phase 4b)
	vrfPrivKey    kyber.Scalar
	vrfPubKey     kyber.Point
	committeeSize int                    // Target committee size for VRF sortition (0 = disabled, all vote)
	vrfPubKeys    map[uint64]kyber.Point // VRF public keys indexed by validator ID

	// Channels
	voteChan         chan *types.Vote
	voteCollectors   map[string]*voteCollector
	voteCollectorsMu sync.Mutex

	lastCommittedHeight uint64

	// Equivocation detection: tracks the first proposal hash seen
	// per (view, leaderID) to detect conflicting proposals from
	// the same leader in the same view (Byzantine behavior).
	seenProposals    map[uint64]map[uint64][]byte // view -> leaderID -> blockHash
	seenProposalsBig map[types.ViewID]map[uint64][]byte

	// Buffered mempool certs for when node becomes leader
	pendingCerts []*types.VertexCertificate

	// Track last view we proposed in to prevent equivocation
	lastProposedView   uint64
	lastProposedViewID types.ViewID
	// Volatile, verified entry evidence. Loss on crash cannot grant a proposal;
	// a retained local notification or received valid entry restores readiness.
	proposalEntryTC *types.TimeoutCertificate

	isRunning bool
	rejected  map[string]uint64
	// activationFenced is set when a durable activation exists but local consumer
	// reconciliation failed.  It is intentionally independent of the key
	// registry so a ledger-first failure cannot leave the predecessor signer
	// active while the process waits for recovery.
	activationFenced atomic.Bool
	// durableSafetyFenced is independent of activation reconciliation. A
	// missing, corrupt, or non-monotone fixed-configuration safety journal can
	// never be cleared by the activation coordinator's normal UnfenceVoting.
	durableSafetyFenced atomic.Bool
	// votingGroup is the shared certified-startup barrier for all lanes in one
	// process.  Production construction injects it before the engine is
	// published; same-package/manual fixtures may leave it nil until the
	// certified startup commit binds them.  Signing and fence/release
	// publication synchronize through the group's read/write lock.
	votingGroup               atomic.Pointer[CertifiedVotingGroup]
	consensusSafetyStore      ConsensusSafetyStore
	safetyErrMu               sync.RWMutex
	consensusSafetyErr        error
	originalHistory           *OriginalConsensusHistory
	originalMigrationExecutor *Executor
}

type AdaptiveTuning struct {
	CommitteeSize int
	TimeoutMs     int64
}

type voteCollector struct {
	qc         *types.QuorumCertificate
	signers    map[uint64]struct{}
	done       bool
	processing bool
}

type proposalSnapshot struct {
	view              uint64
	viewID            types.ViewID
	deploymentVersion uint64
	epoch             uint64
	configID          uint64
	leaderSetHash     []byte
	highQC            *types.QuorumCertificate
	entryTC           *types.TimeoutCertificate
	parentHash        []byte
	latestHeight      uint64
	rank              uint64
	seed              []byte
}

type EngineOptions struct {
	PacemakerTimeoutMs   int64
	ConsensusBuffer      int
	Mempool              mempool.Options
	CommitteeSize        int // VRF committee size (0 = disabled, all validators vote)
	DeploymentVersion    uint64
	ConsensusSigner      crypto.ConsensusSigner
	KeyRegistry          *crypto.KeyRegistry
	ConsensusSafetyStore ConsensusSafetyStore
	// OriginalHistory is opt-in for a new configuration's original history.
	// The production command path does not assemble it by default.
	OriginalHistory *OriginalConsensusHistory
	// OriginalMigrationExecutor is this node's globally ordered executor.
	// A lane-local speculative executor cannot establish consumed positions.
	OriginalMigrationExecutor *Executor
	// VotingGroup is the process-wide certified startup barrier shared by every
	// strict engine lane.  Production callers must provide one group before
	// constructing any lane; a nil value is retained only for same-package
	// fixtures that let CommitCertifiedStartupRelease perform the binding.
	VotingGroup *CertifiedVotingGroup
	// AllowLegacyExperimentKeys enables the embedded-key compatibility path.
	// It must be false in production-facing runtime construction.
	AllowLegacyExperimentKeys bool
}

func DefaultEngineOptions() EngineOptions {
	return EngineOptions{
		PacemakerTimeoutMs: 500,  // 500ms timeout for faster view rotation at 1000-node scale
		ConsensusBuffer:    4096, // Larger buffer for 1000-node scale
		Mempool:            mempool.DefaultOptions(),
		// Certified HotStuff always uses the complete validator quorum. The old
		// sampled-VRF path did not carry eligibility proofs inside a QC, so a
		// remote verifier could not validate the reduced threshold.
		CommitteeSize:     0,
		DeploymentVersion: 1,
		// Legacy embedded-key signing is opt-in through the explicit experiment
		// constructor below. The ordinary/default engine path is strict.
		AllowLegacyExperimentKeys: false,
	}
}

// LegacyExperimentEngineOptions is the explicit compatibility configuration
// for isolated experiments and old unit fixtures. It must never be used by a
// certified deployment: the resulting engine can sign with its embedded key
// and has no certified startup voting-group authority.
func LegacyExperimentEngineOptions() EngineOptions {
	options := DefaultEngineOptions()
	options.AllowLegacyExperimentKeys = true
	options.VotingGroup = nil
	options.ConsensusSigner = nil
	options.KeyRegistry = nil
	options.ConsensusSafetyStore = nil
	return options
}

func normalizeEngineOptions(opts EngineOptions) EngineOptions {
	def := DefaultEngineOptions()
	// A non-zero committee can only reduce liveness now: every safety-critical
	// QC is checked against the full validator voting-power quorum. Normalize it
	// away so constructors cannot accidentally enable the unproved sampler.
	if opts.CommitteeSize != 0 {
		opts.CommitteeSize = 0
	}
	if opts.PacemakerTimeoutMs <= 0 {
		opts.PacemakerTimeoutMs = def.PacemakerTimeoutMs
	}
	if opts.ConsensusBuffer <= 0 {
		opts.ConsensusBuffer = def.ConsensusBuffer
	}
	if opts.DeploymentVersion == 0 && opts.ConsensusSigner != nil {
		opts.DeploymentVersion = opts.ConsensusSigner.Domain().DeploymentVersion
	}
	if opts.DeploymentVersion == 0 && opts.AllowLegacyExperimentKeys {
		opts.DeploymentVersion = def.DeploymentVersion
	}
	return opts
}

// NewEngine creates a new consensus engine
func NewEngine(
	nodeID uint64,
	keypair *types.Keypair,
	initialValSet *types.ValidatorSet,
	net *libp2p.P2PNetwork,
	store *storage.StorageManager,
) *Engine {
	return NewEngineWithInstanceAndOptions(nodeID, keypair, initialValSet, net, store, 0, 1, "evolvbft-consensus", nil, DefaultEngineOptions())
}

func NewEngineWithInstance(
	nodeID uint64,
	keypair *types.Keypair,
	initialValSet *types.ValidatorSet,
	net *libp2p.P2PNetwork,
	store *storage.StorageManager,
	instanceID uint64,
	numInstances uint64,
	consensusTopicBase string,
	outputChan chan<- InstanceOutput,
) *Engine {
	return NewEngineWithInstanceAndOptions(nodeID, keypair, initialValSet, net, store, instanceID, numInstances, consensusTopicBase, outputChan, DefaultEngineOptions())
}

// NewLegacyExperimentEngine creates the explicitly non-certified compatibility
// engine used by isolated experiments. Production callers must use
// NewEngineWithInstanceAndOptions with strict signer, registry, safety-store,
// and shared CertifiedVotingGroup options instead.
func NewLegacyExperimentEngine(
	nodeID uint64,
	keypair *types.Keypair,
	initialValSet *types.ValidatorSet,
	net *libp2p.P2PNetwork,
	store *storage.StorageManager,
) *Engine {
	return NewEngineWithInstanceAndOptions(nodeID, keypair, initialValSet, net, store, 0, 1, "evolvbft-consensus", nil, LegacyExperimentEngineOptions())
}

// NewLegacyExperimentEngineWithInstance is the multi-lane variant of the
// explicit legacy experiment constructor.
func NewLegacyExperimentEngineWithInstance(
	nodeID uint64,
	keypair *types.Keypair,
	initialValSet *types.ValidatorSet,
	net *libp2p.P2PNetwork,
	store *storage.StorageManager,
	instanceID uint64,
	numInstances uint64,
	consensusTopicBase string,
	outputChan chan<- InstanceOutput,
) *Engine {
	return NewEngineWithInstanceAndOptions(nodeID, keypair, initialValSet, net, store, instanceID, numInstances, consensusTopicBase, outputChan, LegacyExperimentEngineOptions())
}

func NewEngineWithInstanceAndOptions(
	nodeID uint64,
	keypair *types.Keypair,
	initialValSet *types.ValidatorSet,
	net *libp2p.P2PNetwork,
	store *storage.StorageManager,
	instanceID uint64,
	numInstances uint64,
	consensusTopicBase string,
	outputChan chan<- InstanceOutput,
	options EngineOptions,
) *Engine {
	options = normalizeEngineOptions(options)
	// Initialize Executor
	exec := NewExecutor(initialValSet)
	if !options.AllowLegacyExperimentKeys {
		// Keep the executor's mutation and application boundary aligned with the
		// engine's production key boundary.  Without this transition the engine
		// would reject legacy signatures while its embedded executor still
		// accepted raw validator/domain restoration calls.
		exec.RequireDurableApplication()
	}

	// Initialize BlockTree
	initialDomain := types.SigningDomain{
		DeploymentVersion: options.DeploymentVersion,
		ConfigID:          initialValSet.Epoch,
		Epoch:             initialValSet.Epoch,
		Lane:              instanceID,
	}
	bt := NewBlockTreeWithDomain(store, exec, initialDomain)

	mp := mempool.NewMempoolWithOptions(nodeID, keypair, initialValSet, net, options.Mempool)

	// Wire VertexResolver: Mempool implements GetVertex(hash) for DAG vertex resolution
	exec.SetVertexResolver(mp)

	// Initialize Random Beacon
	rb := beacon.NewRandomBeacon([]byte("genesis-seed"))

	// Initialize Leader Reputation tracker for straggler detection
	repConfig := DefaultReputationConfig()
	repConfig.BaseTimeoutMs = options.PacemakerTimeoutMs
	rep := NewLeaderReputation(repConfig)

	// Generate VRF key pair for committee selection (Phase 4b)
	vrfPriv, vrfPub := crypto.GenerateVRFKey()

	// Create engine
	if numInstances == 0 {
		numInstances = 1
	}
	consensusTopic := libp2p.InstanceConsensusTopic(consensusTopicBase, instanceID)
	e := &Engine{
		nodeID:                    nodeID,
		keypair:                   keypair,
		deploymentVersion:         options.DeploymentVersion,
		consensusSigner:           options.ConsensusSigner,
		keyRegistry:               options.KeyRegistry,
		allowLegacyExperimentKeys: options.AllowLegacyExperimentKeys,
		instanceID:                instanceID,
		numInstances:              numInstances,
		consensusTopic:            consensusTopic,
		consensusBuf:              options.ConsensusBuffer,
		timeoutMs:                 options.PacemakerTimeoutMs,
		outputChan:                outputChan,
		rankState:                 NewRankState(instanceID, numInstances),
		currentEpoch:              initialValSet.Epoch,
		valSet:                    initialValSet,
		network:                   net,
		storage:                   store,
		blockTree:                 bt,
		executor:                  exec,
		mempool:                   mp,
		beacon:                    rb,
		reputation:                rep,
		vrfPrivKey:                vrfPriv,
		vrfPubKey:                 vrfPub,
		committeeSize:             options.CommitteeSize,
		vrfPubKeys:                make(map[uint64]kyber.Point),
		voteChan:                  make(chan *types.Vote, 2048), // Large buffer for 1000-node vote flood
		voteCollectors:            make(map[string]*voteCollector),
		seenProposals:             make(map[uint64]map[uint64][]byte),
		seenProposalsBig:          make(map[types.ViewID]map[uint64][]byte),
		rejected:                  make(map[string]uint64),
		consensusSafetyStore:      options.ConsensusSafetyStore,
		originalHistory:           options.OriginalHistory,
		originalMigrationExecutor: options.OriginalMigrationExecutor,
	}
	if e.originalHistory != nil && (e.originalHistory.node != nodeID || e.originalHistory.domain != initialDomain || options.AllowLegacyExperimentKeys) {
		e.setConsensusSafetyFailure(errors.New("hotstuff: original history requires its strict original signer/domain"))
	}
	if !options.AllowLegacyExperimentKeys && options.VotingGroup != nil {
		// A strict engine is only usable when its caller supplied the shared
		// construction-time group. Nil remains fenced and cannot be rebound by a
		// later startup commit.
		e.votingGroup.Store(options.VotingGroup)
	}
	// Strict engines start behind a closed publication boundary.  The command
	// startup gate still fences the complete lane set, but constructor-time
	// fencing removes the window in which a caller could invoke the signer
	// before a CertifiedVotingGroup has been installed.  Legacy/experiment
	// engines retain their compatibility semantics and are not eligible for
	// certified production voting.
	if !e.allowLegacyExperimentKeys {
		e.activationFenced.Store(true)
	}
	if initErr := bt.InitializationError(); initErr != nil {
		e.setConsensusSafetyFailure(fmt.Errorf("hotstuff: block tree durable initialization failed: %w", initErr))
	}
	if !options.AllowLegacyExperimentKeys {
		if err := bt.SetRankLayout(instanceID, numInstances); err != nil {
			e.setConsensusSafetyFailure(err)
		}
	}
	recoveredHeight := uint64(0)
	var committedPrefixErr error
	if store != nil {
		// Reconstruct only the durable commit prefix.  The observed block index
		// also contains speculative proposals and forks, so using its maximum
		// height would let uncommitted state advance the next rank after restart.
		committedPrefix, prefixErr := store.GetCommittedBlocksForDomain(initialDomain)
		if prefixErr != nil {
			committedPrefixErr = prefixErr
		} else if len(committedPrefix) > 0 {
			recoveredHeight = committedPrefix[len(committedPrefix)-1].Height
			if !options.AllowLegacyExperimentKeys {
				for _, committed := range committedPrefix {
					if committed == nil || committed.Rank < 0 || !e.rankState.VerifyRank(committed.Height, committed.Rank) {
						committedPrefixErr = fmt.Errorf("hotstuff: recovered committed block at height %d has an invalid rank", func() uint64 {
							if committed == nil {
								return 0
							}
							return committed.Height
						}())
						break
					}
				}
			}
		}
	}
	if committedPrefixErr != nil {
		e.setConsensusSafetyFailure(committedPrefixErr)
	}
	if options.ConsensusSafetyStore != nil {
		recovered, safetyErr := options.ConsensusSafetyStore.InitializeGenesis(nodeID, initialDomain)
		if safetyErr == nil && recovered != nil {
			safetyErr = bt.AttachConsensusSafetyStore(options.ConsensusSafetyStore, nodeID, *recovered)
		}
		var latest *ConsensusSafetyState
		if safetyErr == nil {
			latest, safetyErr = options.ConsensusSafetyStore.Load()
			if latest != nil && !latest.Domain.Equal(initialDomain) {
				// A later certified domain already exists durably.  Startup must
				// replay activation records before this engine may sign again.
				e.activationFenced.Store(true)
			}
		}
		if safetyErr != nil || recovered == nil {
			if safetyErr == nil {
				safetyErr = errors.New("hotstuff: consensus safety store returned no genesis state")
			}
			e.setConsensusSafetyFailure(safetyErr)
		} else {
			e.lastCommittedHeight = recovered.LastCommittedHeight
			if committedPrefixErr == nil && recovered.LastCommittedHeight != recoveredHeight {
				// The consensus journal and the block WAL must describe the same
				// committed prefix.  A journal that advances beyond recoverable
				// committed output is not safe to resume from.
				e.setConsensusSafetyFailure(fmt.Errorf("hotstuff: safety journal committed height %d differs from block prefix height %d", recovered.LastCommittedHeight, recoveredHeight))
			}
			if recovered.LastCommittedHeight > recoveredHeight {
				recoveredHeight = recovered.LastCommittedHeight
			}
		}
	} else if !options.AllowLegacyExperimentKeys {
		e.setConsensusSafetyFailure(errors.New("hotstuff: certified engine requires a durable consensus safety store"))
	}
	if e.originalHistory != nil {
		bindingStore, ok := e.consensusSafetyStore.(originalHistoryBindingStore)
		if !ok {
			e.setConsensusSafetyFailure(ErrBatchContract)
		} else if err := bindingStore.BindOriginalHistoryV3(initialDomain, e.originalHistory.binding()); err != nil {
			e.setConsensusSafetyFailure(err)
		} else if state, err := e.consensusSafetyStore.LoadDomain(initialDomain); err != nil || state == nil {
			e.setConsensusSafetyFailure(ErrBatchContract)
		} else if err := e.originalHistory.validateSafety(*state); err != nil {
			e.setConsensusSafetyFailure(err)
		}
	} else if e.consensusSafetyStore != nil {
		if state, err := e.consensusSafetyStore.LoadDomain(initialDomain); err == nil && state != nil && len(state.OriginalHistory) != 0 {
			e.setConsensusSafetyFailure(errors.New("hotstuff: original history cannot be detached on restart"))
		}
	}
	e.rankState.SetHighestLocalHeight(recoveredHeight)

	// Register own VRF public key
	e.vrfPubKeys[nodeID] = vrfPub

	// Initial Pacemaker
	e.resetPacemaker(initialValSet)

	// Initialize ViewChange/TC manager
	vcm := viewchange.NewWeightedViewChangeManager(nodeID, time.Duration(options.PacemakerTimeoutMs)*time.Millisecond, func() uint64 {
		return e.valSet.QuorumSize
	}, func(identityID uint64) uint64 {
		validator, exists := e.valSet.Validators[identityID]
		if !exists || validator == nil || !validator.IsActive {
			return 0
		}
		return validator.Power
	})
	e.vcm = vcm

	bt.SetCommitCallback(e.onBlockCommitted)

	// Setup Network Streams
	if e.network != nil {
		e.network.SetupStreamHandler()
	}

	return e
}

func (e *Engine) resetPacemaker(valSet *types.ValidatorSet) {
	valIDs := validatorIDsFromSet(valSet)
	if len(valIDs) == 0 {
		valIDs = e.allowedLeaderIDsSnapshot(valSet)
	}

	timeoutMs := e.timeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 2000
	}
	initial := types.ViewIDFromUint64(1)
	if e.consensusSafetyStore != nil && valSet != nil {
		domain := e.signingDomain(e.currentEpoch, valSet.Epoch, e.instanceID)
		state, err := e.consensusSafetyStore.LoadDomain(domain)
		if err != nil {
			e.setConsensusSafetyFailure(err)
		} else if state != nil {
			for _, statement := range []*DurableSignedStatement{state.HighestSignedVote,
				state.HighestSignedProposal, state.HighestSignedTimeout} {
				if statement != nil && statement.GetViewID().Succ().Cmp(initial) > 0 {
					initial = statement.GetViewID().Succ()
				}
			}
			if statement := state.HighestSignedNewView; statement != nil && statement.GetViewID().Cmp(initial) > 0 {
				initial = statement.GetViewID()
			}
			if state.HighQC != nil && state.HighQC.GetViewID().Succ().Cmp(initial) > 0 {
				initial = state.HighQC.GetViewID().Succ()
			}
			initial = notificationRecoveryView(state, initial)
		}
	}
	e.pacemaker = pacemaker.NewPacemakerWithView(valIDs, timeoutMs, e.instanceID, initial)
	e.refreshLeaderSelectorFor(valSet)
}

// ValidatorSetInstallationBarrier holds every participating engine lock while
// a committed validator set is prepared.  All engines receive the successor
// before any one of them is unlocked, so no production goroutine can observe a
// mixture of old and new voting views across lanes.
//
// Callers must either Commit or Abort exactly once. ApplyWithVRFKeys performs
// no external I/O and cannot fail after its arguments have been validated.
type ValidatorSetInstallationBarrier struct {
	engines  []*Engine
	applied  bool
	released bool
}

type certifiedAnchorInstallationSnapshot struct {
	domain              types.SigningDomain
	highQC              *types.QuorumCertificate
	genericQC           *types.QuorumCertificate
	lockedQC            *types.QuorumCertificate
	commitQC            *types.QuorumCertificate
	certifiedAnchor     *types.Block
	lastCommittedHeight uint64
}

// SuccessorSecurityContext is the certificate-validated key material prepared
// for one data-plane lane. Every public key must already be RekeyCertified;
// ApplyCertifiedWithVRFKeys atomically activates the full domain while all
// local lane locks are held.
type SuccessorSecurityContext struct {
	Domain      types.SigningDomain
	Signer      crypto.ConsensusSigner
	KeyRegistry *crypto.KeyRegistry
	// AnchorDigest is the lane activation-certificate digest from the durable
	// cluster record. AnchorHeight is the committed logical installation point.
	// Together they replace every predecessor-domain QC/lock after installation.
	AnchorDigest []byte
	AnchorHeight uint64
}

// BeginValidatorSetInstallation acquires a deterministic all-engine write
// barrier. Nil engines are ignored, while duplicate pointers or instance IDs
// are rejected before any lock is taken. Every caller acquires lane locks in
// the same immutable instance-ID order, so reversed caller input cannot create
// an AB/BA installation deadlock.
func BeginValidatorSetInstallation(engines []*Engine) (*ValidatorSetInstallationBarrier, error) {
	unique := make([]*Engine, 0, len(engines))
	seen := make(map[*Engine]struct{}, len(engines))
	seenInstanceIDs := make(map[uint64]struct{}, len(engines))
	for _, engine := range engines {
		if engine == nil {
			continue
		}
		if _, duplicate := seen[engine]; duplicate {
			return nil, fmt.Errorf("hotstuff: duplicate engine in validator-set installation")
		}
		if _, duplicate := seenInstanceIDs[engine.instanceID]; duplicate {
			return nil, fmt.Errorf("hotstuff: duplicate instance %d in validator-set installation", engine.instanceID)
		}
		seen[engine] = struct{}{}
		seenInstanceIDs[engine.instanceID] = struct{}{}
		unique = append(unique, engine)
	}
	if len(unique) == 0 {
		return nil, fmt.Errorf("hotstuff: validator-set installation has no engines")
	}
	sort.Slice(unique, func(i, j int) bool {
		return unique[i].instanceID < unique[j].instanceID
	})
	for _, engine := range unique {
		engine.mu.Lock()
	}
	return &ValidatorSetInstallationBarrier{engines: unique}, nil
}

// ApplyWithVRFKeys writes the successor into every locked engine and prepares
// each new pacemaker while the all-engine barrier is still held.
func (b *ValidatorSetInstallationBarrier) ApplyWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point) error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if err := b.rejectUnpermittedValidatorSetMutation(); err != nil {
		return err
	}
	if b.applied {
		return fmt.Errorf("hotstuff: validator-set installation already applied")
	}
	if err := b.ValidateWithVRFKeys(newValSet); err != nil {
		return err
	}
	for _, engine := range b.engines {
		engine.applyValidatorSetLocked(newValSet.Copy(), refreshedVRFPubKeys)
		engine.resetPacemaker(newValSet)
	}
	b.applied = true
	return nil
}

// ValidateWithVRFKeys performs the non-mutating compatibility preflight. It is
// used before membership/Hydra mirrors are changed, preventing a certified
// engine from discovering a missing successor key only after those mirrors
// have already advanced.
func (b *ValidatorSetInstallationBarrier) ValidateWithVRFKeys(newValSet *types.ValidatorSet) error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if b.applied {
		return fmt.Errorf("hotstuff: validator-set installation already applied")
	}
	if newValSet == nil || len(newValSet.Validators) == 0 {
		return fmt.Errorf("hotstuff: successor validator set is empty")
	}
	for _, engine := range b.engines {
		if !engine.allowLegacyExperimentKeys && engine.valSet != nil && newValSet.Epoch != engine.valSet.Epoch {
			return fmt.Errorf("hotstuff: certified epoch change requires a successor security context for lane %d", engine.instanceID)
		}
	}
	return nil
}

// ValidateCertifiedWithVRFKeys is the non-mutating counterpart of
// ApplyCertifiedWithVRFKeys.  It is used by the production activation
// coordinator to validate every successor key/domain while all engine locks
// are held, before Membership/Hydra mirrors are touched.
func (b *ValidatorSetInstallationBarrier) ValidateCertifiedWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if b.applied {
		return fmt.Errorf("hotstuff: validator-set installation already applied")
	}
	if newValSet == nil || len(newValSet.Validators) == 0 {
		return fmt.Errorf("hotstuff: successor validator set is empty")
	}
	members := make([]uint64, 0, len(newValSet.Validators))
	for identityID, validator := range newValSet.Validators {
		if validator != nil && validator.IsActive {
			members = append(members, identityID)
		}
	}
	if len(members) == 0 {
		return fmt.Errorf("hotstuff: successor has no active voting identities")
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	for _, engine := range b.engines {
		if engine.committeeSize > 0 {
			if len(refreshedVRFPubKeys) != len(members) {
				return fmt.Errorf("hotstuff: lane %d requires one committed VRF key for every active successor identity", engine.instanceID)
			}
			for _, identityID := range members {
				validator := newValSet.Validators[identityID]
				publicKey, ok := refreshedVRFPubKeys[identityID]
				if validator == nil || len(validator.VRFPublicKey) == 0 || !ok || publicKey == nil {
					return fmt.Errorf("hotstuff: lane %d successor VRF key for identity %d is missing", engine.instanceID, identityID)
				}
				encoded, err := publicKey.MarshalBinary()
				if err != nil || !bytes.Equal(encoded, validator.VRFPublicKey) {
					return fmt.Errorf("hotstuff: lane %d successor VRF key for identity %d does not match the committed validator set", engine.instanceID, identityID)
				}
			}
		}
		context, ok := contexts[engine.instanceID]
		if !ok || context.KeyRegistry == nil || len(context.AnchorDigest) != sha256.Size || context.AnchorHeight == 0 || context.Domain.DeploymentVersion != engine.deploymentVersion || context.Domain.ConfigID != newValSet.Epoch || context.Domain.Epoch != newValSet.Epoch || context.Domain.Lane != engine.instanceID || engine.blockTree == nil {
			return fmt.Errorf("hotstuff: lane %d lacks a configuration/epoch-bound successor security context", engine.instanceID)
		}
		oldDomain := engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)
		if err := context.KeyRegistry.ValidateSuccessorDomain(oldDomain, context.Domain, members); err != nil {
			return fmt.Errorf("hotstuff: lane %d successor key set: %w", engine.instanceID, err)
		}
		for _, identityID := range members {
			registered, state, exists := context.KeyRegistry.ResolvePublicKey(identityID, context.Domain)
			if !exists || state != types.KeyStateRekeyCertified || len(registered) != ed25519.PublicKeySize {
				return fmt.Errorf("hotstuff: lane %d successor key for identity %d is not authority-certified for the signing domain", engine.instanceID, identityID)
			}
		}
		if validator, localMember := newValSet.Validators[engine.nodeID]; localMember && validator != nil && validator.IsActive {
			registered, state, exists := context.KeyRegistry.ResolvePublicKey(engine.nodeID, context.Domain)
			if !exists || state != types.KeyStateRekeyCertified || context.Signer == nil || context.Signer.IdentityID() != engine.nodeID || context.Signer.Domain() != context.Domain || !bytes.Equal(context.Signer.PublicKey(), registered) {
				return fmt.Errorf("hotstuff: lane %d local successor signer is missing or mismatched", engine.instanceID)
			}
		} else if context.Signer != nil {
			return fmt.Errorf("hotstuff: lane %d supplied a signer for a non-voting local identity", engine.instanceID)
		}
	}
	return nil
}

// ValidateRecoveredWithVRFKeys validates an already-installed key-registry
// snapshot while every engine remains on its predecessor view.  This path is
// only for reconciliation after a durable activation record was written: it
// requires successor keys to be InstalledVoting and predecessor keys to be
// HistoricalOnly, and never repeats the RekeyCertified -> InstalledVoting
// lifecycle transition used by first installation.
func (b *ValidatorSetInstallationBarrier) ValidateRecoveredWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if b.applied {
		return fmt.Errorf("hotstuff: validator-set installation already applied")
	}
	if newValSet == nil || len(newValSet.Validators) == 0 {
		return fmt.Errorf("hotstuff: recovered successor validator set is empty")
	}
	members := make([]uint64, 0, len(newValSet.Validators))
	for identityID, validator := range newValSet.Validators {
		if validator != nil && validator.IsActive {
			members = append(members, identityID)
		}
	}
	if len(members) == 0 {
		return fmt.Errorf("hotstuff: recovered successor has no active voting identities")
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	for _, engine := range b.engines {
		if engine.committeeSize > 0 {
			if len(refreshedVRFPubKeys) != len(members) {
				return fmt.Errorf("hotstuff: lane %d requires one committed VRF key for every recovered successor identity", engine.instanceID)
			}
			for _, identityID := range members {
				validator := newValSet.Validators[identityID]
				publicKey, ok := refreshedVRFPubKeys[identityID]
				if validator == nil || len(validator.VRFPublicKey) == 0 || !ok || publicKey == nil {
					return fmt.Errorf("hotstuff: lane %d recovered successor VRF key for identity %d is missing", engine.instanceID, identityID)
				}
				encoded, err := publicKey.MarshalBinary()
				if err != nil || !bytes.Equal(encoded, validator.VRFPublicKey) {
					return fmt.Errorf("hotstuff: lane %d recovered successor VRF key for identity %d does not match the committed validator set", engine.instanceID, identityID)
				}
			}
		}
		context, ok := contexts[engine.instanceID]
		if !ok || context.KeyRegistry == nil || len(context.AnchorDigest) != sha256.Size || context.AnchorHeight == 0 || context.Domain.DeploymentVersion != engine.deploymentVersion || context.Domain.ConfigID != newValSet.Epoch || context.Domain.Epoch != newValSet.Epoch || context.Domain.Lane != engine.instanceID || engine.blockTree == nil {
			return fmt.Errorf("hotstuff: lane %d lacks a recovered configuration/epoch-bound security context", engine.instanceID)
		}
		oldDomain := engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)
		alreadyInstalled := context.Domain.Equal(oldDomain)
		if alreadyInstalled {
			snapshot := engine.blockTree.snapshotCertifiedAnchorInstallation()
			if !bytes.Equal(engine.valSet.Hash(), newValSet.Hash()) || !snapshot.domain.Equal(context.Domain) ||
				snapshot.certifiedAnchor == nil || snapshot.certifiedAnchor.Height != context.AnchorHeight ||
				!bytes.Equal(snapshot.certifiedAnchor.Hash, context.AnchorDigest) || engine.keyRegistry == nil {
				return fmt.Errorf("hotstuff: lane %d repeated recovery differs from the installed configuration or anchor", engine.instanceID)
			}
		} else if !context.Domain.IsSuccessorOf(oldDomain) {
			return fmt.Errorf("hotstuff: lane %d recovered domain does not extend the predecessor", engine.instanceID)
		}
		if !alreadyInstalled {
			for identityID, validator := range engine.valSet.Validators {
				if validator == nil || !validator.IsActive {
					continue
				}
				_, state, exists := context.KeyRegistry.ResolvePublicKey(identityID, oldDomain)
				if !exists || state != types.KeyStateHistoricalOnly {
					return fmt.Errorf("hotstuff: lane %d predecessor key for identity %d is not durably fenced", engine.instanceID, identityID)
				}
			}
		}
		fBound := (len(members) - 1) / 3
		if customBound, ok := context.KeyRegistry.FaultBound(context.Domain); ok {
			fBound = customBound
		}
		if len(context.KeyRegistry.ExposedIdentities(context.Domain)) > fBound {
			return fmt.Errorf("hotstuff: lane %d cumulative exposed keys (%d) exceed certified fault bound (%d) for domain %v", engine.instanceID, len(context.KeyRegistry.ExposedIdentities(context.Domain)), fBound, context.Domain)
		}
		for _, identityID := range members {
			registered, state, exists := context.KeyRegistry.ResolvePublicKey(identityID, context.Domain)
			if !exists || state != types.KeyStateInstalledVoting || context.KeyRegistry.IsExposed(identityID, context.Domain) || len(registered) != ed25519.PublicKeySize {
				return fmt.Errorf("hotstuff: lane %d recovered successor key for identity %d is not installed-voting", engine.instanceID, identityID)
			}
			if alreadyInstalled {
				currentKey, currentState, currentExists := engine.keyRegistry.ResolvePublicKey(identityID, context.Domain)
				if !currentExists || currentState != types.KeyStateInstalledVoting || engine.keyRegistry.IsExposed(identityID, context.Domain) || !bytes.Equal(currentKey, registered) {
					return fmt.Errorf("hotstuff: lane %d repeated recovery differs from current key authority for identity %d", engine.instanceID, identityID)
				}
			}
		}
		if validator, localMember := newValSet.Validators[engine.nodeID]; localMember && validator != nil && validator.IsActive {
			registered, _, _ := context.KeyRegistry.ResolvePublicKey(engine.nodeID, context.Domain)
			if context.Signer == nil || context.Signer.IdentityID() != engine.nodeID || context.Signer.Domain() != context.Domain || !bytes.Equal(context.Signer.PublicKey(), registered) {
				return fmt.Errorf("hotstuff: lane %d recovered local successor signer is missing or mismatched", engine.instanceID)
			}
			if alreadyInstalled && (engine.consensusSigner == nil || engine.consensusSigner.IdentityID() != engine.nodeID || !engine.consensusSigner.Domain().Equal(context.Domain) || !bytes.Equal(engine.consensusSigner.PublicKey(), registered)) {
				return fmt.Errorf("hotstuff: lane %d repeated recovery has no matching current signer", engine.instanceID)
			}
		} else if context.Signer != nil {
			return fmt.Errorf("hotstuff: lane %d supplied a recovered signer for a non-voting local identity", engine.instanceID)
		} else if alreadyInstalled && engine.consensusSigner != nil {
			return fmt.Errorf("hotstuff: lane %d repeated recovery retains a signer for a non-voting identity", engine.instanceID)
		}
	}
	return nil
}

// ApplyCertifiedWithVRFKeysWithPermit is the production installation
// boundary for a live certified activation.  The barrier's key/domain checks
// protect the local consumer state, while the sealed permit proves that the
// exact durable ClusterActivationRecord was validated and compare-and-
// installed by CertifiedActivationCoordinator before this mutation.
func (b *ValidatorSetInstallationBarrier) ApplyCertifiedWithVRFKeysWithPermit(
	newValSet *types.ValidatorSet,
	refreshedVRFPubKeys map[uint64]kyber.Point,
	contexts map[uint64]SuccessorSecurityContext,
	record reconfig.ClusterActivationRecord,
	permit reconfig.CertifiedInstallPermit,
) error {
	if err := reconfig.ValidateCertifiedInstallPermit(permit, record, false); err != nil {
		return err
	}
	if err := validateCertifiedValidatorSet(newValSet, record); err != nil {
		return err
	}
	if err := validateCertifiedInstallationContexts(contexts, record); err != nil {
		return err
	}
	return b.applyCertifiedWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts)
}

// ApplyRecoveredWithVRFKeysWithPermit is the restart/reconciliation variant
// of ApplyCertifiedWithVRFKeysWithPermit.  Recovery is part of the permit
// binding, so a live-install capability cannot be replayed against the
// already-installed recovery path (or vice versa).
func (b *ValidatorSetInstallationBarrier) ApplyRecoveredWithVRFKeysWithPermit(
	newValSet *types.ValidatorSet,
	refreshedVRFPubKeys map[uint64]kyber.Point,
	contexts map[uint64]SuccessorSecurityContext,
	record reconfig.ClusterActivationRecord,
	permit reconfig.CertifiedInstallPermit,
) error {
	if err := reconfig.ValidateCertifiedInstallPermit(permit, record, true); err != nil {
		return err
	}
	if err := validateCertifiedValidatorSet(newValSet, record); err != nil {
		return err
	}
	if err := validateCertifiedInstallationContexts(contexts, record); err != nil {
		return err
	}
	return b.applyRecoveredWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts)
}

func validateCertifiedValidatorSet(newValSet *types.ValidatorSet, record reconfig.ClusterActivationRecord) error {
	if newValSet == nil || record.Request.TargetValidatorSet == nil || !bytes.Equal(newValSet.Hash(), record.Request.TargetValidatorSet.Hash()) {
		return fmt.Errorf("hotstuff: certified validator set does not match durable activation record")
	}
	return nil
}

func validateCertifiedInstallationContexts(contexts map[uint64]SuccessorSecurityContext, record reconfig.ClusterActivationRecord) error {
	if len(contexts) != len(record.Lanes) || len(contexts) == 0 {
		return fmt.Errorf("hotstuff: certified successor contexts do not cover the durable activation lanes")
	}
	for _, lane := range record.Lanes {
		context, ok := contexts[lane.Lane]
		if !ok || !context.Domain.Equal(lane.Installed.Domain) || context.AnchorHeight != lane.Cut.CommittedHeight || !bytes.Equal(context.AnchorDigest, lane.ActivationDigest) {
			return fmt.Errorf("hotstuff: certified successor context for lane %d does not match durable activation record", lane.Lane)
		}
	}
	return nil
}

// ApplyCertifiedWithVRFKeys is retained for legacy/test-only engines. A
// production Engine is never allowed to reach a successor-domain mutation
// through this compatibility entry point because it carries no durable
// activation permit. Production callers must use
// ApplyCertifiedWithVRFKeysWithPermit.
func (b *ValidatorSetInstallationBarrier) ApplyCertifiedWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if err := b.rejectUnpermittedCertifiedMutation(); err != nil {
		return err
	}
	return b.applyCertifiedWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts)
}

// rejectUnpermittedCertifiedMutation keeps the compatibility APIs available
// for explicitly legacy fixtures while making a production barrier fail
// closed. The permit-bearing wrappers call the private implementations below
// after validating the exact coordinator-issued record.
func (b *ValidatorSetInstallationBarrier) rejectUnpermittedCertifiedMutation() error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	for _, engine := range b.engines {
		if engine != nil && !engine.allowLegacyExperimentKeys {
			return errors.New("hotstuff: certified successor installation requires a reconfiguration permit")
		}
	}
	return nil
}

// rejectUnpermittedValidatorSetMutation keeps the broad compatibility
// installation API from being used as a production validator-set mutator.
// Certified runtimes must pass through the permit-bearing path even when the
// supplied set happens to reuse the current epoch: changing identities or
// public keys at the same epoch is still a consensus-state mutation.
func (b *ValidatorSetInstallationBarrier) rejectUnpermittedValidatorSetMutation() error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	for _, engine := range b.engines {
		if engine != nil && !engine.allowLegacyExperimentKeys {
			return errors.New("hotstuff: validator-set installation requires a reconfiguration permit")
		}
	}
	return nil
}

func (b *ValidatorSetInstallationBarrier) applyCertifiedWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if err := b.ValidateCertifiedWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts); err != nil {
		return err
	}
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if b.applied {
		return fmt.Errorf("hotstuff: validator-set installation already applied")
	}
	if newValSet == nil || len(newValSet.Validators) == 0 {
		return fmt.Errorf("hotstuff: successor validator set is empty")
	}
	members := make([]uint64, 0, len(newValSet.Validators))
	for identityID, validator := range newValSet.Validators {
		if validator == nil || !validator.IsActive {
			continue
		}
		members = append(members, identityID)
	}
	if len(members) == 0 {
		return fmt.Errorf("hotstuff: successor has no active voting identities")
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	for _, engine := range b.engines {
		context, ok := contexts[engine.instanceID]
		if !ok || context.KeyRegistry == nil || context.Domain.DeploymentVersion != engine.deploymentVersion || context.Domain.ConfigID != newValSet.Epoch || context.Domain.Epoch != newValSet.Epoch || context.Domain.Lane != engine.instanceID {
			return fmt.Errorf("hotstuff: lane %d lacks a configuration/epoch-bound successor security context", engine.instanceID)
		}
		// The durable anchor is part of the all-lane preflight.  In
		// particular, a journal may already contain a conflicting successor
		// domain after a crash; discovering that conflict only while applying
		// the second lane would leave a mixed local view.
		if err := engine.blockTree.ValidateCertifiedAnchor(context.AnchorDigest, context.AnchorHeight, context.Domain); err != nil {
			return fmt.Errorf("hotstuff: lane %d successor anchor: %w", engine.instanceID, err)
		}
		oldDomain := engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)
		if err := context.KeyRegistry.ValidateSuccessorDomain(oldDomain, context.Domain, members); err != nil {
			return fmt.Errorf("hotstuff: lane %d successor key set: %w", engine.instanceID, err)
		}
		for _, identityID := range members {
			registered, state, exists := context.KeyRegistry.ResolvePublicKey(identityID, context.Domain)
			if !exists || state != types.KeyStateRekeyCertified || len(registered) != ed25519.PublicKeySize {
				return fmt.Errorf("hotstuff: lane %d successor key for identity %d is not authority-certified for the signing domain", engine.instanceID, identityID)
			}
		}
		if validator, localMember := newValSet.Validators[engine.nodeID]; localMember && validator != nil && validator.IsActive {
			registered, state, exists := context.KeyRegistry.ResolvePublicKey(engine.nodeID, context.Domain)
			if !exists || state != types.KeyStateRekeyCertified || context.Signer == nil || context.Signer.IdentityID() != engine.nodeID || context.Signer.Domain() != context.Domain || !bytes.Equal(context.Signer.PublicKey(), registered) {
				return fmt.Errorf("hotstuff: lane %d local successor signer is missing or mismatched", engine.instanceID)
			}
		} else if context.Signer != nil {
			return fmt.Errorf("hotstuff: lane %d supplied a signer for a non-voting local identity", engine.instanceID)
		}
	}
	// Stage the key-lifecycle transition on private registry clones first.  A
	// consumer preflight or a later lane failure must not leave one shared
	// registry half-activated while the other lanes remain old.  Only after all
	// clones validate do we publish the pointers below under the engine barrier.
	stagedRegistries := make(map[uint64]*crypto.KeyRegistry, len(b.engines))
	installationSnapshots := make(map[uint64]certifiedAnchorInstallationSnapshot, len(b.engines))
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		staged, err := context.KeyRegistry.Clone()
		if err != nil {
			return fmt.Errorf("hotstuff: lane %d clone successor registry: %w", engine.instanceID, err)
		}
		oldDomain := engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)
		if err := staged.ActivateSuccessorDomain(oldDomain, context.Domain, members); err != nil {
			return fmt.Errorf("hotstuff: lane %d activate successor domain: %w", engine.instanceID, err)
		}
		stagedRegistries[engine.instanceID] = staged
		installationSnapshots[engine.instanceID] = engine.blockTree.snapshotCertifiedAnchorInstallation()
	}
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		context.KeyRegistry = stagedRegistries[engine.instanceID]
		contexts[engine.instanceID] = context
	}
	// Durable anchor installation is the only fallible publication step.  Run
	// it for every lane before changing any engine signer, registry, validator
	// set, or pacemaker.  A later journal/fsync failure may leave a durable
	// prefix that requires restart reconciliation, but it must never leave one
	// lane voting on a successor while another lane remains active on the
	// predecessor.  Fence the complete barrier on that failure.
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		if err := engine.prepareSuccessorConsensusStateLocked(context); err != nil {
			b.restoreAfterInstallationFailure(installationSnapshots)
			b.fenceAllAfterInstallationFailure(err)
			return err
		}
	}
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		if err := engine.finalizeSuccessorConsensusStateLocked(context); err != nil {
			b.restoreAfterInstallationFailure(installationSnapshots)
			b.fenceAllAfterInstallationFailure(err)
			return err
		}
	}
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		engine.consensusSigner = context.Signer
		engine.keyRegistry = stagedRegistries[engine.instanceID]
		engine.applyValidatorSetLocked(newValSet.Copy(), refreshedVRFPubKeys)
		engine.resetPacemaker(newValSet)
	}
	b.applied = true
	return nil
}

// ApplyRecoveredWithVRFKeys is retained for legacy/test-only engines. A
// production Engine must use ApplyRecoveredWithVRFKeysWithPermit so recovery
// mode and the exact durable activation record are checked at this boundary.
func (b *ValidatorSetInstallationBarrier) ApplyRecoveredWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if err := b.rejectUnpermittedCertifiedMutation(); err != nil {
		return err
	}
	return b.applyRecoveredWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts)
}

func (b *ValidatorSetInstallationBarrier) applyRecoveredWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point, contexts map[uint64]SuccessorSecurityContext) error {
	if err := b.ValidateRecoveredWithVRFKeys(newValSet, refreshedVRFPubKeys, contexts); err != nil {
		return err
	}
	installationSnapshots := make(map[uint64]certifiedAnchorInstallationSnapshot, len(b.engines))
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		if context.Domain.Equal(engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)) {
			continue // Preserve this domain's votes, locks, certificates and timers.
		}
		installationSnapshots[engine.instanceID] = engine.blockTree.snapshotCertifiedAnchorInstallation()
		if err := engine.prepareSuccessorConsensusStateLocked(context); err != nil {
			b.restoreAfterInstallationFailure(installationSnapshots)
			b.fenceAllAfterInstallationFailure(err)
			return err
		}
	}
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		if context.Domain.Equal(engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)) {
			continue
		}
		if err := engine.finalizeSuccessorConsensusStateLocked(context); err != nil {
			b.restoreAfterInstallationFailure(installationSnapshots)
			b.fenceAllAfterInstallationFailure(err)
			return err
		}
	}
	for _, engine := range b.engines {
		context := contexts[engine.instanceID]
		if context.Domain.Equal(engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)) {
			continue
		}
		engine.consensusSigner = context.Signer
		engine.keyRegistry = context.KeyRegistry
		engine.applyValidatorSetLocked(newValSet.Copy(), refreshedVRFPubKeys)
		engine.resetPacemaker(newValSet)
	}
	b.applied = true
	return nil
}

// Commit publishes the prepared view by releasing all engine locks only after
// every engine has been updated. Pacemakers restart after the common release.
func (b *ValidatorSetInstallationBarrier) Commit() error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if !b.applied {
		return fmt.Errorf("hotstuff: validator-set installation has not been applied")
	}
	for i := len(b.engines) - 1; i >= 0; i-- {
		b.engines[i].mu.Unlock()
	}
	b.released = true
	for _, engine := range b.engines {
		engine.mu.RLock()
		pm := engine.pacemaker
		engine.mu.RUnlock()
		if pm != nil {
			pm.Start()
		}
		engine.tryPropose()
	}
	return nil
}

// Abort releases an unused barrier without changing a voting view.
func (b *ValidatorSetInstallationBarrier) Abort() {
	if b == nil || b.released {
		return
	}
	for i := len(b.engines) - 1; i >= 0; i-- {
		b.engines[i].mu.Unlock()
	}
	b.released = true
}

// fenceAllAfterInstallationFailure converts a partial durable write into an
// explicit recovery state.  The safety journal is append-only, so a later
// fsync failure cannot be rolled back safely; fencing every engine is the
// required fail-closed behavior until startup reconciliation replays the
// durable activation history.
func (b *ValidatorSetInstallationBarrier) fenceAllAfterInstallationFailure(err error) {
	if b == nil || err == nil {
		return
	}
	for _, engine := range b.engines {
		engine.FenceVoting()
		engine.setConsensusSafetyFailure(err)
	}
}

func (b *ValidatorSetInstallationBarrier) restoreAfterInstallationFailure(snapshots map[uint64]certifiedAnchorInstallationSnapshot) {
	if b == nil {
		return
	}
	for _, engine := range b.engines {
		if snapshot, ok := snapshots[engine.instanceID]; ok {
			_ = engine.blockTree.restoreCertifiedAnchorInstallation(snapshot)
		}
	}
}

func (e *Engine) applyValidatorSetLocked(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point) {
	logger.Info("Engine: Processing Epoch Change %d -> %d", e.currentEpoch, newValSet.Epoch)
	e.currentEpoch = newValSet.Epoch
	e.valSet = newValSet
	retained := make(map[uint64]kyber.Point, len(newValSet.Validators))
	for validatorID, validator := range newValSet.Validators {
		if validator == nil || !validator.IsActive {
			continue
		}
		if pubKey, ok := e.vrfPubKeys[validatorID]; ok && pubKey != nil {
			retained[validatorID] = pubKey
		}
		if refreshedVRFPubKeys != nil {
			if pubKey, ok := refreshedVRFPubKeys[validatorID]; ok && pubKey != nil {
				retained[validatorID] = pubKey
			}
		}
	}
	e.vrfPubKeys = retained
}

func (e *Engine) prepareSuccessorConsensusStateLocked(context SuccessorSecurityContext) error {
	if e == nil || e.blockTree == nil || len(context.AnchorDigest) != sha256.Size || context.AnchorHeight == 0 {
		return fmt.Errorf("hotstuff: successor consensus anchor is incomplete")
	}
	if err := e.blockTree.installCertifiedAnchor(context.AnchorDigest, context.AnchorHeight, context.Domain); err != nil {
		return err
	}
	return nil
}

func (e *Engine) finalizeSuccessorConsensusStateLocked(context SuccessorSecurityContext) error {
	if e == nil || e.blockTree == nil || len(context.AnchorDigest) != sha256.Size || context.AnchorHeight == 0 {
		return fmt.Errorf("hotstuff: successor consensus anchor is incomplete")
	}
	e.lastCommittedHeight = context.AnchorHeight
	if e.rankState != nil {
		e.rankState.SetHighestLocalHeight(context.AnchorHeight)
	}
	// Old-domain partial QCs, timeout collectors, and equivocation records may
	// never flow into the successor signing domain.
	e.voteCollectorsMu.Lock()
	e.voteCollectors = make(map[string]*voteCollector)
	e.voteCollectorsMu.Unlock()
	e.seenProposals = make(map[uint64]map[uint64][]byte)
	e.seenProposalsBig = make(map[types.ViewID]map[uint64][]byte)
	e.pendingCerts = nil
	e.lastProposedView = 0
	e.lastProposedViewID = types.ViewID{}
	e.proposalEntryTC = nil
	if e.vcm != nil {
		e.vcm.ResetForInstalledDomain()
	}
	return nil
}

func (e *Engine) installSuccessorConsensusStateLocked(context SuccessorSecurityContext) error {
	if err := e.prepareSuccessorConsensusStateLocked(context); err != nil {
		e.setConsensusSafetyFailure(err)
		return err
	}
	return e.finalizeSuccessorConsensusStateLocked(context)
}

func (e *Engine) onEpochChangeWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point) {
	if newValSet == nil {
		return
	}
	barrier, err := BeginValidatorSetInstallation([]*Engine{e})
	if err != nil {
		return
	}
	if err := barrier.ApplyWithVRFKeys(newValSet, refreshedVRFPubKeys); err != nil {
		barrier.Abort()
		return
	}
	_ = barrier.Commit()
}

// UpdateValidatorSet is a compatibility entrypoint for tests or callers that do
// not need committed VRF key refresh. The authoritative committed runtime path
// must not use this entrypoint, because it advances epoch/config state without
// atomically applying refreshed committed VRF verifier keys.
func (e *Engine) UpdateValidatorSet(newValSet *types.ValidatorSet) {
	if newValSet == nil {
		return
	}
	e.onEpochChangeWithVRFKeys(newValSet, nil)
}

// UpdateValidatorSetWithVRFKeys atomically advances epoch/config state together
// with any refreshed VRF public keys from the committed validator set, while
// preserving already-registered keys for unchanged active validators.
func (e *Engine) UpdateValidatorSetWithVRFKeys(newValSet *types.ValidatorSet, refreshedVRFPubKeys map[uint64]kyber.Point) {
	if newValSet == nil {
		return
	}
	e.onEpochChangeWithVRFKeys(newValSet, refreshedVRFPubKeys)
}

// FenceVoting stops this engine from producing any new consensus signature.
// Incoming historical messages may still be inspected, but the local node
// cannot extend either the predecessor or successor voting history until the
// durable activation coordinator reconciles all consumers.
func (e *Engine) FenceVoting() {
	if e == nil {
		return
	}
	if group := e.votingGroup.Load(); group != nil {
		group.Fence()
		// The group may not have been committed to an engine set yet (for
		// example, while a preflight is being invalidated).  Fence the caller
		// explicitly in that case as well.
		e.activationFenced.Store(true)
		return
	}
	e.activationFenced.Store(true)
}

// VotingFenced exposes the fail-closed startup/recovery state without granting
// a mutation capability.  Certified runtimes use it to prove that a failed
// journal or consumer reconciliation cannot silently restart a predecessor
// voting view.
func (e *Engine) VotingFenced() bool {
	if e == nil || e.activationFenced.Load() || e.durableSafetyFenced.Load() {
		return true
	}
	if group := e.votingGroup.Load(); group != nil {
		group.mu.RLock()
		released := group.released
		group.mu.RUnlock()
		return !released
	}
	return false
}

// UnfenceVoting is retained as a compatibility entrypoint for explicitly
// legacy engines. Certified engines must use ReleaseVoting with the opaque
// permit returned by NewStartupReleasePermit; a no-argument call cannot prove
// that the complete durable startup vector was reconciled.
func (e *Engine) UnfenceVoting() error {
	if e == nil {
		return ErrStartupReleasePermitRequired
	}
	if !e.allowLegacyExperimentKeys {
		return ErrStartupReleasePermitRequired
	}
	e.activationFenced.Store(false)
	return nil
}

// ReleaseVoting clears only the activation fence after revalidating the
// durable startup permit. The durable-safety fence is independent and remains
// uncleared even when startup activation has been authorized.
func (e *Engine) ReleaseVoting(permit StartupReleasePermit) error {
	if e == nil {
		return ErrStartupReleasePermitRequired
	}
	if e.allowLegacyExperimentKeys {
		e.activationFenced.Store(false)
		return nil
	}
	// A permit proves durable startup recovery, but it does not authorize one
	// lane to publish independently of the other lanes.  Certified release is
	// therefore available only through CommitCertifiedStartupRelease, which
	// validates and clears the complete shared group under one write lock.
	return ErrCertifiedVotingGroupRequired
}

// SealStartupConfiguration closes the executor wiring owned by this engine.
// Certified startup must seal every lane executor with the same opaque permit
// before releasing any lane; the wrapper keeps the internal executor out of
// the public mutation surface while preserving an all-lane startup contract.
func (e *Engine) SealStartupConfiguration(permit StartupReleasePermit) error {
	if e == nil || e.executor == nil {
		return ErrStartupReleasePermitRequired
	}
	return e.executor.SealStartupConfiguration(permit)
}

// StartupConfigurationSealed reports whether this engine's internal executor
// has crossed the irreversible certified-startup configuration boundary.
func (e *Engine) StartupConfigurationSealed() bool {
	if e == nil || e.executor == nil {
		return true
	}
	return e.executor.StartupConfigurationSealed()
}

// setConsensusSafetyFailure permanently fences this engine for the lifetime of
// the process.  Activation reconciliation is deliberately unable to clear this
// fence: an operator must repair/recover the journal and restart the process.
func (e *Engine) setConsensusSafetyFailure(err error) {
	if e == nil || err == nil {
		return
	}
	e.safetyErrMu.Lock()
	if e.consensusSafetyErr == nil {
		e.consensusSafetyErr = err
	}
	e.safetyErrMu.Unlock()
	e.durableSafetyFenced.Store(true)
}

// ConsensusSafetyReady reports whether the write-before-sign journal is
// healthy.  It does not clear an activation fence and grants no mutation
// capability.
func (e *Engine) ConsensusSafetyReady() bool {
	return e != nil && !e.durableSafetyFenced.Load()
}

// ConsensusSafetyError returns the first durable-safety failure observed by
// this engine.  Returning the first error preserves the original recovery
// cause even if later operations fail as a consequence of the fence.
func (e *Engine) ConsensusSafetyError() error {
	if e == nil {
		return errors.New("hotstuff: nil engine")
	}
	e.safetyErrMu.RLock()
	defer e.safetyErrMu.RUnlock()
	return e.consensusSafetyErr
}

// CurrentLeader returns the leader of this instance for the current view.
func (e *Engine) CurrentLeader() uint64 {
	e.mu.RLock()
	pm := e.pacemaker
	e.mu.RUnlock()
	if pm == nil {
		return 0
	}
	return pm.GetLeaderID(pm.GetCurrentViewID())
}

func (e *Engine) GetCurrentValidatorSet() *types.ValidatorSet {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.valSet == nil {
		return nil
	}
	return e.valSet.Copy()
}

func (e *Engine) currentEpochSnapshot() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.currentEpoch
}

func (e *Engine) currentConfigIDSnapshot() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.valSet == nil {
		return 0
	}
	return e.valSet.Epoch
}

func (e *Engine) signingDomain(epoch, configID, lane uint64) types.SigningDomain {
	return types.SigningDomain{
		DeploymentVersion: e.deploymentVersion,
		ConfigID:          configID,
		Epoch:             epoch,
		Lane:              lane,
	}
}

func (e *Engine) acceptsDeploymentVersion(version uint64) bool {
	if version == e.deploymentVersion {
		return true
	}
	return version == 0 && e.allowLegacyExperimentKeys && e.keyRegistry == nil
}

func (e *Engine) deploymentWrappersMatch(wrapper, inner uint64) bool {
	if wrapper == inner {
		return true
	}
	return wrapper == 0 && inner == e.deploymentVersion && e.allowLegacyExperimentKeys && e.keyRegistry == nil
}

func (e *Engine) signConsensusPayload(purpose types.SigningPurpose, domain types.SigningDomain, payload []byte) ([]byte, error) {
	if e == nil {
		return nil, fmt.Errorf("hotstuff: local voting is fenced pending activation reconciliation")
	}
	if group := e.votingGroup.Load(); group != nil {
		group.mu.RLock()
		defer group.mu.RUnlock()
		if !group.released || e.activationFenced.Load() || e.durableSafetyFenced.Load() {
			return nil, fmt.Errorf("hotstuff: local voting is fenced pending activation reconciliation")
		}
	} else if !e.allowLegacyExperimentKeys || e.VotingFenced() {
		return nil, fmt.Errorf("hotstuff: local voting is fenced pending activation reconciliation")
	}
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	if e.consensusSigner != nil || e.keyRegistry != nil {
		if e.consensusSigner == nil || e.keyRegistry == nil {
			return nil, fmt.Errorf("hotstuff: incomplete consensus key-lifecycle context")
		}
		if e.consensusSigner.IdentityID() != e.nodeID || !e.consensusSigner.Domain().Equal(domain) {
			return nil, fmt.Errorf("hotstuff: signer is not authorized for domain %+v", domain)
		}
		registeredKey, _, registered := e.keyRegistry.ResolvePublicKey(e.nodeID, domain)
		if !registered || !bytes.Equal(registeredKey, e.consensusSigner.PublicKey()) || !e.keyRegistry.CanVote(e.nodeID, domain) {
			return nil, fmt.Errorf("hotstuff: identity %d is fenced from voting in domain %+v", e.nodeID, domain)
		}
		sign := func() ([]byte, error) {
			domainSignature, err := e.consensusSigner.Sign(purpose, payload)
			if err != nil {
				return nil, err
			}
			if domainSignature.SignerID != e.nodeID || !domainSignature.Domain.Equal(domain) || domainSignature.Purpose != purpose {
				return nil, fmt.Errorf("hotstuff: signer returned mismatched signature metadata")
			}
			return append([]byte(nil), domainSignature.Signature...), nil
		}
		if e.originalHistory != nil {
			return e.originalHistory.SignOriginal(purpose, payload, sign)
		}
		return sign()
	}
	if !e.allowLegacyExperimentKeys {
		return nil, fmt.Errorf("hotstuff: production signer and key registry are required")
	}
	if e.keypair == nil || len(e.keypair.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("hotstuff: experiment compatibility key is unavailable")
	}
	return ed25519.Sign(e.keypair.PrivateKey, payload), nil
}

// reserveConsensusStatement is the crash-safety write-before-sign barrier for
// semantic HotStuff statements. Envelope signatures for Vote and Timeout
// messages are intentionally excluded because their inner Vote/TimeoutVote is
// the certificate-bearing statement and is reserved separately.
func (e *Engine) reserveConsensusStatement(purpose types.SigningPurpose, domain types.SigningDomain, view any, payload []byte) error {
	if e == nil {
		return errors.New("hotstuff: nil engine")
	}
	if e.consensusSafetyStore == nil {
		if e.allowLegacyExperimentKeys {
			return nil
		}
		err := errors.New("hotstuff: durable consensus safety store is unavailable")
		e.setConsensusSafetyFailure(err)
		return err
	}
	digest := sha256.Sum256(payload)
	vid, ok := types.ToViewID(view)
	if !ok {
		err := fmt.Errorf("hotstuff: invalid view for statement reservation: %v", view)
		e.setConsensusSafetyFailure(err)
		return err
	}
	if e.originalHistory != nil {
		if e.originalHistory.domain != domain {
			return ErrBatchContract
		}
		if err := e.originalHistory.Reserve(purpose, vid, payload); err != nil {
			return err
		}
	}
	if err := e.consensusSafetyStore.ReserveStatement(domain, purpose, vid, digest[:]); err != nil {
		wrapped := fmt.Errorf("hotstuff: reserve durable %s statement: %w", purpose, err)
		e.setConsensusSafetyFailure(wrapped)
		return wrapped
	}
	return nil
}

func (e *Engine) verifyConsensusPayload(signerID uint64, purpose types.SigningPurpose, domain types.SigningDomain, payload, signature []byte, historical bool) bool {
	if domain.Validate() != nil || len(signature) != ed25519.SignatureSize {
		return false
	}
	if e.keyRegistry != nil {
		domainSignature := types.DomainSignature{
			SignerID:  signerID,
			Domain:    domain,
			Purpose:   purpose,
			Signature: append([]byte(nil), signature...),
		}
		if historical {
			return e.keyRegistry.VerifyHistorical(domain, purpose, payload, domainSignature)
		}
		return e.keyRegistry.VerifyVoting(domain, purpose, payload, domainSignature)
	}
	if !e.allowLegacyExperimentKeys {
		return false
	}
	publicKey, ok := e.resolveValidatorPubKeyByID(signerID)
	return ok && ed25519.Verify(publicKey, payload, signature)
}

func messageSigningPurpose(messageType types.MessageType) (types.SigningPurpose, bool) {
	switch messageType {
	case types.MsgProposal:
		return types.SigningPurposeProposal, true
	case types.MsgVote:
		return types.SigningPurposeVote, true
	case types.MsgTimeout:
		return types.SigningPurposeTimeout, true
	case types.MsgNewView:
		return types.SigningPurposeNewView, true
	default:
		return "", false
	}
}

func (e *Engine) signConsensusMessage(message *types.Message) error {
	if message == nil {
		return fmt.Errorf("hotstuff: nil consensus message")
	}
	purpose, ok := messageSigningPurpose(message.Type)
	if !ok {
		return fmt.Errorf("hotstuff: unsupported signed message type %d", message.Type)
	}
	domain := e.signingDomain(message.Epoch, message.ConfigID, message.Lane)
	if message.DeploymentVersion != domain.DeploymentVersion {
		return fmt.Errorf("hotstuff: message deployment domain mismatch")
	}
	if message.Type == types.MsgNewView {
		if _, ok := e.consensusSafetyStore.(ConsensusNotificationStore); ok {
			_, err := e.retainedNewViewWire(message)
			return err
		}
		if !e.allowLegacyExperimentKeys {
			return errors.New("hotstuff: durable notification store is unavailable")
		}
	}
	payload, err := message.SigningBytes()
	if err != nil {
		return err
	}
	if purpose == types.SigningPurposeProposal || purpose == types.SigningPurposeNewView {
		if err := e.reserveConsensusStatement(purpose, domain, message.GetViewID(), payload); err != nil {
			return err
		}
	}
	signature, err := e.signConsensusPayload(purpose, domain, payload)
	if err != nil {
		return err
	}
	message.Signature = signature
	if e.originalHistory != nil {
		wire, err := types.EncodeMessage(message)
		if err != nil {
			return err
		}
		if err := e.originalHistory.Remember("message", wire); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) verifyConsensusMessage(message *types.Message) bool {
	if message == nil || !e.acceptsDeploymentVersion(message.DeploymentVersion) {
		return false
	}
	if message.DeploymentVersion == 0 && e.allowLegacyExperimentKeys && e.keyRegistry == nil {
		publicKey, ok := e.resolveValidatorPubKeyByID(message.SenderID)
		return ok && message.VerifySignature(publicKey)
	}
	purpose, ok := messageSigningPurpose(message.Type)
	if !ok {
		return false
	}
	payload, err := message.SigningBytes()
	if err != nil {
		return false
	}
	domain := e.signingDomain(message.Epoch, message.ConfigID, message.Lane)
	return e.verifyConsensusPayload(message.SenderID, purpose, domain, payload, message.Signature, false)
}

func (e *Engine) newConsensusVote(blockID types.Hash, view any, domain types.SigningDomain, vrfProof []byte) (*types.Vote, error) {
	vID, ok := types.ToViewID(view)
	if !ok {
		return nil, errors.New("invalid view")
	}
	payload, err := types.VoteSigningBytesForDomain(blockID, vID, domain)
	if err != nil {
		return nil, err
	}
	if err := e.reserveConsensusStatement(types.SigningPurposeVote, domain, vID, payload); err != nil {
		return nil, err
	}
	signature, err := e.signConsensusPayload(types.SigningPurposeVote, domain, payload)
	if err != nil {
		return nil, err
	}
	var author types.PublicKey
	if e.consensusSigner != nil {
		author = append(types.PublicKey(nil), e.consensusSigner.PublicKey()...)
	} else if e.keypair != nil {
		author = append(types.PublicKey(nil), e.keypair.PublicKey...)
	}
	var viewUint uint64
	if u, err := vID.Uint64(); err == nil {
		viewUint = u
	}
	return &types.Vote{
		BlockID:           blockID,
		View:              viewUint,
		ViewID:            vID,
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		ConfigID:          domain.ConfigID,
		Lane:              domain.Lane,
		Author:            author,
		Signature:         signature,
		VRFProof:          append([]byte(nil), vrfProof...),
	}, nil
}

func (e *Engine) leaderSetHashSnapshot() []byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.valSet == nil {
		return nil
	}
	return append([]byte(nil), e.valSet.Hash()...)
}

func (e *Engine) leaderSetHashForConfigID(configID uint64) []byte {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.valSet == nil || e.valSet.Epoch != configID {
		return nil
	}
	return append([]byte(nil), e.valSet.Hash()...)
}

func (e *Engine) resolveValidatorPubKeyByID(id uint64) (types.PublicKey, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.valSet == nil {
		return nil, false
	}
	validator, exists := e.valSet.Validators[id]
	if !exists || validator == nil {
		return nil, false
	}
	return validator.PublicKey, true
}

// Start starts the consensus engine
func (e *Engine) Start() {
	e.isRunning = true
	if e.network != nil {
		instanceID := e.instanceID
		policy := libp2p.TopicValidationPolicy{
			ExpectedInstance: &instanceID,
			EpochProvider:    e.currentEpochSnapshot,
		}
		if e.allowLegacyExperimentKeys {
			policy.KeyProvider = e.resolveValidatorPubKeyByID
		} else {
			// The transport identity and the lane's voting key are distinct.
			// Verify the same domain and purpose here as at engine ingress.
			policy.VerifyMessage = func(msg *types.Message) bool {
				e.mu.RLock()
				defer e.mu.RUnlock()
				return msg.Lane == instanceID && e.verifyConsensusMessage(msg)
			}
		}
		err := e.network.RegisterTopicPolicy(e.consensusTopic, policy)
		if err != nil {
			logger.Error("Failed to register consensus validator: %v", err)
		}
	}
	e.pacemaker.Start()
	e.mempool.Start()

	// Start message processing loop
	go e.runLoop()
}

func (e *Engine) runLoop() {
	if e.network == nil {
		logger.Error("network is nil")
		return
	}
	consensusChan, err := e.network.SubscribeTopic(e.consensusTopic, e.consensusBuf)
	if err != nil {
		logger.Error("Failed to subscribe consensus: %v", err)
		return
	}

	proposalChan := e.mempool.GetProposalChan()

	// Phase 5: Batch vote processing.
	// At 1000 nodes, the leader receives hundreds of votes per view.
	// We batch-drain up to maxVoteBatch votes before yielding to other
	// select cases, reducing per-message select overhead.
	const maxVoteBatch = 64
	notificationTick := time.NewTicker(100 * time.Millisecond)
	defer notificationTick.Stop()

	for e.isRunning {
		// A persistent tick is consumed before message selection. Continuous
		// inbound traffic cannot reset or indefinitely starve the retry timer.
		select {
		case <-notificationTick.C:
			e.retryNextNewViewNotification()
		default:
		}
		timeoutViewIDChan := e.pacemaker.GetTimeoutViewIDChannel()

		select {
		case data := <-consensusChan:
			msg, err := types.DecodeMessage(data)
			if err != nil {
				logger.Error("Failed to decode consensus message: %v", err)
				continue
			}
			e.handleMessage(msg)

			// Batch-drain: if more messages are already buffered, process
			// them immediately without re-entering select (avoids overhead).
			e.drainConsensusBatch(consensusChan, maxVoteBatch)

		case certs := <-proposalChan:
			e.handleMempoolProposal(certs)

		case viewID := <-timeoutViewIDChan:
			if e.pacemaker.GetCurrentViewID().Cmp(viewID) <= 0 {
				// Record timeout against the expected leader for this view
				timedOutLeader := e.pacemaker.GetLeaderID(viewID)
				if e.reputation != nil {
					e.reputation.RecordTimeout(timedOutLeader)

					if e.reputation.IsCrashed(timedOutLeader) {
						logger.Info("Leader %d appears crashed (%d consecutive timeouts) at View %s",
							timedOutLeader, e.reputation.GetStats(timedOutLeader).ConsecutiveTimeouts, viewID.String())

						// Hydra integration: trigger auto-transition to remove crashed leader
						if e.hydra != nil {
							e.hydra.LSetManager.MarkFault(timedOutLeader, hydra.FaultClassUnavailable)
							var viewUint uint64
							if u, err := viewID.Uint64(); err == nil {
								viewUint = u
							}
							if err := e.hydra.TriggerAutoTransition(timedOutLeader, viewUint); err != nil {
								logger.Error("Hydra auto-transition failed for crashed leader %d: %v", timedOutLeader, err)
							}
						}
					} else if e.reputation.IsStraggler(timedOutLeader) {
						logger.Info("Leader %d is straggler (failure_rate=%.2f) at View %s",
							timedOutLeader, e.reputation.GetStats(timedOutLeader).FailureRate, viewID.String())

						// Hydra integration: mark straggler in L-set mmtable for future auto-transition
						if e.hydra != nil {
							e.hydra.LSetManager.MarkFault(timedOutLeader, hydra.FaultClassDegraded)
						}
					}

					logger.Info("Timeout in View %s (Epoch %d), adaptive_timeout=%v",
						viewID.String(), e.currentEpoch, e.reputation.AdaptiveTimeout(timedOutLeader))

					// Wire adaptive timeout into pacemaker: adjust the next view's
					// timeout based on the timed-out leader's reputation history.
					adaptiveTimeout := e.reputation.AdaptiveTimeout(timedOutLeader)
					e.pacemaker.SetTimeout(adaptiveTimeout)
				} else {
					logger.Info("Timeout in View %s (Epoch %d)", viewID.String(), e.currentEpoch)
				}

				// Broadcast a timeout vote for TC aggregation.
				// Instead of just locally advancing, we participate in the
				// distributed view-change protocol: when 2f+1 nodes time out
				// on the same view, a TC is formed enabling the next leader
				// to safely propose.
				e.broadcastTimeoutVote(viewID)
				e.pacemaker.AdvanceViewID(viewID)
				e.tryPropose()
			}

		case <-notificationTick.C:
			e.retryNextNewViewNotification()
		}
	}
}

// Stop stops the consensus engine message processing loop.
func (e *Engine) Stop() {
	e.isRunning = false
}

// drainConsensusBatch processes up to maxBatch additional messages from the
// consensus channel without re-entering the select loop. This reduces per-message
// scheduling overhead when the leader is under heavy vote load (1000 nodes).
func (e *Engine) drainConsensusBatch(ch <-chan []byte, maxBatch int) {
	for i := 0; i < maxBatch; i++ {
		select {
		case data := <-ch:
			msg, err := types.DecodeMessage(data)
			if err != nil {
				continue
			}
			e.handleMessage(msg)
		default:
			return
		}
	}
}

func (e *Engine) handleMempoolProposal(certs []*types.VertexCertificate) {
	currentViewID := e.pacemaker.GetCurrentViewID()
	leader := e.pacemaker.GetLeaderID(currentViewID)

	// Check if we are the primary leader
	isMyTurn := leader == e.nodeID

	// If primary leader is a straggler, check if we are the fallback leader
	if !isMyTurn && e.reputation != nil && (e.reputation.IsStraggler(leader) || e.reputation.IsCrashed(leader)) {
		valIDs := e.sortedValidatorIDs()
		var cv uint64
		if u, err := currentViewID.Uint64(); err == nil {
			cv = u
		}
		fallback := e.reputation.SelectFallbackLeader(leader, valIDs, cv)
		if fallback == e.nodeID {
			isMyTurn = true
			logger.Info("Taking over as fallback leader for View %s (primary=%d is straggler)", currentViewID.String(), leader)
		}
	}

	if isMyTurn {
		// Include any previously buffered certs
		e.mu.Lock()
		e.pendingCerts = append(e.pendingCerts, certs...)
		e.mu.Unlock()
		e.tryPropose()
	} else {
		// Buffer certs for when we become leader
		e.mu.Lock()
		e.pendingCerts = append(e.pendingCerts, certs...)
		e.mu.Unlock()
	}
}

func (e *Engine) handleMessage(msg *types.Message) {
	if msg == nil {
		e.incRejected("nil_message")
		return
	}
	if msg.Instance != e.instanceID {
		e.incRejected("wrong_instance")
		return
	}
	if msg.Lane != e.instanceID {
		e.incRejected("wrong_lane")
		return
	}
	if !e.verifyConsensusMessage(msg) {
		e.incRejected("invalid_message_signature")
		return
	}
	if msg.Epoch < e.currentEpoch {
		e.incRejected("stale_epoch")
		return
	}
	if msg.ConfigID != e.currentConfigIDSnapshot() {
		e.incRejected("message_config_mismatch")
		return
	}
	currentLeaderSetHash := e.leaderSetHashSnapshot()
	requireLeaderSetHash := func() bool {
		switch msg.Type {
		case types.MsgProposal, types.MsgVote, types.MsgTimeout, types.MsgNewView:
			return true
		default:
			return false
		}
	}()
	if requireLeaderSetHash && len(msg.LeaderSetHash) == 0 {
		e.incRejected("missing_leader_set_hash")
		return
	}
	if len(msg.LeaderSetHash) > 0 && !types.LeaderSetHashEqual(msg.LeaderSetHash, currentLeaderSetHash) {
		e.incRejected("leader_set_mismatch")
		return
	}
	if e.originalHistory != nil {
		wire, err := types.EncodeMessage(msg)
		if err != nil || e.originalHistory.Remember("message", wire) != nil {
			e.incRejected("original_message_persistence")
			return
		}
	}
	switch msg.Type {
	case types.MsgProposal:
		if msg.Block == nil {
			e.incRejected("nil_proposal_payload")
			return
		}
		if msg.Block.LeaderID != msg.SenderID {
			e.incRejected("proposal_sender_mismatch")
			return
		}
		if !msg.Block.GetViewID().Equal(msg.GetViewID()) {
			e.incRejected("proposal_view_wrapper_mismatch")
			return
		}
		if msg.Block.Epoch != msg.Epoch {
			e.incRejected("proposal_epoch_wrapper_mismatch")
			return
		}
		if !e.deploymentWrappersMatch(msg.DeploymentVersion, msg.Block.DeploymentVersion) {
			e.incRejected("proposal_deployment_wrapper_mismatch")
			return
		}
		if msg.Block.ConfigID != msg.ConfigID {
			e.incRejected("proposal_config_wrapper_mismatch")
			return
		}
		if msg.Block.LaneID != msg.Lane {
			e.incRejected("proposal_lane_wrapper_mismatch")
			return
		}
		if !msg.GetBarrierViewID().Equal(msg.GetViewID()) {
			e.incRejected("proposal_barrier_view_mismatch")
			return
		}
		e.handleProposal(msg.Block)
	case types.MsgVote:
		if msg.Vote == nil {
			e.incRejected("nil_vote_payload")
			return
		}
		voteDomain := e.signingDomain(msg.Vote.Epoch, msg.Vote.ConfigID, msg.Vote.Lane)
		validatorID, ok := e.resolveValidatorID(msg.Vote.Author, voteDomain)
		if !ok || validatorID != msg.SenderID {
			e.incRejected("vote_sender_mismatch")
			return
		}
		if !msg.GetViewID().Equal(msg.Vote.GetViewID()) {
			e.incRejected("vote_view_mismatch")
			return
		}
		if msg.Epoch != msg.Vote.Epoch {
			e.incRejected("vote_epoch_mismatch")
			return
		}
		if !e.deploymentWrappersMatch(msg.DeploymentVersion, msg.Vote.DeploymentVersion) {
			e.incRejected("vote_deployment_wrapper_mismatch")
			return
		}
		if msg.ConfigID != msg.Vote.ConfigID {
			e.incRejected("vote_config_mismatch")
			return
		}
		if msg.Lane != msg.Vote.Lane {
			e.incRejected("vote_lane_mismatch")
			return
		}
		if !msg.GetBarrierViewID().Equal(msg.GetViewID()) {
			e.incRejected("vote_barrier_view_mismatch")
			return
		}
		e.handleVote(msg.Vote)
	case types.MsgTimeout:
		if msg.TimeoutVote == nil {
			e.incRejected("nil_timeout_vote_payload")
			return
		}
		if msg.TimeoutVote.VoterID != msg.SenderID {
			e.incRejected("timeout_vote_sender_mismatch")
			return
		}
		if !msg.TimeoutVote.GetViewID().Equal(msg.GetViewID()) {
			e.incRejected("timeout_vote_view_wrapper_mismatch")
			return
		}
		if msg.TimeoutVote.Epoch != msg.Epoch {
			e.incRejected("timeout_vote_epoch_wrapper_mismatch")
			return
		}
		if !e.deploymentWrappersMatch(msg.DeploymentVersion, msg.TimeoutVote.DeploymentVersion) {
			e.incRejected("timeout_vote_deployment_wrapper_mismatch")
			return
		}
		if msg.TimeoutVote.ConfigID != msg.ConfigID {
			e.incRejected("timeout_vote_config_wrapper_mismatch")
			return
		}
		if msg.TimeoutVote.Lane != msg.Lane {
			e.incRejected("timeout_vote_lane_wrapper_mismatch")
			return
		}
		if !msg.GetBarrierViewID().Equal(msg.GetViewID()) {
			e.incRejected("timeout_vote_barrier_view_mismatch")
			return
		}
		e.handleTimeoutVote(msg.TimeoutVote)
	case types.MsgNewView:
		if msg.TC != nil {
			if !msg.GetViewID().Equal(msg.TC.GetViewID().Succ()) {
				e.incRejected("newview_tc_view_wrapper_mismatch")
				return
			}
			if !msg.GetBarrierViewID().Equal(msg.GetViewID()) {
				e.incRejected("newview_tc_barrier_view_mismatch")
				return
			}
			if msg.Epoch != msg.TC.Epoch {
				e.incRejected("newview_tc_epoch_wrapper_mismatch")
				return
			}
			if !e.deploymentWrappersMatch(msg.DeploymentVersion, msg.TC.DeploymentVersion) {
				e.incRejected("newview_tc_deployment_wrapper_mismatch")
				return
			}
			if msg.ConfigID != msg.TC.ConfigID {
				e.incRejected("newview_tc_config_wrapper_mismatch")
				return
			}
			if msg.Lane != msg.TC.Lane {
				e.incRejected("newview_tc_lane_wrapper_mismatch")
				return
			}
		}
		if msg.QC != nil {
			if !msg.GetViewID().Equal(msg.QC.GetViewID().Succ()) {
				e.incRejected("newview_qc_view_wrapper_mismatch")
				return
			}
			if !msg.GetBarrierViewID().Equal(msg.GetViewID()) {
				e.incRejected("newview_qc_barrier_view_mismatch")
				return
			}
			if msg.Epoch != msg.QC.Epoch {
				e.incRejected("newview_qc_epoch_wrapper_mismatch")
				return
			}
			if !e.deploymentWrappersMatch(msg.DeploymentVersion, msg.QC.DeploymentVersion) {
				e.incRejected("newview_qc_deployment_wrapper_mismatch")
				return
			}
			if msg.ConfigID != msg.QC.ConfigID {
				e.incRejected("newview_qc_config_wrapper_mismatch")
				return
			}
			if msg.Lane != msg.QC.Lane {
				e.incRejected("newview_qc_lane_wrapper_mismatch")
				return
			}
		}
		if msg.TC == nil && msg.QC == nil {
			e.incRejected("newview_missing_certificate")
			return
		}
		if msg.TC != nil && msg.QC != nil {
			e.incRejected("newview_redundant_top_level_qc")
			return
		}
		e.handleNewView(msg)
	}
}

func (e *Engine) handleProposal(block *types.Block) {
	if block == nil {
		return
	}
	if len(block.Hash) != sha256.Size {
		e.incRejected("proposal_invalid_block_hash_length")
		return
	}
	if !block.HasCanonicalHash() {
		e.incRejected("proposal_block_hash_mismatch")
		return
	}
	if ok, reason := e.validateProposalConstraint(block); !ok {
		e.incRejected(reason)
		return
	}
	if err := e.blockTree.ValidateProposalStructure(block); err != nil {
		e.incRejected("proposal_structure_invalid")
		logger.Error("Block %x failed structural proposal validation: %v", block.Hash[:4], err)
		return
	}

	if block.Epoch != e.currentEpoch {
		e.incRejected("proposal_epoch_mismatch")
		logger.Error("Block Epoch %d mismatch with Engine Epoch %d", block.Epoch, e.currentEpoch)
		return
	}
	if !e.acceptsDeploymentVersion(block.DeploymentVersion) {
		e.incRejected("proposal_deployment_mismatch")
		return
	}
	e.mu.RLock()
	var payloadValidators *types.ValidatorSet
	if e.valSet != nil {
		payloadValidators = e.valSet.Copy()
	}
	e.mu.RUnlock()
	if err := verifyLiveProposalPayload(block, payloadValidators); err != nil {
		e.incRejected("proposal_payload_invalid")
		return
	}

	// Cryptographically verify every non-genesis Justify QC. Without this check,
	// a Byzantine node could forge a QC with invalid signatures and trick
	// honest nodes into accepting an unsafe proposal.
	// An unsigned view-zero QC is accepted only when it is the exact constructor
	// genesis or the exact activation-certificate anchor installed locally. A
	// Byzantine proposer cannot substitute an arbitrary unsigned parent after a
	// configuration transition.
	var verifiedJustifyProof *verifiedJustify
	if block.Justify != nil {
		proof, err := e.verifyProposalJustify(block)
		if err != nil {
			if block.Justify.GetViewID().IsZero() && len(block.Justify.Signatures) == 0 {
				e.incRejected("proposal_invalid_genesis_anchor")
			} else {
				e.incRejected("proposal_invalid_justify_qc")
				logger.Error("Block %x Justify QC failed signature verification: %v", block.Hash[:4], err)
			}
			return
		}
		// The exact trusted genesis/anchor is also represented by a sealed
		// capability.  It is not a signed QC, but it must still cross the
		// package-private mutation boundary before storage or safety state can
		// change.
		verifiedJustifyProof = &proof
	}

	if e.storage.HasBlock(block.Hash) {
		e.incRejected("duplicate_block")
		return
	}
	if block.Height <= e.rankState.HighestLocalHeight() {
		e.incRejected("stale_height")
		return
	}
	if !e.rankState.VerifyRank(block.Height, block.Rank) {
		e.incRejected("rank_mismatch")
		logger.Error("Block rank %d mismatch at height %d for instance %d", block.Rank, block.Height, e.instanceID)
		return
	}

	blockViewID := block.GetViewID()
	logger.Info("Received Proposal for View %s (Epoch %d) with %d certs", blockViewID.String(), block.Epoch, len(block.Payload))

	// Equivocation detection: reject conflicting proposals from the same
	// leader in the same view. A Byzantine leader may send different blocks
	// to different nodes; we must detect and reject the second one.
	if e.seenProposalsBig == nil {
		e.seenProposalsBig = make(map[types.ViewID]map[uint64][]byte)
	}
	if leaders, ok := e.seenProposalsBig[blockViewID]; ok {
		if prevHash, seen := leaders[block.LeaderID]; seen {
			if !bytes.Equal(prevHash, block.Hash) {
				e.incRejected("equivocation_detected")
				logger.Error("EQUIVOCATION: Leader %d sent conflicting proposals in View %s (prev=%x, new=%x)",
					block.LeaderID, blockViewID.String(), prevHash[:4], block.Hash[:4])
				// Mark leader as crashed in reputation system
				if e.reputation != nil {
					e.reputation.RecordTimeout(block.LeaderID) // penalize
				}
				if e.hydra != nil {
					e.hydra.LSetManager.MarkFault(block.LeaderID, hydra.FaultClassByzantine)
				}
				return
			}
			// Same hash = duplicate proposal, already processed
			e.incRejected("duplicate_proposal")
			return
		}
	} else {
		e.seenProposalsBig[blockViewID] = make(map[uint64][]byte)
	}
	e.seenProposalsBig[blockViewID][block.LeaderID] = block.Hash
	if e.seenProposals != nil {
		if u, err := blockViewID.Uint64(); err == nil {
			if _, ok := e.seenProposals[u]; !ok {
				e.seenProposals[u] = make(map[uint64][]byte)
			}
			e.seenProposals[u][block.LeaderID] = block.Hash
		}
	}

	// Update the optional experimental beacon only from the exact QC transcript
	// whose individual signatures were just verified. AggregatedSig is excluded
	// so a proposer cannot substitute its own randomness input.
	if verifiedJustifyProof != nil && e.beacon != nil {
		e.beacon.UpdateRandomness(block.Justify.CanonicalBeaconDigest())
	}

	if !e.blockTree.safeNode(block, verifiedJustifyProof) {
		e.incRejected("safety_rule")
		logger.Error("Block %x rejected by Safety Rules", block.Hash[:4])
		return
	}

	var processErr error
	if block.Justify == nil {
		// Remote proposals can never carry the constructor-issued bootstrap
		// capability. Keep this defensive branch fail-closed even if a future
		// caller weakens validateProposalConstraint.
		e.incRejected("proposal_missing_bootstrap_capability")
		return
	}
	processErr = e.blockTree.processVerifiedBlock(block, verifiedJustifyProof)
	if processErr != nil {
		e.incRejected("process_block_error")
		if e.consensusSafetyStore != nil {
			e.setConsensusSafetyFailure(processErr)
		}
		logger.Error("Failed to process block: %v", processErr)
		return
	}

	e.pacemaker.AdvanceViewID(blockViewID)

	// Phase 4b: VRF Committee Selection
	// If committeeSize > 0, only VRF-selected committee members vote.
	// Otherwise, all validators vote (classic HotStuff).
	var vrfProof []byte
	if e.committeeSize > 0 && e.vrfPrivKey != nil {
		totalWeight := e.valSet.TotalPower
		selected, _, proof := e.beacon.AmICommitteeMember(e.vrfPrivKey, totalWeight, e.committeeSize)
		if !selected {
			logger.Info("VRF: Not selected for committee in View %s (committee_size=%d, total=%d), skipping vote",
				blockViewID.String(), e.committeeSize, totalWeight)
			e.tryPropose()
			return
		}
		vrfProof = proof
		logger.Info("VRF: Selected for committee in View %s (committee_size=%d)", blockViewID.String(), e.committeeSize)
	}

	var blockID types.Hash
	copy(blockID[:], block.Hash)
	domain := e.signingDomain(block.Epoch, block.ConfigID, block.LaneID)
	vote, err := e.newConsensusVote(blockID, blockViewID, domain, vrfProof)
	if err != nil {
		logger.Error("Failed to sign vote: %v", err)
		return
	}

	voteMsg := &types.Message{
		Type:              types.MsgVote,
		SenderID:          e.nodeID,
		View:              vote.View,
		ViewID:            vote.GetViewID(),
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             e.currentEpoch,
		ConfigID:          block.ConfigID,
		Lane:              block.LaneID,
		LeaderSetHash:     e.leaderSetHashSnapshot(),
		BarrierView:       vote.View,
		BarrierViewID:     blockViewID,
		Instance:          e.instanceID,
		Vote:              vote,
	}
	if err := e.signConsensusMessage(voteMsg); err != nil {
		logger.Error("Failed to sign vote message: %v", err)
		return
	}
	voteData, err := types.EncodeMessage(voteMsg)
	if err != nil {
		logger.Error("Failed to encode vote message: %v", err)
		return
	}
	// Phase 2a: Send votes directly to the leader via unicast (not broadcast).
	// At 1000 nodes, broadcasting votes is O(n²). Unicast is O(n).
	leaderID := block.LeaderID
	if err := e.network.SendVoteToLeader(leaderID, voteData); err != nil {
		// Fallback to PubSub broadcast if unicast fails (leader not in address book, etc.)
		if pubErr := e.network.PublishTopic(e.consensusTopic, voteData); pubErr != nil {
			logger.Error("Failed to send vote (unicast and broadcast failed): %v / %v", err, pubErr)
		}
	}

	logger.Info("Voted for block %x in View %d (to leader %d)", block.Hash[:4], block.View, leaderID)

	e.tryPropose()
}

func (e *Engine) validateProposalConstraint(block *types.Block) (bool, string) {
	currentViewID := e.pacemaker.GetCurrentViewID()
	blockViewID := block.GetViewID()
	one := types.ViewIDFromUint64(1)

	if currentViewID.Cmp(one) > 0 && blockViewID.Succ().Cmp(currentViewID) < 0 {
		return false, "proposal_stale_view"
	}
	if blockViewID.Cmp(currentViewID.Succ()) > 0 {
		return false, "proposal_future_view"
	}
	if blockViewID.IsZero() {
		return false, "proposal_zero_view"
	}
	if block.LaneID != e.instanceID {
		return false, "proposal_wrong_lane"
	}
	if !e.acceptsDeploymentVersion(block.DeploymentVersion) {
		return false, "proposal_deployment_mismatch"
	}
	if block.ConfigID != e.currentConfigIDSnapshot() {
		return false, "proposal_config_mismatch"
	}

	expectedLeader := e.pacemaker.GetLeaderID(blockViewID)
	if block.LeaderID != expectedLeader {
		return false, "proposal_wrong_leader"
	}
	if e.hydra != nil && !e.hydra.IsAllowedLeader(block.LeaderID) {
		return false, "proposal_leader_not_allowed"
	}
	if e.keyRegistry != nil {
		domain := e.signingDomain(block.Epoch, block.ConfigID, block.LaneID)
		if e.keyRegistry.IsExposed(block.LeaderID, domain) {
			return false, "proposal_leader_key_exposed"
		}
		if !e.keyRegistry.CanVote(block.LeaderID, domain) {
			return false, "proposal_leader_cannot_vote"
		}
		if fBound, ok := e.keyRegistry.FaultBound(domain); ok && e.keyRegistry.ExposedCount(domain) > fBound {
			return false, "proposal_fault_bound_exceeded"
		}
	}

	if block.Justify == nil {
		if blockViewID.Equal(one) {
			return false, "proposal_missing_bootstrap_capability"
		}
		return false, "proposal_missing_qc"
	}
	if block.Justify.Epoch != block.Epoch {
		return false, "proposal_qc_epoch_mismatch"
	}
	if block.Justify.ConfigID != block.ConfigID {
		return false, "proposal_qc_config_mismatch"
	}
	if block.Justify.Lane != block.LaneID {
		return false, "proposal_qc_lane_mismatch"
	}
	if !e.deploymentWrappersMatch(block.DeploymentVersion, block.Justify.DeploymentVersion) {
		return false, "proposal_qc_deployment_mismatch"
	}
	if block.Justify.GetViewID().Cmp(blockViewID) >= 0 {
		return false, "proposal_qc_view_non_monotonic"
	}
	if len(block.Justify.BlockHash) > 0 && !bytes.Equal(block.Parent, block.Justify.BlockHash) {
		return false, "proposal_parent_qc_mismatch"
	}
	return true, ""
}

func (e *Engine) handleVote(vote *types.Vote) {
	currentViewID := e.pacemaker.GetCurrentViewID()
	if vote == nil {
		e.incRejected("vote_view_mismatch")
		return
	}
	voteViewID := vote.GetViewID()
	if !voteViewID.Equal(currentViewID) && !voteViewID.Succ().Equal(currentViewID) {
		e.incRejected("vote_view_mismatch")
		return
	}
	if vote.Epoch != e.currentEpoch {
		e.incRejected("vote_epoch_mismatch")
		return
	}
	if !e.acceptsDeploymentVersion(vote.DeploymentVersion) {
		e.incRejected("vote_deployment_mismatch")
		return
	}
	if vote.ConfigID != e.currentConfigIDSnapshot() {
		e.incRejected("vote_config_mismatch")
		return
	}
	if vote.Lane != e.instanceID {
		e.incRejected("vote_lane_mismatch")
		return
	}
	domain := e.signingDomain(vote.Epoch, vote.ConfigID, vote.Lane)
	validatorID, ok := e.resolveValidatorID(vote.Author, domain)
	if !ok {
		e.incRejected("unknown_vote_author")
		return
	}
	payload, err := types.VoteSigningBytesForDomain(vote.BlockID, voteViewID, domain)
	if err != nil || !e.verifyConsensusPayload(validatorID, types.SigningPurposeVote, domain, payload, vote.Signature, false) {
		e.incRejected("invalid_vote_signature")
		return
	}

	// Phase 4b: Verify VRF committee membership proof
	if e.committeeSize > 0 {
		if len(vote.VRFProof) == 0 {
			e.incRejected("missing_vrf_proof")
			return
		}
		vrfPubKey, hasKey := e.vrfPubKeys[validatorID]
		if !hasKey {
			e.incRejected("missing_vrf_pubkey")
			logger.Error("VRF: Vote from validator %d rejected — missing registered VRF public key", validatorID)
			return
		}
		totalWeight := e.valSet.TotalPower
		if !e.beacon.VerifyCommitteeMember(vrfPubKey, vote.VRFProof, totalWeight, e.committeeSize) {
			e.incRejected("invalid_vrf_proof")
			logger.Error("VRF: Vote from validator %d rejected — invalid committee proof", validatorID)
			return
		}
	}

	blockHash := vote.BlockID[:]
	collectorKey := e.collectorKey(voteViewID, vote.Epoch, vote.ConfigID, vote.Lane, blockHash)
	e.voteCollectorsMu.Lock()
	collector, exists := e.voteCollectors[collectorKey]
	if !exists {
		qc := types.NewQuorumCertificateForDomain(blockHash, voteViewID, domain, types.PhasePrepare)
		collector = &voteCollector{
			qc:      qc,
			signers: make(map[uint64]struct{}),
		}
		e.voteCollectors[collectorKey] = collector
	}
	if collector.done || collector.processing {
		e.voteCollectorsMu.Unlock()
		return
	}
	if _, duplicated := collector.signers[validatorID]; duplicated {
		e.voteCollectorsMu.Unlock()
		return
	}

	collector.signers[validatorID] = struct{}{}
	collector.qc.AddSignature(validatorID, vote.Signature)

	// Safety-critical QCs always require the complete validator voting-power
	// quorum. A sampled committee may at most stall; it can never lower this
	// threshold or create a certificate that a remote node cannot validate.
	if e.collectedVotingPower(collector.signers) < e.valSet.QuorumSize {
		e.voteCollectorsMu.Unlock()
		return
	}
	formed := collector.qc.Clone()
	collector.processing = true
	e.voteCollectorsMu.Unlock()
	defer func() {
		e.voteCollectorsMu.Lock()
		collector.processing = false
		e.voteCollectorsMu.Unlock()
	}()

	if !e.verifyQC(formed) {
		e.incRejected("invalid_qc")
		return
	}
	verifiedQC := e.verifyJustify(formed)
	if verifiedQC == nil {
		e.incRejected("invalid_qc_capability")
		return
	}
	formed.AggregatedSig = formed.CanonicalBeaconDigest()
	if e.originalHistory != nil {
		raw, err := json.Marshal(formed)
		if err != nil || e.originalHistory.Remember("qc", raw) != nil {
			e.incRejected("original_qc_persistence")
			return
		}
	}
	announcement := e.newQCBackedNewViewMessage(formed)
	if announcement == nil {
		e.incRejected("qc_notification_context")
		return
	}
	if err := e.blockTree.applyVerifiedQCWithNotification(formed, verifiedQC, announcement); err != nil {
		e.setConsensusSafetyFailure(err)
		e.incRejected("persist_vote_qc")
		logger.Error("Failed to persist vote QC: %v", err)
		return
	}
	e.voteCollectorsMu.Lock()
	collector.qc = formed
	collector.done = true
	e.voteCollectorsMu.Unlock()
	if err := e.publishNewViewNotification(announcement); err != nil {
		logger.Error("QC notification retained for retry: %v", err)
	}
	e.pacemaker.AdvanceViewID(formed.GetViewID())
	e.tryPropose()
}

func (e *Engine) verifyQC(qc *types.QuorumCertificate) bool {
	return e.verifyQCWithContext(qc, e.certificateVerificationSnapshot())
}

func (e *Engine) verifyQCWithContext(qc *types.QuorumCertificate, context certificateVerificationContext) bool {
	if context.validators == nil || qc == nil || qc.Phase != types.PhasePrepare || !context.acceptsDeploymentVersion(qc.DeploymentVersion) || qc.Epoch != context.domain.Epoch || qc.ConfigID != context.domain.ConfigID || qc.Lane != context.domain.Lane {
		return false
	}
	snapshot := qc.Clone()
	if snapshot == nil || len(snapshot.BlockHash) != sha256.Size || len(snapshot.Signatures) == 0 || snapshot.NumSignatures != len(snapshot.Signatures) {
		return false
	}
	domain := context.domain
	payload, err := types.QCSigningBytesForDomain(snapshot.BlockHash, snapshot.GetViewID(), domain)
	if err != nil {
		return false
	}

	var verifiedPower uint64
	for signerID, signature := range snapshot.Signatures {
		validator, exists := context.validators.Validators[signerID]
		if !exists || validator == nil || !validator.IsActive || validator.Power == 0 {
			return false
		}
		if !e.verifyCertificatePayload(context, signerID, types.SigningPurposeVote, payload, signature) {
			// Reject invalid or unknown extras instead of silently omitting them
			// from a quorum while still hashing them into downstream state.
			return false
		}
		if verifiedPower+validator.Power < verifiedPower {
			return false
		}
		verifiedPower += validator.Power
	}
	if verifiedPower < context.validators.QuorumSize {
		return false
	}

	expectedBeaconDigest := snapshot.CanonicalBeaconDigest()
	return len(snapshot.AggregatedSig) == 0 || bytes.Equal(snapshot.AggregatedSig, expectedBeaconDigest)
}

// verifyJustify returns the package capability required by safeNode's
// higher-view unlock branch.  Keeping capability creation adjacent to the
// verifier prevents callers from treating a view/phase label as a certificate.
func (e *Engine) verifyJustify(qc *types.QuorumCertificate) *verifiedJustify {
	snapshot := qc.Clone()
	if snapshot == nil || len(snapshot.BlockHash) != sha256.Size || !e.verifyQC(snapshot) {
		return nil
	}
	return &verifiedJustify{
		BlockHash: append([]byte(nil), snapshot.BlockHash...),
		View:      snapshot.View,
		ViewID:    snapshot.GetViewID(),
		Domain: types.SigningDomain{
			DeploymentVersion: snapshot.DeploymentVersion,
			ConfigID:          snapshot.ConfigID,
			Epoch:             snapshot.Epoch,
			Lane:              snapshot.Lane,
		},
		TrustedAnchor: false,
		digest:        snapshot.CanonicalBeaconDigest(),
		seal:          verifiedJustifyToken,
	}
}

// verifyProposalJustify is the only proposal-facing constructor for the
// verifiedJustify capability. It handles the exact trusted genesis/activation
// anchor exception and otherwise requires the complete signed Prepare QC.
// Callers cannot turn a candidate view or an unsigned QC into an unlock proof.
func (e *Engine) verifyProposalJustify(block *types.Block) (verifiedJustify, error) {
	if e == nil || block == nil || block.Justify == nil {
		return verifiedJustify{}, errors.New("hotstuff: proposal has no justify QC")
	}
	if block.Justify.GetViewID().Cmp(block.GetViewID()) >= 0 {
		return verifiedJustify{}, errors.New("hotstuff: justify QC view is not below proposal view")
	}
	domain := e.signingDomain(block.Epoch, block.ConfigID, block.LaneID)
	if block.Justify.GetViewID().IsZero() && len(block.Justify.Signatures) == 0 {
		if !e.blockTree.IsTrustedGenesisOrAnchorQC(block.Justify, domain) {
			return verifiedJustify{}, errors.New("hotstuff: unsigned justify is not a trusted genesis or activation anchor")
		}
		return verifiedJustify{
			BlockHash:     append([]byte(nil), block.Justify.BlockHash...),
			View:          block.Justify.View,
			ViewID:        block.Justify.GetViewID(),
			Domain:        domain,
			TrustedAnchor: true,
			digest:        block.Justify.CanonicalBeaconDigest(),
			seal:          verifiedJustifyToken,
		}, nil
	}
	proof := e.verifyJustify(block.Justify)
	if proof == nil {
		return verifiedJustify{}, errors.New("hotstuff: signed justify QC failed verification")
	}
	return *proof, nil
}

// issueBootstrapCapability authorizes the one unsigned proposal that an
// Engine itself constructs at view one. A remote proposal is never passed to
// this constructor, and the returned capability binds the complete canonical
// block identity before the first storage mutation.
func (e *Engine) issueBootstrapCapability(block *types.Block) (*bootstrapCapability, error) {
	if e == nil || block == nil {
		return nil, errors.New("hotstuff: bootstrap capability requires a block")
	}
	if block.Justify != nil || block.TimeoutCert != nil || block.Height != 1 || !block.GetViewID().Equal(types.ViewIDFromUint64(1)) || !isZeroParent(block.Parent) {
		return nil, errors.New("hotstuff: block is not the local initial genesis child")
	}
	if block.LeaderID != e.nodeID {
		return nil, errors.New("hotstuff: bootstrap block leader is not the local engine")
	}
	domain := e.signingDomain(block.Epoch, block.ConfigID, block.LaneID)
	if !domain.Equal(types.SigningDomain{
		DeploymentVersion: block.DeploymentVersion,
		ConfigID:          block.ConfigID,
		Epoch:             block.Epoch,
		Lane:              block.LaneID,
	}) {
		return nil, errors.New("hotstuff: bootstrap block domain is not the local engine domain")
	}
	if err := domain.Validate(); err != nil {
		return nil, fmt.Errorf("hotstuff: bootstrap block domain: %w", err)
	}
	if !block.HasCanonicalHash() {
		return nil, errors.New("hotstuff: bootstrap block hash is not canonical")
	}
	return &bootstrapCapability{
		BlockHash: append([]byte(nil), block.Hash...),
		Parent:    append([]byte(nil), block.Parent...),
		Height:    block.Height,
		View:      block.View,
		ViewID:    block.GetViewID(),
		Domain:    domain,
		LeaderID:  block.LeaderID,
		Rank:      block.Rank,
		seal:      bootstrapCapabilityToken,
	}, nil
}

func (e *Engine) collectedVotingPower(signers map[uint64]struct{}) uint64 {
	var power uint64
	for signerID := range signers {
		validator, exists := e.valSet.Validators[signerID]
		if !exists || validator == nil || !validator.IsActive {
			continue
		}
		if power+validator.Power < power {
			return 0
		}
		power += validator.Power
	}
	return power
}

// verifyTC cryptographically verifies a Timeout Certificate by checking that
// the unique valid signers carry at least QuorumSize voting power. QuorumSize
// and contributions must use the same unit for weighted validator sets.
func (e *Engine) verifyTC(tc *types.TimeoutCertificate) bool {
	return e.verifyTCWithContext(tc, e.certificateVerificationSnapshot())
}

func (e *Engine) verifyTCWithContext(tc *types.TimeoutCertificate, context certificateVerificationContext) bool {
	if context.validators == nil || tc == nil || len(tc.Signatures) == 0 {
		return false
	}
	if tc.Epoch != context.domain.Epoch {
		return false
	}
	if !context.acceptsDeploymentVersion(tc.DeploymentVersion) {
		return false
	}
	if tc.ConfigID != context.domain.ConfigID {
		return false
	}
	if tc.Lane != context.domain.Lane {
		return false
	}

	domain := context.domain
	signingBytes, err := types.TimeoutSigningBytesForDomain(tc.GetViewID(), domain)
	if err != nil {
		return false
	}

	var verifiedPower uint64
	for voterID, sig := range tc.Signatures {
		validator, exists := context.validators.Validators[voterID]
		if !exists || validator == nil || !validator.IsActive || validator.Power == 0 {
			return false
		}
		if !e.verifyCertificatePayload(context, voterID, types.SigningPurposeTimeout, signingBytes, sig) {
			return false
		}
		if verifiedPower+validator.Power < verifiedPower {
			return false
		}
		verifiedPower += validator.Power
	}

	return verifiedPower >= context.validators.QuorumSize
}

func (e *Engine) resolveValidatorID(author types.PublicKey, domain types.SigningDomain) (uint64, bool) {
	if e.keyRegistry != nil {
		if err := domain.Validate(); err != nil {
			return 0, false
		}
		for id, validator := range e.valSet.Validators {
			if validator == nil || !validator.IsActive {
				continue
			}
			publicKey, _, exists := e.keyRegistry.ResolvePublicKey(id, domain)
			if exists && bytes.Equal(publicKey, author) {
				return id, true
			}
		}
		return 0, false
	}
	if !e.allowLegacyExperimentKeys {
		return 0, false
	}
	for id, validator := range e.valSet.Validators {
		if validator == nil || !validator.IsActive {
			continue
		}
		if bytes.Equal(validator.PublicKey, author) {
			return id, true
		}
	}
	return 0, false
}

func (e *Engine) collectorKey(view any, epoch uint64, configID uint64, lane uint64, blockHash []byte) string {
	vID, _ := types.ToViewID(view)
	vBytes := vID.CanonicalBytes()
	meta := make([]byte, 24+len(vBytes))
	copy(meta, vBytes)
	binary.BigEndian.PutUint64(meta[len(vBytes):], epoch)
	binary.BigEndian.PutUint64(meta[len(vBytes)+8:], configID)
	binary.BigEndian.PutUint64(meta[len(vBytes)+16:], lane)
	return hex.EncodeToString(blockHash) + "-" + hex.EncodeToString(meta)
}

func (e *Engine) tryPropose() {
	currentViewID := e.pacemaker.GetCurrentViewID()
	leader := e.pacemaker.GetLeaderID(currentViewID)

	// Fallback leader selection: if the primary leader is a known straggler/crashed node,
	// pick the next healthy validator as the effective leader for this view.
	effectiveLeader := leader
	if e.reputation != nil && (e.reputation.IsStraggler(leader) || e.reputation.IsCrashed(leader)) {
		valIDs := e.sortedValidatorIDs()
		var cv uint64
		if u, err := currentViewID.Uint64(); err == nil {
			cv = u
		}
		fallback := e.reputation.SelectFallbackLeader(leader, valIDs, cv)
		if fallback != leader {
			logger.Info("Fallback leader: primary=%d is straggler, using fallback=%d for View %s", leader, fallback, currentViewID.String())
			effectiveLeader = fallback
		}
	}

	if effectiveLeader == e.nodeID {
		// If we have buffered certs, propose immediately
		e.mu.RLock()
		hasPending := len(e.pendingCerts) > 0
		e.mu.RUnlock()
		if hasPending {
			if !e.proposalEntryReady(e.snapshotProposalState()) {
				return
			}
			e.mu.Lock()
			certs := e.pendingCerts
			e.pendingCerts = nil
			e.mu.Unlock()
			if len(certs) == 0 {
				return
			}
			logger.Info("Got %d buffered certs, creating block...", len(certs))
			e.proposeBlock(certs)
		} else {
			logger.Info("I am leader for View %s (Epoch %d), waiting for Mempool...", currentViewID.String(), e.currentEpoch)
		}
	}
}

func (e *Engine) snapshotProposalStateLocked() proposalSnapshot {
	vid := e.pacemaker.GetCurrentViewID()
	var viewUint uint64
	if u, err := vid.Uint64(); err == nil {
		viewUint = u
	}
	snapshot := proposalSnapshot{
		view:              viewUint,
		viewID:            vid,
		deploymentVersion: e.deploymentVersion,
		epoch:             e.currentEpoch,
		seed:              append([]byte(nil), e.beacon.GetCurrentSeed()...),
		entryTC:           cloneEntryTimeoutCertificate(e.proposalEntryTC),
	}
	if e.valSet != nil {
		snapshot.configID = e.valSet.Epoch
		snapshot.leaderSetHash = append([]byte(nil), e.valSet.Hash()...)
	}
	if e.blockTree != nil {
		if parentHash, parentHeight, highQC, err := e.blockTree.VerifiedProposalParent(); err == nil {
			snapshot.parentHash = parentHash
			snapshot.latestHeight = parentHeight
			snapshot.highQC = highQC
		} else {
			// A direct legacy OnVoteQC caller may provide a certificate before
			// the corresponding block arrives. Preserve its certified parent on
			// the wire, but do not use observed storage height to derive rank;
			// ProcessBlock will fail closed until the parent is available.
			snapshot.highQC = e.blockTree.GetHighQC()
			if snapshot.highQC != nil {
				snapshot.parentHash = append([]byte(nil), snapshot.highQC.BlockHash...)
			}
		}
	}
	if len(snapshot.parentHash) == 0 {
		snapshot.parentHash = make([]byte, 32)
	}
	if snapshot.latestHeight == 0 && e.blockTree != nil && !isZeroParent(snapshot.parentHash) {
		// The verified path normally supplies this height directly.  Resolve it
		// again for the compatibility fallback so a known parent cannot silently
		// collapse proposal height/rank to genesis when HighQC arrived before the
		// proposal handler observed the block.
		if parentHeight, parentErr := e.blockTree.ParentHeight(snapshot.parentHash); parentErr == nil {
			snapshot.latestHeight = parentHeight
		}
	}
	if snapshot.latestHeight == 0 && e.blockTree != nil {
		snapshot.latestHeight = e.blockTree.GetLastCommittedHeight()
	}
	snapshot.rank = e.rankState.ExpectedRank(snapshot.latestHeight + 1)
	return snapshot
}

func (e *Engine) snapshotProposalState() proposalSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.snapshotProposalStateLocked()
}

func (e *Engine) buildProposalBlockWithSnapshot(certs []*types.VertexCertificate, snapshot proposalSnapshot) *types.Block {
	parentHash := append([]byte(nil), snapshot.parentHash...)
	if len(parentHash) == 0 {
		parentHash = make([]byte, 32)
	}

	domain := types.SigningDomain{
		DeploymentVersion: snapshot.deploymentVersion,
		ConfigID:          snapshot.configID,
		Epoch:             snapshot.epoch,
		Lane:              e.instanceID,
	}
	block := types.NewBlockForDomain(
		snapshot.latestHeight+1,
		parentHash,
		e.nextBlockDataFromMempool(certs),
		snapshot.viewID,
		domain,
		e.nodeID,
		int64(snapshot.rank),
		snapshot.highQC,
		snapshot.seed, // Phase 5: Include Randomness
	)
	block.ConfigID = snapshot.configID
	block.LaneID = e.instanceID
	block.Payload = certs
	block.Hash = block.ComputeHash()
	return block
}

func (e *Engine) buildProposalBlock(certs []*types.VertexCertificate) *types.Block {
	return e.buildProposalBlockWithSnapshot(certs, e.snapshotProposalState())
}

func (e *Engine) proposeBlock(certs []*types.VertexCertificate) {
	readySnapshot := e.snapshotProposalState()
	if !e.proposalEntryReady(readySnapshot) {
		e.mu.Lock()
		e.pendingCerts = append(e.pendingCerts, certs...)
		e.mu.Unlock()
		return
	}
	// Phase 1: Build block and encode under lock
	e.mu.Lock()
	snapshot := e.snapshotProposalStateLocked()
	if !sameProposalEntrySnapshot(readySnapshot, snapshot) {
		e.pendingCerts = append(e.pendingCerts, certs...)
		e.mu.Unlock()
		return
	}

	// Prevent equivocation: only propose once per view
	if snapshot.viewID.Cmp(e.lastProposedViewID) <= 0 && !e.lastProposedViewID.IsZero() {
		e.pendingCerts = append(e.pendingCerts, certs...)
		e.mu.Unlock()
		return
	}
	block := e.buildProposalBlockWithSnapshot(certs, snapshot)
	if len(certs) > 0 && len(block.Data) == 0 {
		e.pendingCerts = append(e.pendingCerts, certs...)
		e.mu.Unlock()
		return
	}
	e.lastProposedViewID = snapshot.viewID
	e.lastProposedView = snapshot.view
	var bootstrapProposal *bootstrapCapability
	if block.Justify == nil {
		capability, err := e.issueBootstrapCapability(block)
		if err != nil {
			e.mu.Unlock()
			logger.Error("Failed to issue local bootstrap capability: %v", err)
			return
		}
		bootstrapProposal = capability
	}

	msg := &types.Message{
		Type:              types.MsgProposal,
		SenderID:          e.nodeID,
		View:              snapshot.view,
		ViewID:            snapshot.viewID,
		DeploymentVersion: snapshot.deploymentVersion,
		Epoch:             snapshot.epoch,
		ConfigID:          block.ConfigID,
		Lane:              block.LaneID,
		LeaderSetHash:     snapshot.leaderSetHash,
		BarrierView:       snapshot.view,
		BarrierViewID:     snapshot.viewID,
		Instance:          e.instanceID,
		Block:             block,
	}
	if err := e.signConsensusMessage(msg); err != nil {
		e.mu.Unlock()
		logger.Error("Failed to sign proposal message: %v", err)
		return
	}

	data, err := types.EncodeMessage(msg)
	if err != nil {
		e.mu.Unlock()
		logger.Error("Failed to encode proposal message: %v", err)
		return
	}
	// Capture state needed after publish while still under lock
	consensusTopic := e.consensusTopic
	committeeSize := e.committeeSize
	var totalPower uint64
	if e.valSet != nil {
		totalPower = e.valSet.TotalPower
	}
	e.mu.Unlock()

	// Phase 2: Publish WITHOUT holding e.mu (validator callbacks need e.mu.RLock)
	if err := e.network.PublishTopic(consensusTopic, data); err != nil {
		logger.Error("Failed to publish proposal message: %v", err)
		return
	}

	// Phase 3: Process locally (no lock needed — same pattern as handleProposal)
	var verifiedProposal *verifiedJustify
	if block.Justify != nil {
		proof, proofErr := e.verifyProposalJustify(block)
		if proofErr != nil {
			logger.Error("Failed to verify local proposal justify QC: %v", proofErr)
			return
		}
		verifiedProposal = &proof
	}
	var processErr error
	if block.Justify == nil {
		processErr = e.blockTree.processBootstrapBlock(block, bootstrapProposal)
	} else {
		processErr = e.blockTree.processVerifiedBlock(block, verifiedProposal)
	}
	if processErr != nil {
		if e.consensusSafetyStore != nil {
			e.setConsensusSafetyFailure(processErr)
		}
		logger.Error("Failed to process local proposal block: %v", processErr)
		return
	}

	var blockID types.Hash
	copy(blockID[:], block.Hash)

	// Phase 4: Leader generates own VRF proof for self-vote
	var selfVRFProof []byte
	if committeeSize > 0 && e.vrfPrivKey != nil {
		_, _, proof := e.beacon.AmICommitteeMember(e.vrfPrivKey, totalPower, committeeSize)
		selfVRFProof = proof
	}
	selfVote, err := e.newConsensusVote(blockID, snapshot.viewID, e.signingDomain(snapshot.epoch, block.ConfigID, block.LaneID), selfVRFProof)
	if err != nil {
		logger.Error("Failed to create self vote: %v", err)
		return
	}
	e.handleVote(selfVote)
}

func (e *Engine) onBlockCommitted(block *types.Block) {
	if block == nil {
		return
	}
	if block.Height > e.lastCommittedHeight {
		e.lastCommittedHeight = block.Height
	}

	// Track leader reputation: success vs nil-block
	if e.reputation != nil {
		if len(block.Payload) == 0 && len(block.Data) == 0 {
			e.reputation.RecordNilBlock(block.LeaderID)
		} else {
			e.reputation.RecordSuccess(block.LeaderID)
		}
	}

	// Phase 5: GC old vote collectors to prevent memory leak at 1000-node scale.
	e.gcVoteCollectors()

	// §III-C / Algorithm II line 9: publish CommitQC to the Global Beacon Chain.
	// The GBC records cross-instance metadata (QCs, membership, checkpoints, policy).
	// Publishing after commit ensures the entry reflects a finalized decision.
	// Prefer gbc.Node.Propose() for G4 attestation protocol; fall back to Log.Publish().
	if e.gbcNode != nil {
		payload := block.Hash
		if payload == nil {
			payload = []byte{}
		}
		if _, err := e.gbcNode.Propose(gbc.EntryQC, payload); err != nil {
			if !gbc.IsNotProposer(err) {
				logger.Error("GBC propose failed for block height %d: %v", block.Height, err)
			}
		}
	} else if e.gbcLog != nil {
		payload := block.Hash
		if payload == nil {
			payload = []byte{}
		}
		entry := gbc.Entry{
			Height:  e.gbcLog.Height(),
			Type:    gbc.EntryQC,
			Payload: payload,
		}
		if err := e.gbcLog.Publish(entry); err != nil {
			logger.Error("GBC publish failed for block height %d: %v", block.Height, err)
		}
	}

	// G4 fix: Apply pending reconfigurations now that this height is committed.
	// This is the epoch safety barrier — reconfigs queued during ExecuteBlock()
	// only take effect after the block is committed by the proved 3-chain rule.
	e.rankState.OnCommit(block.Height)
	if e.outputChan != nil {
		rank := e.rankState.ExpectedRank(block.Height)
		output := InstanceOutput{
			InstanceID:       e.instanceID,
			LocalHeight:      block.Height,
			Rank:             rank,
			BlockHash:        block.Hash,
			Block:            block,
			EpochTransitions: nil,
		}
		e.outputChan <- output
	}
	logger.Info("Engine: committed state updated to height %d at epoch %d", e.lastCommittedHeight, e.currentEpoch)
}

// gcVoteCollectors removes completed or stale vote collectors.
// A collector is stale if its view is more than gcViewLag behind the current view.
// This prevents unbounded memory growth at 1000-node scale where each view
// creates new collector entries.
func (e *Engine) gcVoteCollectors() {
	const gcViewLag uint64 = 10

	currentViewID := e.pacemaker.GetCurrentViewID()
	thresholdID, err := currentViewID.SubUint64(gcViewLag)
	if err != nil {
		return
	}
	e.voteCollectorsMu.Lock()
	for key, collector := range e.voteCollectors {
		// Remove completed collectors (QC already formed) or stale ones
		if collector.done || collector.qc.GetViewID().Cmp(thresholdID) < 0 {
			delete(e.voteCollectors, key)
		}
	}
	e.voteCollectorsMu.Unlock()

	// Also GC stale equivocation detection entries
	if thresholdUint, err := thresholdID.Uint64(); err == nil {
		for view := range e.seenProposals {
			if view < thresholdUint {
				delete(e.seenProposals, view)
			}
		}
		if e.vcm != nil {
			e.vcm.GCCollectors(thresholdUint)
		}
	} else {
		// When thresholdID exceeds uint64, all legacy uint64 proposals are older than threshold
		for view := range e.seenProposals {
			delete(e.seenProposals, view)
		}
		if e.vcm != nil {
			e.vcm.GCCollectors(math.MaxUint64)
		}
	}
	for vID := range e.seenProposalsBig {
		if vID.Cmp(thresholdID) < 0 {
			delete(e.seenProposalsBig, vID)
		}
	}
}

// broadcastTimeoutVote broadcasts a timeout vote for the given view.
// When 2f+1 nodes broadcast timeout votes for the same view, a TC is formed.
func (e *Engine) broadcastTimeoutVote(view any) {
	vID, ok := types.ToViewID(view)
	if !ok {
		logger.Error("broadcastTimeoutVote received invalid view representation: %v", view)
		return
	}
	var viewUint uint64
	if u, err := vID.Uint64(); err == nil {
		viewUint = u
	}

	highQC := e.timeoutVoteHighestQC()

	tv := &types.TimeoutVote{
		View:              viewUint,
		ViewID:            vID,
		DeploymentVersion: e.deploymentVersion,
		Epoch:             e.currentEpoch,
		ConfigID:          e.currentConfigIDSnapshot(),
		Lane:              e.instanceID,
		VoterID:           e.nodeID,
		HighestQC:         highQC,
	}
	// Sign the timeout vote
	domain := e.signingDomain(tv.Epoch, tv.ConfigID, tv.Lane)
	signingBytes, err := types.TimeoutSigningBytesForDomain(tv.GetViewID(), domain)
	if err != nil {
		logger.Error("Failed to encode timeout vote signing bytes: %v", err)
		return
	}
	if err := e.reserveConsensusStatement(types.SigningPurposeTimeout, domain, tv.GetViewID(), signingBytes); err != nil {
		logger.Error("Failed to reserve timeout vote: %v", err)
		return
	}
	tv.Signature, err = e.signConsensusPayload(types.SigningPurposeTimeout, domain, signingBytes)
	if err != nil {
		logger.Error("Failed to sign timeout vote: %v", err)
		return
	}

	// Handle own timeout vote locally
	if e.vcm != nil {
		e.vcm.HandleTimeoutVote(tv)
	}

	// Broadcast via network
	msg := &types.Message{
		Type:              types.MsgTimeout,
		SenderID:          e.nodeID,
		View:              viewUint,
		ViewID:            vID,
		DeploymentVersion: e.deploymentVersion,
		Epoch:             e.currentEpoch,
		ConfigID:          e.currentConfigIDSnapshot(),
		Lane:              e.instanceID,
		LeaderSetHash:     e.leaderSetHashSnapshot(),
		BarrierView:       viewUint,
		BarrierViewID:     vID,
		Instance:          e.instanceID,
		TimeoutVote:       tv,
	}
	if err := e.signConsensusMessage(msg); err != nil {
		logger.Error("Failed to sign timeout vote message: %v", err)
		return
	}
	data, err := types.EncodeMessage(msg)
	if err != nil {
		logger.Error("Failed to encode timeout vote message: %v", err)
		return
	}
	if err := e.network.PublishTopic(e.consensusTopic, data); err != nil {
		logger.Error("Failed to broadcast timeout vote: %v", err)
	}
}

// timeoutVoteHighestQC returns only an independently verifiable Prepare QC.
// The constructor/activation anchor is intentionally unsigned and therefore
// cannot be transported as a timeout certificate's HighestQC: receivers use
// verifyQC for that optional field, while the anchor is already represented by
// their locally installed genesis/activation state. Omitting it keeps the
// initial timeout path able to form a usable TC and NewView.
func (e *Engine) timeoutVoteHighestQC() *types.QuorumCertificate {
	if e == nil || e.blockTree == nil {
		return nil
	}
	highQC := e.blockTree.GetHighQC()
	if highQC == nil || highQC.Phase != types.PhasePrepare || !e.verifyQC(highQC) {
		return nil
	}
	return highQC
}

// handleTimeoutVote processes an incoming timeout vote and attempts to form a TC.
func (e *Engine) handleTimeoutVote(tv *types.TimeoutVote) {
	if tv == nil || e.vcm == nil {
		return
	}
	currentViewID := e.pacemaker.GetCurrentViewID()
	tvViewID := tv.GetViewID()
	if tvViewID.Cmp(currentViewID) < 0 {
		e.incRejected("stale_timeout_vote")
		return
	}
	if tvViewID.Cmp(currentViewID) > 0 {
		e.incRejected("future_timeout_vote")
		return
	}
	if tv.Epoch != e.currentEpoch {
		e.incRejected("timeout_vote_epoch_mismatch")
		return
	}
	if !e.acceptsDeploymentVersion(tv.DeploymentVersion) {
		e.incRejected("timeout_vote_deployment_mismatch")
		return
	}
	if tv.ConfigID != e.currentConfigIDSnapshot() {
		e.incRejected("timeout_vote_config_mismatch")
		return
	}
	if tv.Lane != e.instanceID {
		e.incRejected("timeout_vote_lane_mismatch")
		return
	}
	if validator, exists := e.valSet.Validators[tv.VoterID]; !exists || validator == nil {
		e.incRejected("unknown_timeout_voter")
		return
	}
	domain := e.signingDomain(tv.Epoch, tv.ConfigID, tv.Lane)
	signingBytes, err := types.TimeoutSigningBytesForDomain(tv.GetViewID(), domain)
	if err != nil || !e.verifyConsensusPayload(tv.VoterID, types.SigningPurposeTimeout, domain, signingBytes, tv.Signature, false) {
		e.incRejected("invalid_timeout_vote_signature")
		return
	}
	if tv.HighestQC != nil {
		if !e.deploymentWrappersMatch(tv.DeploymentVersion, tv.HighestQC.DeploymentVersion) || tv.HighestQC.Epoch != tv.Epoch || tv.HighestQC.ConfigID != tv.ConfigID || tv.HighestQC.Lane != tv.Lane {
			e.incRejected("timeout_vote_highqc_mismatch")
			return
		}
		if tv.HighestQC.GetViewID().Cmp(tv.GetViewID()) > 0 {
			e.incRejected("timeout_vote_highqc_future_view")
			return
		}
		if !e.verifyQC(tv.HighestQC) {
			e.incRejected("timeout_vote_invalid_highqc")
			return
		}
	}

	tc := e.vcm.HandleTimeoutVote(tv)
	if tc == nil {
		return // Not yet quorum
	}
	// Keep the aggregation's independently verified highest material in the
	// runtime before retaining an announcement or advancing its target view.
	if tc.HighestQC != nil && isQCNewer(tc.HighestQC, e.blockTree.GetHighQC()) {
		proof := e.verifyJustify(tc.HighestQC)
		if proof == nil {
			e.incRejected("timeout_notification_highqc")
			return
		}
		if err := e.blockTree.applyVerifiedQC(tc.HighestQC, proof); err != nil {
			e.setConsensusSafetyFailure(err)
			return
		}
	}

	// TC formed — advance to the next view and try to propose.
	// The TC proves that 2f+1 nodes timed out, so it's safe to skip
	// the failed view's QC.
	logger.Info("TC formed for View %s, advancing to View %s", tc.GetViewID().String(), tc.GetViewID().Succ().String())
	// Broadcast NewView with TC so other nodes can advance too
	newViewMsg := e.newTCBackedNewViewMessage(tc)
	if newViewMsg == nil {
		logger.Error("Failed to build NewView message for TC view %s config %d", tc.GetViewID().String(), tc.ConfigID)
		return
	}
	if err := e.publishNewViewNotification(newViewMsg); err != nil {
		logger.Error("TC notification retained for retry: %v", err)
	}
	if !e.ConsensusSafetyReady() {
		return
	}
	e.pacemaker.AdvanceViewID(tc.GetViewID())
	e.restoreProposalEntryTC(tc, newViewMsg.LeaderSetHash)

	e.tryPropose()
}

// handleNewView processes an incoming NewView message containing a TC.
// This allows nodes that haven't collected enough timeout votes locally
// to advance to the new view using the TC proof.
//
// G3 fix: When a TC is received, we merge TC.HighestQC with our local highQC.
// This ensures that after a network partition recovery, the new leader's proposal
// uses the most recent QC as justify, preventing SafeNode failures and liveness loss.
func (e *Engine) newTCBackedNewViewMessage(tc *types.TimeoutCertificate) *types.Message {
	if tc == nil {
		return nil
	}
	leaderSetHash := e.leaderSetHashForConfigID(tc.ConfigID)
	if len(leaderSetHash) == 0 {
		return nil
	}
	tcViewID := tc.GetViewID()
	nextViewID := tcViewID.Succ()
	var nextViewUint uint64
	if u, err := nextViewID.Uint64(); err == nil {
		nextViewUint = u
	}

	return &types.Message{
		Type:              types.MsgNewView,
		SenderID:          e.nodeID,
		View:              nextViewUint,
		ViewID:            nextViewID,
		DeploymentVersion: tc.DeploymentVersion,
		Epoch:             tc.Epoch,
		ConfigID:          tc.ConfigID,
		Lane:              tc.Lane,
		LeaderSetHash:     leaderSetHash,
		BarrierView:       nextViewUint,
		BarrierViewID:     nextViewID,
		Instance:          tc.Lane,
		TC:                tc,
	}
}

func (e *Engine) handleNewView(msg *types.Message) {
	if msg == nil {
		return
	}

	if msg.TC != nil {
		// Verify TC has enough valid signatures (cryptographic check)
		if !e.verifyTC(msg.TC) {
			e.incRejected("newview_invalid_tc_signatures")
			logger.Error("NewView TC for View %s failed signature verification", msg.TC.GetViewID().String())
			return
		}
		if msg.TC.HighestQC != nil {
			if !e.deploymentWrappersMatch(msg.TC.DeploymentVersion, msg.TC.HighestQC.DeploymentVersion) || msg.TC.HighestQC.Epoch != msg.TC.Epoch || msg.TC.HighestQC.ConfigID != msg.TC.ConfigID || msg.TC.HighestQC.Lane != msg.TC.Lane {
				e.incRejected("newview_tc_highqc_mismatch")
				return
			}
			if msg.TC.HighestQC.GetViewID().Cmp(msg.TC.GetViewID()) > 0 {
				e.incRejected("newview_tc_highqc_future_view")
				return
			}
			if !e.verifyQC(msg.TC.HighestQC) {
				e.incRejected("newview_invalid_tc_highqc")
				return
			}
		}

		currentViewID := e.pacemaker.GetCurrentViewID()
		advancedHighQC := false
		// G3 fix: Merge TC.HighestQC with local highQC.
		// After a partition, different nodes may have seen different QCs.
		// The TC carries the highest QC observed by any of the 2f+1 timeout voters.
		// We must adopt it if it's higher than our local highQC, otherwise our
		// next proposal may use a stale justify and be rejected by SafeNode.
		if msg.TC.HighestQC != nil {
			localHighQC := e.blockTree.GetHighQC()
			if localHighQC == nil || msg.TC.HighestQC.GetViewID().Cmp(localHighQC.GetViewID()) > 0 {
				logger.Info("NewView: adopting TC.HighestQC (view=%s) over local highQC (view=%s)",
					msg.TC.HighestQC.GetViewID().String(), func() string {
						if localHighQC != nil {
							return localHighQC.GetViewID().String()
						}
						return "0"
					}())
				verifiedQC := e.verifyJustify(msg.TC.HighestQC)
				if verifiedQC == nil {
					e.setConsensusSafetyFailure(errors.New("hotstuff: NewView TC HighestQC lost verification capability"))
					e.incRejected("persist_newview_tc_highqc")
					return
				}
				if err := e.blockTree.applyVerifiedQC(msg.TC.HighestQC, verifiedQC); err != nil {
					e.setConsensusSafetyFailure(err)
					e.incRejected("persist_newview_tc_highqc")
					return
				}
				advancedHighQC = true
			}
		}
		if msg.TC.GetViewID().Succ().Cmp(currentViewID) <= 0 {
			if !advancedHighQC {
				e.incRejected("stale_newview_tc")
			}
			if msg.GetViewID().Equal(currentViewID) {
				e.restoreProposalEntryTC(msg.TC, msg.LeaderSetHash)
				e.tryPropose()
			}
			return
		}

		logger.Info("Received NewView with TC for View %s, advancing", msg.TC.GetViewID().String())
		e.pacemaker.AdvanceViewID(msg.TC.GetViewID())
		e.restoreProposalEntryTC(msg.TC, msg.LeaderSetHash)
		e.tryPropose()
	} else if msg.QC != nil {
		// NewView with QC only (standard HotStuff view advance)
		if !e.verifyQC(msg.QC) {
			e.incRejected("newview_invalid_qc")
			return
		}
		currentViewID := e.pacemaker.GetCurrentViewID()
		localHighQC := e.blockTree.GetHighQC()
		advancedHighQC := false
		if localHighQC == nil || msg.QC.GetViewID().Cmp(localHighQC.GetViewID()) > 0 {
			verifiedQC := e.verifyJustify(msg.QC)
			if verifiedQC == nil {
				e.setConsensusSafetyFailure(errors.New("hotstuff: NewView QC lost verification capability"))
				e.incRejected("persist_newview_qc")
				return
			}
			if err := e.blockTree.applyVerifiedQC(msg.QC, verifiedQC); err != nil {
				e.setConsensusSafetyFailure(err)
				e.incRejected("persist_newview_qc")
				return
			}
			advancedHighQC = true
		}
		if msg.QC.GetViewID().Succ().Cmp(currentViewID) <= 0 {
			if !advancedHighQC {
				e.incRejected("stale_newview_qc")
			}
			if advancedHighQC && msg.GetViewID().Equal(currentViewID) {
				e.tryPropose()
			}
			return
		}
		e.pacemaker.AdvanceViewID(msg.QC.GetViewID())
		e.tryPropose()
	}
}

func (e *Engine) AddTransaction(tx *types.Transaction) error {
	if tx == nil {
		e.incRejected("nil_transaction")
		return nil
	}
	err := e.mempool.SubmitTransaction(tx)
	if err != nil {
		logger.Info("AddTransaction FAILED instance=%d: %v", e.instanceID, err)
	}
	return err
}

func (e *Engine) AddTransactionBatch(txs []*types.Transaction) error {
	if e == nil || e.mempool == nil {
		return fmt.Errorf("transaction batch has no local mempool")
	}
	return e.mempool.SubmitTransactionBatch(txs)
}

func (e *Engine) nextBlockDataFromMempool(certs []*types.VertexCertificate) []byte {
	if len(certs) == 0 {
		return nil
	}
	if e.mempool == nil {
		return nil
	}
	payload, err := encodeFullProposalPayload(certs, e.mempool)
	if err != nil {
		logger.Error("Cannot build complete proposal payload: %v", err)
		return nil
	}
	return payload
}

func (e *Engine) incRejected(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rejected == nil {
		e.rejected = make(map[string]uint64)
	}
	e.rejected[reason]++
}

func (e *Engine) GetRejectedStats() map[string]uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	stats := make(map[string]uint64, len(e.rejected))
	for k, v := range e.rejected {
		stats[k] = v
	}
	return stats
}

// sortedValidatorIDs returns the current validator IDs sorted ascending.
func validatorIDsFromSet(valSet *types.ValidatorSet) []uint64 {
	if valSet == nil {
		return nil
	}
	ids := make([]uint64, 0, len(valSet.Validators))
	for id, v := range valSet.Validators {
		if v != nil && v.IsActive {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func (e *Engine) sortedValidatorIDs() []uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return validatorIDsFromSet(e.valSet)
}

func (e *Engine) allowedLeaderIDsSnapshot(valSet *types.ValidatorSet) []uint64 {
	ids := validatorIDsFromSet(valSet)
	if e.hydra == nil {
		return ids
	}
	hydraIDs := e.hydra.AllowedLeaders()
	if len(hydraIDs) == 0 {
		return ids
	}
	return hydraIDs
}

func (e *Engine) allowedLeaderIDs() []uint64 {
	e.mu.RLock()
	valSet := e.valSet
	e.mu.RUnlock()
	return e.allowedLeaderIDsSnapshot(valSet)
}

func (e *Engine) refreshLeaderSelector() {
	e.mu.RLock()
	valSet := e.valSet
	e.mu.RUnlock()
	e.refreshLeaderSelectorFor(valSet)
}

func (e *Engine) refreshLeaderSelectorFor(valSet *types.ValidatorSet) {
	if e.pacemaker == nil {
		return
	}
	allowed := e.allowedLeaderIDsSnapshot(valSet)
	if len(allowed) == 0 {
		allowed = validatorIDsFromSet(valSet)
	}
	if len(allowed) > 0 {
		e.pacemaker.UpdateValidators(allowed)
	}
	// Use deterministic round-robin when VRF committee is disabled or beacon unavailable.
	// Beacon-based selection requires all nodes to have identical beacon state;
	// in small clusters or early views, divergence causes leader disagreement.
	if e.beacon == nil || e.committeeSize == 0 {
		e.pacemaker.SetLeaderSelector(nil)
		e.pacemaker.SetViewIDLeaderSelector(nil)
		return
	}
	allowedCopy := append([]uint64(nil), allowed...)
	laneID := e.instanceID
	e.pacemaker.SetViewIDLeaderSelector(func(view types.ViewID) uint64 {
		if len(allowedCopy) == 0 {
			return 0
		}
		if u, err := view.Uint64(); err == nil {
			return e.beacon.SelectLeader(u, laneID, allowedCopy)
		}
		uMod, _ := view.ModUint64(math.MaxUint64)
		return e.beacon.SelectLeader(uMod, laneID, allowedCopy)
	})
}

// GetLeaderReputation returns the reputation tracker for external inspection.
func (e *Engine) GetLeaderReputation() *LeaderReputation {
	return e.reputation
}

// SetHydraManager attaches a HydraManager to this engine.
// Hydra advisory state may influence leader eligibility, but auto-transition
// transaction injection is wired explicitly by cmd/evolvbft so engine attachment
// order cannot create a hidden configuration-effect path.
func (e *Engine) SetHydraManager(hm *hydra.HydraManager) {
	if hm == nil {
		return
	}
	e.hydra = hm
	e.refreshLeaderSelector()
}

// SetGBCLog attaches the Global Beacon Chain log (§III-C).
// When set, onBlockCommitted publishes CommitQC entries to the GBC.
func (e *Engine) SetGBCLog(log *gbc.Log) {
	e.gbcLog = log
}

// SetGBCNode attaches a GBC Node for the full Propose→Attest→Commit protocol (G4).
// When set, proposals go through the Node's attestation pathway instead of direct Log.Publish.
func (e *Engine) SetGBCNode(node *gbc.Node) {
	e.gbcNode = node
	e.gbcLog = node.Log() // keep log reference for reads
}

// GetHydraManager returns the attached HydraManager (may be nil).
func (e *Engine) GetHydraManager() *hydra.HydraManager {
	return e.hydra
}

// RegisterVRFPubKey registers a VRF public key for a validator.
// This is needed so the leader can verify VRF proofs in incoming votes.
func (e *Engine) RegisterVRFPubKey(validatorID uint64, pubKey kyber.Point) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.vrfPubKeys == nil {
		e.vrfPubKeys = make(map[uint64]kyber.Point)
	}
	e.vrfPubKeys[validatorID] = pubKey
}

// RegisterVRFPubKeyFromBytes decodes and registers a serialized VRF public key.
func (e *Engine) RegisterVRFPubKeyFromBytes(validatorID uint64, raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	pubKey, err := DecodeVRFPublicKey(raw)
	if err != nil {
		return err
	}
	e.RegisterVRFPubKey(validatorID, pubKey)
	return nil
}

// SetLocalVRFKeypair installs the local VRF keypair loaded from stable bootstrap.
func (e *Engine) SetLocalVRFKeypair(privKey kyber.Scalar, pubKey kyber.Point) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.vrfPrivKey = privKey
	e.vrfPubKey = pubKey
	if e.vrfPubKeys == nil {
		e.vrfPubKeys = make(map[uint64]kyber.Point)
	}
	if pubKey != nil {
		e.vrfPubKeys[e.nodeID] = pubKey
	}
}

// GetVRFPubKey returns this engine's VRF public key for distribution to peers.
func (e *Engine) GetVRFPubKey() kyber.Point {
	return e.vrfPubKey
}

// GetCommitteeSize returns the configured committee size.
func (e *Engine) GetCommitteeSize() int {
	return e.committeeSize
}

// SetCommitteeSize retains the configuration API but rejects sampled voting.
// A future sampler must carry eligibility proofs in the QC and receive a
// separate proof before this guard can be relaxed.
func (e *Engine) SetCommitteeSize(size int) error {
	if size != 0 {
		return fmt.Errorf("hotstuff: sampled VRF voting is not certified; committee size must remain zero")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.committeeSize = 0
	return nil
}

func (e *Engine) SetAdaptiveTuning(tuning AdaptiveTuning) error {
	e.parameterMu.Lock()
	defer e.parameterMu.Unlock()
	if e.parameterV2 != nil {
		return fmt.Errorf("hotstuff: versioned parameters require original operation identity")
	}
	return e.setAdaptiveTuning(tuning)
}

func (e *Engine) setAdaptiveTuning(tuning AdaptiveTuning) error {
	if tuning.CommitteeSize > 0 {
		return fmt.Errorf("hotstuff: adaptive VRF subcommittee cannot reduce the certified QC quorum")
	}
	e.mu.Lock()
	if tuning.CommitteeSize == 0 {
		e.committeeSize = 0
	}
	if tuning.TimeoutMs > 0 {
		e.timeoutMs = tuning.TimeoutMs
		if e.reputation != nil {
			e.reputation.SetBaseTimeoutMs(tuning.TimeoutMs)
		}
	}
	pm := e.pacemaker
	timeoutMs := e.timeoutMs
	committeeSize := e.committeeSize
	e.mu.Unlock()

	if pm != nil && timeoutMs > 0 {
		pm.SetTimeout(time.Duration(timeoutMs) * time.Millisecond)
	}
	_ = committeeSize
	return nil
}

func (e *Engine) GetAdaptiveTuning() AdaptiveTuning {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return AdaptiveTuning{
		CommitteeSize: e.committeeSize,
		TimeoutMs:     e.timeoutMs,
	}
}

func (e *Engine) SetMempoolAdaptiveTuning(tuning mempool.AdaptiveTuning) {
	e.parameterMu.Lock()
	defer e.parameterMu.Unlock()
	// This void legacy interface cannot acknowledge a versioned effect. It is
	// disabled only after explicit fresh-history V2 attachment.
	if e.parameterV2 != nil {
		return
	}
	e.setMempoolAdaptiveTuning(tuning)
}

func (e *Engine) setMempoolAdaptiveTuning(tuning mempool.AdaptiveTuning) {
	e.mu.RLock()
	mp := e.mempool
	e.mu.RUnlock()
	if mp != nil {
		mp.SetAdaptiveTuning(tuning)
	}
}

func (e *Engine) GetMempoolAdaptiveTuning() mempool.AdaptiveTuning {
	e.mu.RLock()
	mp := e.mempool
	e.mu.RUnlock()
	if mp == nil {
		return mempool.AdaptiveTuning{}
	}
	return mp.GetAdaptiveTuning()
}

func (e *Engine) GetInstanceID() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.instanceID
}

// GetVertex exposes the lane-local DAG resolver through the narrow
// VertexResolver interface. The production command owns one global Executor
// for all lanes, so it installs a composite resolver that consults each
// engine instead of silently skipping payload certificates.
func (e *Engine) GetVertex(hash types.Hash) *types.Vertex {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	mp := e.mempool
	e.mu.RUnlock()
	if mp == nil {
		return nil
	}
	return mp.GetVertex(hash)
}

// CommittedPrefix returns the lane's durable committed prefix for the
// currently installed signing domain.  It excludes speculative observations.
func (e *Engine) CommittedPrefix() (storage.CommittedPrefix, error) {
	if e == nil {
		return storage.CommittedPrefix{}, errors.New("hotstuff: nil engine")
	}
	e.mu.RLock()
	store := e.storage
	deployment := e.deploymentVersion
	configID := uint64(0)
	epoch := e.currentEpoch
	if e.valSet != nil {
		configID = e.valSet.Epoch
		if epoch == 0 {
			epoch = e.valSet.Epoch
		}
	}
	lane := e.instanceID
	e.mu.RUnlock()
	if store == nil || configID == 0 || epoch == 0 {
		return storage.CommittedPrefix{}, errors.New("hotstuff: engine has no installed durable domain")
	}
	domain := types.SigningDomain{DeploymentVersion: deployment, ConfigID: configID, Epoch: epoch, Lane: lane}
	return store.GetCommittedPrefix(domain)
}

// ConsensusSafetySnapshot returns the durable safety frame used by startup
// reconciliation.  The in-memory safety fence is not substituted for this
// journal-backed state.
func (e *Engine) ConsensusSafetySnapshot() (ConsensusSafetyState, error) {
	if e == nil {
		return ConsensusSafetyState{}, errors.New("hotstuff: nil engine")
	}
	e.mu.RLock()
	store := e.consensusSafetyStore
	e.mu.RUnlock()
	if store == nil {
		return ConsensusSafetyState{}, errors.New("hotstuff: engine has no consensus safety store")
	}
	state, err := store.Load()
	if err != nil {
		return ConsensusSafetyState{}, err
	}
	if state == nil {
		return ConsensusSafetyState{}, errors.New("hotstuff: consensus safety store has no state")
	}
	return cloneConsensusSafetyState(*state), nil
}

// hydraConfigToValidatorSet converts a hydra.Configuration to types.ValidatorSet.
func hydraConfigToValidatorSet(config *hydra.Configuration) *types.ValidatorSet {
	validators := make(map[uint64]*types.Validator, len(config.Validators))
	for id, v := range config.Validators {
		validators[id] = &types.Validator{
			ID:        v.ID,
			PublicKey: v.PublicKey,
			Power:     v.Power,
			IsActive:  v.IsActive,
		}
	}
	return &types.ValidatorSet{
		Validators: validators,
		QuorumSize: uint64(config.QuorumSize),
		Epoch:      config.ID,
	}
}
