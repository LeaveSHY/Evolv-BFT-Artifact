package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"go.dedis.ch/kyber/v3"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/types"
)

type runtimeActivationAuthority struct {
	coordinator         *reconfig.CertifiedActivationCoordinator
	handoff             *reconfig.NetworkHandoffFenceAuthority
	ledger              *adaptive.DeploymentFaultLedgerAuthority
	deployment          *adaptive.DeploymentFaultLedger
	activationPath      string
	startupGate         *runtimeStartupUnfenceGate
	applicationRecovery *runtimeStartupApplicationRecoveryGate
}

// This gate scopes installation to a fully checked original startup task. It
// never publishes a process release permit and is removed after each attempt.
type runtimeStartupApplicationRecoveryGate struct {
	mu     sync.Mutex
	permit hotstuff.StartupApplicationRecoveryPermit
}

func (g *runtimeStartupApplicationRecoveryGate) snapshot() hotstuff.StartupApplicationRecoveryPermit {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.permit
}

func (a *runtimeActivationAuthority) RecoverStartupApplication(block *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition, permit hotstuff.StartupApplicationRecoveryPermit) error {
	if a == nil || a.coordinator == nil || a.applicationRecovery == nil || permit == nil {
		return hotstuff.ErrStartupReleasePermitRequired
	}
	request, err := hotstuff.StartupApplicationRecoveryRequest(permit)
	if err != nil {
		return err
	}
	if block == nil || rank != request.ActivationRank || !bytes.Equal(block.Hash, request.CommittedBlockHash) || target == nil || !bytes.Equal(target.Hash(), request.TargetValidatorSet.Hash()) {
		return hotstuff.ErrApplicationReceiptConflict
	}
	a.applicationRecovery.mu.Lock()
	if a.applicationRecovery.permit != nil {
		a.applicationRecovery.mu.Unlock()
		return errors.New("reconfig: startup application recovery is already active")
	}
	a.applicationRecovery.permit = permit
	a.applicationRecovery.mu.Unlock()
	defer func() {
		a.applicationRecovery.mu.Lock()
		a.applicationRecovery.permit = nil
		a.applicationRecovery.mu.Unlock()
	}()
	history, err := a.coordinator.DurableActivationHistory()
	if err != nil {
		return err
	}
	for _, record := range history {
		if record.Request.ActivationRank == rank {
			if err := hotstuff.ValidateStartupApplicationRecoveryPermit(permit, record); err != nil {
				return err
			}
			return a.coordinator.RecoverConsumers()
		}
	}
	return a.coordinator.AuthorizeAndInstallForRecovery(request)
}

// runtimeActivationAuthorityStateValidator composes the deployment identity
// ledger with the independent durable GBC authority.  The ledger proves the
// successor recurrence and the signed retirement certificate; the GBC node
// proves that every identity whose removal changes the global union is bound
// to a fresh, quorum-certified membership entry.  Keeping this check at the
// coordinator validator boundary prevents a valid local-lane certificate or
// cached prefix from becoming a global eviction capability.
type runtimeActivationAuthorityStateValidator struct {
	ledger *adaptive.DeploymentFaultLedgerAuthority
	gbc    *gbc.Node
}

func (v runtimeActivationAuthorityStateValidator) ValidateAuthorityState(request reconfig.ActivationRequest, budget reconfig.CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
	if v.ledger == nil || v.gbc == nil {
		return errors.New("reconfig: runtime authority validator lacks deployment ledger or durable GBC")
	}
	if err := v.ledger.ValidateAuthorityState(request, budget, retirements, state); err != nil {
		return err
	}
	installed, err := v.ledger.Snapshot()
	if err != nil {
		return fmt.Errorf("reconfig: snapshot installed identity ledger for GBC retirement check: %w", err)
	}
	transition := reconfig.Transition{
		Version:     request.TransitionVersion,
		OldConfigID: request.OldConfigID,
		NewConfigID: request.NewConfigID,
		OldMembers:  append([]uint64(nil), request.OldMembers...),
		NewMembers:  append([]uint64(nil), request.NewMembers...),
	}
	for _, certificate := range retirements {
		if runtimeContainsIdentity(installed.GlobalReplicaMembers, certificate.IdentityID) && !runtimeContainsIdentity(request.NewMembers, certificate.IdentityID) {
			if err := v.gbc.VerifyFreshGBCPrefixForTransition(transition, certificate); err != nil {
				return fmt.Errorf("reconfig: global retirement %d lacks a fresh certified GBC prefix: %w", certificate.IdentityID, err)
			}
		}
	}
	return nil
}

func runtimeContainsIdentity(ids []uint64, target uint64) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}

// runtimeStartupUnfenceGate separates coordinator recovery from the process
// release decision.  Recover may replay a durable activation and invoke the
// coordinator's normal Unfence callback, but that callback must not clear the
// process voting fence until the complete cross-journal startup vector has
// produced and reloaded a durable ready permit.
type runtimeStartupUnfenceGate struct {
	released atomic.Bool
	permitMu sync.RWMutex
	permit   hotstuff.StartupReleasePermit
	errMu    sync.RWMutex
	lastErr  error
}

func newRuntimeStartupUnfenceGate() *runtimeStartupUnfenceGate {
	return &runtimeStartupUnfenceGate{}
}

func (g *runtimeStartupUnfenceGate) SetReleased(released bool) {
	if g == nil {
		return
	}
	if !released {
		g.permitMu.Lock()
		g.permit = nil
		g.permitMu.Unlock()
	}
	g.released.Store(released)
}

func (g *runtimeStartupUnfenceGate) Released() bool {
	return g != nil && g.released.Load()
}

// SetReleasePermit publishes the process-local capability obtained only after
// the startup decision WAL was appended, fsynced, reloaded, and verified
// against the complete recovery vector.  The gate may be marked released for
// legacy compatibility, but a strict engine still requires this capability.
func (g *runtimeStartupUnfenceGate) SetReleasePermit(permit hotstuff.StartupReleasePermit) {
	if g == nil {
		return
	}
	g.permitMu.Lock()
	g.permit = permit
	g.permitMu.Unlock()
	g.released.Store(permit != nil)
	if permit != nil {
		g.recordUnfenceError(nil)
	}
}

func (g *runtimeStartupUnfenceGate) releasePermit() hotstuff.StartupReleasePermit {
	if g == nil {
		return nil
	}
	g.permitMu.RLock()
	defer g.permitMu.RUnlock()
	return g.permit
}

// UnfenceError returns the last failed release attempt.  The coordinator's
// historical callback is void, so the runtime gate retains the error until the
// startup authority can observe and report it.  A successful permit publication
// clears the old attempt; a stale pre-permit failure must not poison a later
// fully reconciled startup.
func (g *runtimeStartupUnfenceGate) UnfenceError() error {
	if g == nil {
		return nil
	}
	g.errMu.RLock()
	defer g.errMu.RUnlock()
	return g.lastErr
}

func (g *runtimeStartupUnfenceGate) recordUnfenceError(err error) {
	if g == nil {
		return
	}
	g.errMu.Lock()
	g.lastErr = err
	g.errMu.Unlock()
}

func (g *runtimeStartupUnfenceGate) Unfence(engines []*hotstuff.Engine) error {
	if !g.Released() {
		err := hotstuff.ErrStartupReleasePermitRequired
		g.recordUnfenceError(err)
		return err
	}
	permit := g.releasePermit()
	if permit == nil {
		// A boolean release bit is not an authorization.  Coordinator recovery
		// may replay an activation before the complete startup vector has been
		// durably recorded; keep every engine fenced until main publishes the
		// opaque permit minted from the reloaded decision record.
		err := hotstuff.ErrStartupReleasePermitRequired
		g.SetReleased(false)
		g.recordUnfenceError(err)
		return err
	}
	if err := preflightCertifiedStartupVotingGate(engines, permit); err != nil {
		g.SetReleased(false)
		g.recordUnfenceError(err)
		return err
	}
	if err := releaseCertifiedStartupVotingGate(engines, permit); err != nil {
		g.SetReleased(false)
		g.recordUnfenceError(err)
		return err
	}
	g.recordUnfenceError(nil)
	return nil
}

// allEnginesReleased reports a successor release already committed by the
// certified activation barrier.  Dynamic activation replaces the startup
// permit with the successor's coordinator permit, so attempting to replay the
// old startup release here would (correctly) fail its group-digest check.
func allEnginesReleased(engines []*hotstuff.Engine) bool {
	if len(engines) == 0 {
		return false
	}
	for _, engine := range engines {
		if engine == nil || engine.VotingFenced() {
			return false
		}
	}
	return true
}

// runtimeStartupMutationGate is a one-way startup capability boundary for
// consumer mutations that cannot be made part of the cross-journal startup
// vector. Recovery may validate and retain an immutable mutation closure, but
// the closure is not invoked until the durable startup permit is published.
// Live mutations are rejected before startup instead of being queued: only a
// journal-backed recovery replay is safe to defer.
type runtimeStartupMutationGate struct {
	mu      sync.Mutex
	permit  hotstuff.StartupReleasePermit
	pending func() error
}

func newRuntimeStartupMutationGate() *runtimeStartupMutationGate {
	return &runtimeStartupMutationGate{}
}

func (g *runtimeStartupMutationGate) Run(recovering bool, mutation func() error) error {
	if g == nil || mutation == nil {
		return errors.New("reconfig: startup mutation is unavailable")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.permit == nil {
		if !recovering {
			return hotstuff.ErrStartupReleasePermitRequired
		}
		if g.pending != nil {
			return errors.New("reconfig: startup recovery mutation is already pending")
		}
		g.pending = mutation
		return nil
	}
	return mutation()
}

func (g *runtimeStartupMutationGate) HasPending() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pending != nil
}

// SetPermit applies a deferred recovery mutation before publishing the permit
// to this gate. If the mutation fails, the permit remains unpublished and the
// pending closure is retained for a fail-closed retry.
func (g *runtimeStartupMutationGate) SetPermit(permit hotstuff.StartupReleasePermit) error {
	if g == nil {
		return errors.New("reconfig: startup mutation gate is unavailable")
	}
	g.mu.Lock()
	if permit == nil {
		g.permit = nil
		g.mu.Unlock()
		return nil
	}
	pending := g.pending
	g.mu.Unlock()
	if pending != nil {
		if err := pending(); err != nil {
			return err
		}
	}
	g.mu.Lock()
	g.permit = permit
	g.pending = nil
	g.mu.Unlock()
	return nil
}

// newRuntimeActivationAuthority constructs the production coordinator. Every
// dependency is authority-bearing; absent operator evidence is represented by
// an unavailable provider and therefore fails closed at the executor boundary.
func newRuntimeActivationAuthority(
	cfg *bootstrap.EngineConfig,
	manifest *bootstrap.GenesisManifest,
	certificate *bootstrap.DeploymentFaultCertificate,
	ledger *adaptive.DeploymentFaultLedger,
	committee gbc.GBCCommitteeConfig,
	gbcNode *gbc.Node,
	laneRegistries map[uint64]*ebcrypto.KeyRegistry,
	signerProvider ebcrypto.ConsensusSignerProvider,
	handoffInbound <-chan []byte,
	memberMgr *membership.MembershipManager,
	engines []*hotstuff.Engine,
	net *libp2p.P2PNetwork,
	topic string,
	hydraMgr *hydra.HydraManager,
	executor *hotstuff.Executor,
) (*runtimeActivationAuthority, error) {
	if cfg == nil || manifest == nil || certificate == nil || ledger == nil || gbcNode == nil || signerProvider == nil || handoffInbound == nil || net == nil {
		return nil, errors.New("reconfig: certified runtime authority inputs are incomplete")
	}
	if len(laneRegistries) != len(engines) || len(laneRegistries) == 0 {
		return nil, errors.New("reconfig: certified runtime lane registries are incomplete")
	}
	startupGate := newRuntimeStartupUnfenceGate()
	current := memberMgr.GetCurrentConfig()
	if current == nil {
		return nil, errors.New("reconfig: current membership configuration is unavailable")
	}
	authorityKeys, err := manifest.BuildDeploymentAuthorityKeys()
	if err != nil {
		return nil, err
	}
	ledgerAuthority, err := adaptive.NewDeploymentFaultLedgerAuthority(*ledger)
	if err != nil {
		return nil, err
	}
	installed := make(map[uint64]reconfig.InstalledConfiguration, len(engines))
	registries := make(map[uint64]*ebcrypto.KeyRegistry, len(engines))
	lanes := make([]uint64, 0, len(engines))
	members := make([]uint64, 0, len(current.Validators))
	for id, validator := range current.Validators {
		if validator != nil && validator.IsActive {
			members = append(members, id)
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	for _, engine := range engines {
		if engine == nil {
			return nil, errors.New("reconfig: nil engine in certified authority")
		}
		lane := engine.GetInstanceID()
		budget, ok := ledger.PipelineBudgets[lane]
		if !ok {
			return nil, fmt.Errorf("reconfig: deployment ledger lacks pipeline %d", lane)
		}
		registry := laneRegistries[lane]
		if registry == nil {
			return nil, fmt.Errorf("reconfig: lane %d registry is unavailable", lane)
		}
		domain := types.SigningDomain{DeploymentVersion: certificate.DeploymentVersion, ConfigID: current.ID, Epoch: current.ID, Lane: lane}
		installed[lane] = reconfig.InstalledConfiguration{Version: current.ID, ID: current.ID, Domain: domain, Members: append([]uint64(nil), members...), Budget: reconfig.CertifiedFaultBudget{Value: budget.Value, Version: budget.Version, ProvenByzantine: append([]uint64(nil), budget.ProvenByzantine...)}}
		registries[lane] = registry
		lanes = append(lanes, lane)
	}
	sort.Slice(lanes, func(i, j int) bool { return lanes[i] < lanes[j] })
	var evidence reconfig.ActivationEvidenceProvider = reconfig.ActivationEvidenceProviderFunc(func(reconfig.ActivationRequest) (reconfig.ActivationEvidenceBundle, error) {
		return reconfig.ActivationEvidenceBundle{}, errors.New("reconfig: no request-bound activation evidence provider configured; dynamic activation frozen")
	})
	if path := stringsTrim(cfg.ActivationEvidencePath); path != "" {
		provider, providerErr := reconfig.NewFileActivationEvidenceProvider(path)
		if providerErr != nil {
			return nil, providerErr
		}
		evidence = provider
	}
	var stateSnapshots reconfig.LocalStateSnapshotManager = reconfig.LocalStateSnapshotManagerFunc(func(types.StateSyncCertificate, *ebcrypto.KeyRegistry) error {
		return errors.New("reconfig: no digest-addressed state snapshot source configured; dynamic activation frozen")
	})
	if sourcePath := stringsTrim(cfg.StateSnapshotSourcePath); sourcePath != "" {
		stateSnapshotPath := stringsTrim(cfg.StateSnapshotStatePath)
		if stateSnapshotPath == "" {
			stateSnapshotPath = filepath.Join("data", fmt.Sprintf("node-%d", cfg.NodeID), "state-sync")
		}
		application, applicationErr := referenceSnapshotApplicationForRuntime(cfg, executor)
		if applicationErr != nil {
			return nil, applicationErr
		}
		manager, managerErr := reconfig.NewFileStateSnapshotManager(reconfig.FileStateSnapshotManagerConfig{
			LocalIdentity: cfg.NodeID, SourceDirectory: sourcePath, StateDirectory: stateSnapshotPath, SignerProvider: signerProvider,
			Application: application,
		})
		if managerErr != nil {
			return nil, managerErr
		}
		stateSnapshots = manager
	}
	statePath := stringsTrim(cfg.ActivationStatePath)
	if statePath == "" {
		statePath = filepath.Join("data", fmt.Sprintf("node-%d", cfg.NodeID), "activation", "state.jsonl")
	}
	store, err := reconfig.NewFileClusterActivationStore(statePath)
	if err != nil {
		return nil, err
	}
	transitionJournals := make(map[uint64]reconfig.CertifiedTransitionJournal, len(lanes))
	activationDirectory := filepath.Dir(statePath)
	for _, lane := range lanes {
		journalPath := filepath.Join(activationDirectory, fmt.Sprintf("transition-lane-%d.jsonl", lane))
		journal, journalErr := reconfig.NewFileCertifiedTransitionJournal(journalPath)
		if journalErr != nil {
			return nil, fmt.Errorf("reconfig: create certified transition journal for lane %d: %w", lane, journalErr)
		}
		transitionJournals[lane] = journal
	}
	anchor := reconfig.TransitionAnchorFunc(func(payload []byte, targetConfigID uint64) (reconfig.GBCCommitCertificate, error) {
		return gbcNode.ProposeOrAwaitMembership(payload, targetConfigID, 3*cfgTimeout(cfg))
	})
	handoffAuthority, err := reconfig.NewNetworkHandoffFenceAuthority(reconfig.NetworkHandoffFenceAuthorityConfig{
		LocalIdentity:  cfg.NodeID,
		SignerProvider: signerProvider,
		Publish: func(payload []byte) error {
			return net.PublishReconfig(topic, payload)
		},
		Inbound: handoffInbound,
		Timeout: 3 * cfgTimeout(cfg),
	})
	if err != nil {
		return nil, err
	}
	keepHandoffAuthority := false
	defer func() {
		if !keepHandoffAuthority {
			handoffAuthority.Close()
		}
	}()
	applicationRecovery := &runtimeStartupApplicationRecoveryGate{}
	certifiedInstaller := reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
		return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, true, executor, applicationRecovery.snapshot())
	})
	coordinator, err := reconfig.NewCertifiedActivationCoordinator(reconfig.CertifiedActivationCoordinatorConfig{
		LocalIdentity: cfg.NodeID, DeploymentVersion: certificate.DeploymentVersion,
		InstalledByLane: installed, RegistriesByLane: registries, AuthorityKeys: authorityKeys,
		TransitionJournalsByLane: transitionJournals, RequireCertifiedTransitionJournal: true,
		SignerProvider: signerProvider, EvidenceProvider: evidence, AuthorityValidator: runtimeActivationAuthorityStateValidator{ledger: ledgerAuthority, gbc: gbcNode},
		Anchor: anchor, HandoffAuthority: handoffAuthority, StateSnapshots: stateSnapshots, Store: store, CertifiedInstaller: certifiedInstaller, RequireCertifiedInstaller: true,
		GBCCertificateValid: func(cert reconfig.GBCCommitCertificate) bool {
			// Do not capture the genesis committee here.  A transition may be
			// committed just before or just after a certified committee rotation;
			// the GBC node owns the current and historical committee registry and
			// therefore is the only authoritative verifier at this boundary.
			if gbcNode == nil {
				return false
			}
			return gbcNode.ValidCommitCertificate(cert)
		},
		RetirementValid: func(cert types.IdentityRetirementCertificate) bool {
			return types.VerifyIdentityRetirementCertificate(cert, authorityKeys)
		},
		Fence: func(error) {
			for _, engine := range engines {
				if engine != nil {
					engine.FenceVoting()
				}
			}
		},
		Unfence: func() {
			// The coordinator's legacy callback is void.  Preserve the concrete
			// release error in the startup gate; callers must inspect it before
			// treating coordinator recovery as a process-release decision. A
			// dynamic activation that already committed its successor group is
			// already released and must not replay the startup permit.
			if allEnginesReleased(engines) {
				return
			}
			startupGate.Unfence(engines)
		},
		UnfenceWithError: func() error {
			if allEnginesReleased(engines) {
				return nil
			}
			return startupGate.Unfence(engines)
		},
	})
	if err != nil {
		return nil, err
	}
	authority := &runtimeActivationAuthority{coordinator: coordinator, handoff: handoffAuthority, ledger: ledgerAuthority, deployment: ledger, activationPath: statePath, startupGate: startupGate, applicationRecovery: applicationRecovery}
	// Recovery is deliberately owned by main's startup barrier.  Constructing
	// the coordinator must only open and validate durable dependencies; running
	// Recover here could install Membership/Hydra/registry state before the
	// cross-journal V2 startup permit and sealed callback set exist.
	keepHandoffAuthority = true
	return authority, nil
}

func referenceSnapshotApplicationForRuntime(cfg *bootstrap.EngineConfig, executor *hotstuff.Executor) (reconfig.StateSnapshotApplication, error) {
	if cfg == nil || stringsTrim(cfg.ReferenceApplicationPath) == "" {
		return nil, nil
	}
	return executor.ReferenceStateSnapshotApplication()
}

// SetStartupReleasePermit publishes the durable startup capability to the
// coordinator callback.  A nil permit always leaves strict engines fenced.
func (a *runtimeActivationAuthority) SetStartupReleasePermit(permit hotstuff.StartupReleasePermit) {
	if a == nil || a.startupGate == nil {
		return
	}
	a.startupGate.SetReleasePermit(permit)
}

func (a *runtimeActivationAuthority) Close() {
	if a == nil || a.handoff == nil {
		return
	}
	a.handoff.Close()
}

func stringsTrim(value string) string {
	// Kept local to avoid importing strings into the runtime's already broad
	// main package solely for path normalization.
	for len(value) > 0 && (value[0] == ' ' || value[0] == '\t' || value[0] == '\r' || value[0] == '\n') {
		value = value[1:]
	}
	for len(value) > 0 && (value[len(value)-1] == ' ' || value[len(value)-1] == '\t' || value[len(value)-1] == '\r' || value[len(value)-1] == '\n') {
		value = value[:len(value)-1]
	}
	return value
}

func cfgTimeout(cfg *bootstrap.EngineConfig) time.Duration {
	if cfg == nil || cfg.TimeoutMs <= 0 {
		return time.Second
	}
	return time.Duration(cfg.TimeoutMs) * time.Millisecond
}

// preflightCertifiedStartupVotingGate validates the complete certified lane
// set without publishing voting availability.  The runtime unfence callback
// is intentionally split into a read-only preflight and a write-locked commit
// so a late lane/domain mismatch cannot release an earlier lane.
func preflightCertifiedStartupVotingGate(engines []*hotstuff.Engine, permit hotstuff.StartupReleasePermit) error {
	_, err := hotstuff.PreflightCertifiedStartupRelease(engines, permit)
	return err
}

// releaseCertifiedStartupVotingGate performs the single atomic certified
// startup publication.  Commit revalidates the opaque plan under the shared
// voting-group write lock before clearing any activation fence.
func releaseCertifiedStartupVotingGate(engines []*hotstuff.Engine, permit hotstuff.StartupReleasePermit) error {
	plan, err := hotstuff.PreflightCertifiedStartupRelease(engines, permit)
	if err != nil {
		return err
	}
	return hotstuff.CommitCertifiedStartupRelease(plan)
}

// applyCertifiedStartupVotingGate is the single process-start publication
// point for certified data-plane voting.  Runtime activation has its own fence
// callbacks, but process restart must additionally recover GBC, the activation
// history, Membership/Hydra/HotStuff, the identity ledger, and the Executor
// mirror before any genesis-created engine is allowed to vote.
func applyCertifiedStartupVotingGate(engines []*hotstuff.Engine, ready bool, permit hotstuff.StartupReleasePermit) error {
	if !ready {
		for _, engine := range engines {
			if engine != nil {
				engine.FenceVoting()
			}
		}
		return nil
	}
	plan, err := hotstuff.PreflightCertifiedStartupRelease(engines, permit)
	if err == nil {
		err = hotstuff.CommitCertifiedStartupRelease(plan)
	}
	if err != nil {
		for _, engine := range engines {
			if engine != nil {
				engine.FenceVoting()
			}
		}
	}
	return err
}

func installCertifiedClusterActivationWithPermit(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool) error {
	return installCertifiedClusterActivationWithPermitModeAndExecutor(record, contexts, permit, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, true, nil)
}

// installCertifiedClusterActivationWithPermitAndExecutor is the production
// adapter. The global Executor consumes all lanes, so its installed-domain
// mirror must advance together with the certified engine barrier.
func installCertifiedClusterActivationWithPermitAndExecutor(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool, executor *hotstuff.Executor) error {
	return installCertifiedClusterActivationWithPermitModeAndExecutor(record, contexts, permit, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, true, executor)
}

// installCertifiedClusterActivationWithPermitMode exposes the compatibility
// escape hatch only to the _test.go shim.  The production wrapper above always
// requires a coordinator-issued permit before any consumer mutation.
func installCertifiedClusterActivationWithPermitMode(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool, requirePermit bool) error {
	return installCertifiedClusterActivationWithPermitModeAndExecutor(record, contexts, permit, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, requirePermit, nil)
}

// certifiedActivationCompatibilityAdapter is populated only by the
// test-only compatibility shim.  Production wrappers always pass
// requirePermit=true and therefore never consult this hook.  Keeping the
// legacy consumer calls behind a _test.go adapter preserves historical
// fixtures without putting an unauthorised mutation path in the node binary.
var certifiedActivationCompatibilityAdapter func(
	record reconfig.ClusterActivationRecord,
	contexts map[uint64]reconfig.LaneSecurityContext,
	memberMgr *membership.MembershipManager,
	engines []*hotstuff.Engine,
	net *libp2p.P2PNetwork,
	topic string,
	hydraMgr *hydra.HydraManager,
	ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority,
	recovering bool,
	executor *hotstuff.Executor,
) error

func installCertifiedClusterActivationWithPermitModeAndExecutor(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool, requirePermit bool, executor *hotstuff.Executor) error {
	return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, requirePermit, executor, nil)
}

func installCertifiedClusterActivationWithRecoveryPermit(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool, requirePermit bool, executor *hotstuff.Executor, startupRecovery hotstuff.StartupApplicationRecoveryPermit) error {
	if startupRecovery != nil {
		if !requirePermit || executor == nil || executor.StartupConfigurationSealed() {
			return hotstuff.ErrStartupReleasePermitRequired
		}
		if err := hotstuff.ValidateStartupApplicationRecoveryPermit(startupRecovery, record); err != nil {
			return err
		}
		for _, engine := range engines {
			if engine == nil || !engine.VotingFenced() || engine.StartupConfigurationSealed() {
				return hotstuff.ErrStartupReleasePermitRequired
			}
		}
	}
	if memberMgr == nil || record.Request.TargetValidatorSet == nil || ledgerAuthority == nil {
		return errors.New("reconfig: certified cluster installer inputs are incomplete")
	}
	if !requirePermit {
		if permit != nil {
			return errors.New("reconfig: compatibility activation cannot accept a certified install permit")
		}
		if certifiedActivationCompatibilityAdapter == nil {
			return errors.New("reconfig: certified activation compatibility adapter is unavailable")
		}
		return certifiedActivationCompatibilityAdapter(record, contexts, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, executor)
	}
	if requirePermit || permit != nil {
		if err := reconfig.ValidateCertifiedInstallPermit(permit, record, recovering); err != nil {
			return err
		}
	}
	newValSet := record.Request.TargetValidatorSet.Copy()
	engineContexts := make(map[uint64]hotstuff.SuccessorSecurityContext, len(contexts))
	anchors := make(map[uint64]reconfig.LaneActivationRecord, len(record.Lanes))
	for _, laneRecord := range record.Lanes {
		anchors[laneRecord.Lane] = laneRecord
	}
	for lane, context := range contexts {
		laneRecord, ok := anchors[lane]
		if !ok {
			return fmt.Errorf("reconfig: durable activation record lacks lane %d anchor", lane)
		}
		if err := laneRecord.Cut.Validate(); err != nil {
			return fmt.Errorf("reconfig: durable activation record has invalid lane %d cut: %w", lane, err)
		}
		engineContexts[lane] = hotstuff.SuccessorSecurityContext{
			Domain: context.Domain, Signer: context.Signer, KeyRegistry: context.KeyRegistry,
			AnchorDigest: append([]byte(nil), laneRecord.ActivationDigest...), AnchorHeight: laneRecord.Cut.CommittedHeight,
		}
	}
	if executor != nil {
		installedDomains := make(map[uint64]types.SigningDomain, len(engineContexts))
		for lane, context := range engineContexts {
			installedDomains[lane] = context.Domain
		}
		if err := executor.ValidateInstalledDomainsFromCertifiedAuthority(installedDomains); err != nil {
			return fmt.Errorf("reconfig: executor successor-domain preflight: %w", err)
		}
	}
	barrier, err := hotstuff.BeginValidatorSetInstallation(engines)
	if err != nil {
		return err
	}
	defer barrier.Abort()
	vrfPublicKeys, err := decodeCommittedVRFPublicKeys(newValSet)
	if err != nil {
		return err
	}
	if recovering {
		if err := barrier.ValidateRecoveredWithVRFKeys(newValSet, vrfPublicKeys, engineContexts); err != nil {
			return err
		}
	} else if err := barrier.ValidateCertifiedWithVRFKeys(newValSet, vrfPublicKeys, engineContexts); err != nil {
		return err
	}
	if err := memberMgr.ValidateValidatorSetFromTransitions(newValSet, record.Request.EpochTransitions); err != nil {
		return fmt.Errorf("reconfig: membership preflight: %w", err)
	}
	targetConfig := &types.Configuration{ID: newValSet.Epoch, Validators: make(map[uint64]*types.Validator, len(newValSet.Validators)), QuorumSize: newValSet.QuorumSize}
	for id, validator := range newValSet.Validators {
		if validator != nil {
			copyValidator := *validator
			targetConfig.Validators[id] = &copyValidator
		}
	}
	if targetConfig.QuorumSize == 0 {
		targetConfig.QuorumSize = uint64((2*len(targetConfig.Validators))/3 + 1)
	}
	if hydraMgr != nil {
		if err := hydraMgr.ValidateCommittedConfiguration(targetConfig); err != nil {
			return err
		}
	}
	// The durable record is authoritative.  Commit the identity-ledger state
	// before consumer mutation; if a consumer fails, the record remains the
	// recovery fence and the next restart repeats reconciliation idempotently.
	// This call is a pure revalidation of the already durable authority bundle,
	// not a learner/trust-derived budget update.
	if err := ledgerAuthority.CommitAuthorityState(record.Request, record.Lanes[0].Certificate.Budget, record.Lanes[0].Certificate.IdentityRetirements, record.AuthorityState); err != nil {
		return err
	}
	if hydraMgr != nil {
		if err := hydraMgr.InstallCommittedConfigurationWithPermit(targetConfig, record, permit, recovering); err != nil {
			return err
		}
	}
	if _, event, _, err := memberMgr.InstallValidatorSetFromCertifiedPermit(newValSet, record.Request.EpochTransitions, record, permit, recovering); err != nil {
		return err
	} else if event != nil && net != nil && startupRecovery == nil {
		if payload, marshalErr := json.Marshal(event); marshalErr == nil {
			_ = net.PublishReconfig(topic, payload)
		}
	}
	// Apply the all-lane HotStuff view last.  The barrier has already performed
	// non-mutating checks for every consumer, and its certified apply path stages
	// successor registries on private clones before publishing any engine
	// pointer.  Thus a failure before this point leaves every voting view old;
	// a successful call publishes all lanes together at one logical rank.
	if recovering {
		if err := barrier.ApplyRecoveredWithVRFKeysWithPermit(newValSet, vrfPublicKeys, engineContexts, record, permit); err != nil {
			return err
		}
	} else if err := barrier.ApplyCertifiedWithVRFKeysWithPermit(newValSet, vrfPublicKeys, engineContexts, record, permit); err != nil {
		return err
	}
	// ApplyCertifiedWithVRFKeys activates private registry clones and publishes
	// those exact pointers to the engines.  Propagate the activated registries
	// back into the coordinator-owned contexts before releasing the barrier;
	// otherwise the coordinator would inspect the pre-activation clones, report
	// a false failure after consumers had already switched, and leave Executor
	// on the predecessor view.
	for lane, engineContext := range engineContexts {
		context, ok := contexts[lane]
		if !ok || engineContext.KeyRegistry == nil {
			return fmt.Errorf("reconfig: activated lane %d has no coordinator context", lane)
		}
		context.KeyRegistry = engineContext.KeyRegistry
		contexts[lane] = context
	}
	if executor != nil {
		installedDomains := make(map[uint64]types.SigningDomain, len(engineContexts))
		for lane, context := range engineContexts {
			installedDomains[lane] = context.Domain
		}
		if err := executor.SetInstalledDomainsFromCertifiedAuthorityWithPermit(installedDomains, record, permit, recovering); err != nil {
			return fmt.Errorf("reconfig: executor successor-domain publish: %w", err)
		}
	}
	if startupRecovery == nil {
		if err := barrier.CommitCertifiedSuccessorReleaseForMode(record, permit, recovering); err != nil {
			return err
		}
	}
	if err := barrier.Commit(); err != nil {
		return err
	}
	return nil
}

func decodeCommittedVRFPublicKeys(valSet *types.ValidatorSet) (map[uint64]kyber.Point, error) {
	if valSet == nil {
		return nil, errors.New("reconfig: successor validator set is nil")
	}
	decoded := make(map[uint64]kyber.Point, len(valSet.Validators))
	for identityID, validator := range valSet.Validators {
		if validator == nil || !validator.IsActive || len(validator.VRFPublicKey) == 0 {
			continue
		}
		publicKey, err := hotstuff.DecodeVRFPublicKey(validator.VRFPublicKey)
		if err != nil {
			return nil, fmt.Errorf("reconfig: invalid committed VRF public key for identity %d: %w", identityID, err)
		}
		decoded[identityID] = publicKey
	}
	return decoded, nil
}
