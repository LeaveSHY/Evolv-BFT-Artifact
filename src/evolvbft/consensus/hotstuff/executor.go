// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// ErrOrderedBlockOutsideInstalledDomain marks an output that was committed by
// a predecessor (or not-yet-installed successor) signing domain.  It is a
// deterministic discard condition, not a transient execution error: retrying
// it after a certified activation would let a queued predecessor tail execute
// beyond the unique activation cut.
var ErrOrderedBlockOutsideInstalledDomain = errors.New("ordered block is outside the installed configuration domain")

// ErrCertifiedInstallationAuthorityRequired marks a production executor that
// reached a membership transition without the one certified installation
// callback.  The compatibility constructor may still use the legacy hooks,
// but a strict executor must never mutate its validator mirror on that path.
var ErrCertifiedInstallationAuthorityRequired = errors.New("certified installation authority is required")

// ErrExecutorRawMutationForbidden marks a compatibility-only state mutation
// attempted against a strict production executor.  Strict consumers must use
// an authority-bound capability instead of a caller-selected mirror update.
var ErrExecutorRawMutationForbidden = errors.New("hotstuff: raw executor state mutation is forbidden for strict production executor")

// ErrExecutorStartupConfigurationSealed marks any callback/store replacement
// attempted after the executor's startup capability has sealed its wiring.
var ErrExecutorStartupConfigurationSealed = errors.New("hotstuff: executor startup configuration is sealed")

// ErrExecutorStartupSealRequiresStrict marks an attempt to use the production
// startup seal on the explicitly compatibility-oriented executor.
var ErrExecutorStartupSealRequiresStrict = errors.New("hotstuff: startup configuration seal requires a strict production executor")

// VertexResolver resolves vertex certificates to actual vertices.
// Implemented by Mempool.
type VertexResolver interface {
	GetVertex(hash types.Hash) *types.Vertex
}

// ExecutionResult holds the result of executing a block
type ExecutionResult struct {
	BlockHeight    uint64
	TxsExecuted    int
	ReconfigEvents []*types.ReconfigData
}

// CertifiedInstallationAuthority is the single production authority for a
// globally ordered membership change.  It must authenticate the exact ordered
// block (for Evolv-BFT, via the independent GBC checkpoint) and install the
// candidate validator set before returning nil.  Keeping authorization and
// installation in one callback prevents a direct CommitReconfigs caller from
// bypassing a wrapper-level certificate check.
type CertifiedInstallationAuthority func(
	committedBlock *types.Block,
	activationRank uint64,
	newValSet *types.ValidatorSet,
	transitions []*types.EpochTransition,
) error

// CertifiedActivationBarrier is invoked after a committed block has been
// decoded and a real reconfiguration intent for that exact block is pending,
// but before any membership authority or consumer mutates state.  It is the
// production GBC fence: ordinary data-plane blocks never invoke it.
type CertifiedActivationBarrier func(block *types.Block, activationRank uint64) error

// Executor manages transaction execution and validator set updates.
//
// G4 fix (epoch safety barrier): Reconfig events discovered during ExecuteBlock
// are NOT applied immediately. Instead they are queued in pendingReconfigs and
// only applied when CommitReconfigs() is called from the globally ordered commit
// path. This guarantees that a configuration change takes effect only after the
// block containing it has been globally confirmed, preserving quorum
// intersection across epochs.
type Executor struct {
	mu       sync.RWMutex
	commitMu sync.Mutex

	// Current Validator Set
	currentValSet *types.ValidatorSet
	// installedDomains is keyed by lane because one global executor consumes
	// the interleaved outputs of every data-plane lane. ConfigID and Epoch are
	// intentionally stored separately from ValidatorSet.Epoch: a deployment
	// may advance its configuration identifier without changing the consensus
	// epoch, and receipts must preserve all four signing-domain coordinates.
	installedDomains map[uint64]types.SigningDomain

	// Pending Reconfiguration queue (G4 fix: applied only at commit points)
	pendingReconfigs []*pendingReconfigEntry

	// Vertex resolution (injected, references Mempool)
	vertexResolver VertexResolver

	// Callbacks
	onEpochChange      func(newValSet *types.ValidatorSet, transitions []*types.EpochTransition) error
	reconfigAuthorizer func(data *types.ReconfigData) bool
	// installationAuthority is the only production membership-installation
	// entrypoint.  When set, it takes precedence over the two legacy hooks below
	// on every CommitReconfigs path, including direct callers.
	installationAuthority CertifiedInstallationAuthority
	certifiedBarrier      CertifiedActivationBarrier
	// activationGate is invoked after a globally ordered block has been
	// executed but before any reconfiguration discovered in that block can be
	// installed.  It is retained for isolated compatibility tests. Production
	// runtime code must use installationAuthority so authorization and mutation
	// cannot be split across different call paths.
	activationGate func(block *types.Block) error

	// Ordered commit deduplication
	executedOrderedBlocks map[string]struct{}
	appliedOrderedBlocks  map[string]struct{}

	// Optional durable application receipt boundary.  The legacy in-memory
	// executor remains available when receiptStore is nil; production callers
	// install a ReceiptStore before consuming globally ordered output.
	receiptStore   ReceiptStore
	receiptRecords map[uint64]ExecutorReceipt
	// durableApplication owns the application-side receipt.  It is separate
	// from receiptStore so a prepared executor frame cannot masquerade as
	// proof that application execution was durably applied.
	durableApplication DurableApplication
	// allowUnsafeLegacyApplication keeps old isolated/unit callers working. A
	// production constructor should clear it and install both durable stores.
	allowUnsafeLegacyApplication bool
	// strictProduction is irreversible after RequireDurableApplication. It
	// prevents the exported compatibility toggle from reopening the legacy
	// in-memory application path on a production executor.
	strictProduction bool
	// startupConfigurationSealed is an irreversible capability boundary. It is
	// separate from strictProduction because strict bootstrap must still wire
	// every dependency before the durable startup permit is available.
	startupConfigurationSealed bool
	stateRoot                  []byte
	recoveryFence              bool
	recoveryErr                error
	ambiguousPreparedRecovery  bool
	// Set only after loading and checking the exact installation-success /
	// executor-completion-write failure. It permits certified task recovery,
	// never ordinary execution or voting release.
	startupCommitRecoveryRank uint64

	// Stats
	totalBlocksExecuted atomic.Uint64
	totalTxsExecuted    atomic.Uint64
}

// pendingReconfigEntry pairs a reconfig event with the block height that produced it.
// Reconfigs are only applied when that height has been committed.
type pendingReconfigEntry struct {
	blockHeight uint64
	blockHash   []byte
	data        *types.ReconfigData
}

// NewExecutor creates a new executor
func NewExecutor(initialValSet *types.ValidatorSet) *Executor {
	installedDomain := types.SigningDomain{DeploymentVersion: 1, Lane: 0}
	if initialValSet != nil {
		installedDomain.ConfigID = initialValSet.Epoch
		installedDomain.Epoch = initialValSet.Epoch
	}
	return &Executor{
		currentValSet:         initialValSet,
		installedDomains:      map[uint64]types.SigningDomain{installedDomain.Lane: installedDomain},
		executedOrderedBlocks: make(map[string]struct{}),
		appliedOrderedBlocks:  make(map[string]struct{}),
		receiptRecords:        make(map[uint64]ExecutorReceipt),
		// NewExecutor is retained as an explicitly compatibility-oriented
		// constructor for existing unit/in-memory callers. Production code must
		// use NewProductionExecutor or install a DurableApplication, which
		// disables this legacy bypass.
		allowUnsafeLegacyApplication: true,
	}
}

// SetInstalledDomain binds ordered execution to the exact deployment/config/
// epoch/lane tuple installed by the certified activation authority.  It is
// deliberately separate from RestoreInstalledValidatorSet so a caller cannot
// infer ConfigID from a validator-set epoch and silently erase the distinction.
func (e *Executor) SetInstalledDomain(domain types.SigningDomain) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strictProduction {
		return ErrExecutorRawMutationForbidden
	}
	if err := domain.Validate(); err != nil {
		return fmt.Errorf("hotstuff: installed signing domain: %w", err)
	}
	return e.setInstalledDomainsLocked(map[uint64]types.SigningDomain{domain.Lane: domain})
}

// SetInstalledDomains atomically installs the complete set of lane domains
// after a certified activation. A single Executor applies interleaved global
// output, so storing only one domain would either reject every non-zero lane
// or silently allow a predecessor tail on the wrong lane.
func (e *Executor) SetInstalledDomains(domains map[uint64]types.SigningDomain) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strictProduction {
		return ErrExecutorRawMutationForbidden
	}
	if len(domains) == 0 {
		return errors.New("hotstuff: no installed signing domains")
	}
	return e.setInstalledDomainsLocked(domains)
}

// ValidateInstalledDomains checks a certified successor domain set without
// changing the executor mirror. Production activation uses this before any
// Membership/Hydra/HotStuff consumer is published; a later SetInstalledDomains
// therefore cannot fail merely because one lane regresses.
func (e *Executor) ValidateInstalledDomains(domains map[uint64]types.SigningDomain) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	if len(domains) == 0 {
		return errors.New("hotstuff: no installed signing domains")
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.validateInstalledDomainsLocked(domains)
}

// ValidateInstalledDomainsFromCertifiedAuthority is the callback-safe form
// used by the production installation authority while CommitReconfigs holds
// the executor's single-flight commit mutex. It deliberately takes only the
// state lock; callers outside that authority should use ValidateInstalledDomains.
func (e *Executor) ValidateInstalledDomainsFromCertifiedAuthority(domains map[uint64]types.SigningDomain) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.validateInstalledDomainsLocked(domains)
}

// SetInstalledDomainsFromCertifiedAuthorityWithPermit is the production
// Executor mutation boundary for a certified activation.  The domain map is
// checked against every lane in the same durable activation record before the
// existing callback-safe publication helper is entered.  This prevents a
// caller from pairing a valid coordinator permit with a successor-domain map
// from another transition, and the recovery bit prevents cross-path replay.
func (e *Executor) SetInstalledDomainsFromCertifiedAuthorityWithPermit(
	domains map[uint64]types.SigningDomain,
	record reconfig.ClusterActivationRecord,
	permit reconfig.CertifiedInstallPermit,
	recovering bool,
) error {
	if err := reconfig.ValidateCertifiedInstallPermit(permit, record, recovering); err != nil {
		return err
	}
	if err := validateCertifiedInstalledDomains(domains, record); err != nil {
		return err
	}
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	// CommitReconfigs already holds commitMu when this callback-safe entrypoint
	// is used. Take only the state lock so a strict raw guard cannot reject an
	// already-authorized capability path (or deadlock the commit).
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.setInstalledDomainsLocked(domains)
}

func validateCertifiedInstalledDomains(domains map[uint64]types.SigningDomain, record reconfig.ClusterActivationRecord) error {
	if len(domains) != len(record.Lanes) || len(domains) == 0 {
		return errors.New("hotstuff: certified executor domains do not cover the durable activation lanes")
	}
	for _, lane := range record.Lanes {
		domain, ok := domains[lane.Lane]
		if !ok || !domain.Equal(lane.Installed.Domain) {
			return fmt.Errorf("hotstuff: certified executor domain for lane %d does not match durable activation record", lane.Lane)
		}
	}
	return nil
}

// SetInstalledDomainsFromCertifiedAuthority is the callback-safe compatibility
// primitive that publishes the complete lane domain mirror. Certified
// production callers must use
// SetInstalledDomainsFromCertifiedAuthorityWithPermit so the exact durable
// activation record is checked before this state mutation. CommitReconfigs is
// already serialized by commitMu at this boundary, so reacquiring it here
// would deadlock; the state lock still excludes concurrent readers.
func (e *Executor) SetInstalledDomainsFromCertifiedAuthority(domains map[uint64]types.SigningDomain) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strictProduction {
		return ErrExecutorRawMutationForbidden
	}
	return e.setInstalledDomainsLocked(domains)
}

func (e *Executor) setInstalledDomainsLocked(domains map[uint64]types.SigningDomain) error {
	if err := e.validateInstalledDomainsLocked(domains); err != nil {
		return err
	}
	if e.installedDomains == nil {
		e.installedDomains = make(map[uint64]types.SigningDomain, len(domains))
	}
	for lane, domain := range domains {
		e.installedDomains[lane] = domain
	}
	return nil
}

func (e *Executor) validateInstalledDomainsLocked(domains map[uint64]types.SigningDomain) error {
	if len(domains) == 0 {
		return errors.New("hotstuff: no installed signing domains")
	}
	var common *types.SigningDomain
	for lane, domain := range domains {
		if domain.Lane != lane {
			return fmt.Errorf("hotstuff: installed domain lane key mismatch: key=%d domain=%d", lane, domain.Lane)
		}
		if err := domain.Validate(); err != nil {
			return fmt.Errorf("hotstuff: installed signing domain lane %d: %w", lane, err)
		}
		if common == nil {
			copyDomain := domain
			common = &copyDomain
		} else if common.DeploymentVersion != domain.DeploymentVersion || common.ConfigID != domain.ConfigID || common.Epoch != domain.Epoch {
			return fmt.Errorf("hotstuff: installed lane domains disagree on deployment/config/epoch: %v vs %v", *common, domain)
		}
		if previous, ok := e.installedDomains[lane]; ok {
			if previous.DeploymentVersion != domain.DeploymentVersion || domain.ConfigID < previous.ConfigID || domain.Epoch < previous.Epoch {
				return fmt.Errorf("hotstuff: installed signing domain regresses: previous=%+v next=%+v", previous, domain)
			}
		}
	}
	return nil
}

func (e *Executor) installedDomainSnapshotLocked(lane uint64) (types.SigningDomain, bool) {
	if e == nil || e.installedDomains == nil {
		return types.SigningDomain{}, false
	}
	domain, ok := e.installedDomains[lane]
	return domain, ok
}

// RestoreInstalledValidatorSet adopts the durable membership view recovered
// by the activation coordinator.  Executor state is a consumer mirror, not a
// second authority: it may advance to the same or a newer epoch, but it must
// never roll back or silently replace an equal-epoch configuration with a
// different validator set after restart.
func (e *Executor) RestoreInstalledValidatorSet(installed *types.ValidatorSet) error {
	if e == nil {
		return fmt.Errorf("hotstuff: durable validator set is incomplete")
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.strictProduction {
		return ErrExecutorRawMutationForbidden
	}
	if installed == nil || len(installed.Validators) == 0 {
		return fmt.Errorf("hotstuff: durable validator set is incomplete")
	}
	previousEpoch := uint64(0)
	if e.currentValSet != nil {
		previousEpoch = e.currentValSet.Epoch
		if installed.Epoch < e.currentValSet.Epoch {
			return fmt.Errorf("hotstuff: durable validator set epoch %d rolls back current epoch %d", installed.Epoch, e.currentValSet.Epoch)
		}
		if installed.Epoch == e.currentValSet.Epoch && !bytes.Equal(installed.Hash(), e.currentValSet.Hash()) {
			return fmt.Errorf("hotstuff: durable validator set conflicts at epoch %d", installed.Epoch)
		}
	}
	e.currentValSet = installed.Copy()
	if len(e.installedDomains) == 0 {
		e.installedDomains = map[uint64]types.SigningDomain{
			0: {DeploymentVersion: 1, ConfigID: installed.Epoch, Epoch: installed.Epoch, Lane: 0},
		}
	} else {
		// Preserve each explicit deployment/lane coordinate while advancing the
		// canonical config/epoch pair used by legacy restore callers. A domain
		// with distinct coordinates is updated through SetInstalledDomains by the
		// certified activation consumer.
		for lane, domain := range e.installedDomains {
			if domain.ConfigID == previousEpoch && domain.Epoch == previousEpoch {
				domain.ConfigID = installed.Epoch
				domain.Epoch = installed.Epoch
				e.installedDomains[lane] = domain
			}
		}
	}
	// A restart/reconciliation boundary consumes any in-memory pending queue;
	// the durable coordinator journal is the sole source for a transition that
	// was committed but whose consumers had not yet caught up.
	e.pendingReconfigs = nil
	return nil
}

// RestoreCertifiedInstalledStateWithPermit restores the complete executor
// membership mirror after a restart. The durable activation record and its
// recovery-bound permit are the authority for both the validator set and all
// lane signing domains; no caller-selected subset may be published.
func (e *Executor) RestoreCertifiedInstalledStateWithPermit(
	record reconfig.ClusterActivationRecord,
	permit reconfig.CertifiedInstallPermit,
	recovered *types.ValidatorSet,
	domains map[uint64]types.SigningDomain,
) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	if err := reconfig.ValidateCertifiedInstallPermit(permit, record, true); err != nil {
		return err
	}
	if err := validateCertifiedRecoveredValidatorSet(recovered, record); err != nil {
		return err
	}
	if err := validateCertifiedInstalledDomains(domains, record); err != nil {
		return err
	}

	// Validate the local monotonicity/conflict boundary while holding the same
	// lock that publishes both mirrors. No assignment occurs before every check
	// succeeds, so a rejected recovery leaves the executor byte-for-byte intact.
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := validateCertifiedRecoveryAgainstCurrentLocked(e, recovered, domains); err != nil {
		return err
	}
	e.currentValSet = recovered.Copy()
	e.installedDomains = cloneInstalledDomains(domains)
	e.pendingReconfigs = nil
	return nil
}

func validateCertifiedRecoveredValidatorSet(recovered *types.ValidatorSet, record reconfig.ClusterActivationRecord) error {
	if recovered == nil || len(recovered.Validators) == 0 || record.Request.TargetValidatorSet == nil {
		return errors.New("hotstuff: recovered validator set is incomplete")
	}
	for identityID, validator := range recovered.Validators {
		if validator == nil || validator.ID != identityID {
			return fmt.Errorf("hotstuff: recovered validator set contains an invalid identity %d", identityID)
		}
	}
	target := record.Request.TargetValidatorSet
	if recovered.Epoch != target.Epoch || !bytes.Equal(recovered.Hash(), target.Hash()) {
		return errors.New("hotstuff: recovered validator set does not match durable activation target")
	}
	return nil
}

func validateCertifiedRecoveryAgainstCurrentLocked(e *Executor, recovered *types.ValidatorSet, domains map[uint64]types.SigningDomain) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	if e.currentValSet != nil {
		if recovered.Epoch < e.currentValSet.Epoch {
			return fmt.Errorf("hotstuff: certified recovered validator set epoch %d rolls back current epoch %d", recovered.Epoch, e.currentValSet.Epoch)
		}
		if recovered.Epoch == e.currentValSet.Epoch && !bytes.Equal(recovered.Hash(), e.currentValSet.Hash()) {
			return fmt.Errorf("hotstuff: certified recovered validator set conflicts at epoch %d", recovered.Epoch)
		}
	}
	for lane, previous := range e.installedDomains {
		next, ok := domains[lane]
		if !ok {
			return fmt.Errorf("hotstuff: certified recovery would remove installed lane %d", lane)
		}
		if previous.DeploymentVersion != next.DeploymentVersion {
			return fmt.Errorf("hotstuff: certified recovery changes deployment for lane %d", lane)
		}
		if next.ConfigID < previous.ConfigID || next.Epoch < previous.Epoch {
			return fmt.Errorf("hotstuff: certified recovery domain regresses on lane %d: previous=%+v next=%+v", lane, previous, next)
		}
		if next.ConfigID == previous.ConfigID && next.Epoch == previous.Epoch && !next.Equal(previous) {
			return fmt.Errorf("hotstuff: certified recovery domain conflicts on lane %d", lane)
		}
	}
	return nil
}

func cloneInstalledDomains(domains map[uint64]types.SigningDomain) map[uint64]types.SigningDomain {
	if len(domains) == 0 {
		return nil
	}
	cloned := make(map[uint64]types.SigningDomain, len(domains))
	for lane, domain := range domains {
		cloned[lane] = domain
	}
	return cloned
}

// SetVertexResolver injects a VertexResolver (typically the Mempool)
func (e *Executor) SetVertexResolver(vr VertexResolver) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.startupConfigurationSealed {
		return ErrExecutorStartupConfigurationSealed
	}
	e.vertexResolver = vr
	return nil
}

// SetEpochChangeCallback sets the callback for epoch changes
func (e *Executor) SetEpochChangeCallback(cb func(newValSet *types.ValidatorSet, transitions []*types.EpochTransition) error) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.startupConfigurationSealed {
		return ErrExecutorStartupConfigurationSealed
	}
	e.onEpochChange = cb
	return nil
}

// SetCertifiedInstallationAuthority installs the single production authority
// used for every ordered reconfiguration commit.  Legacy epoch/gate hooks are
// still available to older isolated tests, but are ignored while this
// authority is configured.
func (e *Executor) SetCertifiedInstallationAuthority(cb CertifiedInstallationAuthority) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.startupConfigurationSealed {
		return ErrExecutorStartupConfigurationSealed
	}
	e.installationAuthority = cb
	return nil
}

// SetCertifiedActivationBarrier installs the production dynamic-membership
// barrier.  A failed barrier leaves the block in the executed/pending state so
// a later retry can proceed after the independent GBC quorum recovers.
func (e *Executor) SetCertifiedActivationBarrier(cb CertifiedActivationBarrier) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.startupConfigurationSealed {
		return ErrExecutorStartupConfigurationSealed
	}
	e.certifiedBarrier = cb
	return nil
}

// SetReconfigAuthorizer sets the callback for validating externally authorized
// reconfiguration intents before they are allowed onto the committed path.
func (e *Executor) SetReconfigAuthorizer(cb func(data *types.ReconfigData) bool) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.startupConfigurationSealed {
		return ErrExecutorStartupConfigurationSealed
	}
	e.reconfigAuthorizer = cb
	return nil
}

// SetActivationGate installs the certificate gate for ordered reconfiguration
// activation.  A gate failure leaves the block in the executed/pending state,
// allowing a later retry after the required GBC certificate is available.
func (e *Executor) SetActivationGate(cb func(block *types.Block) error) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.startupConfigurationSealed {
		return ErrExecutorStartupConfigurationSealed
	}
	e.activationGate = cb
	return nil
}

// SealStartupConfiguration irreversibly closes strict executor wiring after a
// durable startup decision has been revalidated. The permit interface is
// intentionally opaque; the concrete startupReleasePermit is the only value
// that can satisfy its unexported method and its validation method rechecks the
// current durable decision journal.
func (e *Executor) SealStartupConfiguration(permit StartupReleasePermit) error {
	if e == nil {
		return errors.New("hotstuff: nil executor")
	}
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.strictProduction {
		return ErrExecutorStartupSealRequiresStrict
	}
	if permit == nil {
		return ErrStartupReleasePermitRequired
	}
	validator, ok := permit.(interface{ validate() error })
	if !ok {
		return ErrStartupReleasePermitInvalid
	}
	if err := validator.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrStartupReleasePermitInvalid, err)
	}
	e.startupConfigurationSealed = true
	return nil
}

// StartupConfigurationSealed reports whether strict startup wiring is closed.
func (e *Executor) StartupConfigurationSealed() bool {
	if e == nil {
		return true
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.startupConfigurationSealed
}

// ExecuteBlock executes transactions in a committed block.
// In Multi-Leader BFT, the block contains VertexCertificates pointing to DAG vertices.
// We resolve each cert to its vertex, then execute the transactions within.
//
// G4 fix: Reconfig events are queued but NOT applied here. They are applied
// only when CommitReconfigs(blockHeight) is called from the commit path.
func (e *Executor) ExecuteBlock(block *types.Block) error {
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	return e.executeBlockLocked(block)
}

func (e *Executor) executeBlockLocked(block *types.Block) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if block == nil {
		return fmt.Errorf("nil block")
	}

	var txsExecuted int64
	var reconfigEvents []*types.ReconfigData
	// A certified activation record represents one old->new configuration
	// boundary.  Deterministically admit at most one reconfiguration intent per
	// globally ordered block; additional intents are rejected at execution
	// (ordinary transactions in the same block still execute) and can be
	// resubmitted in a later block.  This prevents a committed multi-intent block
	// from entering the coordinator's one-transition API and retrying forever.
	appendReconfig := func(reconfig *types.ReconfigData) {
		if reconfig == nil {
			return
		}
		if len(reconfigEvents) > 0 {
			logger.Error("Executor: rejected second reconfiguration intent in ordered block height=%d; resubmit in a later block", block.Height)
			return
		}
		reconfigEvents = append(reconfigEvents, reconfig)
	}

	// Path 1: Block has DAG vertex certificates (multi-leader path).
	// Resolve all referenced vertices before executing any tx so missing DAG data
	// cannot leave partial execution state behind on retry.
	if len(block.Payload) > 0 {
		vertices, err := e.resolvePayloadVertices(block)
		if err != nil {
			return err
		}
		for _, vertex := range vertices {
			if vertex == nil {
				continue
			}
			for _, tx := range vertex.Txs {
				if tx == nil {
					continue
				}
				reconfig := e.executeTx(tx, block)
				appendReconfig(reconfig)
				txsExecuted++
			}
		}
	}

	// Path 2: Block has raw Data (single transaction, used by main.go applyReconfigFromBlock)
	if len(block.Data) > 0 && len(block.Payload) == 0 {
		var tx types.Transaction
		if err := json.Unmarshal(block.Data, &tx); err == nil {
			reconfig := e.executeTx(&tx, block)
			appendReconfig(reconfig)
			txsExecuted++
		}
	}

	e.totalBlocksExecuted.Add(1)
	e.totalTxsExecuted.Add(uint64(txsExecuted))

	logger.Info("Executed block height=%d epoch=%d certs=%d txs_executed=%d reconfigs=%d",
		block.Height, block.Epoch, len(block.Payload), txsExecuted, len(reconfigEvents))

	// G4 fix: Queue reconfig events instead of applying immediately.
	// They will be applied when CommitReconfigs() is called from the commit path.
	for _, reconfig := range reconfigEvents {
		e.pendingReconfigs = append(e.pendingReconfigs, &pendingReconfigEntry{
			blockHeight: block.Height,
			blockHash:   append([]byte(nil), block.Hash...),
			data:        reconfig,
		})
	}

	return nil
}

func (e *Executor) resolvePayloadVertices(block *types.Block) ([]*types.Vertex, error) {
	if block == nil || len(block.Payload) == 0 {
		return nil, nil
	}
	if vertices, present, err := fullProposalVertices(block); present || err != nil {
		if err == nil {
			err = verifyFullProposalAuthors(block, e.currentValSet)
		}
		return vertices, err
	}
	if e.vertexResolver == nil {
		return nil, nil
	}

	numCerts := len(block.Payload)
	vertices := make([]*types.Vertex, numCerts)
	if numCerts <= 2 {
		for i, cert := range block.Payload {
			if cert == nil {
				continue
			}
			vertex := e.vertexResolver.GetVertex(cert.VertexHash)
			if vertex == nil {
				logger.Error("Executor: vertex %x not found for cert in block height %d", cert.VertexHash[:4], block.Height)
				return nil, fmt.Errorf("missing vertex for cert in block height %d", block.Height)
			}
			vertices[i] = vertex
		}
		return vertices, nil
	}

	resolved := make([]*types.Vertex, numCerts)
	errCh := make(chan error, numCerts)
	var wg sync.WaitGroup
	for i, cert := range block.Payload {
		if cert == nil {
			continue
		}
		wg.Add(1)
		go func(idx int, c *types.VertexCertificate) {
			defer wg.Done()
			vertex := e.vertexResolver.GetVertex(c.VertexHash)
			if vertex == nil {
				logger.Error("Executor: vertex %x not found for cert in block height %d", c.VertexHash[:4], block.Height)
				errCh <- fmt.Errorf("missing vertex for cert in block height %d", block.Height)
				return
			}
			resolved[idx] = vertex
		}(i, cert)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return nil, err
		}
	}
	return resolved, nil
}

// CommitReconfigs applies only the pending reconfigurations produced by the
// currently globally ordered block. This keeps epoch activation tied to the
// exact ordered barrier that delivered the block.
func (e *Executor) CommitReconfigs(committedBlock *types.Block, activationRank uint64) ([]*types.EpochTransition, error) {
	if committedBlock == nil {
		return nil, nil
	}

	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	if err := e.recoveryFenceError(); err != nil {
		return nil, err
	}
	e.mu.RLock()
	receiptStore := e.receiptStore
	application := e.durableApplication
	allowUnsafeLegacy := e.allowUnsafeLegacyApplication
	e.mu.RUnlock()
	// A durable receipt store is necessary but not sufficient for the
	// production path: without an independent DurableApplication receipt,
	// ExecutionApplied/ExecutorReceipt state cannot prove that application
	// effects were durably committed.  The explicit compatibility constructor
	// is the only path that may keep the legacy in-memory behavior.
	if !allowUnsafeLegacy && (receiptStore == nil || application == nil) {
		err := fmt.Errorf("%w: %w", ErrUnsafeLegacyApplicationPath, ErrDurableApplicationRequired)
		e.fenceExecutorRecovery(err)
		return nil, err
	}
	if receiptStore == nil {
		return e.commitReconfigsLocked(committedBlock, activationRank)
	}
	var preparedReceipt ExecutorReceipt
	terminalPrepared := false
	e.mu.Lock()
	if existing, ok := e.receiptRecords[activationRank]; ok {
		if !bytes.Equal(existing.BlockHash, committedBlock.Hash) {
			e.mu.Unlock()
			err := fmt.Errorf("%w at rank %d", ErrReceiptRankConflict, activationRank)
			e.fenceExecutorRecovery(err)
			return nil, err
		}
		if terminalReceipt(existing.Status) {
			if application == nil {
				e.mu.Unlock()
				return nil, nil
			}
			preparedReceipt = cloneExecutorReceipt(existing)
			terminalPrepared = true
		} else {
			preparedReceipt = cloneExecutorReceipt(existing)
		}
	}
	_, wasExecuted := e.executedOrderedBlocks[string(committedBlock.Hash)]
	preStateRoot := append([]byte(nil), e.stateRoot...)
	preValidatorDigest := executorValidatorDigest(e.currentValSet)
	preDomainDigest := executorInstalledDomainDigest(committedBlock, e.currentValSet)
	e.mu.Unlock()
	if application != nil {
		if terminalPrepared || wasExecuted {
			if !preparedReceipt.ExecutionApplied || len(preparedReceipt.ApplicationReceiptDigest) == 0 {
				err := fmt.Errorf("%w at rank %d: legacy ExecutionApplied proof is not sufficient", ErrApplicationReceiptMissing, activationRank)
				e.fenceExecutorRecovery(err)
				return nil, e.RecoveryFenceError()
			}
			expected := applicationReceiptFromExecutorReceipt(preparedReceipt)
			actual, recoverErr := application.Recover(expected)
			if recoverErr != nil {
				e.fenceExecutorRecovery(recoverErr)
				return nil, e.RecoveryFenceError()
			}
			actual, verifyErr := validateApplicationReceiptForExecutor(actual, activationRank, committedBlock, preparedReceipt.PreStateRoot, true)
			if verifyErr != nil || !bytes.Equal(actual.ReceiptDigest, preparedReceipt.ApplicationReceiptDigest) {
				if verifyErr == nil {
					verifyErr = ErrApplicationReceiptDigestMismatch
				}
				e.fenceExecutorRecovery(verifyErr)
				return nil, e.RecoveryFenceError()
			}
			// Carry the application-owned root into the terminal executor
			// receipt.  The executor must not substitute a different local root
			// during a restart or CommitReconfigs retry.
			preparedReceipt.PostStateRoot = append([]byte(nil), actual.PostStateRoot...)
			if terminalPrepared {
				return nil, nil
			}
		} else {
			err := fmt.Errorf("%w at rank %d: CommitReconfigs has no applied application receipt", ErrApplicationReceiptMissing, activationRank)
			e.fenceExecutorRecovery(err)
			return nil, e.RecoveryFenceError()
		}
	}
	if !wasExecuted && preparedReceipt.Status == "" {
		if application != nil {
			err := fmt.Errorf("%w at rank %d", ErrApplicationReceiptMissing, activationRank)
			e.fenceExecutorRecovery(err)
			return nil, e.RecoveryFenceError()
		}
		return e.commitReconfigsLocked(committedBlock, activationRank)
	}
	if preparedReceipt.Status == "" {
		preparedReceipt = newExecutorPreparedReceipt(activationRank, committedBlock, preStateRoot, preValidatorDigest, preDomainDigest)
	}
	if err := e.persistExecutorReceipt(preparedReceipt); err != nil {
		e.fenceExecutorRecovery(err)
		return nil, err
	}
	transitions, err := e.commitReconfigsLocked(committedBlock, activationRank)
	if err != nil {
		if receiptErr := e.recordExecutorFailure(preparedReceipt, err); receiptErr != nil {
			return nil, receiptErr
		}
		if reconfig.Classify(err) == reconfig.DeterministicReject {
			return nil, nil
		}
		return nil, err
	}
	if err := e.recordExecutorCommit(preparedReceipt, committedBlock, transitions); err != nil {
		e.fenceExecutorRecovery(err)
		return nil, err
	}
	return transitions, nil
}

func (e *Executor) commitReconfigsLocked(committedBlock *types.Block, activationRank uint64) ([]*types.EpochTransition, error) {
	if committedBlock == nil {
		return nil, nil
	}
	if len(committedBlock.Hash) == 0 {
		return nil, fmt.Errorf("ordered block missing hash")
	}

	hashKey := string(committedBlock.Hash)
	e.mu.RLock()
	if _, alreadyApplied := e.appliedOrderedBlocks[hashKey]; alreadyApplied {
		e.mu.RUnlock()
		return nil, nil
	}
	pendingSnapshot := clonePendingReconfigs(e.pendingReconfigs)
	baseValSet := e.currentValSet.Copy()
	cb := e.onEpochChange
	gate := e.activationGate
	authority := e.installationAuthority
	allowUnsafeLegacy := e.allowUnsafeLegacyApplication
	_, wasExecuted := e.executedOrderedBlocks[hashKey]
	e.mu.RUnlock()

	var matching []*pendingReconfigEntry
	remaining := make([]*pendingReconfigEntry, 0, len(pendingSnapshot))
	for _, entry := range pendingSnapshot {
		if entry == nil {
			continue
		}
		if entry.blockHeight == committedBlock.Height && bytes.Equal(entry.blockHash, committedBlock.Hash) {
			matching = append(matching, entry)
		} else {
			remaining = append(remaining, entry)
		}
	}
	if len(matching) == 0 {
		if !wasExecuted {
			return nil, nil
		}
		e.mu.Lock()
		if _, alreadyApplied := e.appliedOrderedBlocks[hashKey]; !alreadyApplied {
			e.appliedOrderedBlocks[hashKey] = struct{}{}
		}
		e.mu.Unlock()
		return nil, nil
	}

	candidateValSet := baseValSet
	transitions := make([]*types.EpochTransition, 0, len(matching))
	for _, entry := range matching {
		var transition *types.EpochTransition
		candidateValSet, transition = applyReconfig(candidateValSet, entry.data, entry.blockHeight, activationRank)
		if transition != nil {
			transitions = append(transitions, transition)
		}
	}
	if len(transitions) == 0 {
		e.mu.Lock()
		if _, alreadyApplied := e.appliedOrderedBlocks[hashKey]; !alreadyApplied {
			e.pendingReconfigs = remaining
			e.appliedOrderedBlocks[hashKey] = struct{}{}
		}
		e.mu.Unlock()
		return nil, nil
	}

	transitionClones := cloneEpochTransitions(transitions)
	if authority == nil && !allowUnsafeLegacy {
		return nil, ErrCertifiedInstallationAuthorityRequired
	}
	if authority != nil {
		if err := authority(committedBlock, activationRank, candidateValSet.Copy(), transitionClones); err != nil {
			return nil, err
		}
	} else {
		// Compatibility path for isolated tests.  The legacy gate is
		// intentionally bypassed when a certified authority is installed; the
		// production path uses certifiedBarrier below.
		if gate != nil {
			if err := gate(committedBlock); err != nil {
				return nil, err
			}
		}
		if cb != nil && candidateValSet != nil {
			if err := cb(candidateValSet.Copy(), transitionClones); err != nil {
				return nil, err
			}
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, alreadyApplied := e.appliedOrderedBlocks[hashKey]; alreadyApplied {
		return nil, nil
	}
	e.currentValSet = candidateValSet
	e.pendingReconfigs = remaining
	e.appliedOrderedBlocks[hashKey] = struct{}{}
	return transitionClones, nil
}

// executeTx executes a single transaction and returns ReconfigData if it's a reconfig tx
func (e *Executor) executeTx(tx *types.Transaction, block *types.Block) *types.ReconfigData {
	switch tx.Type {
	case types.TxTypeNormal:
		// Membership parsing has no ordinary-business side effect. The ordered
		// application authority executes and persists the reference business
		// state in CompareAndApply; the compatibility adapter only records roots.
		return nil

	case types.TxTypeReconfig:
		var data types.ReconfigData
		if err := json.Unmarshal(tx.Payload, &data); err != nil {
			logger.Error("Executor: failed to unmarshal reconfig data: %v", err)
			return nil
		}
		switch data.Type {
		case types.ReconfigAutoLeave:
			if !e.verifyAutoLeaveProof(&data, block) {
				logger.Error("Executor: rejected unauthorized auto-leave for node %d", data.NodeID)
				return nil
			}
		default:
			if !e.verifyManualReconfigSignature(&data) {
				logger.Error("Executor: rejected unauthorized reconfig for node %d type=%d", data.NodeID, data.Type)
				return nil
			}
			if e.currentValSet != nil && data.Epoch != e.currentValSet.Epoch {
				logger.Error("Executor: rejected stale reconfig for node %d type=%d payload_epoch=%d current_epoch=%d", data.NodeID, data.Type, data.Epoch, e.currentValSet.Epoch)
				return nil
			}
			if data.Type == types.ReconfigJoin && (e.reconfigAuthorizer == nil || !e.reconfigAuthorizer(&data)) {
				logger.Error("Executor: rejected unauthorized reconfig for node %d type=%d", data.NodeID, data.Type)
				return nil
			}
			if data.Type == types.ReconfigLeave && (e.reconfigAuthorizer == nil || !e.reconfigAuthorizer(&data)) {
				logger.Error("Executor: rejected unauthorized reconfig for node %d type=%d", data.NodeID, data.Type)
				return nil
			}
		}
		return &data

	default:
		return nil
	}
}

func (e *Executor) verifyManualReconfigSignature(data *types.ReconfigData) bool {
	if data == nil {
		return false
	}
	switch data.Type {
	case types.ReconfigJoin:
		return data.VerifySignature()
	case types.ReconfigLeave:
		if e.currentValSet == nil {
			return false
		}
		validator, exists := e.currentValSet.Validators[data.NodeID]
		if !exists || validator == nil || !bytes.Equal(data.PublicKey, validator.PublicKey) {
			return false
		}
		return data.VerifySignature()
	default:
		return false
	}
}

func (e *Executor) verifyAutoLeaveProof(data *types.ReconfigData, block *types.Block) bool {
	if data == nil || e.currentValSet == nil || block == nil {
		return false
	}
	proof := data.AutoLeaveProof
	if proof == nil || len(proof.Leaves) == 0 || len(proof.AutoVotes) == 0 {
		return false
	}
	if data.Epoch != e.currentValSet.Epoch {
		return false
	}
	if !bytes.Equal(proof.BlockHash, block.Hash) {
		return false
	}
	if proof.NewConfigID == 0 {
		return false
	}
	effectiveConfigID := proof.NewConfigID
	leaves := append([]uint64(nil), proof.Leaves...)
	sort.Slice(leaves, func(i, j int) bool { return leaves[i] < leaves[j] })
	pos := sort.Search(len(leaves), func(i int) bool { return leaves[i] >= data.NodeID })
	if pos >= len(leaves) || leaves[pos] != data.NodeID {
		return false
	}
	expectedDigest := autoLeaveProofDigest(proof.View, leaves, proof.BlockHash, effectiveConfigID)
	var accumulatedPower uint64
	seen := make(map[uint64]struct{}, len(proof.AutoVotes))
	for voterID, vote := range proof.AutoVotes {
		if vote == nil || vote.SenderID != voterID {
			return false
		}
		if _, duplicated := seen[voterID]; duplicated {
			return false
		}
		seen[voterID] = struct{}{}
		validator, exists := e.currentValSet.Validators[voterID]
		if !exists || validator == nil || !validator.IsActive {
			return false
		}
		if !bytes.Equal(vote.Digest, expectedDigest) {
			return false
		}
		if !crypto.Verify(expectedDigest, vote.Signature, validator.PublicKey) {
			return false
		}
		power := validator.Power
		if validator.IsActive && power == 0 {
			power = 1
		}
		accumulatedPower += power
	}
	return accumulatedPower >= e.currentValSet.QuorumSize
}

func autoLeaveProofDigest(view uint64, leaves []uint64, blockHash []byte, newConfigID uint64) []byte {
	hasher := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], view)
	hasher.Write(buf[:])
	binary.BigEndian.PutUint64(buf[:], newConfigID)
	hasher.Write(buf[:])
	if len(blockHash) > 0 {
		hasher.Write(blockHash)
	}
	sortedLeaves := append([]uint64(nil), leaves...)
	sort.Slice(sortedLeaves, func(i, j int) bool { return sortedLeaves[i] < sortedLeaves[j] })
	for _, leaf := range sortedLeaves {
		binary.BigEndian.PutUint64(buf[:], leaf)
		hasher.Write(buf[:])
	}
	return hasher.Sum(nil)
}

func cloneEpochTransitions(transitions []*types.EpochTransition) []*types.EpochTransition {
	if len(transitions) == 0 {
		return nil
	}
	clones := make([]*types.EpochTransition, 0, len(transitions))
	for _, transition := range transitions {
		if transition == nil {
			continue
		}
		clone := *transition
		clone.Added = append([]uint64(nil), transition.Added...)
		clone.Removed = append([]uint64(nil), transition.Removed...)
		clone.ConfigHash = append([]byte(nil), transition.ConfigHash...)
		clone.IdentityRetirements = cloneIdentityRetirementCertificates(transition.IdentityRetirements)
		clones = append(clones, &clone)
	}
	return clones
}

func cloneIdentityRetirementCertificates(certificates []types.IdentityRetirementCertificate) []types.IdentityRetirementCertificate {
	if len(certificates) == 0 {
		return nil
	}
	out := make([]types.IdentityRetirementCertificate, len(certificates))
	for i, certificate := range certificates {
		out[i] = certificate
		out[i].EvidenceDigest = append([]byte(nil), certificate.EvidenceDigest...)
		out[i].Signature = append([]byte(nil), certificate.Signature...)
	}
	return out
}

func clonePendingReconfigs(entries []*pendingReconfigEntry) []*pendingReconfigEntry {
	if len(entries) == 0 {
		return nil
	}
	clones := make([]*pendingReconfigEntry, 0, len(entries))
	for _, entry := range entries {
		if entry == nil {
			continue
		}
		clone := &pendingReconfigEntry{
			blockHeight: entry.blockHeight,
			blockHash:   append([]byte(nil), entry.blockHash...),
		}
		if entry.data != nil {
			dataCopy := *entry.data
			dataCopy.PublicKey = append([]byte(nil), entry.data.PublicKey...)
			dataCopy.VRFPublicKey = append([]byte(nil), entry.data.VRFPublicKey...)
			dataCopy.Signature = append([]byte(nil), entry.data.Signature...)
			dataCopy.IdentityRetirements = cloneIdentityRetirementCertificates(entry.data.IdentityRetirements)
			if entry.data.AutoLeaveProof != nil {
				proofCopy := *entry.data.AutoLeaveProof
				proofCopy.Leaves = append([]uint64(nil), entry.data.AutoLeaveProof.Leaves...)
				proofCopy.BlockHash = append([]byte(nil), entry.data.AutoLeaveProof.BlockHash...)
				if entry.data.AutoLeaveProof.AutoVotes != nil {
					proofCopy.AutoVotes = make(map[uint64]*types.HydraAutoVote, len(entry.data.AutoLeaveProof.AutoVotes))
					for voterID, vote := range entry.data.AutoLeaveProof.AutoVotes {
						if vote == nil {
							continue
						}
						voteCopy := *vote
						voteCopy.Signature = append([]byte(nil), vote.Signature...)
						voteCopy.Digest = append([]byte(nil), vote.Digest...)
						proofCopy.AutoVotes[voterID] = &voteCopy
					}
				}
				dataCopy.AutoLeaveProof = &proofCopy
			}
			clone.data = &dataCopy
		}
		clones = append(clones, clone)
	}
	return clones
}

// applyReconfig applies a reconfiguration to the provided validator set and
// returns the resulting validator set plus the globally ordered epoch transition
// produced by that commit barrier.
func applyReconfig(currentValSet *types.ValidatorSet, data *types.ReconfigData, activationHeight uint64, activationRank uint64) (*types.ValidatorSet, *types.EpochTransition) {
	if data == nil || currentValSet == nil {
		return currentValSet, nil
	}

	oldValSet := currentValSet
	newValSet := oldValSet.Copy()
	if newValSet == nil {
		return currentValSet, nil
	}
	newEpoch := data.TargetEpoch
	if newEpoch <= oldValSet.Epoch {
		newEpoch = oldValSet.Epoch + 1
	}

	transition := &types.EpochTransition{
		OldEpoch:            oldValSet.Epoch,
		ActivationHeight:    activationHeight,
		ActivationRank:      activationRank,
		Added:               make([]uint64, 0, 1),
		Removed:             make([]uint64, 0, 1),
		IdentityRetirements: cloneIdentityRetirementCertificates(data.IdentityRetirements),
	}

	switch data.Type {
	case types.ReconfigJoin:
		if _, exists := newValSet.Validators[data.NodeID]; exists {
			return currentValSet, nil
		}
		power := data.Power
		if power == 0 {
			power = 1
		}
		newValSet.Validators[data.NodeID] = &types.Validator{
			ID:           data.NodeID,
			PublicKey:    data.PublicKey,
			VRFPublicKey: append([]byte(nil), data.VRFPublicKey...),
			Power:        power,
			IsActive:     true,
		}
		transition.Added = append(transition.Added, data.NodeID)

	case types.ReconfigLeave:
		if _, exists := newValSet.Validators[data.NodeID]; !exists {
			return currentValSet, nil
		}
		delete(newValSet.Validators, data.NodeID)
		transition.Removed = append(transition.Removed, data.NodeID)
	case types.ReconfigAutoLeave:
		removed := make([]uint64, 0, 1)
		if data.AutoLeaveProof != nil && len(data.AutoLeaveProof.Leaves) > 0 {
			for _, nodeID := range data.AutoLeaveProof.Leaves {
				if _, exists := newValSet.Validators[nodeID]; !exists {
					continue
				}
				delete(newValSet.Validators, nodeID)
				removed = append(removed, nodeID)
			}
		} else {
			if _, exists := newValSet.Validators[data.NodeID]; !exists {
				return currentValSet, nil
			}
			delete(newValSet.Validators, data.NodeID)
			removed = append(removed, data.NodeID)
		}
		if len(removed) == 0 {
			return currentValSet, nil
		}
		sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
		transition.Removed = append(transition.Removed, removed...)
	default:
		return currentValSet, nil
	}

	// Defense-in-depth: BFT safety invariant guard (Theorem reconfig-safety).
	// Reject any reconfiguration that would drop below minimum BFT threshold
	// (n >= 4 for f >= 1) or remove more than f validators in a single block.
	if data.Type == types.ReconfigLeave || data.Type == types.ReconfigAutoLeave {
		nAfter := len(newValSet.Validators)
		if nAfter < 4 {
			logger.Error("Executor: BFT invariant guard REJECTED reconfig: n_after=%d < 4", nAfter)
			return currentValSet, nil
		}
		maxRemovable := (len(oldValSet.Validators) - 1) / 3
		nRemoved := len(oldValSet.Validators) - nAfter
		if nRemoved > maxRemovable {
			logger.Error("Executor: BFT invariant guard REJECTED: removing %d > f=%d in one block", nRemoved, maxRemovable)
			return currentValSet, nil
		}
	}

	newValSet = types.NewValidatorSet(newEpoch, newValSet.Validators)
	transition.NewEpoch = newValSet.Epoch
	transition.QuorumSize = newValSet.QuorumSize
	transition.ConfigHash = append([]byte(nil), newValSet.Hash()...)
	if len(transition.Added) > 0 {
		logger.Info("Executor: Node %d joined at epoch %d (validators=%d quorum=%d total_power=%d)",
			data.NodeID, newValSet.Epoch, len(newValSet.Validators), newValSet.QuorumSize, newValSet.TotalPower)
	} else {
		logger.Info("Executor: Node %d left (type=%d) at epoch %d (validators=%d quorum=%d total_power=%d)",
			data.NodeID, data.Type, newValSet.Epoch, len(newValSet.Validators), newValSet.QuorumSize, newValSet.TotalPower)
	}
	return newValSet, transition
}

// ApplyOrderedBlock executes and commits a globally ordered block exactly once.
func (e *Executor) ApplyOrderedBlock(block *types.Block, activationRank uint64) ([]*types.EpochTransition, error) {
	if block == nil {
		return nil, nil
	}
	if len(block.Hash) == 0 {
		return nil, fmt.Errorf("ordered block missing hash")
	}

	hashKey := string(block.Hash)
	e.commitMu.Lock()
	defer e.commitMu.Unlock()
	if err := e.recoveryFenceError(); err != nil {
		return nil, err
	}

	e.mu.Lock()
	durableReceipts := e.receiptStore != nil
	durableApplication := e.durableApplication
	strictApplication := durableApplication != nil
	barrier := e.certifiedBarrier
	authority := e.installationAuthority
	if strictApplication && !durableReceipts {
		e.mu.Unlock()
		err := fmt.Errorf("%w: ordered application cannot run without executor receipt store", ErrDurableApplicationRequired)
		e.fenceExecutorRecovery(err)
		return nil, e.RecoveryFenceError()
	}
	preStateRoot := append([]byte(nil), e.stateRoot...)
	preValidatorDigest := executorValidatorDigest(e.currentValSet)
	preDomainDigest := executorInstalledDomainDigest(block, e.currentValSet)
	var preparedReceipt ExecutorReceipt
	havePreparedReceipt := false
	terminalReplay := false
	if durableReceipts {
		if existing, ok := e.receiptRecords[activationRank]; ok {
			if !bytes.Equal(existing.BlockHash, block.Hash) {
				e.mu.Unlock()
				err := fmt.Errorf("%w at rank %d", ErrReceiptRankConflict, activationRank)
				e.fenceExecutorRecovery(err)
				return nil, err
			}
			if terminalReceipt(existing.Status) {
				if !strictApplication {
					e.mu.Unlock()
					return nil, nil
				}
				preparedReceipt = cloneExecutorReceipt(existing)
				havePreparedReceipt = true
				terminalReplay = true
			} else {
				preparedReceipt = cloneExecutorReceipt(existing)
				havePreparedReceipt = true
				preStateRoot = append([]byte(nil), existing.PreStateRoot...)
				preValidatorDigest = append([]byte(nil), existing.ValidatorDigest...)
				preDomainDigest = append([]byte(nil), existing.InstalledDomainDigest...)
			}
			if terminalReplay {
				preStateRoot = append([]byte(nil), existing.PreStateRoot...)
				preValidatorDigest = append([]byte(nil), existing.ValidatorDigest...)
				preDomainDigest = append([]byte(nil), existing.InstalledDomainDigest...)
			}
		}
		for rank, existing := range e.receiptRecords {
			if rank != activationRank && bytes.Equal(existing.BlockHash, block.Hash) {
				e.mu.Unlock()
				err := fmt.Errorf("%w: block hash already names rank %d", ErrReceiptRankConflict, rank)
				e.fenceExecutorRecovery(err)
				return nil, err
			}
		}
		if err := executorReceiptRankErrorLocked(e.receiptRecords, activationRank); err != nil {
			e.mu.Unlock()
			e.fenceExecutorRecovery(err)
			return nil, err
		}
	}
	if strictApplication && havePreparedReceipt && preparedReceipt.RecoveryMaterial != nil {
		encoded, err := json.Marshal(block)
		if err != nil || !bytes.Equal(encoded, preparedReceipt.RecoveryMaterial.BlockJSON) {
			e.mu.Unlock()
			return nil, fmt.Errorf("%w: replay changed the original ordered carrier", ErrApplicationReceiptConflict)
		}
	}
	// Exact replay of an already-applied output is idempotent even after that
	// output installed its successor domain.  The domain cut applies to new
	// predecessor-tail hashes, not to lookup of a completed record.
	if _, alreadyApplied := e.appliedOrderedBlocks[hashKey]; alreadyApplied {
		if !strictApplication {
			e.mu.Unlock()
			return nil, nil
		}
		terminalReplay = true
	}
	if !terminalReplay {
		installedDomain, installed := e.installedDomainSnapshotLocked(block.LaneID)
		blockDomain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: block.LaneID}
		if !installed || !blockDomain.Equal(installedDomain) {
			installedEpoch := uint64(0)
			if e.currentValSet != nil {
				installedEpoch = e.currentValSet.Epoch
			}
			e.mu.Unlock()
			return nil, fmt.Errorf("%w: block domain=%+v installed=%+v validator_epoch=%d rank=%d", ErrOrderedBlockOutsideInstalledDomain, blockDomain, installedDomain, installedEpoch, activationRank)
		}
	}
	alreadyExecuted := false
	haveApplicationReceipt := false
	executorMuHeld := true
	if strictApplication && havePreparedReceipt && (preparedReceipt.ExecutionApplied || terminalReplay) {
		if len(preparedReceipt.ApplicationReceiptDigest) == 0 {
			e.mu.Unlock()
			err := fmt.Errorf("%w at rank %d: legacy ExecutionApplied marker has no application digest", ErrApplicationReceiptMissing, activationRank)
			e.fenceExecutorRecovery(err)
			return nil, e.RecoveryFenceError()
		}
		expected := applicationReceiptFromExecutorReceipt(preparedReceipt)
		e.mu.Unlock()
		executorMuHeld = false
		actual, recoverErr := durableApplication.Recover(expected)
		if recoverErr != nil {
			e.fenceExecutorRecovery(recoverErr)
			return nil, e.RecoveryFenceError()
		}
		actual, verifyErr := validateApplicationReceiptForExecutor(actual, activationRank, block, preparedReceipt.PreStateRoot, true)
		if verifyErr != nil {
			e.fenceExecutorRecovery(verifyErr)
			return nil, e.RecoveryFenceError()
		}
		if !bytes.Equal(actual.ReceiptDigest, preparedReceipt.ApplicationReceiptDigest) {
			err := fmt.Errorf("%w at rank %d", ErrApplicationReceiptDigestMismatch, activationRank)
			e.fenceExecutorRecovery(err)
			return nil, e.RecoveryFenceError()
		}
		haveApplicationReceipt = true
		alreadyExecuted = true
		if terminalReplay {
			return nil, nil
		}
	} else if durableReceipts && havePreparedReceipt && preparedReceipt.ExecutionApplied {
		// The applied-prepared receipt is the durable replay barrier.  The
		// in-memory marker is restored from it during restart reconciliation.
		alreadyExecuted = true
	} else if _, ok := e.executedOrderedBlocks[hashKey]; ok {
		alreadyExecuted = true
	}
	if strictApplication && alreadyExecuted && !haveApplicationReceipt {
		// An in-memory marker is not an application proof.  It can only be
		// trusted after Recover has returned the matching durable receipt.
		alreadyExecuted = false
	}
	if executorMuHeld {
		e.mu.Unlock()
	}

	if durableReceipts && !havePreparedReceipt {
		// Establish the intent record before application execution.  A failure
		// here is safe to fence because no application side effect has begun.
		preparedReceipt = newExecutorPreparedReceipt(activationRank, block, preStateRoot, preValidatorDigest, preDomainDigest)
		if strictApplication {
			material, err := e.captureExecutorRecoveryMaterial(block)
			if err != nil {
				return nil, err
			}
			preparedReceipt.RecoveryMaterial = material
			preparedReceipt = preparedReceipt.WithDigest()
		}
		if err := e.persistExecutorReceipt(preparedReceipt); err != nil {
			e.fenceExecutorRecovery(err)
			return nil, err
		}
		havePreparedReceipt = true
	}

	// A certified activation must be anchored before application execution can
	// publish any side effect for this ordered rank.  The preflight only
	// decodes and validates reconfiguration intents; it does not mutate the
	// executor state or queue an intent.  This separates the irreversible GBC
	// handoff from the later deterministic application execution boundary.
	preflightNeedsBarrier, preflightErr := e.preflightCertifiedActivation(block)
	if preflightErr != nil {
		if durableReceipts {
			if receiptErr := e.recordExecutorFailure(preparedReceipt, preflightErr); receiptErr != nil {
				return nil, receiptErr
			}
		}
		return nil, preflightErr
	}
	if strictApplication && preflightNeedsBarrier && authority == nil {
		// Reject before PrepareOrdered/CompareAndApply so a missing certified
		// installation authority cannot expose application effects that the
		// executor is unable to complete into a membership transition.
		authorityErr := ErrCertifiedInstallationAuthorityRequired
		if durableReceipts {
			if receiptErr := e.recordExecutorFailure(preparedReceipt, authorityErr); receiptErr != nil {
				return nil, receiptErr
			}
		}
		return nil, authorityErr
	}
	barrierCommitted := false
	if preflightNeedsBarrier && barrier != nil {
		if err := barrier(block, activationRank); err != nil {
			// A failed pre-application barrier has not exposed application state;
			// retain the prepared rank for a transient retry or a recovery fence.
			if durableReceipts {
				if receiptErr := e.recordExecutorFailure(preparedReceipt, err); receiptErr != nil {
					return nil, receiptErr
				}
			}
			return nil, err
		}
		barrierCommitted = true
	}

	if strictApplication && !alreadyExecuted {
		// The application intent is written before the executor allows its
		// application code to run.  On retry, CompareAndApply must return the
		// same intent identity; a rank/hash/digest substitution fences recovery.
		preparedApplication, prepareErr := durableApplication.PrepareOrdered(activationRank, block, preparedReceipt.PreStateRoot)
		if prepareErr != nil {
			if reconfig.Classify(prepareErr) == reconfig.DeterministicReject {
				// A deterministic no-op is only ACK-safe after the application
				// itself has written a terminal receipt. PrepareOrdered returned no
				// such evidence, so this boundary remains recovery-required.
				recoveryErr := fmt.Errorf("%w: deterministic application prepare had no terminal receipt: %v", ErrApplicationReceiptMissing, prepareErr)
				if receiptErr := e.recordExecutorFailure(preparedReceipt, recoveryErr); receiptErr != nil {
					return nil, receiptErr
				}
				return nil, e.RecoveryFenceError()
			}
			if receiptErr := e.recordExecutorFailure(preparedReceipt, prepareErr); receiptErr != nil {
				return nil, receiptErr
			}
			return nil, prepareErr
		}
		preparedApplication, prepareErr = validateApplicationReceiptForExecutor(preparedApplication, activationRank, block, preparedReceipt.PreStateRoot, false)
		if prepareErr != nil || preparedApplication.Status != ApplicationReceiptPrepared {
			if prepareErr == nil {
				prepareErr = fmt.Errorf("%w: PrepareOrdered returned status %q", ErrApplicationReceiptConflict, preparedApplication.Status)
			}
			e.fenceExecutorRecovery(prepareErr)
			return nil, e.RecoveryFenceError()
		}
		if len(preparedReceipt.ApplicationReceiptDigest) > 0 && !bytes.Equal(preparedReceipt.ApplicationReceiptDigest, preparedApplication.ReceiptDigest) {
			err := fmt.Errorf("%w at rank %d", ErrApplicationReceiptDigestMismatch, activationRank)
			e.fenceExecutorRecovery(err)
			return nil, e.RecoveryFenceError()
		}
		preparedReceipt.ApplicationReceiptDigest = append([]byte(nil), preparedApplication.ReceiptDigest...)
		if err := e.persistExecutorReceipt(preparedReceipt); err != nil {
			e.fenceExecutorRecovery(err)
			return nil, err
		}
	}

	if !alreadyExecuted {
		// The commit mutex serializes this path.  Mark execution in memory only
		// after the prepared intent is durable; if execution fails, remove the
		// marker so a same-process retry can classify the failure cleanly.
		e.mu.Lock()
		e.executedOrderedBlocks[hashKey] = struct{}{}
		e.mu.Unlock()
		if err := e.executeBlockLocked(block); err != nil {
			e.mu.Lock()
			delete(e.executedOrderedBlocks, hashKey)
			e.mu.Unlock()
			if durableReceipts {
				if receiptErr := e.recordExecutorFailure(preparedReceipt, err); receiptErr != nil {
					return nil, receiptErr
				}
				if reconfig.Classify(err) == reconfig.DeterministicReject {
					return nil, nil
				}
			}
			return nil, err
		}
	}

	if strictApplication && !alreadyExecuted {
		// Internal executor application has returned.  CompareAndApply is the
		// second durable application boundary; an empty or conflicting response
		// is recovery-required because the side effect may already exist.
		appliedApplication, applyErr := durableApplication.CompareAndApply(activationRank, block, applicationReceiptForPrepared(preparedReceipt))
		if applyErr != nil && len(appliedApplication.ReceiptDigest) == 0 {
			recoveryErr := fmt.Errorf("%w: application CompareAndApply failed: %v", ErrApplicationReceiptMissing, applyErr)
			if receiptErr := e.recordExecutorFailure(preparedReceipt, recoveryErr); receiptErr != nil {
				return nil, receiptErr
			}
			return nil, e.RecoveryFenceError()
		}
		appliedApplication, verifyErr := validateApplicationReceiptForExecutor(appliedApplication, activationRank, block, preparedReceipt.PreStateRoot, true)
		if verifyErr != nil {
			if applyErr != nil {
				verifyErr = fmt.Errorf("%w: application CompareAndApply failed: %v", verifyErr, applyErr)
			}
			if receiptErr := e.recordExecutorFailure(preparedReceipt, verifyErr); receiptErr != nil {
				return nil, receiptErr
			}
			return nil, e.RecoveryFenceError()
		}
		if !bytes.Equal(appliedApplication.PreStateRoot, preparedReceipt.PreStateRoot) {
			err := fmt.Errorf("%w at rank %d", ErrApplicationReceiptConflict, activationRank)
			if receiptErr := e.recordExecutorFailure(preparedReceipt, err); receiptErr != nil {
				return nil, receiptErr
			}
			return nil, e.RecoveryFenceError()
		}
		haveApplicationReceipt = true
		// The application receipt is the authoritative state transition.  Carry
		// its root into the executor journal before the terminal commit is
		// written; otherwise restart reconciliation would compare two different
		// post-state roots for the same rank.
		preparedReceipt.PostStateRoot = append([]byte(nil), appliedApplication.PostStateRoot...)
		preparedReceipt.ApplicationReceiptDigest = append([]byte(nil), appliedApplication.ReceiptDigest...)
		if appliedApplication.Status == ApplicationReceiptRejected && applyErr == nil {
			// A durable application-level rejection is already a terminal,
			// deterministic no-op.  Do not turn it into an executor commit merely
			// because no installation callback was needed: the ACK disposition must
			// preserve the application's terminal decision.
			preparedReceipt.ExecutionApplied = true
			preparedReceipt.PendingReconfigs = e.pendingReceiptReconfigs(block.Hash)
			if err := e.persistExecutorReceipt(preparedReceipt); err != nil {
				e.fenceExecutorRecovery(err)
				return nil, err
			}
			failureCode := appliedApplication.FailureCode
			if failureCode == "" {
				failureCode = "application.deterministic-no-op"
			}
			rejectErr := reconfig.NewProtocolError(
				reconfig.DeterministicReject,
				failureCode,
				errors.New("durable application rejected the ordered block"),
			)
			if receiptErr := e.recordExecutorFailure(preparedReceipt, rejectErr); receiptErr != nil {
				return nil, receiptErr
			}
			return nil, nil
		}
		if applyErr != nil {
			// A returned durable application receipt proves the side effect even
			// when the application reports a typed terminal/retry disposition.
			// Persist that proof before applying the disposition; without it a
			// retry could either duplicate the side effect or acknowledge it
			// without a durable no-op.
			preparedReceipt.ExecutionApplied = true
			preparedReceipt.PendingReconfigs = e.pendingReceiptReconfigs(block.Hash)
			if err := e.persistExecutorReceipt(preparedReceipt); err != nil {
				e.fenceExecutorRecovery(err)
				return nil, err
			}
			class := reconfig.Classify(applyErr)
			if receiptErr := e.recordExecutorFailure(preparedReceipt, applyErr); receiptErr != nil {
				return nil, receiptErr
			}
			if class == reconfig.DeterministicReject {
				return nil, nil
			}
			if class == reconfig.RecoveryRequired {
				return nil, e.RecoveryFenceError()
			}
			return nil, applyErr
		}
	}

	if durableReceipts && !preparedReceipt.ExecutionApplied {
		// This second prepared frame is the explicit execution boundary.  It is
		// intentionally separate from the pre-execution intent: if the process
		// dies between these writes, restart cannot know whether application code
		// ran and therefore fences rather than risking a duplicate side effect.
		preparedReceipt.ExecutionApplied = true
		preparedReceipt.PendingReconfigs = e.pendingReceiptReconfigs(block.Hash)
		if err := e.persistExecutorReceipt(preparedReceipt); err != nil {
			e.fenceExecutorRecovery(err)
			return nil, err
		}
	}

	// Evaluate the production barrier only after execution has identified a
	// pending reconfiguration.  On a retry, alreadyExecuted remains true and
	// the block is not executed a second time, but the same barrier is retried.
	e.mu.RLock()
	needsBarrier := e.pendingReconfigForBlockLocked(block)
	e.mu.RUnlock()
	if needsBarrier && barrier != nil && !barrierCommitted {
		if err := barrier(block, activationRank); err != nil {
			if strictApplication && haveApplicationReceipt {
				err = reconfig.NewProtocolError(reconfig.RecoveryRequired, "executor.barrier.after-effect", err)
			}
			if durableReceipts {
				if receiptErr := e.recordExecutorFailure(preparedReceipt, err); receiptErr != nil {
					return nil, receiptErr
				}
				if reconfig.Classify(err) == reconfig.DeterministicReject {
					return nil, nil
				}
			}
			return nil, err
		}
	}
	transitions, err := e.commitReconfigsLocked(block, activationRank)
	if err != nil {
		// A rejected installation cannot undo an independently committed
		// application effect. Preserve its original receipt/root and leave this
		// task prepared for authenticated recovery instead of writing a no-op.
		if strictApplication && haveApplicationReceipt {
			err = reconfig.NewProtocolError(reconfig.RecoveryRequired, "executor.installation.after-effect", err)
		}
		if durableReceipts {
			if receiptErr := e.recordExecutorFailure(preparedReceipt, err); receiptErr != nil {
				return nil, receiptErr
			}
			if reconfig.Classify(err) == reconfig.DeterministicReject {
				return nil, nil
			}
		}
		return nil, err
	}
	if durableReceipts {
		if err := e.recordExecutorCommit(preparedReceipt, block, transitions); err != nil {
			e.fenceExecutorRecovery(err)
			return nil, err
		}
	}
	return transitions, nil
}

// preflightCertifiedActivation reports whether block contains an authorized
// reconfiguration intent that requires the production GBC barrier.  It is
// deliberately read-only: executeTx performs signature/epoch/authorizer
// checks but does not update pending intents or application counters.  The
// actual queueing and application remain in executeBlockLocked below the
// durable pre-application barrier.
func (e *Executor) preflightCertifiedActivation(block *types.Block) (bool, error) {
	if e == nil || block == nil {
		return false, nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	var transactions []*types.Transaction
	if len(block.Payload) > 0 {
		vertices, err := e.resolvePayloadVertices(block)
		if err != nil {
			return false, err
		}
		for _, vertex := range vertices {
			if vertex == nil {
				continue
			}
			for _, tx := range vertex.Txs {
				if tx != nil {
					transactions = append(transactions, tx)
				}
			}
		}
	}
	if len(block.Data) > 0 && len(block.Payload) == 0 {
		var tx types.Transaction
		if err := json.Unmarshal(block.Data, &tx); err == nil {
			transactions = append(transactions, &tx)
		}
	}
	for _, tx := range transactions {
		if tx == nil || tx.Type != types.TxTypeReconfig {
			continue
		}
		if e.executeTx(tx, block) != nil {
			return true, nil
		}
	}
	return false, nil
}

func (e *Executor) pendingReconfigForBlock(block *types.Block) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.pendingReconfigForBlockLocked(block)
}

func (e *Executor) pendingReconfigForBlockLocked(block *types.Block) bool {
	if block == nil {
		return false
	}
	for _, entry := range e.pendingReconfigs {
		if entry != nil && entry.blockHeight == block.Height && bytes.Equal(entry.blockHash, block.Hash) {
			return true
		}
	}
	return false
}

// GetCurrentValidatorSet returns a copy of the current validator set.
func (e *Executor) GetCurrentValidatorSet() *types.ValidatorSet {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.currentValSet == nil {
		return nil
	}
	return e.currentValSet.Copy()
}

// Stats returns execution statistics
func (e *Executor) Stats() (blocksExecuted, txsExecuted uint64) {
	return e.totalBlocksExecuted.Load(), e.totalTxsExecuted.Load()
}

func (e *Executor) PendingReconfigCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.pendingReconfigs)
}

// HasPendingReconfiguration reports whether block is the globally ordered
// trigger for a membership transition that has been decoded but not yet
// installed.  The orderer uses this read-only predicate to place its durable
// activation fence before application execution; it does not grant any
// membership authority and therefore cannot bypass CertifiedInstallationAuthority.
func (e *Executor) HasPendingReconfiguration(block *types.Block) bool {
	if e == nil || block == nil {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.pendingReconfigForBlockLocked(block)
}
