package hotstuff

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// The certified startup release is a process-wide publication boundary.  A
// permit for one lane is not enough authority to clear another lane's fence;
// all lane engines must be validated and published under one group lock.
var (
	ErrCertifiedVotingGroupRequired  = errors.New("hotstuff: certified voting requires a shared startup voting group")
	ErrCertifiedVotingLegacyEngine   = errors.New("hotstuff: legacy engine cannot join a certified startup voting group")
	ErrCertifiedVotingDomainMismatch = errors.New("hotstuff: engine domain does not match the certified startup vector")
	ErrCertifiedVotingLaneMismatch   = errors.New("hotstuff: engine lane does not match the certified startup vector")
	ErrCertifiedVotingPermitMismatch = errors.New("hotstuff: startup release permit does not match the certified voting group")
	ErrCertifiedVotingPlanInvalid    = errors.New("hotstuff: certified startup release plan is invalid or stale")
	ErrCertifiedVotingSafetyNotReady = errors.New("hotstuff: engine durable safety state is not ready for certified voting")
)

// CertifiedVotingGroup serializes all certified startup fence/release
// publication in one process.  engines, permitDigest, generation, and
// released are protected by mu.  Production engines receive the pointer at
// construction time; commit may publish it for same-package/manual fixtures
// that intentionally leave the option unset.
type CertifiedVotingGroup struct {
	mu           sync.RWMutex
	engines      []*Engine
	permitDigest []byte
	generation   uint64
	released     bool
}

// NewCertifiedVotingGroup allocates the process-wide group shared by every
// strict engine in one runtime.  The group is intentionally empty until the
// certified startup commit records the validated engine set and permit.
func NewCertifiedVotingGroup() *CertifiedVotingGroup {
	return &CertifiedVotingGroup{}
}

// Fence closes the group-wide voting publication boundary and invalidates all
// release plans produced before the fence.  A fence is intentionally stronger
// than clearing one engine's activation bit: every engine already registered
// with the group is fenced under the same write lock, and the generation
// change makes a pre-fence opaque plan unusable at Commit time.  The method is
// nil-safe so failure paths can fence an optional group without a second
// error-handling branch.
func (g *CertifiedVotingGroup) Fence() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, member := range g.engines {
		if member != nil {
			member.activationFenced.Store(true)
		}
	}
	// A plan records this generation.  Incrementing it here is what prevents a
	// plan prepared before a recovery fence from reopening the group.
	g.generation++
	g.released = false
}

// CertifiedStartupReleasePlan is an opaque, single-use-ish result of
// PreflightCertifiedStartupRelease.  Its fields are intentionally private so
// callers cannot substitute a permit, lane list, or generation between the
// read-only preflight and the write-locked commit.
type CertifiedStartupReleasePlan struct {
	group      *CertifiedVotingGroup
	engines    []*Engine
	permit     *startupReleasePermit
	generation uint64
	domains    map[uint64]types.SigningDomain
	committed  bool
}

// startupReleasePermitForGroup accepts only the process-local concrete
// capability.  The interface itself prevents another package from creating a
// value with the unexported method, while this assertion also rejects typed
// wrappers or stale record values supplied by same-package code.
func startupReleasePermitForGroup(permit StartupReleasePermit) (*startupReleasePermit, error) {
	if permit == nil {
		return nil, ErrStartupReleasePermitRequired
	}
	concrete, ok := permit.(*startupReleasePermit)
	if !ok || concrete == nil {
		return nil, ErrStartupReleasePermitRequired
	}
	if !concrete.vector.RequireApplication {
		return nil, fmt.Errorf("%w: strict startup group requires an application-bound V2 permit", ErrStartupDecisionV2Required)
	}
	if err := concrete.validate(); err != nil {
		return nil, err
	}
	return concrete, nil
}

// certifiedStartupReleaseDomains validates the complete lane vector and
// returns one immutable domain binding per lane.  NewStartupReleasePermit
// already validates the vector against its durable decision record; keeping
// this check here makes the group API fail closed even when called from
// same-package code with a capability whose fields were tampered with.
func certifiedStartupReleaseDomains(vector StartupRecoveryVector) (map[uint64]types.SigningDomain, error) {
	if !vector.RequireApplication {
		return nil, fmt.Errorf("%w: strict startup group requires an application-bound V2 permit", ErrStartupDecisionV2Required)
	}
	if !vector.RequireComplete {
		return nil, fmt.Errorf("%w: startup vector is not complete", ErrStartupReleasePermitInvalid)
	}
	instances := vector.Orderer.NumInstances
	if instances == 0 {
		return nil, fmt.Errorf("%w: startup vector has zero lanes", ErrStartupReleasePermitInvalid)
	}
	if len(vector.LanePrefixes) != int(instances) || len(vector.SafetyStates) != int(instances) {
		return nil, fmt.Errorf("%w: startup vector has prefixes=%d safety=%d for lanes=%d", ErrStartupReleasePermitInvalid, len(vector.LanePrefixes), len(vector.SafetyStates), instances)
	}

	domains := make(map[uint64]types.SigningDomain, instances)
	for index, prefix := range vector.LanePrefixes {
		if err := prefix.Validate(); err != nil {
			return nil, fmt.Errorf("%w: lane prefix %d: %v", ErrStartupReleasePermitInvalid, index, err)
		}
		domain := prefix.Domain
		if domain.Lane >= instances {
			return nil, fmt.Errorf("%w: lane prefix %d has out-of-range lane %d", ErrStartupReleasePermitInvalid, index, domain.Lane)
		}
		if _, exists := domains[domain.Lane]; exists {
			return nil, fmt.Errorf("%w: duplicate lane %d", ErrStartupReleasePermitInvalid, domain.Lane)
		}
		domains[domain.Lane] = domain
	}

	seenSafety := make(map[uint64]struct{}, len(vector.SafetyStates))
	for index, state := range vector.SafetyStates {
		if err := validateConsensusSafetyState(state); err != nil {
			return nil, fmt.Errorf("%w: safety state %d: %v", ErrStartupReleasePermitInvalid, index, err)
		}
		if state.Domain.Lane >= instances {
			return nil, fmt.Errorf("%w: safety state %d has out-of-range lane %d", ErrStartupReleasePermitInvalid, index, state.Domain.Lane)
		}
		if _, exists := seenSafety[state.Domain.Lane]; exists {
			return nil, fmt.Errorf("%w: duplicate safety lane %d", ErrStartupReleasePermitInvalid, state.Domain.Lane)
		}
		seenSafety[state.Domain.Lane] = struct{}{}
		prefixDomain, exists := domains[state.Domain.Lane]
		if !exists || !prefixDomain.Equal(state.Domain) {
			return nil, fmt.Errorf("%w: safety state lane %d does not match its durable prefix", ErrCertifiedVotingDomainMismatch, state.Domain.Lane)
		}
	}
	for lane := uint64(0); lane < instances; lane++ {
		if _, exists := domains[lane]; !exists {
			return nil, fmt.Errorf("%w: missing lane %d", ErrStartupReleasePermitInvalid, lane)
		}
		if _, exists := seenSafety[lane]; !exists {
			return nil, fmt.Errorf("%w: missing safety state lane %d", ErrStartupReleasePermitInvalid, lane)
		}
	}
	return domains, nil
}

// engineCertifiedStartupSnapshot is deliberately small.  The fields are
// copied under Engine.mu; the BlockTree domain has its own lock and is
// snapshotted separately to avoid exposing a mutable pointer in the plan.
type engineCertifiedStartupSnapshot struct {
	nodeID            uint64
	instanceID        uint64
	numInstances      uint64
	deploymentVersion uint64
	currentEpoch      uint64
	valSet            *types.ValidatorSet
	signer            interface{ Domain() types.SigningDomain }
	blockTree         *BlockTree
	executor          *Executor
	legacy            bool
}

// snapshotEngineForCertifiedStartupLocked copies the engine state while the
// caller holds engine.mu.RLock.  Keeping the lock-taking wrapper separate is
// important: a group writer acquires engine read locks before group.mu, so it
// must never try to reacquire an engine lock after taking the group lock.
func snapshotEngineForCertifiedStartupLocked(engine *Engine) (engineCertifiedStartupSnapshot, types.SigningDomain, bool) {
	if engine == nil {
		return engineCertifiedStartupSnapshot{}, types.SigningDomain{}, false
	}
	snapshot := engineCertifiedStartupSnapshot{
		nodeID:            engine.nodeID,
		instanceID:        engine.instanceID,
		numInstances:      engine.numInstances,
		deploymentVersion: engine.deploymentVersion,
		currentEpoch:      engine.currentEpoch,
		valSet:            engine.valSet,
		executor:          engine.executor,
		blockTree:         engine.blockTree,
		legacy:            engine.allowLegacyExperimentKeys,
	}
	if engine.consensusSigner != nil {
		snapshot.signer = engine.consensusSigner
	}

	if snapshot.blockTree != nil {
		snapshot.blockTree.mu.RLock()
		domain := snapshot.blockTree.domain
		snapshot.blockTree.mu.RUnlock()
		return snapshot, domain, true
	}
	if snapshot.signer != nil {
		return snapshot, snapshot.signer.Domain(), true
	}
	// A direct test fixture may omit the full constructor state.  When the
	// constructor state is present, reconstruct the complete current domain so
	// ConfigID/Epoch substitutions are rejected as well as deployment changes.
	if snapshot.valSet != nil || snapshot.currentEpoch != 0 {
		epoch := snapshot.currentEpoch
		configID := uint64(0)
		if snapshot.valSet != nil {
			configID = snapshot.valSet.Epoch
			if epoch == 0 {
				epoch = snapshot.valSet.Epoch
			}
		}
		return snapshot, types.SigningDomain{
			DeploymentVersion: snapshot.deploymentVersion,
			ConfigID:          configID,
			Epoch:             epoch,
			Lane:              snapshot.instanceID,
		}, true
	}
	return snapshot, types.SigningDomain{}, false
}

func snapshotEngineForCertifiedStartup(engine *Engine) (engineCertifiedStartupSnapshot, types.SigningDomain, bool) {
	if engine == nil {
		return engineCertifiedStartupSnapshot{}, types.SigningDomain{}, false
	}
	engine.mu.RLock()
	defer engine.mu.RUnlock()
	return snapshotEngineForCertifiedStartupLocked(engine)
}

func validateCertifiedStartupEngineLocked(engine *Engine, expected types.SigningDomain, instances uint64) error {
	if engine == nil {
		return fmt.Errorf("%w: nil engine", ErrCertifiedVotingLaneMismatch)
	}
	snapshot, observedDomain, haveDomain := snapshotEngineForCertifiedStartupLocked(engine)
	if snapshot.legacy {
		return ErrCertifiedVotingLegacyEngine
	}
	if snapshot.numInstances != instances {
		return fmt.Errorf("%w: engine reports %d instances, want %d", ErrCertifiedVotingLaneMismatch, snapshot.numInstances, instances)
	}
	if snapshot.instanceID != expected.Lane {
		return fmt.Errorf("%w: engine lane %d, want %d", ErrCertifiedVotingLaneMismatch, snapshot.instanceID, expected.Lane)
	}
	if snapshot.deploymentVersion != expected.DeploymentVersion {
		return fmt.Errorf("%w: engine deployment %d, want %d", ErrCertifiedVotingDomainMismatch, snapshot.deploymentVersion, expected.DeploymentVersion)
	}
	if haveDomain && !observedDomain.Equal(expected) {
		return fmt.Errorf("%w: observed=%+v expected=%+v", ErrCertifiedVotingDomainMismatch, observedDomain, expected)
	}
	if engine.durableSafetyFenced.Load() {
		return ErrCertifiedVotingSafetyNotReady
	}
	if snapshot.executor != nil && !snapshot.executor.StartupConfigurationSealed() {
		return ErrExecutorStartupConfigurationSealed
	}
	return nil
}

func validateCertifiedStartupEngine(engine *Engine, expected types.SigningDomain, instances uint64) error {
	if engine == nil {
		return fmt.Errorf("%w: nil engine", ErrCertifiedVotingLaneMismatch)
	}
	engine.mu.RLock()
	defer engine.mu.RUnlock()
	return validateCertifiedStartupEngineLocked(engine, expected, instances)
}

// canonicalCertifiedStartupEngines validates identity uniqueness before any
// lock is taken and returns the only order used by the group barrier.  Pointer
// uniqueness alone is insufficient: two different Engine values can carry the
// same instanceID, leaving another lane absent while preserving the expected
// slice length.
func canonicalCertifiedStartupEngines(engines []*Engine) ([]*Engine, error) {
	canonical := append([]*Engine(nil), engines...)
	seenPointers := make(map[*Engine]struct{}, len(canonical))
	seenInstanceIDs := make(map[uint64]struct{}, len(canonical))
	for _, engine := range canonical {
		if engine == nil {
			return nil, fmt.Errorf("%w: nil engine", ErrCertifiedVotingLaneMismatch)
		}
		if _, duplicate := seenPointers[engine]; duplicate {
			return nil, fmt.Errorf("%w: duplicate engine pointer", ErrCertifiedVotingLaneMismatch)
		}
		if _, duplicate := seenInstanceIDs[engine.instanceID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate engine instanceID %d", ErrCertifiedVotingLaneMismatch, engine.instanceID)
		}
		seenPointers[engine] = struct{}{}
		seenInstanceIDs[engine.instanceID] = struct{}{}
	}
	sort.Slice(canonical, func(i, j int) bool {
		return canonical[i].instanceID < canonical[j].instanceID
	})
	return canonical, nil
}

// lockCertifiedStartupEngines establishes the lock order shared by startup
// group writers and proposal signing: engine.mu.RLock for every lane in
// instance-ID order, then group.mu.  No group write path may acquire an engine
// lock after taking group.mu, which is the other half of the old ABBA cycle.
func lockCertifiedStartupEngines(engines []*Engine) func() {
	for _, engine := range engines {
		engine.mu.RLock()
	}
	return func() {
		for index := len(engines) - 1; index >= 0; index-- {
			engines[index].mu.RUnlock()
		}
	}
}

func sameEngineSet(left, right []*Engine) bool {
	if len(left) != len(right) {
		return false
	}
	seen := make(map[*Engine]struct{}, len(left))
	for _, engine := range left {
		if engine == nil {
			return false
		}
		if _, duplicate := seen[engine]; duplicate {
			return false
		}
		seen[engine] = struct{}{}
	}
	for _, engine := range right {
		if engine == nil {
			return false
		}
		if _, ok := seen[engine]; !ok {
			return false
		}
		delete(seen, engine)
	}
	return len(seen) == 0
}

// PreflightCertifiedStartupRelease validates every lane and prepares an
// opaque plan without allocating, publishing, or changing any group state.
// Every strict engine must already carry its shared group from construction.
func PreflightCertifiedStartupRelease(engines []*Engine, permit StartupReleasePermit) (*CertifiedStartupReleasePlan, error) {
	concretePermit, err := startupReleasePermitForGroup(permit)
	if err != nil {
		return nil, err
	}
	domains, err := certifiedStartupReleaseDomains(concretePermit.vector)
	if err != nil {
		return nil, err
	}
	instances := concretePermit.vector.Orderer.NumInstances
	if len(engines) != int(instances) {
		return nil, fmt.Errorf("%w: engine count=%d, want %d", ErrCertifiedVotingLaneMismatch, len(engines), instances)
	}

	canonical, err := canonicalCertifiedStartupEngines(engines)
	if err != nil {
		return nil, err
	}
	seenLanes := make(map[uint64]struct{}, len(canonical))
	for _, engine := range canonical {
		if engine.instanceID >= instances {
			return nil, fmt.Errorf("%w: engine lane %d is outside [0,%d)", ErrCertifiedVotingLaneMismatch, engine.instanceID, instances)
		}
		seenLanes[engine.instanceID] = struct{}{}
		_, ok := domains[engine.instanceID]
		if !ok {
			return nil, fmt.Errorf("%w: no certified domain for lane %d", ErrCertifiedVotingLaneMismatch, engine.instanceID)
		}
	}
	for lane := uint64(0); lane < instances; lane++ {
		if _, ok := seenLanes[lane]; !ok {
			return nil, fmt.Errorf("%w: missing engine lane %d", ErrCertifiedVotingLaneMismatch, lane)
		}
	}

	// Acquire engine read locks before the group write lock.  Proposal signing
	// already follows engine.mu -> group.mu; matching that order removes the
	// proposeBlock/group-writer ABBA cycle.
	unlockEngines := lockCertifiedStartupEngines(canonical)
	defer unlockEngines()
	for _, engine := range canonical {
		expected := domains[engine.instanceID]
		if err := validateCertifiedStartupEngineLocked(engine, expected, instances); err != nil {
			return nil, fmt.Errorf("lane %d: %w", engine.instanceID, err)
		}
	}

	var group *CertifiedVotingGroup
	for _, engine := range canonical {
		existing := engine.votingGroup.Load()
		if existing == nil {
			return nil, fmt.Errorf("%w: engine lane %d has no construction-time group", ErrCertifiedVotingGroupRequired, engine.instanceID)
		}
		if group == nil {
			group = existing
		} else if group != existing {
			return nil, fmt.Errorf("%w: engines already belong to different groups", ErrCertifiedVotingGroupRequired)
		}
	}
	// The group is observed under its read lock only.  In particular, do not
	// install permitDigest or engines here: callers may invoke this function as a
	// validation-only gate and discard the plan.
	group.mu.RLock()
	defer group.mu.RUnlock()
	if len(group.permitDigest) != 0 && !bytes.Equal(group.permitDigest, concretePermit.recordDigest) {
		return nil, ErrCertifiedVotingPermitMismatch
	}
	if len(group.engines) != 0 && !sameEngineSet(group.engines, canonical) {
		return nil, fmt.Errorf("%w: group engine set cannot be replaced", ErrCertifiedVotingGroupRequired)
	}
	for _, engine := range canonical {
		existing := engine.votingGroup.Load()
		if existing == nil || existing != group {
			return nil, fmt.Errorf("%w: engine lane %d changed groups during preflight", ErrCertifiedVotingGroupRequired, engine.instanceID)
		}
	}
	return &CertifiedStartupReleasePlan{
		group:      group,
		engines:    append([]*Engine(nil), canonical...),
		permit:     concretePermit,
		generation: group.generation,
		domains:    domains,
	}, nil
}

// CommitCertifiedStartupRelease revalidates the complete plan under the group
// write lock, then clears every activation fence in one publication cut.  No
// lane is changed before all checks have succeeded.
func CommitCertifiedStartupRelease(plan *CertifiedStartupReleasePlan) error {
	if plan == nil || plan.group == nil || plan.permit == nil || len(plan.engines) == 0 {
		return ErrCertifiedVotingPlanInvalid
	}

	group := plan.group
	canonical, err := canonicalCertifiedStartupEngines(plan.engines)
	if err != nil {
		return ErrCertifiedVotingPlanInvalid
	}
	unlockEngines := lockCertifiedStartupEngines(canonical)
	defer unlockEngines()
	// Keep the same engine.mu -> group.mu order as proposeBlock and preflight.
	group.mu.Lock()
	defer group.mu.Unlock()

	if plan.committed || plan.generation != group.generation || group.released {
		return ErrCertifiedVotingPlanInvalid
	}
	permitDigestEmpty := len(group.permitDigest) == 0
	if !permitDigestEmpty && !bytes.Equal(group.permitDigest, plan.permit.recordDigest) {
		return ErrCertifiedVotingPermitMismatch
	}
	engineSetEmpty := len(group.engines) == 0
	if !engineSetEmpty && !sameEngineSet(group.engines, canonical) {
		return ErrCertifiedVotingPlanInvalid
	}
	if err := plan.permit.validate(); err != nil {
		return err
	}
	domains, err := certifiedStartupReleaseDomains(plan.permit.vector)
	if err != nil {
		return err
	}
	if len(domains) != len(plan.domains) {
		return ErrCertifiedVotingPlanInvalid
	}
	for lane, domain := range domains {
		if planned, ok := plan.domains[lane]; !ok || !planned.Equal(domain) {
			return fmt.Errorf("%w: lane %d domain changed after preflight", ErrCertifiedVotingDomainMismatch, lane)
		}
	}
	instances := plan.permit.vector.Orderer.NumInstances
	for _, engine := range canonical {
		if engine == nil {
			return ErrCertifiedVotingPlanInvalid
		}
		existingGroup := engine.votingGroup.Load()
		if existingGroup == nil || existingGroup != group {
			return ErrCertifiedVotingPlanInvalid
		}
		expected, ok := domains[engine.instanceID]
		if !ok {
			return fmt.Errorf("%w: lane %d disappeared from permit", ErrCertifiedVotingLaneMismatch, engine.instanceID)
		}
		if err := validateCertifiedStartupEngineLocked(engine, expected, instances); err != nil {
			return fmt.Errorf("lane %d: %w", engine.instanceID, err)
		}
	}
	// All validation has succeeded. Record the complete construction-bound engine
	// set, then publish the release while the group write lock is held.
	if permitDigestEmpty {
		group.permitDigest = append([]byte(nil), plan.permit.recordDigest...)
	}
	if engineSetEmpty {
		group.engines = append(group.engines[:0], canonical...)
	}
	// This is the only mutation that publishes voting availability.  The
	// group lock is held throughout, so a certified signature cannot overlap
	// this release cut and a fence cannot release only a subset of lanes.
	for _, engine := range canonical {
		engine.activationFenced.Store(false)
	}
	group.generation++
	group.released = true
	plan.committed = true
	return nil
}

// CommitCertifiedSuccessorRelease publishes a live/recovered successor view
// after ValidatorSetInstallationBarrier has prepared every engine.  Unlike
// the process-start release, this boundary is authorized by the exact
// coordinator-issued ClusterActivationRecord permit.  The barrier already
// owns every engine write lock when this method is called; the group write lock
// is held while all activation fences are cleared so no lane can become
// visible independently.
func (b *ValidatorSetInstallationBarrier) CommitCertifiedSuccessorRelease(record reconfig.ClusterActivationRecord, permit reconfig.CertifiedInstallPermit) error {
	if permit == nil {
		return reconfig.ValidateCertifiedInstallPermit(permit, record, false)
	}
	return b.commitCertifiedSuccessorRelease(record, permit, permit.Recovery())
}

// CommitCertifiedSuccessorReleaseForMode is the mode-explicit variant used by
// runtime adapters.  It prevents a live/recovery caller from silently
// accepting a permit minted for the other installation mode.
func (b *ValidatorSetInstallationBarrier) CommitCertifiedSuccessorReleaseForMode(record reconfig.ClusterActivationRecord, permit reconfig.CertifiedInstallPermit, recovering bool) error {
	return b.commitCertifiedSuccessorRelease(record, permit, recovering)
}

// ReleaseCertifiedSuccessorWithPermit is an alias with the same naming style
// as the permit-bearing installation methods.  Keep the actual checks in one
// implementation so callers cannot choose a weaker release path.
func (b *ValidatorSetInstallationBarrier) ReleaseCertifiedSuccessorWithPermit(record reconfig.ClusterActivationRecord, permit reconfig.CertifiedInstallPermit) error {
	return b.CommitCertifiedSuccessorRelease(record, permit)
}

func (b *ValidatorSetInstallationBarrier) commitCertifiedSuccessorRelease(record reconfig.ClusterActivationRecord, permit reconfig.CertifiedInstallPermit, recovering bool) error {
	if b == nil || b.released {
		return fmt.Errorf("hotstuff: validator-set installation barrier is not active")
	}
	if !b.applied {
		return fmt.Errorf("hotstuff: certified successor release requires an applied installation")
	}
	if err := reconfig.ValidateCertifiedInstallPermit(permit, record, recovering); err != nil {
		return err
	}
	if record.Request.TargetValidatorSet == nil || len(record.Lanes) == 0 || len(record.Lanes) != len(b.engines) {
		return fmt.Errorf("%w: successor record lanes=%d, engine count=%d", ErrCertifiedVotingLaneMismatch, len(record.Lanes), len(b.engines))
	}

	lanes := make(map[uint64]reconfig.LaneActivationRecord, len(record.Lanes))
	for _, lane := range record.Lanes {
		if _, duplicate := lanes[lane.Lane]; duplicate {
			return fmt.Errorf("%w: successor record duplicates lane %d", ErrCertifiedVotingLaneMismatch, lane.Lane)
		}
		if err := lane.Installed.Domain.Validate(); err != nil {
			return fmt.Errorf("%w: successor lane %d domain: %v", ErrCertifiedVotingDomainMismatch, lane.Lane, err)
		}
		lanes[lane.Lane] = lane
	}
	targetHash := record.Request.TargetValidatorSet.Hash()
	var group *CertifiedVotingGroup
	for _, engine := range b.engines {
		if engine == nil || engine.allowLegacyExperimentKeys {
			return ErrCertifiedVotingLegacyEngine
		}
		lane, ok := lanes[engine.instanceID]
		if !ok {
			return fmt.Errorf("%w: successor record has no engine lane %d", ErrCertifiedVotingLaneMismatch, engine.instanceID)
		}
		if engine.numInstances != 0 && engine.numInstances != uint64(len(b.engines)) {
			return fmt.Errorf("%w: lane %d reports %d instances, want %d", ErrCertifiedVotingLaneMismatch, engine.instanceID, engine.numInstances, len(b.engines))
		}
		if engine.valSet == nil || !bytes.Equal(engine.valSet.Hash(), targetHash) || engine.currentEpoch != record.Request.TargetValidatorSet.Epoch {
			return fmt.Errorf("%w: lane %d is not installed at the certified successor validator set", ErrCertifiedVotingDomainMismatch, engine.instanceID)
		}
		_, observedDomain, haveDomain := snapshotEngineForCertifiedStartupLocked(engine)
		if !haveDomain || !observedDomain.Equal(lane.Installed.Domain) {
			return fmt.Errorf("%w: lane %d observed domain does not match the certified successor", ErrCertifiedVotingDomainMismatch, engine.instanceID)
		}
		if existing := engine.votingGroup.Load(); existing == nil {
			return ErrCertifiedVotingGroupRequired
		} else if group == nil {
			group = existing
		} else if group != existing {
			return fmt.Errorf("%w: successor engines belong to different certified voting groups", ErrCertifiedVotingGroupRequired)
		}
	}
	if group == nil {
		return ErrCertifiedVotingGroupRequired
	}

	// The barrier owns all engine write locks.  Serializing only on the group
	// lock here avoids any per-lane release window while allowing the startup
	// path to retain its own opaque permit checks.
	group.mu.Lock()
	defer group.mu.Unlock()
	if len(group.engines) != 0 && !sameEngineSet(group.engines, b.engines) {
		return fmt.Errorf("%w: certified voting group engine set does not match successor barrier", ErrCertifiedVotingGroupRequired)
	}
	if len(group.engines) == 0 {
		group.engines = append([]*Engine(nil), b.engines...)
	}
	group.permitDigest = append(group.permitDigest[:0], permit.RecordDigest()...)
	for _, engine := range b.engines {
		engine.activationFenced.Store(false)
	}
	group.generation++
	group.released = true
	return nil
}
