package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"sync"

	"evolvbft/evolvbft/types"
)

// ConsensusSigner is the production-facing signing boundary. Consensus code
// receives no raw private-key accessor; an HSM, TEE, or remote signer can
// implement this interface without changing protocol code.
type ConsensusSigner interface {
	IdentityID() uint64
	Domain() types.SigningDomain
	PublicKey() ed25519.PublicKey
	Sign(types.SigningPurpose, []byte) (types.DomainSignature, error)
}

// HandoffFenceSigner is the old-domain signer contract used by dynamic
// reconfiguration. FenceAndSign must persist the exact statement before it
// releases a share, and all later active-consensus signing in OldDomain must
// fail closed, including after process restart.
type HandoffFenceSigner interface {
	ConsensusSigner
	FenceAndSign(types.HandoffFenceStatement) (types.DomainSignature, error)
	HandoffFenceRecord() (*types.HandoffFenceRecord, error)
}

// ConsensusSignerProvider resolves the local private-key boundary for a
// certified successor domain. Implementations may use an HSM, TEE, remote
// signer, or an experiment-only in-memory key map; protocol code never
// receives raw private-key material through this interface.
type ConsensusSignerProvider interface {
	SignerFor(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ConsensusSigner, error)
}

type ConsensusSignerProviderFunc func(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ConsensusSigner, error)

func (f ConsensusSignerProviderFunc) SignerFor(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ConsensusSigner, error) {
	if f == nil {
		return nil, errors.New("consensus signer provider is unavailable")
	}
	return f(identityID, domain, expectedPublicKey)
}

type Ed25519ConsensusSigner struct {
	identityID uint64
	domain     types.SigningDomain
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	fenceStore HandoffFenceStore
}

func NewEd25519ConsensusSigner(identityID uint64, domain types.SigningDomain, privateKey ed25519.PrivateKey) (*Ed25519ConsensusSigner, error) {
	return NewEd25519ConsensusSignerWithFenceStore(identityID, domain, privateKey, NewMemoryHandoffFenceStore())
}

func NewEd25519ConsensusSignerWithFenceStore(identityID uint64, domain types.SigningDomain, privateKey ed25519.PrivateKey, fenceStore HandoffFenceStore) (*Ed25519ConsensusSigner, error) {
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("consensus signer private key has invalid size")
	}
	if fenceStore == nil {
		return nil, errors.New("consensus signer handoff fence store is unavailable")
	}
	publicKey := privateKey.Public().(ed25519.PublicKey)
	return &Ed25519ConsensusSigner{
		identityID: identityID,
		domain:     domain,
		publicKey:  append(ed25519.PublicKey(nil), publicKey...),
		privateKey: append(ed25519.PrivateKey(nil), privateKey...),
		fenceStore: fenceStore,
	}, nil
}

func (s *Ed25519ConsensusSigner) IdentityID() uint64 {
	if s == nil {
		return 0
	}
	return s.identityID
}

func (s *Ed25519ConsensusSigner) Domain() types.SigningDomain {
	if s == nil {
		return types.SigningDomain{}
	}
	return s.domain
}

func (s *Ed25519ConsensusSigner) PublicKey() ed25519.PublicKey {
	if s == nil {
		return nil
	}
	return append(ed25519.PublicKey(nil), s.publicKey...)
}

func (s *Ed25519ConsensusSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return types.DomainSignature{}, errors.New("consensus signer is unavailable")
	}
	if purpose == types.SigningPurposeHandoffFence {
		return types.DomainSignature{}, errors.New("handoff fence shares require durable FenceAndSign")
	}
	bytesToSign, err := types.DomainSigningBytes(s.domain, purpose, payload)
	if err != nil {
		return types.DomainSignature{}, err
	}
	sign := func() (types.DomainSignature, error) {
		return types.DomainSignature{
			SignerID:  s.identityID,
			Domain:    s.domain,
			Purpose:   purpose,
			Signature: ed25519.Sign(s.privateKey, bytesToSign),
		}, nil
	}
	if activeConsensusSigningPurpose(purpose) {
		// The fence check and signature operation share one store/HSM
		// linearization point. A concurrent FenceAndSign therefore orders either
		// wholly before this signature (which is rejected) or wholly after it.
		return s.fenceStore.SignIfUnfenced(s.domain, sign)
	}
	return sign()
}

func activeConsensusSigningPurpose(purpose types.SigningPurpose) bool {
	switch purpose {
	case types.SigningPurposeProposal, types.SigningPurposeVote, types.SigningPurposeQC,
		types.SigningPurposeTimeout, types.SigningPurposeNewView,
		types.SigningPurposeGBCPrepare, types.SigningPurposeGBCCommit:
		return true
	case types.SigningPurposeRotationAuthoritySeed, types.SigningPurposeBatchDoneV3:
		// A seed share is old-domain authority and must be fenced together
		// with the active consensus signing purposes.  Otherwise a signer
		// could release a fresh seed after its handoff fence was persisted.
		return true
	case types.SigningPurposeGBCSync, types.SigningPurposeGBCSyncResponse,
		types.SigningPurposeBridge, types.SigningPurposeStateSync,
		types.SigningPurposeStateSyncAck, types.SigningPurposeHandoffFence,
		types.SigningPurposeActivation, types.SigningPurposeEpochKey,
		types.SigningPurposeRecovery:
		return false
	default:
		// New purposes must not silently become an unfenced signing path. The
		// caller validates the purpose first, but keeping this classifier fail
		// closed also protects future enum additions and direct tests.
		return true
	}
}

func (s *Ed25519ConsensusSigner) HandoffFenceRecord() (*types.HandoffFenceRecord, error) {
	if s == nil || s.fenceStore == nil {
		return nil, errors.New("consensus signer handoff fence store is unavailable")
	}
	return s.fenceStore.Load(s.domain)
}

func (s *Ed25519ConsensusSigner) FenceAndSign(statement types.HandoffFenceStatement) (types.DomainSignature, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.fenceStore == nil {
		return types.DomainSignature{}, errors.New("consensus signer or handoff fence store is unavailable")
	}
	if err := types.ValidateHandoffFenceStatement(statement); err != nil {
		return types.DomainSignature{}, err
	}
	if !statement.OldDomain.Equal(s.domain) {
		return types.DomainSignature{}, errors.New("handoff fence statement is bound to another old signing domain")
	}
	payload, err := types.HandoffFenceStatementSigningBytes(statement)
	if err != nil {
		return types.DomainSignature{}, err
	}
	digest := types.HandoffFenceStatementDigest(statement)
	record := types.HandoffFenceRecord{
		OldDomain:         s.domain,
		TransitionVersion: statement.TransitionVersion,
		ActivationRank:    statement.ActivationRank,
		ClosingHeight:     statement.ClosingHeight,
		StatementDigest:   append([]byte(nil), digest[:]...),
	}
	bytesToSign, err := types.DomainSigningBytes(s.domain, types.SigningPurposeHandoffFence, payload)
	if err != nil {
		return types.DomainSignature{}, err
	}
	// Persistence and signature release are one linearized operation at the
	// signer/store boundary. A failure after the durable write remains fenced;
	// exact retries may reproduce the same handoff share.
	return s.fenceStore.FenceAndSign(record, func() (types.DomainSignature, error) {
		return types.DomainSignature{
			SignerID:  s.identityID,
			Domain:    s.domain,
			Purpose:   types.SigningPurposeHandoffFence,
			Signature: ed25519.Sign(s.privateKey, bytesToSign),
		}, nil
	})
}

type keyRef struct {
	identityID uint64
	domain     types.SigningDomain
}

type keyRecord struct {
	publicKey       ed25519.PublicKey
	state           types.ReplicaKeyState
	stateSyncDigest []byte
}

// KeyRegistry resolves one unique public key per identity and signing domain
// and tracks the local cured/recovery voting fence. It does not claim to detect
// compromise; the cumulative exposure bound is an explicit deployment/model
// assumption checked separately by certified fault accounting.
type KeyRegistry struct {
	mu          sync.RWMutex
	authorities map[string]ed25519.PublicKey
	keys        map[keyRef]*keyRecord
	usedNonces  map[string]struct{}
	// exposed is cumulative for the lifetime of a signing domain.  Releasing
	// active control never deletes an entry; a retained private key therefore
	// cannot be silently reclassified as honest after a cure/rejoin.
	exposed     map[types.SigningDomain]map[uint64]struct{}
	faultBounds map[types.SigningDomain]int
}

// KeyRegistrySnapshot is the public, authority-verifiable portion of a key
// registry. It deliberately contains no private key material. Durable
// reconfiguration stores this snapshot together with the activation record so
// a restarted process cannot silently reconstruct the genesis key state.
type KeyRegistrySnapshot struct {
	Version     uint64                     `json:"version"`
	Entries     []KeyRegistrySnapshotEntry `json:"entries"`
	UsedNonces  []string                   `json:"used_nonces,omitempty"`
	Exposures   []KeyExposureSnapshot      `json:"exposures,omitempty"`
	FaultBounds []DomainFaultBoundSnapshot `json:"fault_bounds,omitempty"`
}

// DomainFaultBoundSnapshot records the certified maximum fault bound f
// for one exact signing domain.
type DomainFaultBoundSnapshot struct {
	Domain     types.SigningDomain `json:"domain"`
	FaultBound int                 `json:"fault_bound"`
}

// KeyExposureSnapshot records the cumulative identities whose private key was
// exposed in one exact signing domain.  It is public evidence only; the
// deployment fault certificate remains the authority for the conservative
// bound used by quorum proofs.
type KeyExposureSnapshot struct {
	Domain      types.SigningDomain `json:"domain"`
	IdentityIDs []uint64            `json:"identity_ids"`
}

type KeyRegistrySnapshotEntry struct {
	IdentityID      uint64                `json:"identity_id"`
	Domain          types.SigningDomain   `json:"domain"`
	PublicKey       []byte                `json:"public_key"`
	State           types.ReplicaKeyState `json:"state"`
	StateSyncDigest []byte                `json:"state_sync_digest,omitempty"`
}

const keyRegistrySnapshotVersion uint64 = 1

// Clone returns an independent registry containing the same public authority,
// lifecycle, and replay-fence state. Coordinators validate and stage successor
// keys on clones, so a rejected multi-lane bundle cannot partially mutate the
// live voting registries.
func (r *KeyRegistry) Clone() (*KeyRegistry, error) {
	clone, _, err := r.CloneWithSnapshot()
	return clone, err
}

// CloneWithSnapshot atomically captures both an independent staging registry
// and the exact live snapshot from which it was derived.  The snapshot is the
// compare token used by CompareAndReplace, preventing a concurrent exposure or
// recovery update from being overwritten by a stale committee-rotation stage.
func (r *KeyRegistry) CloneWithSnapshot() (*KeyRegistry, KeyRegistrySnapshot, error) {
	if r == nil {
		return nil, KeyRegistrySnapshot{}, errors.New("key registry is nil")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	snapshot, err := r.snapshotLocked()
	if err != nil {
		return nil, KeyRegistrySnapshot{}, err
	}
	clone := NewKeyRegistry(r.authorities)
	for ref, record := range r.keys {
		if record == nil {
			return nil, KeyRegistrySnapshot{}, errors.New("key registry contains a nil key record")
		}
		clone.keys[ref] = &keyRecord{
			publicKey:       append(ed25519.PublicKey(nil), record.publicKey...),
			state:           record.state,
			stateSyncDigest: append([]byte(nil), record.stateSyncDigest...),
		}
	}
	for nonce := range r.usedNonces {
		clone.usedNonces[nonce] = struct{}{}
	}
	for domain, identities := range r.exposed {
		clone.exposed[domain] = make(map[uint64]struct{}, len(identities))
		for identityID := range identities {
			clone.exposed[domain][identityID] = struct{}{}
		}
	}
	for domain, bound := range r.faultBounds {
		clone.faultBounds[domain] = bound
	}
	return clone, snapshot, nil
}

// Snapshot exports only public lifecycle state. Entries and nonces are sorted
// to make the representation deterministic across replicas and languages.
func (r *KeyRegistry) Snapshot() (KeyRegistrySnapshot, error) {
	if r == nil {
		return KeyRegistrySnapshot{}, errors.New("key registry is nil")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.snapshotLocked()
}

func (r *KeyRegistry) snapshotLocked() (KeyRegistrySnapshot, error) {
	snapshot := KeyRegistrySnapshot{Version: keyRegistrySnapshotVersion}
	for ref, record := range r.keys {
		if record == nil || len(record.publicKey) != ed25519.PublicKeySize || ref.domain.Validate() != nil || record.state == types.KeyStateUnknown {
			return KeyRegistrySnapshot{}, errors.New("key registry contains an invalid key record")
		}
		snapshot.Entries = append(snapshot.Entries, KeyRegistrySnapshotEntry{
			IdentityID:      ref.identityID,
			Domain:          ref.domain,
			PublicKey:       append([]byte(nil), record.publicKey...),
			State:           record.state,
			StateSyncDigest: append([]byte(nil), record.stateSyncDigest...),
		})
	}
	sort.Slice(snapshot.Entries, func(i, j int) bool {
		left, right := snapshot.Entries[i], snapshot.Entries[j]
		if left.Domain.DeploymentVersion != right.Domain.DeploymentVersion {
			return left.Domain.DeploymentVersion < right.Domain.DeploymentVersion
		}
		if left.Domain.ConfigID != right.Domain.ConfigID {
			return left.Domain.ConfigID < right.Domain.ConfigID
		}
		if left.Domain.Epoch != right.Domain.Epoch {
			return left.Domain.Epoch < right.Domain.Epoch
		}
		if left.Domain.Lane != right.Domain.Lane {
			return left.Domain.Lane < right.Domain.Lane
		}
		return left.IdentityID < right.IdentityID
	})
	for nonce := range r.usedNonces {
		snapshot.UsedNonces = append(snapshot.UsedNonces, nonce)
	}
	sort.Strings(snapshot.UsedNonces)
	for domain, identities := range r.exposed {
		ids := make([]uint64, 0, len(identities))
		for identityID := range identities {
			ids = append(ids, identityID)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		snapshot.Exposures = append(snapshot.Exposures, KeyExposureSnapshot{Domain: domain, IdentityIDs: ids})
	}
	sort.Slice(snapshot.Exposures, func(i, j int) bool {
		left, right := snapshot.Exposures[i].Domain, snapshot.Exposures[j].Domain
		if left.DeploymentVersion != right.DeploymentVersion {
			return left.DeploymentVersion < right.DeploymentVersion
		}
		if left.ConfigID != right.ConfigID {
			return left.ConfigID < right.ConfigID
		}
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.Lane < right.Lane
	})
	for domain, bound := range r.faultBounds {
		snapshot.FaultBounds = append(snapshot.FaultBounds, DomainFaultBoundSnapshot{
			Domain:     domain,
			FaultBound: bound,
		})
	}
	sort.Slice(snapshot.FaultBounds, func(i, j int) bool {
		left, right := snapshot.FaultBounds[i].Domain, snapshot.FaultBounds[j].Domain
		if left.DeploymentVersion != right.DeploymentVersion {
			return left.DeploymentVersion < right.DeploymentVersion
		}
		if left.ConfigID != right.ConfigID {
			return left.ConfigID < right.ConfigID
		}
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.Lane < right.Lane
	})
	return snapshot, nil
}

// CompareAndReplace publishes a completely validated staging registry only if
// the live registry still equals the snapshot from which staging began.  It is
// the key-lifecycle counterpart of compare-and-install: a concurrent retained-
// key exposure, cure, or recovery event makes the rotation fail closed instead
// of being lost by replacement.
func (r *KeyRegistry) CompareAndReplace(expected KeyRegistrySnapshot, replacement *KeyRegistry) error {
	if r == nil || replacement == nil {
		return errors.New("key registry compare-and-replace received nil state")
	}
	replacementSnapshot, err := replacement.Snapshot()
	if err != nil {
		return fmt.Errorf("snapshot replacement key registry: %w", err)
	}
	r.mu.RLock()
	authorities := make(map[string]ed25519.PublicKey, len(r.authorities))
	for keyID, publicKey := range r.authorities {
		authorities[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	}
	r.mu.RUnlock()
	validated, err := RestoreKeyRegistry(replacementSnapshot, authorities)
	if err != nil {
		return fmt.Errorf("validate replacement key registry: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	current, err := r.snapshotLocked()
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(current, expected) {
		return errors.New("key registry changed while successor security was staged")
	}
	r.authorities = validated.authorities
	r.keys = validated.keys
	r.usedNonces = validated.usedNonces
	r.exposed = validated.exposed
	r.faultBounds = validated.faultBounds
	return nil
}

// RestoreKeyRegistry reconstructs a public lifecycle registry under the
// bootstrap authority keys. It fails closed on duplicate identities/domains,
// malformed digests, nonce duplication, or impossible lifecycle states.
func RestoreKeyRegistry(snapshot KeyRegistrySnapshot, authorities map[string]ed25519.PublicKey) (*KeyRegistry, error) {
	if snapshot.Version != keyRegistrySnapshotVersion || len(snapshot.Entries) == 0 {
		return nil, errors.New("key registry snapshot has an invalid version or is empty")
	}
	registry := NewKeyRegistry(authorities)
	seen := make(map[keyRef]struct{}, len(snapshot.Entries))
	keyOwners := make(map[string]keyRef, len(snapshot.Entries))
	for _, entry := range snapshot.Entries {
		if entry.Domain.Validate() != nil || len(entry.PublicKey) != ed25519.PublicKeySize || entry.State == types.KeyStateUnknown {
			return nil, errors.New("key registry snapshot contains an invalid entry")
		}
		if len(entry.StateSyncDigest) != 0 && len(entry.StateSyncDigest) != sha256.Size {
			return nil, errors.New("key registry snapshot contains an invalid state-sync digest")
		}
		ref := keyRef{identityID: entry.IdentityID, domain: entry.Domain}
		if _, duplicate := seen[ref]; duplicate {
			return nil, errors.New("key registry snapshot duplicates an identity/domain")
		}
		fingerprint := hex.EncodeToString(entry.PublicKey)
		if owner, duplicate := keyOwners[fingerprint]; duplicate && owner != ref {
			return nil, errors.New("key registry snapshot reuses one consensus key across identities or domains")
		}
		seen[ref] = struct{}{}
		keyOwners[fingerprint] = ref
		registry.keys[ref] = &keyRecord{
			publicKey:       append(ed25519.PublicKey(nil), entry.PublicKey...),
			state:           entry.State,
			stateSyncDigest: append([]byte(nil), entry.StateSyncDigest...),
		}
	}
	for _, nonce := range snapshot.UsedNonces {
		if nonce == "" {
			return nil, errors.New("key registry snapshot contains an empty nonce")
		}
		if _, duplicate := registry.usedNonces[nonce]; duplicate {
			return nil, errors.New("key registry snapshot duplicates a consumed nonce")
		}
		registry.usedNonces[nonce] = struct{}{}
	}
	seenExposureDomains := make(map[types.SigningDomain]struct{}, len(snapshot.Exposures))
	for _, exposure := range snapshot.Exposures {
		if err := exposure.Domain.Validate(); err != nil {
			return nil, errors.New("key registry snapshot contains an invalid exposure domain")
		}
		if _, duplicate := seenExposureDomains[exposure.Domain]; duplicate {
			return nil, errors.New("key registry snapshot duplicates an exposure domain")
		}
		seenExposureDomains[exposure.Domain] = struct{}{}
		set := make(map[uint64]struct{}, len(exposure.IdentityIDs))
		for _, identityID := range exposure.IdentityIDs {
			if _, duplicate := set[identityID]; duplicate {
				return nil, errors.New("key registry snapshot duplicates an exposed identity")
			}
			if _, exists := registry.keys[keyRef{identityID: identityID, domain: exposure.Domain}]; !exists {
				return nil, errors.New("key registry snapshot exposes an unknown identity/domain")
			}
			set[identityID] = struct{}{}
		}
		registry.exposed[exposure.Domain] = set
	}
	seenFaultBoundDomains := make(map[types.SigningDomain]struct{}, len(snapshot.FaultBounds))
	for _, fb := range snapshot.FaultBounds {
		if err := fb.Domain.Validate(); err != nil {
			return nil, errors.New("key registry snapshot contains an invalid fault-bound domain")
		}
		if fb.FaultBound < 0 {
			return nil, errors.New("key registry snapshot contains a negative fault bound")
		}
		if _, duplicate := seenFaultBoundDomains[fb.Domain]; duplicate {
			return nil, errors.New("key registry snapshot duplicates a fault-bound domain")
		}
		seenFaultBoundDomains[fb.Domain] = struct{}{}
		registry.faultBounds[fb.Domain] = fb.FaultBound
	}
	for domain, identities := range registry.exposed {
		if fBound, ok := registry.faultBounds[domain]; ok {
			if len(identities) > fBound {
				return nil, fmt.Errorf("key registry snapshot cumulative exposed keys (%d) exceed certified fault bound (%d) for domain %v", len(identities), fBound, domain)
			}
		}
		for identityID := range identities {
			if record := registry.keys[keyRef{identityID: identityID, domain: domain}]; record != nil && record.state == types.KeyStateInstalledVoting {
				return nil, errors.New("key registry snapshot restores an exposed identity as voting")
			}
		}
	}
	return registry, nil
}

func NewKeyRegistry(authorities map[string]ed25519.PublicKey) *KeyRegistry {
	copyAuthorities := make(map[string]ed25519.PublicKey, len(authorities))
	for id, key := range authorities {
		copyAuthorities[id] = append(ed25519.PublicKey(nil), key...)
	}
	return &KeyRegistry{
		authorities: copyAuthorities,
		keys:        make(map[keyRef]*keyRecord),
		usedNonces:  make(map[string]struct{}),
		exposed:     make(map[types.SigningDomain]map[uint64]struct{}),
		faultBounds: make(map[types.SigningDomain]int),
	}
}

func (r *KeyRegistry) InstallGenesis(identityID uint64, domain types.SigningDomain, publicKey ed25519.PublicKey) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return errors.New("genesis public key is invalid")
	}
	if err := domain.Validate(); err != nil {
		return err
	}
	ref := keyRef{identityID: identityID, domain: domain}
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.keys[ref]; ok {
		if bytes.Equal(existing.publicKey, publicKey) && existing.state == types.KeyStateInstalledVoting {
			return nil
		}
		return errors.New("a different key is already bound to this identity and domain")
	}
	if owner, reused := r.publicKeyOwnerLocked(publicKey); reused && owner != ref {
		return errors.New("genesis consensus key is already owned by another identity or signing domain")
	}
	r.keys[ref] = &keyRecord{publicKey: append(ed25519.PublicKey(nil), publicKey...), state: types.KeyStateInstalledVoting}
	return nil
}

func (r *KeyRegistry) publicKeyOwnerLocked(publicKey []byte) (keyRef, bool) {
	for ref, record := range r.keys {
		if record != nil && bytes.Equal(record.publicKey, publicKey) {
			return ref, true
		}
	}
	return keyRef{}, false
}

func (r *KeyRegistry) transition(identityID uint64, domain types.SigningDomain, from, to types.ReplicaKeyState) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record, ok := r.keys[keyRef{identityID: identityID, domain: domain}]
	if !ok || record.state != from {
		return fmt.Errorf("key lifecycle transition %s -> %s is not enabled", from, to)
	}
	record.state = to
	return nil
}

func (r *KeyRegistry) MarkCompromised(identityID uint64, domain types.SigningDomain) error {
	if err := r.RecordExposure(identityID, domain); err != nil {
		return err
	}
	return r.transition(identityID, domain, types.KeyStateInstalledVoting, types.KeyStateCompromised)
}

// RecordExposure charges an identity to the cumulative domain exposure set.
// It is intentionally separate from the lifecycle state transition so an
// operator/fault injector can record retained-key compromise even after active
// control has been released.  It never lowers a certified budget by itself.
func (r *KeyRegistry) RecordExposure(identityID uint64, domain types.SigningDomain) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	if err := domain.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.keys[keyRef{identityID: identityID, domain: domain}]; !exists {
		return errors.New("cannot expose an unknown identity/domain")
	}
	if r.exposed[domain] == nil {
		r.exposed[domain] = make(map[uint64]struct{})
	}
	if _, already := r.exposed[domain][identityID]; already {
		return nil
	}
	if fBound, ok := r.faultBounds[domain]; ok {
		if len(r.exposed[domain])+1 > fBound {
			return fmt.Errorf("crypto: cumulative exposed keys (%d) exceed certified fault bound (%d) for domain %v", len(r.exposed[domain])+1, fBound, domain)
		}
	}
	r.exposed[domain][identityID] = struct{}{}
	return nil
}

// SetFaultBound establishes the certified maximum tolerated fault bound f
// for a signing domain. If the domain's current cumulative exposed keys
// already exceed this bound, an error is returned.
func (r *KeyRegistry) SetFaultBound(domain types.SigningDomain, bound int) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	if err := domain.Validate(); err != nil {
		return err
	}
	if bound < 0 {
		return errors.New("fault bound cannot be negative")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.exposed[domain]) > bound {
		return fmt.Errorf("crypto: cumulative exposed keys (%d) exceed requested fault bound (%d) for domain %v", len(r.exposed[domain]), bound, domain)
	}
	if r.faultBounds == nil {
		r.faultBounds = make(map[types.SigningDomain]int)
	}
	r.faultBounds[domain] = bound
	return nil
}

// FaultBound returns the certified fault bound for a signing domain if configured.
func (r *KeyRegistry) FaultBound(domain types.SigningDomain) (int, bool) {
	if r == nil {
		return 0, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	bound, ok := r.faultBounds[domain]
	return bound, ok
}

// ExposedCount returns the current cumulative exposed key count for a signing domain.
func (r *KeyRegistry) ExposedCount(domain types.SigningDomain) int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.exposed[domain])
}

// ExposedIdentities returns the cumulative exposed set for one domain.
func (r *KeyRegistry) ExposedIdentities(domain types.SigningDomain) []uint64 {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]uint64, 0, len(r.exposed[domain]))
	for identityID := range r.exposed[domain] {
		ids = append(ids, identityID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func (r *KeyRegistry) IsExposed(identityID uint64, domain types.SigningDomain) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, exposed := r.exposed[domain][identityID]
	return exposed
}

func (r *KeyRegistry) ReleaseToCured(identityID uint64, domain types.SigningDomain) error {
	return r.transition(identityID, domain, types.KeyStateCompromised, types.KeyStateCuredNonVoting)
}

func (r *KeyRegistry) RecordStateSync(identityID uint64, domain types.SigningDomain, stateSyncDigest []byte) error {
	if r == nil || len(stateSyncDigest) != sha256.Size {
		return errors.New("state-sync digest is invalid")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	record, ok := r.keys[keyRef{identityID: identityID, domain: domain}]
	if !ok || record.state != types.KeyStateCuredNonVoting {
		return errors.New("state sync is allowed only for a cured non-voting key")
	}
	record.stateSyncDigest = append([]byte(nil), stateSyncDigest...)
	record.state = types.KeyStateStateSynced
	return nil
}

func (r *KeyRegistry) validateRecoveryEvidence(recovery types.RecoveryCertificate, epochKey types.EpochKeyCertificate) (string, keyRef, keyRef, error) {
	if r == nil {
		return "", keyRef{}, keyRef{}, errors.New("key registry is nil")
	}
	r.mu.RLock()
	authorities := make(map[string]ed25519.PublicKey, len(r.authorities))
	for keyID, publicKey := range r.authorities {
		authorities[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	}
	r.mu.RUnlock()
	if !types.VerifyRecoveryCertificate(recovery, authorities) || !types.VerifyEpochKeyCertificate(epochKey, authorities) {
		return "", keyRef{}, keyRef{}, errors.New("recovery or epoch-key authority signature is invalid")
	}
	if recovery.IdentityID != epochKey.IdentityID || recovery.OldDomain != epochKey.OldDomain || recovery.NewDomain != epochKey.NewDomain ||
		!bytes.Equal(recovery.RecoveryNonce, epochKey.RecoveryNonce) ||
		!bytes.Equal(recovery.StateSyncDigest, epochKey.StateSyncDigest) ||
		!bytes.Equal(recovery.AuthorizationQCDigest, epochKey.AuthorizationQCDigest) ||
		!bytes.Equal(recovery.GBCDigest, epochKey.GBCDigest) {
		return "", keyRef{}, keyRef{}, errors.New("recovery and epoch-key certificates bind different transitions")
	}
	recoveryDigest := types.RecoveryCertificateDigest(recovery)
	if len(epochKey.RecoveryDigest) != sha256.Size || !bytes.Equal(recoveryDigest[:], epochKey.RecoveryDigest) {
		return "", keyRef{}, keyRef{}, errors.New("epoch-key certificate does not bind the signed recovery certificate")
	}
	newKeyDigest := sha256.Sum256(epochKey.PublicKey)
	if !bytes.Equal(newKeyDigest[:], recovery.NewKeyDigest) {
		return "", keyRef{}, keyRef{}, errors.New("epoch-key certificate substitutes a different new key")
	}
	nonceKey := hex.EncodeToString(recovery.RecoveryNonce)
	oldRef := keyRef{identityID: recovery.IdentityID, domain: recovery.OldDomain}
	newRef := keyRef{identityID: recovery.IdentityID, domain: recovery.NewDomain}
	return nonceKey, oldRef, newRef, nil
}

func (r *KeyRegistry) installRecoveredKey(recovery types.RecoveryCertificate, epochKey types.EpochKeyCertificate, advanceLifecycle bool) error {
	nonceKey, oldRef, newRef, err := r.validateRecoveryEvidence(recovery, epochKey)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, used := r.usedNonces[nonceKey]; used {
		return errors.New("recovery nonce has already been consumed")
	}
	oldRecord, ok := r.keys[oldRef]
	if !ok {
		return errors.New("recovery references an unknown old identity/domain")
	}
	if advanceLifecycle {
		switch oldRecord.state {
		case types.KeyStateInstalledVoting, types.KeyStateCompromised, types.KeyStateCuredNonVoting, types.KeyStateStateSynced:
		default:
			return errors.New("certified recovery cannot advance the current key lifecycle state")
		}
	} else if oldRecord.state != types.KeyStateStateSynced {
		return errors.New("cured identity lacks the bound state-sync evidence")
	}
	if oldRecord.state == types.KeyStateStateSynced && !bytes.Equal(oldRecord.stateSyncDigest, recovery.StateSyncDigest) {
		return errors.New("cured identity lacks the bound state-sync evidence")
	}
	oldKeyDigest := sha256.Sum256(oldRecord.publicKey)
	if !bytes.Equal(oldKeyDigest[:], recovery.OldKeyDigest) {
		return errors.New("recovery certificate does not bind the installed old key")
	}
	if bytes.Equal(oldRecord.publicKey, epochKey.PublicKey) {
		return errors.New("recovery must rotate away from the exposed key")
	}
	if _, exists := r.keys[newRef]; exists {
		return errors.New("successor-domain key is already installed")
	}
	if owner, reused := r.publicKeyOwnerLocked(epochKey.PublicKey); reused && owner != newRef {
		return errors.New("recovered successor key is already owned by another identity or signing domain")
	}
	if advanceLifecycle {
		if r.exposed[recovery.OldDomain] == nil {
			r.exposed[recovery.OldDomain] = make(map[uint64]struct{})
		}
		r.exposed[recovery.OldDomain][recovery.IdentityID] = struct{}{}
		oldRecord.state = types.KeyStateStateSynced
		oldRecord.stateSyncDigest = append([]byte(nil), recovery.StateSyncDigest...)
	} else if _, exposed := r.exposed[recovery.OldDomain][recovery.IdentityID]; !exposed {
		return errors.New("recovered identity is missing cumulative exposure accounting")
	}
	r.keys[newRef] = &keyRecord{publicKey: append(ed25519.PublicKey(nil), epochKey.PublicKey...), state: types.KeyStateRekeyCertified, stateSyncDigest: append([]byte(nil), epochKey.StateSyncDigest...)}
	r.usedNonces[nonceKey] = struct{}{}
	return nil
}

// InstallRecoveredKey completes a recovery whose explicit lifecycle steps have
// already reached StateSynced. Callers processing one self-contained certified
// transition on an isolated staging registry should use
// AdvanceRecoveryAndInstall instead.
func (r *KeyRegistry) InstallRecoveredKey(recovery types.RecoveryCertificate, epochKey types.EpochKeyCertificate) error {
	return r.installRecoveredKey(recovery, epochKey, false)
}

// AdvanceRecoveryAndInstall applies the complete certified recovery state
// machine and stages the successor-domain key under one registry lock. It is
// intended for an isolated clone: a caller publishes that clone only after the
// surrounding multi-lane or committee transition has fully validated.
func (r *KeyRegistry) AdvanceRecoveryAndInstall(recovery types.RecoveryCertificate, epochKey types.EpochKeyCertificate) error {
	return r.installRecoveredKey(recovery, epochKey, true)
}

// InstallSuccessorKeys atomically stages authority-certified keys for a fresh
// or non-compromised carry-over identity. Cured identities must use
// InstallRecoveredKey, which additionally checks clean recovery evidence.
// Staging never grants voting power; ActivateSuccessorDomain is the only
// operation that publishes the new domain.
func (r *KeyRegistry) InstallSuccessorKeys(certificates []types.EpochKeyCertificate) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	if len(certificates) == 0 {
		return errors.New("successor key batch is empty")
	}
	for _, certificate := range certificates {
		if !types.VerifyEpochKeyCertificate(certificate, r.authorities) {
			return fmt.Errorf("successor key certificate for identity %d is invalid", certificate.IdentityID)
		}
		if len(certificate.RecoveryDigest) != 0 {
			return fmt.Errorf("identity %d requires the recovered-key path", certificate.IdentityID)
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	type staged struct {
		ref      keyRef
		record   *keyRecord
		nonceKey string
		identity uint64
	}
	pending := make([]staged, 0, len(certificates))
	seenRefs := make(map[keyRef]struct{}, len(certificates))
	seenNonces := make(map[string]struct{}, len(certificates))
	seenPublicKeys := make(map[string]keyRef, len(certificates))
	for _, certificate := range certificates {
		nonceKey := hex.EncodeToString(certificate.RecoveryNonce)
		if _, used := r.usedNonces[nonceKey]; used {
			return fmt.Errorf("successor key nonce for identity %d has already been consumed", certificate.IdentityID)
		}
		if _, duplicate := seenNonces[nonceKey]; duplicate {
			return errors.New("successor key batch reuses a provisioning nonce")
		}
		seenNonces[nonceKey] = struct{}{}
		oldRef := keyRef{identityID: certificate.IdentityID, domain: certificate.OldDomain}
		if _, exposed := r.exposed[certificate.OldDomain][certificate.IdentityID]; exposed {
			return fmt.Errorf("identity %d has retained-key exposure and requires the recovered-key path", certificate.IdentityID)
		}
		if oldRecord, exists := r.keys[oldRef]; exists {
			if oldRecord.state != types.KeyStateInstalledVoting {
				return fmt.Errorf("identity %d is not eligible for non-recovery key rotation", certificate.IdentityID)
			}
			if bytes.Equal(oldRecord.publicKey, certificate.PublicKey) {
				return fmt.Errorf("identity %d reused its predecessor-domain key", certificate.IdentityID)
			}
		}
		newRef := keyRef{identityID: certificate.IdentityID, domain: certificate.NewDomain}
		if _, duplicate := seenRefs[newRef]; duplicate {
			return fmt.Errorf("successor key batch duplicates identity %d", certificate.IdentityID)
		}
		seenRefs[newRef] = struct{}{}
		if _, exists := r.keys[newRef]; exists {
			return fmt.Errorf("successor-domain key for identity %d is already installed", certificate.IdentityID)
		}
		if owner, reused := r.publicKeyOwnerLocked(certificate.PublicKey); reused && owner != newRef {
			return fmt.Errorf("successor key for identity %d is already owned by another identity or signing domain", certificate.IdentityID)
		}
		fingerprint := hex.EncodeToString(certificate.PublicKey)
		if owner, duplicate := seenPublicKeys[fingerprint]; duplicate && owner != newRef {
			return errors.New("successor key batch reuses one consensus key across identities")
		}
		seenPublicKeys[fingerprint] = newRef
		pending = append(pending, staged{
			ref: newRef,
			record: &keyRecord{
				publicKey:       append(ed25519.PublicKey(nil), certificate.PublicKey...),
				state:           types.KeyStateRekeyCertified,
				stateSyncDigest: append([]byte(nil), certificate.StateSyncDigest...),
			},
			nonceKey: nonceKey,
			identity: certificate.IdentityID,
		})
	}
	for _, item := range pending {
		r.keys[item.ref] = item.record
		r.usedNonces[item.nonceKey] = struct{}{}
	}
	return nil
}

func (r *KeyRegistry) InstallSuccessorKey(certificate types.EpochKeyCertificate) error {
	return r.InstallSuccessorKeys([]types.EpochKeyCertificate{certificate})
}

// ActivateSuccessorDomain is the local atomic key-installation point. Every
// successor member must already have a RekeyCertified key. Only after the
// complete set is present are predecessor keys fenced to historical-only and
// successor keys granted voting authority.
func (r *KeyRegistry) ActivateSuccessorDomain(oldDomain, newDomain types.SigningDomain, successorMembers []uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.validateSuccessorDomainLocked(oldDomain, newDomain, successorMembers); err != nil {
		return err
	}
	for ref, record := range r.keys {
		if ref.domain == oldDomain && record.state == types.KeyStateInstalledVoting {
			record.state = types.KeyStateHistoricalOnly
		}
	}
	for _, identityID := range successorMembers {
		r.keys[keyRef{identityID: identityID, domain: newDomain}].state = types.KeyStateInstalledVoting
	}
	return nil
}

func (r *KeyRegistry) ValidateSuccessorDomain(oldDomain, newDomain types.SigningDomain, successorMembers []uint64) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.validateSuccessorDomainLocked(oldDomain, newDomain, successorMembers)
}

func (r *KeyRegistry) validateSuccessorDomainLocked(oldDomain, newDomain types.SigningDomain, successorMembers []uint64) error {
	if !newDomain.IsSuccessorOf(oldDomain) {
		return errors.New("key registry received an invalid successor domain")
	}
	if len(successorMembers) == 0 {
		return errors.New("successor domain has no members")
	}
	fBound, hasBound := r.faultBounds[newDomain]
	if !hasBound {
		fBound = (len(successorMembers) - 1) / 3
		if r.faultBounds == nil {
			r.faultBounds = make(map[types.SigningDomain]int)
		}
		r.faultBounds[newDomain] = fBound
	}
	if len(r.exposed[newDomain]) > fBound {
		return fmt.Errorf("crypto: successor domain cumulative exposed keys (%d) exceed certified fault bound (%d)", len(r.exposed[newDomain]), fBound)
	}
	seen := make(map[uint64]struct{}, len(successorMembers))
	for _, identityID := range successorMembers {
		if _, duplicate := seen[identityID]; duplicate {
			return fmt.Errorf("successor domain duplicates identity %d", identityID)
		}
		seen[identityID] = struct{}{}
		record, exists := r.keys[keyRef{identityID: identityID, domain: newDomain}]
		if !exists || record.state != types.KeyStateRekeyCertified || len(record.stateSyncDigest) != sha256.Size {
			return fmt.Errorf("identity %d lacks a state-bound certified successor key", identityID)
		}
		if exposedOld, ok := r.exposed[oldDomain]; ok && len(exposedOld) > 0 {
			for exposedID := range exposedOld {
				if oldRecord, hasOld := r.keys[keyRef{identityID: exposedID, domain: oldDomain}]; hasOld && oldRecord != nil {
					if bytes.Equal(record.publicKey, oldRecord.publicKey) {
						return fmt.Errorf("crypto: successor member %d reuses key exposed in old domain by identity %d", identityID, exposedID)
					}
				}
			}
		}
	}
	return nil
}

func (r *KeyRegistry) ActivateRecoveredKey(identityID uint64, domain types.SigningDomain) error {
	return r.transition(identityID, domain, types.KeyStateRekeyCertified, types.KeyStateInstalledVoting)
}

// DeregisterSigner revokes active voting authority from an identity in the specified
// domain and transitions its state to KeyStateHistoricalOnly, preventing stale or mobile
// Byzantine keys from participating in consensus voting.
func (r *KeyRegistry) DeregisterSigner(identityID uint64, domain types.SigningDomain) error {
	if r == nil {
		return errors.New("key registry is nil")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ref := keyRef{identityID: identityID, domain: domain}
	record, ok := r.keys[ref]
	if !ok {
		return errors.New("signer not registered")
	}
	record.state = types.KeyStateHistoricalOnly
	return nil
}

func (r *KeyRegistry) State(identityID uint64, domain types.SigningDomain) types.ReplicaKeyState {
	if r == nil {
		return types.KeyStateUnknown
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	record, ok := r.keys[keyRef{identityID: identityID, domain: domain}]
	if !ok {
		return types.KeyStateUnknown
	}
	return record.state
}

func (r *KeyRegistry) ResolvePublicKey(identityID uint64, domain types.SigningDomain) (ed25519.PublicKey, types.ReplicaKeyState, bool) {
	if r == nil || domain.Validate() != nil {
		return nil, types.KeyStateUnknown, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	record, ok := r.keys[keyRef{identityID: identityID, domain: domain}]
	if !ok {
		return nil, types.KeyStateUnknown, false
	}
	return append(ed25519.PublicKey(nil), record.publicKey...), record.state, true
}

func (r *KeyRegistry) CanVote(identityID uint64, domain types.SigningDomain) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if set, ok := r.exposed[domain]; ok {
		if _, exposed := set[identityID]; exposed {
			return false
		}
	}
	if fBound, ok := r.faultBounds[domain]; ok && len(r.exposed[domain]) > fBound {
		return false
	}
	record, ok := r.keys[keyRef{identityID: identityID, domain: domain}]
	if !ok {
		return false
	}
	return record.state == types.KeyStateInstalledVoting
}

func (r *KeyRegistry) VerifyHistorical(expectedDomain types.SigningDomain, purpose types.SigningPurpose, payload []byte, signature types.DomainSignature) bool {
	if r == nil || expectedDomain.Validate() != nil || signature.Domain != expectedDomain || signature.Purpose != purpose {
		return false
	}
	bytesToVerify, err := types.DomainSigningBytes(expectedDomain, purpose, payload)
	if err != nil {
		return false
	}
	r.mu.RLock()
	record, ok := r.keys[keyRef{identityID: signature.SignerID, domain: expectedDomain}]
	if !ok {
		r.mu.RUnlock()
		return false
	}
	publicKey := append(ed25519.PublicKey(nil), record.publicKey...)
	r.mu.RUnlock()
	return len(signature.Signature) == ed25519.SignatureSize && ed25519.Verify(publicKey, bytesToVerify, signature.Signature)
}

func (r *KeyRegistry) VerifyVoting(expectedDomain types.SigningDomain, purpose types.SigningPurpose, payload []byte, signature types.DomainSignature) bool {
	if r.IsExposed(signature.SignerID, expectedDomain) || !r.CanVote(signature.SignerID, expectedDomain) {
		return false
	}
	return r.VerifyHistorical(expectedDomain, purpose, payload, signature)
}

// VerifyCertified accepts a key that is staged for the successor domain or is
// already installed. It is used for readiness/bridge statements only; callers
// must never treat success here as permission to emit a consensus vote.
func (r *KeyRegistry) VerifyCertified(expectedDomain types.SigningDomain, purpose types.SigningPurpose, payload []byte, signature types.DomainSignature) bool {
	state := r.State(signature.SignerID, expectedDomain)
	if r.IsExposed(signature.SignerID, expectedDomain) || (state != types.KeyStateRekeyCertified && state != types.KeyStateInstalledVoting) {
		return false
	}
	return r.VerifyHistorical(expectedDomain, purpose, payload, signature)
}

func (r *KeyRegistry) VerifyQuorum(expectedDomain types.SigningDomain, purpose types.SigningPurpose, payload []byte, signatures []types.DomainSignature, quorum int) bool {
	if r == nil || quorum <= 0 {
		return false
	}
	seen := make(map[uint64]struct{}, len(signatures))
	for _, signature := range signatures {
		if _, duplicate := seen[signature.SignerID]; duplicate {
			continue
		}
		if r.VerifyVoting(expectedDomain, purpose, payload, signature) {
			seen[signature.SignerID] = struct{}{}
		}
	}
	return len(seen) >= quorum
}

// VerifyHistoricalQuorum rechecks a certificate after its signing domain has
// been durably closed. It authenticates an existing certificate only; unlike
// VerifyVoting it cannot authorize creation of a new vote.
func (r *KeyRegistry) VerifyHistoricalQuorum(expectedDomain types.SigningDomain, purpose types.SigningPurpose, payload []byte, signatures []types.DomainSignature, quorum int) bool {
	if r == nil || quorum <= 0 {
		return false
	}
	seen := make(map[uint64]struct{}, len(signatures))
	for _, signature := range signatures {
		if _, duplicate := seen[signature.SignerID]; duplicate {
			continue
		}
		if r.VerifyHistorical(expectedDomain, purpose, payload, signature) {
			seen[signature.SignerID] = struct{}{}
		}
	}
	return len(seen) >= quorum
}

func (r *KeyRegistry) VerifyCertifiedQuorum(expectedDomain types.SigningDomain, purpose types.SigningPurpose, payload []byte, signatures []types.DomainSignature, quorum int) bool {
	if r == nil || quorum <= 0 {
		return false
	}
	seen := make(map[uint64]struct{}, len(signatures))
	for _, signature := range signatures {
		if _, duplicate := seen[signature.SignerID]; duplicate {
			continue
		}
		if r.VerifyCertified(expectedDomain, purpose, payload, signature) {
			seen[signature.SignerID] = struct{}{}
		}
	}
	return len(seen) >= quorum
}

// VerifyStateSyncCertificate checks the old-domain quorum statement used to
// authorize one successor identity's snapshot. It deliberately requires
// currently voting old-domain keys; historical-only or cured keys cannot
// create new state-sync authority after their domain has closed.
func (r *KeyRegistry) VerifyStateSyncCertificate(certificate types.StateSyncCertificate, oldMembers []uint64, expectedQuorum int) bool {
	return r.VerifyStateSyncWitnessQuorum(certificate, oldMembers, expectedQuorum) && r.VerifyStateSyncTargetAcknowledgement(certificate)
}

// VerifyStateSyncTargetAcknowledgement checks the successor-domain readiness
// statement. The successor key may be RekeyCertified; this signature is not a
// consensus vote and does not grant InstalledVoting authority.
func (r *KeyRegistry) VerifyStateSyncTargetAcknowledgement(certificate types.StateSyncCertificate) bool {
	if r == nil || types.ValidateStateSyncCertificateShape(certificate) != nil {
		return false
	}
	acknowledgementPayload, err := types.StateSyncAcknowledgementSigningBytes(types.StateSyncAcknowledgementForCertificate(certificate))
	return err == nil && r.VerifyCertified(certificate.NewDomain, types.SigningPurposeStateSyncAck, acknowledgementPayload, certificate.TargetAcknowledgement)
}

// VerifyStateSyncWitnessQuorum checks only the old-configuration quorum. It is
// used while a rotation transaction is still staging successor keys; callers
// must separately verify the target acknowledgement before installation.
func (r *KeyRegistry) VerifyStateSyncWitnessQuorum(certificate types.StateSyncCertificate, oldMembers []uint64, expectedQuorum int) bool {
	if r == nil || expectedQuorum <= 0 || certificate.Quorum != expectedQuorum || types.ValidateStateSyncCertificateShape(certificate) != nil {
		return false
	}
	payload, err := types.StateSyncCertificateSigningBytes(certificate)
	if err != nil {
		return false
	}
	allowed := make(map[uint64]struct{}, len(oldMembers))
	for _, identityID := range oldMembers {
		if _, duplicate := allowed[identityID]; duplicate {
			return false
		}
		allowed[identityID] = struct{}{}
	}
	seen := make(map[uint64]struct{}, len(certificate.Signatures))
	for _, signature := range certificate.Signatures {
		if _, member := allowed[signature.SignerID]; !member {
			return false
		}
		if _, duplicate := seen[signature.SignerID]; duplicate {
			return false
		}
		if !r.VerifyVoting(certificate.OldDomain, types.SigningPurposeStateSync, payload, signature) {
			return false
		}
		seen[signature.SignerID] = struct{}{}
	}
	return len(seen) >= expectedQuorum
}

// VerifyStateSyncWitnessQuorumV2 verifies the exact canonical statement and
// the old-domain witness quorum for the production V2 state-sync path.  The
// legacy StateSyncCertificate verifier above remains available only for
// historical/test fixtures; it is deliberately not used by this entry point.
func (r *KeyRegistry) VerifyStateSyncWitnessQuorumV2(statement types.StateSyncStatementV2, signatures []types.DomainSignature, oldMembers []uint64, expectedQuorum int) bool {
	return r.verifyStateSyncWitnessQuorumV2(statement, signatures, oldMembers, expectedQuorum, false)
}

// VerifyHistoricalStateSyncWitnessQuorumV2 rechecks the old-domain witness
// shares of a durable V2 certificate after that domain has been closed.  It
// deliberately uses VerifyHistorical rather than VerifyVoting: replaying an
// already persisted certificate must not require, or restore, InstalledVoting
// state for the predecessor keys.
func (r *KeyRegistry) VerifyHistoricalStateSyncWitnessQuorumV2(statement types.StateSyncStatementV2, signatures []types.DomainSignature, oldMembers []uint64, expectedQuorum int) bool {
	return r.verifyStateSyncWitnessQuorumV2(statement, signatures, oldMembers, expectedQuorum, true)
}

func (r *KeyRegistry) verifyStateSyncWitnessQuorumV2(statement types.StateSyncStatementV2, signatures []types.DomainSignature, oldMembers []uint64, expectedQuorum int, historical bool) bool {
	if r == nil || expectedQuorum <= 0 {
		return false
	}
	if err := types.ValidateStateSyncStatementV2Signers(statement, signatures, oldMembers, expectedQuorum); err != nil {
		return false
	}
	payload, err := types.StateSyncStatementV2SigningBytes(statement)
	if err != nil {
		return false
	}
	seen := make(map[uint64]struct{}, len(signatures))
	for _, signature := range signatures {
		if _, duplicate := seen[signature.SignerID]; duplicate {
			return false
		}
		var verified bool
		if historical {
			verified = r.VerifyHistorical(statement.OldDomain, types.SigningPurposeStateSync, payload, signature)
		} else {
			verified = r.VerifyVoting(statement.OldDomain, types.SigningPurposeStateSync, payload, signature)
		}
		if !verified {
			return false
		}
		seen[signature.SignerID] = struct{}{}
	}
	return len(seen) >= expectedQuorum
}

// VerifyStateSyncTargetAcknowledgementV2 checks a successor-domain readiness
// signature over the V2 statement digest.  It never grants voting authority.
func (r *KeyRegistry) VerifyStateSyncTargetAcknowledgementV2(statement types.StateSyncStatementV2, acknowledgement types.DomainSignature) bool {
	if r == nil || types.ValidateStateSyncStatementV2Acknowledgement(statement, acknowledgement) != nil {
		return false
	}
	payload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
	if err != nil {
		return false
	}
	return r.VerifyCertified(statement.NewDomain, types.SigningPurposeStateSyncAck, payload, acknowledgement)
}

// VerifyStateSyncReceiptV2 checks the durable receipt's exact statement/root
// binding and then verifies the acknowledgement embedded in that receipt.
// Durable=false is rejected in this production verifier: a receipt is the
// evidence that compare-and-install completed before readiness was emitted.
func (r *KeyRegistry) VerifyStateSyncReceiptV2(statement types.StateSyncStatementV2, receipt types.StateSyncReceiptV2) bool {
	if r == nil || !receipt.Durable || receipt.ValidateFor(statement) != nil {
		return false
	}
	return r.VerifyStateSyncTargetAcknowledgementV2(statement, receipt.TargetAcknowledgement)
}

// VerifyStateSyncCertificateV2 verifies the complete production state-sync
// object: exact statement shape, old-member distinct quorum, successor
// acknowledgement, and the target's durable receipt.  The expected quorum is
// checked independently of the self-described certificate field.
func (r *KeyRegistry) VerifyStateSyncCertificateV2(certificate types.StateSyncCertificateV2, oldMembers []uint64, expectedQuorum int) bool {
	if r == nil || expectedQuorum <= 0 || certificate.Quorum != expectedQuorum {
		return false
	}
	if types.ValidateStateSyncCertificateV2Shape(certificate) != nil {
		return false
	}
	if !r.VerifyStateSyncWitnessQuorumV2(certificate.Statement, certificate.Signatures, oldMembers, expectedQuorum) {
		return false
	}
	if !r.VerifyStateSyncTargetAcknowledgementV2(certificate.Statement, certificate.TargetAcknowledgement) {
		return false
	}
	return r.VerifyStateSyncReceiptV2(certificate.Statement, certificate.Receipt)
}

// VerifyHistoricalStateSyncCertificateV2 verifies a durable V2 certificate
// during replay/recovery after the old signing domain has been fenced.  The
// old-domain witness quorum is historical-only; the successor acknowledgement
// remains a certified readiness signature and never grants voting authority.
// This method is pure verification and cannot transition any key to
// InstalledVoting.
func (r *KeyRegistry) VerifyHistoricalStateSyncCertificateV2(certificate types.StateSyncCertificateV2, oldMembers []uint64, expectedQuorum int) bool {
	if r == nil || expectedQuorum <= 0 || certificate.Quorum != expectedQuorum {
		return false
	}
	if types.ValidateStateSyncCertificateV2Shape(certificate) != nil {
		return false
	}
	if !r.VerifyHistoricalStateSyncWitnessQuorumV2(certificate.Statement, certificate.Signatures, oldMembers, expectedQuorum) {
		return false
	}
	if !r.VerifyStateSyncTargetAcknowledgementV2(certificate.Statement, certificate.TargetAcknowledgement) {
		return false
	}
	return r.VerifyStateSyncReceiptV2(certificate.Statement, certificate.Receipt)
}

// VerifyStateSyncCertificateV2WithAuthorityContext verifies a live V2
// certificate against the transition/commit context reconstructed by the
// caller's installed authority.  The certificate is not allowed to supply
// its own expected statement or quorum.
func (r *KeyRegistry) VerifyStateSyncCertificateV2WithAuthorityContext(certificate types.StateSyncCertificateV2, context types.StateSyncAuthorityContextV2) bool {
	expected, err := context.CanonicalStatement()
	if err != nil || certificate.Quorum != context.ExpectedQuorum || !types.EqualStateSyncStatementV2(certificate.Statement, expected) {
		return false
	}
	return r.VerifyStateSyncCertificateV2(certificate, context.OldMembers, context.ExpectedQuorum)
}

// VerifyHistoricalStateSyncCertificateV2WithAuthorityContext is the replay
// counterpart.  It uses the historical old-domain verifier but keeps the
// same verifier-owned authoritative tuple and never restores voting state.
func (r *KeyRegistry) VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(certificate types.StateSyncCertificateV2, context types.StateSyncAuthorityContextV2) bool {
	expected, err := context.CanonicalStatement()
	if err != nil || certificate.Quorum != context.ExpectedQuorum || !types.EqualStateSyncStatementV2(certificate.Statement, expected) {
		return false
	}
	return r.VerifyHistoricalStateSyncCertificateV2(certificate, context.OldMembers, context.ExpectedQuorum)
}

// VerifyStateSyncV2 is the concise production-facing alias used by GBC and
// reconfiguration callers.
func (r *KeyRegistry) VerifyStateSyncV2(certificate types.StateSyncCertificateV2, oldMembers []uint64, expectedQuorum int) bool {
	return r.VerifyStateSyncCertificateV2(certificate, oldMembers, expectedQuorum)
}

// VerifyProductionStateSyncCertificate rejects a legacy envelope outright and
// verifies only an explicit V2 payload.  This is the guard that production
// activation code should call; VerifyStateSyncCertificate is retained for
// compatibility tests and old evidence migration tooling.
func (r *KeyRegistry) VerifyProductionStateSyncCertificate(certificate types.StateSyncCertificate, oldMembers []uint64, expectedQuorum int) bool {
	v2, err := certificate.V2Certificate()
	if err != nil {
		return false
	}
	return r.VerifyStateSyncCertificateV2(v2, oldMembers, expectedQuorum)
}

// VerifyProductionStateSyncCertificateWithAuthorityContext is the explicit
// production envelope entry point.  It rejects legacy-only envelopes and
// binds the V2 certificate to the verifier-owned transition context.
func (r *KeyRegistry) VerifyProductionStateSyncCertificateWithAuthorityContext(certificate types.StateSyncCertificate, context types.StateSyncAuthorityContextV2) bool {
	v2, err := certificate.V2Certificate()
	if err != nil {
		return false
	}
	return r.VerifyStateSyncCertificateV2WithAuthorityContext(v2, context)
}

// VerifyHistoricalProductionStateSyncCertificate is the compatibility-
// envelope entry point for replay/recovery.  It rejects legacy-only envelopes
// and verifies an explicit durable V2 certificate without treating old
// historical keys as live voting keys.
func (r *KeyRegistry) VerifyHistoricalProductionStateSyncCertificate(certificate types.StateSyncCertificate, oldMembers []uint64, expectedQuorum int) bool {
	v2, err := certificate.V2Certificate()
	if err != nil {
		return false
	}
	return r.VerifyHistoricalStateSyncCertificateV2(v2, oldMembers, expectedQuorum)
}

// VerifyHistoricalProductionStateSyncCertificateWithAuthorityContext is the
// historical explicit-V2 envelope entry point with authoritative context.
func (r *KeyRegistry) VerifyHistoricalProductionStateSyncCertificateWithAuthorityContext(certificate types.StateSyncCertificate, context types.StateSyncAuthorityContextV2) bool {
	v2, err := certificate.V2Certificate()
	if err != nil {
		return false
	}
	return r.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(v2, context)
}
