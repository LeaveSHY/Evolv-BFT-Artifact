package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/consensus/viewchange"
	"evolvbft/evolvbft/types"
)

// GBCLane is reserved for GBC metadata and is distinct from every data-plane lane.
const GBCLane = reconfig.GBCLane

// GBCCommitCertificate is shared with the activation state machine so a local
// metadata record cannot be confused with a quorum-certified record.
type GBCCommitCertificate = reconfig.GBCCommitCertificate

// MetadataSource identifies the provenance of a metadata record.
type MetadataSource string

const (
	MetadataSourceCertifiedGBC  MetadataSource = "certified-gbc"
	MetadataSourceLocalFallback MetadataSource = "local-fallback"
)

// GBCCommitteeConfig is an independent committee configuration.  It is
// bootstrapped by genesis and rotated only by a certificate from the previous
// GBC committee; it is not derived from data-plane leaders.
type GBCCommitteeConfig struct {
	Version       uint64
	MemberIDs     []uint64
	Faults        int
	Quorum        int
	GenesisDigest []byte
	// PublicKeys is populated by the production bootstrap manifest.  Keeping
	// it optional preserves structural test doubles, while a non-empty map
	// makes ValidCertificate perform the cryptographic re-check at activation.
	PublicKeys map[uint64][]byte
}

func NewGenesisCommitteeConfig(memberIDs []uint64, faults int) (GBCCommitteeConfig, error) {
	cfg := GBCCommitteeConfig{Version: 0, MemberIDs: append([]uint64(nil), memberIDs...), Faults: faults}
	sort.Slice(cfg.MemberIDs, func(i, j int) bool { return cfg.MemberIDs[i] < cfg.MemberIDs[j] })
	cfg.Quorum = committeeQuorum(len(cfg.MemberIDs), faults)
	if err := cfg.Validate(); err != nil {
		return GBCCommitteeConfig{}, err
	}
	cfg.GenesisDigest = committeeDigest(cfg.MemberIDs, cfg.Faults)
	return cfg, nil
}

// NewCommitteeConfig constructs a versioned committee from an explicit
// genesis/rotation record.  The caller may provide the digest recorded in the
// manifest; an empty digest is filled from the canonical member/fault tuple.
// A non-empty digest must match that tuple so a local manifest cannot silently
// bind a different committee under the same version.
func NewCommitteeConfig(version uint64, memberIDs []uint64, faults int, genesisDigest []byte) (GBCCommitteeConfig, error) {
	cfg := GBCCommitteeConfig{
		Version:       version,
		MemberIDs:     append([]uint64(nil), memberIDs...),
		Faults:        faults,
		Quorum:        committeeQuorum(len(memberIDs), faults),
		GenesisDigest: append([]byte(nil), genesisDigest...),
	}
	sort.Slice(cfg.MemberIDs, func(i, j int) bool { return cfg.MemberIDs[i] < cfg.MemberIDs[j] })
	if len(cfg.GenesisDigest) == 0 {
		cfg.GenesisDigest = committeeDigest(cfg.MemberIDs, cfg.Faults)
	}
	if err := cfg.Validate(); err != nil {
		return GBCCommitteeConfig{}, err
	}
	want := committeeDigest(cfg.MemberIDs, cfg.Faults)
	if !bytes.Equal(cfg.GenesisDigest, want) {
		return GBCCommitteeConfig{}, errors.New("gbc: genesis digest does not match committee membership")
	}
	return cfg, nil
}

func (c GBCCommitteeConfig) Validate() error {
	if c.Faults < 0 || c.Quorum != committeeQuorum(len(c.MemberIDs), c.Faults) {
		return errors.New("gbc: invalid fault/quorum parameters")
	}
	if len(c.MemberIDs) < 3*c.Faults+1 {
		return fmt.Errorf("gbc: committee has %d members, requires at least %d", len(c.MemberIDs), 3*c.Faults+1)
	}
	seen := make(map[uint64]struct{}, len(c.MemberIDs))
	for _, id := range c.MemberIDs {
		if _, ok := seen[id]; ok {
			return fmt.Errorf("gbc: duplicate committee member %d", id)
		}
		seen[id] = struct{}{}
	}
	if len(c.PublicKeys) > 0 {
		if len(c.PublicKeys) != len(c.MemberIDs) {
			return errors.New("gbc: public-key map does not cover the committee")
		}
		for _, id := range c.MemberIDs {
			pub, ok := c.PublicKeys[id]
			if !ok || len(pub) != ed25519.PublicKeySize {
				return fmt.Errorf("gbc: committee member %d has no valid public key", id)
			}
		}
	}
	return nil
}

// SetPublicKeys binds the deployer-certified public keys to this explicit
// committee.  The keys do not alter the membership digest, but they close the
// certificate provenance boundary used by runtime activation.
func (c *GBCCommitteeConfig) SetPublicKeys(publicKeys map[uint64][]byte) error {
	if c == nil {
		return errors.New("gbc: nil committee")
	}
	copyKeys := make(map[uint64][]byte, len(publicKeys))
	for id, pub := range publicKeys {
		copyKeys[id] = append([]byte(nil), pub...)
	}
	c.PublicKeys = copyKeys
	return c.Validate()
}

func (c GBCCommitteeConfig) GenesisCertificate() GBCCommitCertificate {
	return GBCCommitCertificate{
		CommitteeVersion: c.Version,
		MetadataHeight:   1,
		// Genesis certifies the committee itself, not a membership successor.
		// A transition target is carried in ConfigID by later metadata entries.
		ConfigID: 0,
		Lane:     GBCLane,
		Digest:   append([]byte(nil), c.GenesisDigest...),
		Signers:  append([]uint64(nil), c.MemberIDs...),
		Quorum:   c.Quorum,
		Genesis:  true,
	}
}

func (c GBCCommitteeConfig) validCertificate(cert GBCCommitCertificate) bool {
	if !cert.HasQuorum() || cert.CommitteeVersion != c.Version || cert.Quorum != c.Quorum || cert.Lane != GBCLane {
		return false
	}
	if cert.Genesis {
		// The only certificate for the bootstrap record must commit the
		// canonical genesis digest.  It is the trusted deployment root; later
		// metadata certificates must carry actual attestation shares.
		if cert.ConfigID != 0 || cert.MetadataHeight != 1 || cert.MetadataView != 0 || cert.EntryType != "" || len(cert.Payload) != 0 || len(cert.PayloadDigest) != 0 || cert.TargetCommitteeVersion != 0 || len(cert.TargetCommitteeDigest) != 0 || !bytes.Equal(cert.Digest, c.GenesisDigest) {
			return false
		}
	} else if cert.EntryType != "" {
		// Reconstruct the exact signed entry.  Verifying signatures over a
		// caller-supplied Digest alone is insufficient: ConfigID, PayloadDigest,
		// or a rotation target could otherwise be changed without invalidating a
		// signature obtained for an unrelated checkpoint.
		payloadDigest := sha256.Sum256(cert.Payload)
		if len(cert.PayloadDigest) != sha256.Size || !bytes.Equal(cert.PayloadDigest, payloadDigest[:]) {
			return false
		}
		entry := Entry{
			Height:            cert.MetadataHeight,
			View:              cert.MetadataView,
			DeploymentVersion: cert.DeploymentVersion,
			Epoch:             cert.Epoch,
			Type:              EntryType(cert.EntryType),
			Payload:           append([]byte(nil), cert.Payload...),
			CommitteeVersion:  cert.CommitteeVersion,
			Lane:              cert.Lane,
		}
		expectedDigest := commitDigestForEntry(entry)
		if !bytes.Equal(cert.Digest, expectedDigest[:]) {
			return false
		}
		if entry.Type != EntryCommitteeRotation && (cert.TargetCommitteeVersion != 0 || len(cert.TargetCommitteeDigest) != 0) {
			return false
		}
	} else if len(c.PublicKeys) > 0 {
		// A production committee never accepts a digest-only certificate.  The
		// compatibility form is retained only for structural tests with no bound
		// committee public keys.
		return false
	}
	members := make(map[uint64]struct{}, len(c.MemberIDs))
	for _, id := range c.MemberIDs {
		members[id] = struct{}{}
	}
	seen := make(map[uint64]struct{}, len(cert.Signers))
	for _, id := range cert.Signers {
		if _, ok := members[id]; !ok {
			return false
		}
		seen[id] = struct{}{}
	}
	if len(seen) < c.Quorum {
		return false
	}
	if len(c.PublicKeys) == 0 {
		return true
	}
	// An explicit production committee must carry exactly one signature share
	// for every listed signer.  Verify the share over the canonical GBC entry
	// digest before allowing activation to consume the certificate.
	if cert.Genesis && len(cert.Signatures) == 0 {
		return true
	}
	if len(cert.Signatures) != len(seen) {
		return false
	}
	bytesToVerify := cert.Digest
	if cert.DeploymentVersion != 0 {
		domain := types.SigningDomain{
			DeploymentVersion: cert.DeploymentVersion,
			ConfigID:          cert.CommitteeVersion,
			Epoch:             cert.Epoch,
			Lane:              cert.Lane,
		}
		var err error
		bytesToVerify, err = types.DomainSigningBytes(domain, types.SigningPurposeGBCCommit, cert.Digest)
		if err != nil {
			return false
		}
	}
	for id := range seen {
		pub, ok := c.PublicKeys[id]
		sig, hasSig := cert.Signatures[id]
		if !ok || !hasSig || !ed25519.Verify(ed25519.PublicKey(pub), bytesToVerify, sig) {
			return false
		}
	}
	return true
}

// committeeQuorum is the committee-specific Byzantine quorum.  Unlike the
// legacy count-only helper, an explicitly configured committee uses n-f.  This
// remains 2f+1 at the minimum n=3f+1, while preserving intersection for an
// enlarged committee (e.g., n=8,f=2,q=6).
func committeeQuorum(numMembers, faults int) int {
	if numMembers <= 0 || faults < 0 || numMembers < 3*faults+1 {
		return 0
	}
	return numMembers - faults
}

// ValidCertificate exposes the committee-bound certificate check to the
// activation layer without exporting the committee's internal bookkeeping.
// A quorum count alone is insufficient because arbitrary identities could
// otherwise be counted as GBC voters.
func (c GBCCommitteeConfig) ValidCertificate(cert GBCCommitCertificate) bool {
	return c.validCertificate(cert)
}

// IsDataPlaneDerived reports the unsafe special case in which GBC is exactly
// the current leader set.  A larger independent committee is not derived from
// the four pipeline leaders merely because the leaders are members of it.
func (c GBCCommitteeConfig) IsDataPlaneDerived(pipelineLeaders []uint64) bool {
	if len(c.MemberIDs) != len(pipelineLeaders) {
		return false
	}
	a := append([]uint64(nil), c.MemberIDs...)
	b := append([]uint64(nil), pipelineLeaders...)
	sort.Slice(a, func(i, j int) bool { return a[i] < a[j] })
	sort.Slice(b, func(i, j int) bool { return b[i] < b[j] })
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RotateCommittee accepts only a certificate from the old GBC committee.
func RotateCommittee(old GBCCommitteeConfig, memberIDs []uint64, faults int, oldCert GBCCommitCertificate) (GBCCommitteeConfig, error) {
	if err := old.Validate(); err != nil {
		return GBCCommitteeConfig{}, err
	}
	if oldCert.Genesis || oldCert.EntryType != string(EntryCommitteeRotation) {
		return GBCCommitteeConfig{}, errors.New("gbc: committee rotation requires a signed rotation entry, not a relabelled certificate")
	}
	if !old.validCertificate(oldCert) {
		return GBCCommitteeConfig{}, errors.New("gbc: rotation lacks old-committee certificate")
	}
	next := GBCCommitteeConfig{Version: old.Version + 1, MemberIDs: append([]uint64(nil), memberIDs...), Faults: faults}
	sort.Slice(next.MemberIDs, func(i, j int) bool { return next.MemberIDs[i] < next.MemberIDs[j] })
	next.Quorum = committeeQuorum(len(next.MemberIDs), faults)
	if err := next.Validate(); err != nil {
		return GBCCommitteeConfig{}, err
	}
	next.GenesisDigest = committeeDigest(next.MemberIDs, next.Faults)
	_, payloadTarget, err := DecodeCommitteeRotationRecord(oldCert.Payload, len(old.PublicKeys) > 0)
	if err != nil {
		return GBCCommitteeConfig{}, fmt.Errorf("gbc: rotation certificate payload: %w", err)
	}
	if payloadTarget.Version != next.Version || payloadTarget.Faults != next.Faults || !bytes.Equal(payloadTarget.GenesisDigest, next.GenesisDigest) {
		return GBCCommitteeConfig{}, errors.New("gbc: signed rotation payload does not match the requested successor committee")
	}
	if oldCert.TargetCommitteeVersion != next.Version || !bytes.Equal(oldCert.TargetCommitteeDigest, next.GenesisDigest) {
		return GBCCommitteeConfig{}, errors.New("gbc: rotation certificate is not bound to the target committee")
	}
	return next, nil
}

func committeeDigest(memberIDs []uint64, faults int) []byte {
	ids := append([]uint64(nil), memberIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	h := sha256.New()
	for _, id := range ids {
		var b [8]byte
		for i := uint(0); i < 8; i++ {
			b[7-i] = byte(id >> (i * 8))
		}
		h.Write(b[:])
	}
	// Encode the full fault budget.  A one-byte encoding made f and f+256
	// share a committee digest, so a rotation certificate could be replayed
	// with a substituted quorum/fault parameter at the API boundary.
	var faultBytes [8]byte
	binary.BigEndian.PutUint64(faultBytes[:], uint64(faults))
	h.Write(faultBytes[:])
	return h.Sum(nil)
}

// CommitteeViewChangeManager adapts the repository's common ViewChangeManager
// to an independent GBC committee.  It filters identity, version, lane, and
// signature provenance before delegating quorum aggregation to the shared
// timeout-certificate implementation.
type CommitteeViewChangeManager struct {
	mu                    sync.RWMutex
	cfg                   GBCCommitteeConfig
	vcm                   *viewchange.ViewChangeManager
	currentMetadataHeight func() uint64
	verify                func(*types.TimeoutVote) bool
	accepted              map[uint64]map[uint64]struct{}
}

func NewCommitteeViewChangeManager(nodeID uint64, cfg GBCCommitteeConfig, timeout time.Duration, currentMetadataHeight func() uint64, verify func(*types.TimeoutVote) bool) *CommitteeViewChangeManager {
	if timeout <= 0 {
		timeout = time.Second
	}
	if currentMetadataHeight == nil {
		currentMetadataHeight = func() uint64 { return 0 }
	}
	if verify == nil {
		verify = func(tv *types.TimeoutVote) bool { return tv != nil && len(tv.Signature) > 0 }
	}
	m := &CommitteeViewChangeManager{
		cfg:                   cfg,
		currentMetadataHeight: currentMetadataHeight,
		verify:                verify,
		accepted:              make(map[uint64]map[uint64]struct{}),
	}
	m.vcm = viewchange.NewViewChangeManager(nodeID, timeout, func() uint64 { return uint64(cfg.Quorum) })
	return m
}

// Start activates timeout-certificate aggregation for the installed GBC
// committee.  Keeping this adapter on the committee-bound manager makes the
// production Node use the same identity/version/lane checks as the focused
// unit tests.
func (m *CommitteeViewChangeManager) Start() {
	if m == nil || m.vcm == nil {
		return
	}
	m.vcm.Start()
}

// Stop deactivates timeout-certificate aggregation.
func (m *CommitteeViewChangeManager) Stop() {
	if m == nil || m.vcm == nil {
		return
	}
	m.vcm.Stop()
}

// OnTCFormed registers the production callback used to publish a NewView
// message after a committee-valid timeout certificate is formed.
func (m *CommitteeViewChangeManager) OnTCFormed(callback func(*types.TimeoutCertificate)) {
	if m == nil || m.vcm == nil {
		return
	}
	m.vcm.OnTCFormed(callback)
}

func (m *CommitteeViewChangeManager) HandleTimeoutVote(tv *types.TimeoutVote) *types.TimeoutCertificate {
	if !m.validTimeoutVote(tv) {
		return nil
	}
	m.mu.Lock()
	if _, ok := m.accepted[tv.View]; !ok {
		m.accepted[tv.View] = make(map[uint64]struct{})
	}
	if _, duplicate := m.accepted[tv.View][tv.VoterID]; duplicate {
		m.mu.Unlock()
		return nil
	}
	m.accepted[tv.View][tv.VoterID] = struct{}{}
	m.mu.Unlock()
	return m.vcm.HandleTimeoutVote(tv)
}

func (m *CommitteeViewChangeManager) AcceptedVotes(view uint64) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.accepted[view])
}

func (m *CommitteeViewChangeManager) validTimeoutVote(tv *types.TimeoutVote) bool {
	if tv == nil || tv.MetadataHeight == 0 || tv.MetadataHeight != m.currentMetadataHeight() || tv.Lane != GBCLane || tv.ConfigID != m.cfg.Version || !m.verify(tv) {
		return false
	}
	for _, id := range m.cfg.MemberIDs {
		if id == tv.VoterID {
			return true
		}
	}
	return false
}

// AcceptNewView verifies the TC binding before allowing a GBC proposer to
// continue at a later view.
func (m *CommitteeViewChangeManager) AcceptNewView(tc *types.TimeoutCertificate, nextView uint64) bool {
	if tc == nil || tc.MetadataHeight == 0 || tc.MetadataHeight != m.currentMetadataHeight() || nextView != tc.View+1 || tc.ConfigID != m.cfg.Version || tc.Lane != GBCLane || len(tc.Signatures) < m.cfg.Quorum || len(tc.TimeoutVotes) != len(tc.Signatures) || tc.NumVoters != len(tc.Signatures) {
		return false
	}
	validMembers := make(map[uint64]struct{}, len(m.cfg.MemberIDs))
	for _, id := range m.cfg.MemberIDs {
		validMembers[id] = struct{}{}
	}
	for id := range tc.Signatures {
		if _, ok := validMembers[id]; !ok {
			return false
		}
		vote, ok := tc.TimeoutVotes[id]
		if !ok || vote.MetadataHeight != tc.MetadataHeight || vote.View != tc.View || vote.DeploymentVersion != tc.DeploymentVersion || vote.Epoch != tc.Epoch || vote.ConfigID != tc.ConfigID || vote.Lane != tc.Lane || vote.VoterID != id || !bytes.Equal(vote.Signature, tc.Signatures[id]) || !m.verify(&vote) {
			return false
		}
	}
	return true
}

// MetadataActivationAllowed is deliberately strict: local logs are useful for
// diagnostics but cannot authorize a safety-critical membership activation.
func MetadataActivationAllowed(source MetadataSource, cert *GBCCommitCertificate, committees ...GBCCommitteeConfig) bool {
	if source != MetadataSourceCertifiedGBC || cert == nil || len(committees) == 0 {
		return false
	}
	for _, committee := range committees {
		if committee.ValidCertificate(*cert) {
			return true
		}
	}
	return false
}
