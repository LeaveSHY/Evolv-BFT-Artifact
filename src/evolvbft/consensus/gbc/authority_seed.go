package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

const (
	rotationAuthoritySeedV1Version  uint64 = 1
	rotationAuthoritySeedV1Protocol        = "evolvbft/rotation-authority-seed/v1"
)

// CertifiedRotationAuthoritySeedV1 is the production authority-seed envelope.
// RotationAuthoritySeedV1 remains the selector/context value used by the
// durable provider, while this envelope is the only value accepted by the
// authority-verifying append path.  Signatures are old-domain shares over the
// canonical selector, context digest, and seed digest transcript.
type CertifiedRotationAuthoritySeedV1 struct {
	Seed       RotationAuthoritySeedV1 `json:"seed"`
	Signatures []types.DomainSignature `json:"signatures"`
}

type certifiedRotationAuthoritySeedV1Payload struct {
	Protocol            string              `json:"protocol"`
	Purpose             string              `json:"purpose"`
	FormatVersion       uint64              `json:"format_version"`
	EntryDigest         []byte              `json:"entry_digest"`
	EntryHeight         uint64              `json:"entry_height"`
	PredecessorHeight   uint64              `json:"predecessor_height"`
	PredecessorPrefix   []byte              `json:"predecessor_prefix_digest"`
	OldCommitteeVersion uint64              `json:"old_committee_version"`
	NewCommitteeVersion uint64              `json:"new_committee_version"`
	NewCommitteeDigest  []byte              `json:"new_committee_digest"`
	TargetIdentity      uint64              `json:"target_identity"`
	OldDomain           types.SigningDomain `json:"old_domain"`
	ContextDigest       []byte              `json:"context_digest"`
	SeedDigest          []byte              `json:"seed_digest"`
}

// NewCertifiedRotationAuthoritySeedV1 validates and copies a signed seed
// envelope.  It is intentionally a value constructor: private keys never
// enter this package, and signing is performed by the old-domain signer.
func NewCertifiedRotationAuthoritySeedV1(seed RotationAuthoritySeedV1, signatures []types.DomainSignature) (CertifiedRotationAuthoritySeedV1, error) {
	certified := CertifiedRotationAuthoritySeedV1{
		Seed:       cloneRotationAuthoritySeed(seed),
		Signatures: cloneDomainSignatures(signatures),
	}
	if err := certified.Validate(); err != nil {
		return CertifiedRotationAuthoritySeedV1{}, err
	}
	return certified, nil
}

func cloneDomainSignatures(signatures []types.DomainSignature) []types.DomainSignature {
	if len(signatures) == 0 {
		return nil
	}
	out := make([]types.DomainSignature, len(signatures))
	for index, signature := range signatures {
		out[index] = signature
		out[index].Signature = append([]byte(nil), signature.Signature...)
	}
	return out
}

// RotationAuthoritySeedV1 is an independent, pre-rotation authority record.
// It binds the verifier-owned StateSync V2 context to the exact candidate
// rotation selector before the candidate certificate is inspected.  The seed
// contains no certificate bytes and therefore cannot be manufactured by a
// certificate under verification.
type RotationAuthoritySeedV1 struct {
	FormatVersion              uint64                            `json:"format_version"`
	EntryDigestHex             string                            `json:"entry_digest_hex"`
	EntryHeight                uint64                            `json:"entry_height"`
	PredecessorHeight          uint64                            `json:"predecessor_height"`
	PredecessorPrefixDigestHex string                            `json:"predecessor_prefix_digest_hex"`
	OldCommitteeVersion        uint64                            `json:"old_committee_version"`
	NewCommitteeVersion        uint64                            `json:"new_committee_version"`
	NewCommitteeDigestHex      string                            `json:"new_committee_digest_hex"`
	TargetIdentity             uint64                            `json:"target_identity"`
	Context                    types.StateSyncAuthorityContextV2 `json:"context"`
	ContextDigestHex           string                            `json:"context_digest_hex"`
	SeedDigestHex              string                            `json:"seed_digest_hex"`
	ChecksumHex                string                            `json:"checksum_hex"`
	// certifiedSignatures is an in-memory provenance token attached only after
	// the strict runtime decoder has accepted a CertifiedRotationAuthoritySeedV1.
	// It is deliberately unexported and excluded from the durable/raw seed
	// transcript, so callers cannot manufacture a certified seed by populating
	// JSON-visible selector fields.
	certifiedSignatures []types.DomainSignature
}

type rotationAuthoritySeedV1Payload struct {
	Protocol                   string                            `json:"protocol"`
	FormatVersion              uint64                            `json:"format_version"`
	EntryDigestHex             string                            `json:"entry_digest_hex"`
	EntryHeight                uint64                            `json:"entry_height"`
	PredecessorHeight          uint64                            `json:"predecessor_height"`
	PredecessorPrefixDigestHex string                            `json:"predecessor_prefix_digest_hex"`
	OldCommitteeVersion        uint64                            `json:"old_committee_version"`
	NewCommitteeVersion        uint64                            `json:"new_committee_version"`
	NewCommitteeDigestHex      string                            `json:"new_committee_digest_hex"`
	TargetIdentity             uint64                            `json:"target_identity"`
	Context                    types.StateSyncAuthorityContextV2 `json:"context"`
	ContextDigestHex           string                            `json:"context_digest_hex"`
	SeedDigestHex              string                            `json:"seed_digest_hex,omitempty"`
}

func (seed RotationAuthoritySeedV1) payload(includeSeedDigest bool) rotationAuthoritySeedV1Payload {
	seedDigest := ""
	if includeSeedDigest {
		seedDigest = seed.SeedDigestHex
	}
	return rotationAuthoritySeedV1Payload{
		Protocol: rotationAuthoritySeedV1Protocol, FormatVersion: seed.FormatVersion,
		EntryDigestHex: seed.EntryDigestHex, EntryHeight: seed.EntryHeight,
		PredecessorHeight: seed.PredecessorHeight, PredecessorPrefixDigestHex: seed.PredecessorPrefixDigestHex,
		OldCommitteeVersion: seed.OldCommitteeVersion, NewCommitteeVersion: seed.NewCommitteeVersion,
		NewCommitteeDigestHex: seed.NewCommitteeDigestHex, TargetIdentity: seed.TargetIdentity,
		Context: cloneStateSyncAuthorityContext(seed.Context), ContextDigestHex: seed.ContextDigestHex,
		SeedDigestHex: seedDigest,
	}
}

func (seed RotationAuthoritySeedV1) seedDigest() ([32]byte, error) {
	payload, err := json.Marshal(seed.payload(false))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

func (seed RotationAuthoritySeedV1) checksumDigest() ([32]byte, error) {
	payload, err := json.Marshal(seed.payload(true))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

// RotationAuthoritySeedV1SigningBytes is the canonical payload signed by
// every old-domain authority share.  The complete selector is encoded field by
// field, rather than as a caller-provided string, and both verifier-owned
// digests are included explicitly.  DomainSigningBytes adds the old signing
// domain and the dedicated rotation-authority-seed purpose at the signer and
// verifier boundary.
func RotationAuthoritySeedV1SigningBytes(seed RotationAuthoritySeedV1) ([]byte, error) {
	if err := seed.Validate(); err != nil {
		return nil, err
	}
	entryDigest, predecessorPrefixDigest, newCommitteeDigest, err := decodeSeedSelector(seed)
	if err != nil {
		return nil, err
	}
	contextDigest, err := decodeFixedSeedDigest("context", seed.ContextDigestHex)
	if err != nil {
		return nil, err
	}
	seedDigest, err := decodeFixedSeedDigest("seed", seed.SeedDigestHex)
	if err != nil {
		return nil, err
	}
	return json.Marshal(certifiedRotationAuthoritySeedV1Payload{
		Protocol:            rotationAuthoritySeedV1Protocol,
		Purpose:             string(types.SigningPurposeRotationAuthoritySeed),
		FormatVersion:       seed.FormatVersion,
		EntryDigest:         entryDigest,
		EntryHeight:         seed.EntryHeight,
		PredecessorHeight:   seed.PredecessorHeight,
		PredecessorPrefix:   predecessorPrefixDigest,
		OldCommitteeVersion: seed.OldCommitteeVersion,
		NewCommitteeVersion: seed.NewCommitteeVersion,
		NewCommitteeDigest:  newCommitteeDigest,
		TargetIdentity:      seed.TargetIdentity,
		OldDomain:           seed.Context.OldDomain,
		ContextDigest:       contextDigest,
		SeedDigest:          seedDigest,
	})
}

// CertifiedRotationAuthoritySeedV1SigningBytes returns the same canonical
// payload after validating the envelope shape.  Callers preparing signatures
// before the shares exist should use RotationAuthoritySeedV1SigningBytes.
func CertifiedRotationAuthoritySeedV1SigningBytes(certified CertifiedRotationAuthoritySeedV1) ([]byte, error) {
	if err := certified.Validate(); err != nil {
		return nil, err
	}
	return RotationAuthoritySeedV1SigningBytes(certified.Seed)
}

// SigningBytes is the envelope method form used by signer adapters.
func (certified CertifiedRotationAuthoritySeedV1) SigningBytes() ([]byte, error) {
	return CertifiedRotationAuthoritySeedV1SigningBytes(certified)
}

// RuntimeSeed returns the selector/context value together with an in-memory
// provenance token.  The returned value is suitable for the legacy-shaped
// runtime wiring that has not yet migrated its field type; the production
// installer must recover the envelope with CertifiedEnvelope before append.
func (certified CertifiedRotationAuthoritySeedV1) RuntimeSeed() (RotationAuthoritySeedV1, error) {
	if err := certified.Validate(); err != nil {
		return RotationAuthoritySeedV1{}, err
	}
	seed := cloneRotationAuthoritySeed(certified.Seed)
	seed.certifiedSignatures = cloneDomainSignatures(certified.Signatures)
	return seed, nil
}

// CertifiedEnvelope recovers the certified envelope attached by RuntimeSeed.
// A raw/prepared RotationAuthoritySeedV1 has no provenance token and is
// rejected, keeping raw compatibility helpers outside the production append
// boundary.
func (seed RotationAuthoritySeedV1) CertifiedEnvelope() (CertifiedRotationAuthoritySeedV1, error) {
	if len(seed.certifiedSignatures) == 0 {
		return CertifiedRotationAuthoritySeedV1{}, errors.New("gbc: rotation authority seed has no certified provenance")
	}
	certified := CertifiedRotationAuthoritySeedV1{
		Seed:       cloneRotationAuthoritySeed(seed),
		Signatures: cloneDomainSignatures(seed.certifiedSignatures),
	}
	certified.Seed.certifiedSignatures = nil
	if err := certified.Validate(); err != nil {
		return CertifiedRotationAuthoritySeedV1{}, err
	}
	return certified, nil
}

// Validate checks the non-cryptographic certificate boundary.  Signatures
// must name members of the verifier-owned old-member set, use the exact old
// domain and purpose, be distinct, and appear in canonical identity order.
// Public-key verification is deliberately kept separate because it requires a
// live or historical KeyRegistry.
func (certified CertifiedRotationAuthoritySeedV1) Validate() error {
	if err := certified.Seed.Validate(); err != nil {
		return fmt.Errorf("gbc: invalid certified rotation authority seed: %w", err)
	}
	context := certified.Seed.Context
	if !isCanonicalIdentityList(context.OldMembers) {
		return errors.New("gbc: certified rotation authority seed old members are not canonical")
	}
	if context.ExpectedQuorum <= 0 {
		return errors.New("gbc: certified rotation authority seed has an invalid expected quorum")
	}
	if len(certified.Signatures) < context.ExpectedQuorum {
		return fmt.Errorf("gbc: certified rotation authority seed has %d signatures, need %d", len(certified.Signatures), context.ExpectedQuorum)
	}
	allowed := make(map[uint64]struct{}, len(context.OldMembers))
	for _, identityID := range context.OldMembers {
		allowed[identityID] = struct{}{}
	}
	for index, signature := range certified.Signatures {
		if signature.Domain != context.OldDomain {
			return fmt.Errorf("gbc: certified rotation authority signer %d has the wrong old domain", signature.SignerID)
		}
		if signature.Purpose != types.SigningPurposeRotationAuthoritySeed {
			return fmt.Errorf("gbc: certified rotation authority signer %d has the wrong purpose", signature.SignerID)
		}
		if len(signature.Signature) != ed25519.SignatureSize {
			return fmt.Errorf("gbc: certified rotation authority signer %d has an invalid signature", signature.SignerID)
		}
		if _, member := allowed[signature.SignerID]; !member {
			return fmt.Errorf("gbc: certified rotation authority signer %d is outside the old members", signature.SignerID)
		}
		if index > 0 && certified.Signatures[index-1].SignerID >= signature.SignerID {
			if certified.Signatures[index-1].SignerID == signature.SignerID {
				return fmt.Errorf("gbc: certified rotation authority signer %d is duplicated", signature.SignerID)
			}
			return errors.New("gbc: certified rotation authority signatures are not in canonical order")
		}
	}
	return nil
}

func isCanonicalIdentityList(identities []uint64) bool {
	if len(identities) == 0 {
		return false
	}
	for index := 1; index < len(identities); index++ {
		if identities[index-1] >= identities[index] {
			return false
		}
	}
	return true
}

// DecodeCertifiedRotationAuthoritySeedV1 is the strict production JSON
// decoder.  It rejects unsigned/raw RotationAuthoritySeedV1 documents,
// unknown fields, and trailing JSON before any store or registry is touched.
func DecodeCertifiedRotationAuthoritySeedV1(data []byte) (CertifiedRotationAuthoritySeedV1, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var certified CertifiedRotationAuthoritySeedV1
	if err := decoder.Decode(&certified); err != nil {
		return CertifiedRotationAuthoritySeedV1{}, fmt.Errorf("gbc: decode certified rotation authority seed: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return CertifiedRotationAuthoritySeedV1{}, errors.New("gbc: certified rotation authority seed contains trailing JSON")
		}
		return CertifiedRotationAuthoritySeedV1{}, fmt.Errorf("gbc: decode trailing certified rotation authority seed: %w", err)
	}
	if err := certified.Validate(); err != nil {
		return CertifiedRotationAuthoritySeedV1{}, err
	}
	return certified, nil
}

// PrepareRotationAuthoritySeedV1 creates a complete canonical seed from an
// externally supplied selector and verifier-owned context.  It is the
// preparation step; AppendRotationAuthoritySeed is the durable publication
// step.
func PrepareRotationAuthoritySeedV1(query CommitteeRotationAuthorityQuery, context types.StateSyncAuthorityContextV2) (RotationAuthoritySeedV1, error) {
	if err := validateDurableAuthorityQuery(query); err != nil {
		return RotationAuthoritySeedV1{}, fmt.Errorf("gbc: invalid authority seed selector: %w", err)
	}
	if err := validateSeedContext(query, context); err != nil {
		return RotationAuthoritySeedV1{}, fmt.Errorf("gbc: invalid authority seed context: %w", err)
	}
	context = cloneStateSyncAuthorityContext(context)
	sort.Slice(context.OldMembers, func(i, j int) bool { return context.OldMembers[i] < context.OldMembers[j] })
	contextDigest, err := stateSyncAuthorityContextV2Digest(context)
	if err != nil {
		return RotationAuthoritySeedV1{}, fmt.Errorf("gbc: digest authority seed context: %w", err)
	}
	seed := RotationAuthoritySeedV1{
		FormatVersion:  rotationAuthoritySeedV1Version,
		EntryDigestHex: hex.EncodeToString(query.EntryDigest), EntryHeight: query.EntryHeight,
		PredecessorHeight: query.PredecessorHeight, PredecessorPrefixDigestHex: hex.EncodeToString(query.PredecessorPrefixDigest),
		OldCommitteeVersion: query.OldCommitteeVersion, NewCommitteeVersion: query.NewCommitteeVersion,
		NewCommitteeDigestHex: hex.EncodeToString(query.NewCommitteeDigest), TargetIdentity: query.TargetIdentity,
		Context: context, ContextDigestHex: hex.EncodeToString(contextDigest[:]),
	}
	seedDigest, err := seed.seedDigest()
	if err != nil {
		return RotationAuthoritySeedV1{}, fmt.Errorf("gbc: digest authority seed: %w", err)
	}
	seed.SeedDigestHex = hex.EncodeToString(seedDigest[:])
	checksum, err := seed.checksumDigest()
	if err != nil {
		return RotationAuthoritySeedV1{}, fmt.Errorf("gbc: checksum authority seed: %w", err)
	}
	seed.ChecksumHex = hex.EncodeToString(checksum[:])
	return seed, nil
}

// NewRotationAuthoritySeedV1 is an explicit constructor alias kept beside the
// preparation name for callers that treat durable seed creation as a value
// constructor.
func NewRotationAuthoritySeedV1(query CommitteeRotationAuthorityQuery, context types.StateSyncAuthorityContextV2) (RotationAuthoritySeedV1, error) {
	return PrepareRotationAuthoritySeedV1(query, context)
}

// Validate verifies the complete canonical selector, context transcript,
// self-excluding seed digest, and checksum.  It intentionally has no
// certificate parameter.
func (seed RotationAuthoritySeedV1) Validate() error {
	if seed.FormatVersion != rotationAuthoritySeedV1Version {
		return fmt.Errorf("gbc: unsupported rotation authority seed version %d", seed.FormatVersion)
	}
	entryDigest, predecessorPrefixDigest, newCommitteeDigest, err := decodeSeedSelector(seed)
	if err != nil {
		return err
	}
	query := CommitteeRotationAuthorityQuery{
		EntryDigest: entryDigest, EntryHeight: seed.EntryHeight,
		PredecessorHeight: seed.PredecessorHeight, PredecessorPrefixDigest: predecessorPrefixDigest,
		OldCommitteeVersion: seed.OldCommitteeVersion, NewCommitteeVersion: seed.NewCommitteeVersion,
		NewCommitteeDigest: newCommitteeDigest, TargetIdentity: seed.TargetIdentity,
	}
	if err := validateDurableAuthorityQuery(query); err != nil {
		return fmt.Errorf("gbc: invalid rotation authority seed selector: %w", err)
	}
	if err := validateSeedContext(query, seed.Context); err != nil {
		return fmt.Errorf("gbc: invalid rotation authority seed context: %w", err)
	}
	if !isCanonicalIdentityList(seed.Context.OldMembers) {
		return errors.New("gbc: rotation authority seed old members are not canonical")
	}
	contextDigest, err := stateSyncAuthorityContextV2Digest(seed.Context)
	if err != nil {
		return fmt.Errorf("gbc: digest rotation authority seed context: %w", err)
	}
	providedContextDigest, err := decodeFixedSeedDigest("context", seed.ContextDigestHex)
	if err != nil || !bytes.Equal(providedContextDigest, contextDigest[:]) {
		return errors.New("gbc: rotation authority seed context digest mismatch")
	}
	seedDigest, err := seed.seedDigest()
	if err != nil {
		return fmt.Errorf("gbc: digest rotation authority seed: %w", err)
	}
	providedSeedDigest, err := decodeFixedSeedDigest("seed", seed.SeedDigestHex)
	if err != nil || !bytes.Equal(providedSeedDigest, seedDigest[:]) {
		return errors.New("gbc: rotation authority seed digest mismatch")
	}
	checksum, err := seed.checksumDigest()
	if err != nil {
		return fmt.Errorf("gbc: checksum rotation authority seed: %w", err)
	}
	providedChecksum, err := decodeFixedSeedDigest("checksum", seed.ChecksumHex)
	if err != nil || !bytes.Equal(providedChecksum, checksum[:]) {
		return errors.New("gbc: rotation authority seed checksum mismatch")
	}
	return nil
}

func decodeSeedSelector(seed RotationAuthoritySeedV1) ([]byte, []byte, []byte, error) {
	entryDigest, err := decodeFixedSeedDigest("entry", seed.EntryDigestHex)
	if err != nil {
		return nil, nil, nil, err
	}
	predecessorPrefixDigest, err := decodeFixedSeedDigest("predecessor prefix", seed.PredecessorPrefixDigestHex)
	if err != nil {
		return nil, nil, nil, err
	}
	newCommitteeDigest, err := decodeFixedSeedDigest("new committee", seed.NewCommitteeDigestHex)
	if err != nil {
		return nil, nil, nil, err
	}
	return entryDigest, predecessorPrefixDigest, newCommitteeDigest, nil
}

func decodeFixedSeedDigest(name, encoded string) ([]byte, error) {
	decoded, err := hex.DecodeString(encoded)
	if err != nil || len(decoded) != sha256.Size {
		return nil, fmt.Errorf("gbc: rotation authority seed %s digest is invalid", name)
	}
	return decoded, nil
}

func validateSeedContext(query CommitteeRotationAuthorityQuery, context types.StateSyncAuthorityContextV2) error {
	if err := context.Validate(); err != nil {
		return err
	}
	if context.TransitionVersion != query.NewCommitteeVersion || context.OldConfigID != query.OldCommitteeVersion ||
		context.NewConfigID != query.NewCommitteeVersion || context.CommittedHeight != query.PredecessorHeight ||
		!bytes.Equal(context.PredecessorPrefixDigest, query.PredecessorPrefixDigest) || context.TargetIdentity != query.TargetIdentity {
		return errors.New("gbc: rotation authority seed context does not bind its selector")
	}
	return nil
}

// stateSyncAuthorityContextV2Digest hashes a canonical, domain-separated
// transcript containing every context field. StateSyncStatementV2's
// canonical transcript covers the statement fields; the old-member list and
// expected quorum are appended explicitly because they are verifier policy
// inputs rather than statement fields.
func stateSyncAuthorityContextV2Digest(context types.StateSyncAuthorityContextV2) ([32]byte, error) {
	statement, err := context.CanonicalStatement()
	if err != nil {
		return [32]byte{}, err
	}
	statementBytes, err := types.StateSyncStatementV2SigningBytes(statement)
	if err != nil {
		return [32]byte{}, err
	}
	var buf bytes.Buffer
	buf.WriteString("evolvbft/state-sync-authority-context/v2")
	writeSeedLength(&buf, statementBytes)
	var fixed [8]byte
	binary.BigEndian.PutUint64(fixed[:], uint64(context.ExpectedQuorum))
	buf.Write(fixed[:])
	binary.BigEndian.PutUint64(fixed[:], uint64(len(context.OldMembers)))
	buf.Write(fixed[:])
	for _, identityID := range context.OldMembers {
		binary.BigEndian.PutUint64(fixed[:], identityID)
		buf.Write(fixed[:])
	}
	return sha256.Sum256(buf.Bytes()), nil
}

func writeSeedLength(buf *bytes.Buffer, value []byte) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	buf.Write(length[:])
	buf.Write(value)
}

func seedSelectorKey(seed RotationAuthoritySeedV1) string {
	return fmt.Sprintf("%s/%d/%d/%s/%d/%d/%s/%d", seed.EntryDigestHex, seed.EntryHeight,
		seed.PredecessorHeight, seed.PredecessorPrefixDigestHex, seed.OldCommitteeVersion,
		seed.NewCommitteeVersion, seed.NewCommitteeDigestHex, seed.TargetIdentity)
}

func sameRotationAuthoritySeed(left, right RotationAuthoritySeedV1) bool {
	return seedSelectorKey(left) == seedSelectorKey(right) &&
		left.ContextDigestHex == right.ContextDigestHex && left.SeedDigestHex == right.SeedDigestHex && left.ChecksumHex == right.ChecksumHex
}

func cloneRotationAuthoritySeed(seed RotationAuthoritySeedV1) RotationAuthoritySeedV1 {
	seed.Context = cloneStateSyncAuthorityContext(seed.Context)
	seed.certifiedSignatures = cloneDomainSignatures(seed.certifiedSignatures)
	return seed
}

func sameStateSyncAuthorityContextV2(left, right types.StateSyncAuthorityContextV2) bool {
	leftDigest, leftErr := stateSyncAuthorityContextV2Digest(left)
	rightDigest, rightErr := stateSyncAuthorityContextV2Digest(right)
	if leftErr != nil || rightErr != nil || leftDigest != rightDigest || left.ExpectedQuorum != right.ExpectedQuorum || len(left.OldMembers) != len(right.OldMembers) {
		return false
	}
	for index := range left.OldMembers {
		if left.OldMembers[index] != right.OldMembers[index] {
			return false
		}
	}
	return true
}

func cloneRotationAuthoritySeeds(seeds []RotationAuthoritySeedV1) []RotationAuthoritySeedV1 {
	if len(seeds) == 0 {
		return nil
	}
	out := make([]RotationAuthoritySeedV1, len(seeds))
	for index, seed := range seeds {
		out[index] = cloneRotationAuthoritySeed(seed)
	}
	return out
}

func validateRotationAuthoritySeeds(seeds []RotationAuthoritySeedV1) error {
	seen := make(map[string]RotationAuthoritySeedV1, len(seeds))
	for _, seed := range seeds {
		if err := seed.Validate(); err != nil {
			return err
		}
		key := seedSelectorKey(seed)
		if previous, exists := seen[key]; exists {
			if sameRotationAuthoritySeed(previous, seed) {
				return fmt.Errorf("gbc: duplicate rotation authority seed %s", key)
			}
			return fmt.Errorf("gbc: conflicting rotation authority seed %s", key)
		}
		seen[key] = cloneRotationAuthoritySeed(seed)
	}
	return nil
}

func appendRotationAuthoritySeed(state NodeState, seed RotationAuthoritySeedV1) (NodeState, error) {
	if err := seed.Validate(); err != nil {
		return NodeState{}, err
	}
	expectedEntryHeight := uint64(len(state.CommittedEntries)) + 1
	if seed.EntryHeight != expectedEntryHeight || seed.PredecessorHeight+1 != expectedEntryHeight {
		return NodeState{}, fmt.Errorf("gbc: rotation authority seed is not for the next entry height %d", expectedEntryHeight)
	}
	if err := validateRotationAuthoritySeeds(state.RotationAuthoritySeeds); err != nil {
		return NodeState{}, err
	}
	for _, existing := range state.RotationAuthoritySeeds {
		if seedSelectorKey(existing) != seedSelectorKey(seed) {
			continue
		}
		if sameRotationAuthoritySeed(existing, seed) {
			return NodeState{}, fmt.Errorf("gbc: duplicate rotation authority seed %s", seedSelectorKey(seed))
		}
		return NodeState{}, fmt.Errorf("gbc: conflicting rotation authority seed %s", seedSelectorKey(seed))
	}
	state.RotationAuthoritySeeds = append(cloneRotationAuthoritySeeds(state.RotationAuthoritySeeds), cloneRotationAuthoritySeed(seed))
	return state, nil
}

// AppendRotationAuthoritySeed atomically appends one prepared seed to the
// supplied durable state store. Existing state is never rewritten or removed;
// duplicate, conflicting, malformed, or stale seeds fail before Save.
func AppendRotationAuthoritySeed(store NodeStateStore, seed RotationAuthoritySeedV1) error {
	if isNilDurableAuthorityStore(store) {
		return errors.New("gbc: cannot append rotation authority seed without a state store")
	}
	state, err := store.Load()
	if err != nil {
		return fmt.Errorf("gbc: load durable state before appending rotation authority seed: %w", err)
	}
	if state == nil {
		return errors.New("gbc: cannot append rotation authority seed without initialized durable state")
	}
	next, err := appendRotationAuthoritySeed(*state, seed)
	if err != nil {
		return err
	}
	if err := store.Save(next); err != nil {
		return fmt.Errorf("gbc: persist rotation authority seed: %w", err)
	}
	return nil
}

func verifyCertifiedRotationAuthoritySeedSignatures(registry *ebcrypto.KeyRegistry, certified CertifiedRotationAuthoritySeedV1, historical bool) error {
	if registry == nil {
		return errors.New("gbc: certified rotation authority seed requires a key registry")
	}
	payload, err := RotationAuthoritySeedV1SigningBytes(certified.Seed)
	if err != nil {
		return err
	}
	for _, signature := range certified.Signatures {
		var valid bool
		if historical {
			valid = registry.VerifyHistorical(certified.Seed.Context.OldDomain, types.SigningPurposeRotationAuthoritySeed, payload, signature)
		} else {
			// Live provisioning is intentionally stricter than replay: every
			// authority share must come from a key that is still voting in the
			// predecessor domain.  VerifyVoting also preserves the cumulative
			// exposure fence for retained/compromised keys.
			valid = registry.VerifyVoting(certified.Seed.Context.OldDomain, types.SigningPurposeRotationAuthoritySeed, payload, signature)
		}
		if !valid {
			mode := "live"
			if historical {
				mode = "historical"
			}
			return fmt.Errorf("gbc: certified rotation authority signer %d failed %s old-domain verification", signature.SignerID, mode)
		}
	}
	return nil
}

// validateCertifiedRotationAuthoritySeedAgainstDurableCommittee prevents the
// store-level verifier from being used as a production bypass around the
// node-bound committee check.  A complete initialized NodeState carries the
// current committee and committed prefix; those durable values are the only
// source for the predecessor membership, fault/quorum tuple, and old GBC
// signing domain.
func validateCertifiedRotationAuthoritySeedAgainstDurableCommittee(state NodeState, certified CertifiedRotationAuthoritySeedV1) error {
	if len(state.Committees) == 0 {
		return errors.New("gbc: durable current committee is missing")
	}
	if state.FormatVersion != gbcNodeStateFormatVersion {
		return fmt.Errorf("gbc: unsupported durable state format %d", state.FormatVersion)
	}
	if state.DeploymentVersion == 0 {
		return errors.New("gbc: durable current GBC domain has no deployment version")
	}
	if state.CurrentCommitteeVersion != state.Committees[len(state.Committees)-1].Version {
		return errors.New("gbc: durable current committee version is inconsistent")
	}

	var current GBCCommitteeConfig
	for index, persisted := range state.Committees {
		if !isCanonicalIdentityList(persisted.MemberIDs) {
			return fmt.Errorf("gbc: durable committee %d member order is not canonical", persisted.Version)
		}
		decoded, err := committeeConfigFromPersisted(persisted)
		if err != nil {
			return fmt.Errorf("gbc: decode durable committee %d: %w", persisted.Version, err)
		}
		if index > 0 && decoded.Version <= current.Version {
			return errors.New("gbc: durable committee history is not strictly versioned")
		}
		current = decoded
	}
	if current.Quorum != committeeQuorum(len(current.MemberIDs), current.Faults) {
		return errors.New("gbc: durable current committee has an invalid fault/quorum tuple")
	}

	seed := certified.Seed
	context := seed.Context
	if seed.OldCommitteeVersion != current.Version || context.OldConfigID != current.Version {
		return errors.New("gbc: certified rotation authority seed does not name the durable old committee")
	}
	if seed.NewCommitteeVersion != current.Version+1 || context.NewConfigID != seed.NewCommitteeVersion || context.TransitionVersion != seed.NewCommitteeVersion {
		return errors.New("gbc: certified rotation authority seed does not name the immediate successor committee")
	}
	if context.ExpectedQuorum != current.Quorum {
		return errors.New("gbc: certified rotation authority seed quorum conflicts with the durable committee")
	}
	if len(context.OldMembers) != len(current.MemberIDs) {
		return errors.New("gbc: certified rotation authority seed old members do not match the durable committee")
	}
	for index, identityID := range current.MemberIDs {
		if context.OldMembers[index] != identityID {
			return errors.New("gbc: certified rotation authority seed old members are not the canonical durable committee")
		}
	}

	oldDomain := types.SigningDomain{DeploymentVersion: state.DeploymentVersion, ConfigID: current.Version, Epoch: state.Epoch, Lane: GBCLane}
	if !context.OldDomain.Equal(oldDomain) {
		return errors.New("gbc: certified rotation authority seed old domain conflicts with durable GBC state")
	}
	expectedNewDomain := oldDomain
	expectedNewDomain.ConfigID = seed.NewCommitteeVersion
	if !context.NewDomain.Equal(expectedNewDomain) {
		return errors.New("gbc: certified rotation authority seed new domain is not the durable GBC successor domain")
	}

	prefixHeight, prefixDigest, err := CommittedPrefixDigest(state.CommittedEntries)
	if err != nil {
		return fmt.Errorf("gbc: calculate durable committed prefix before certified seed append: %w", err)
	}
	if seed.EntryHeight != prefixHeight+1 || seed.PredecessorHeight != prefixHeight || !bytes.Equal(context.PredecessorPrefixDigest, prefixDigest[:]) {
		return errors.New("gbc: certified rotation authority seed does not extend the durable committed prefix")
	}
	if err := validateRotationAuthoritySeeds(state.RotationAuthoritySeeds); err != nil {
		return fmt.Errorf("gbc: durable rotation authority seeds are invalid: %w", err)
	}
	if err := validateRotationAuthorityRecords(state.RotationAuthorityRecords); err != nil {
		return fmt.Errorf("gbc: durable rotation authority records are invalid: %w", err)
	}
	for _, record := range state.RotationAuthorityRecords {
		if record.EntryDigestHex != seed.EntryDigestHex || record.EntryHeight != seed.EntryHeight ||
			record.PredecessorHeight != seed.PredecessorHeight || record.PredecessorPrefixDigestHex != seed.PredecessorPrefixDigestHex ||
			record.OldCommitteeVersion != seed.OldCommitteeVersion || record.NewCommitteeVersion != seed.NewCommitteeVersion ||
			record.NewCommitteeDigestHex != seed.NewCommitteeDigestHex || record.TargetIdentity != seed.TargetIdentity {
			continue
		}
		if !sameStateSyncAuthorityContextV2(record.Context, context) {
			return errors.New("gbc: certified rotation authority seed conflicts with durable certificate-bound authority")
		}
	}
	return nil
}

// VerifyAndAppendCertifiedRotationAuthoritySeedV1 is the production
// provisioning boundary. It validates the exact selector/context transcript,
// authenticates a distinct old-domain quorum using currently voting keys, and
// only then appends the raw seed value to durable state. No registry lifecycle
// mutation occurs on either success or failure.
func VerifyAndAppendCertifiedRotationAuthoritySeedV1(store NodeStateStore, registry *ebcrypto.KeyRegistry, certified CertifiedRotationAuthoritySeedV1) error {
	if isNilDurableAuthorityStore(store) {
		return errors.New("gbc: cannot append certified rotation authority seed without a state store")
	}
	if err := certified.Validate(); err != nil {
		return err
	}
	state, err := store.Load()
	if err != nil {
		return fmt.Errorf("gbc: load durable state before appending certified rotation authority seed: %w", err)
	}
	if state == nil {
		return errors.New("gbc: cannot append certified rotation authority seed without initialized durable state")
	}
	if err := validateCertifiedRotationAuthoritySeedAgainstDurableCommittee(*state, certified); err != nil {
		return err
	}
	if err := verifyCertifiedRotationAuthoritySeedSignatures(registry, certified, false); err != nil {
		return err
	}
	next, err := appendRotationAuthoritySeed(*state, certified.Seed)
	if err != nil {
		return err
	}
	if err := store.Save(next); err != nil {
		return fmt.Errorf("gbc: persist certified rotation authority seed: %w", err)
	}
	return nil
}

// VerifyHistoricalCertifiedRotationAuthoritySeedV1 authenticates only an
// already persisted seed. It never appends, creates, stages, or activates a
// key, and uses VerifyHistorical so replay remains possible after the old
// domain has been fenced without restoring voting permission.
func VerifyHistoricalCertifiedRotationAuthoritySeedV1(store NodeStateStore, registry *ebcrypto.KeyRegistry, certified CertifiedRotationAuthoritySeedV1) error {
	if isNilDurableAuthorityStore(store) {
		return errors.New("gbc: cannot verify historical rotation authority seed without a state store")
	}
	if err := certified.Validate(); err != nil {
		return err
	}
	state, err := store.Load()
	if err != nil {
		return fmt.Errorf("gbc: load durable state for historical rotation authority seed: %w", err)
	}
	if state == nil {
		return fmt.Errorf("%w: durable rotation authority seed state is missing", ErrStateSyncAuthorityUnavailable)
	}
	matched := false
	for _, persisted := range state.RotationAuthoritySeeds {
		if seedSelectorKey(persisted) != seedSelectorKey(certified.Seed) {
			continue
		}
		if !sameRotationAuthoritySeed(persisted, certified.Seed) {
			return errors.New("gbc: persisted rotation authority seed conflicts with certified seed")
		}
		if matched {
			return errors.New("gbc: duplicate persisted rotation authority seed")
		}
		matched = true
	}
	if !matched {
		return fmt.Errorf("%w: certified rotation authority seed is not persisted", ErrStateSyncAuthorityUnavailable)
	}
	return verifyCertifiedRotationAuthoritySeedSignatures(registry, certified, true)
}

// VerifyPersistedCertifiedRotationAuthoritySeedV1 is a descriptive alias for
// callers whose replay code treats durable authority as a persisted object.
func VerifyPersistedCertifiedRotationAuthoritySeedV1(store NodeStateStore, registry *ebcrypto.KeyRegistry, certified CertifiedRotationAuthoritySeedV1) error {
	return VerifyHistoricalCertifiedRotationAuthoritySeedV1(store, registry, certified)
}
