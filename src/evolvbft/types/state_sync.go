package types

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
)

const (
	stateSyncAcknowledgementProtocol = "evolvbft/state-sync-acknowledgement/v1"
	stateSyncCertificateProtocol     = "evolvbft/state-sync-certificate/v2"
	stateSyncStatementV2Protocol     = "evolvbft/state-sync-statement/v2"
	stateSyncReceiptV2Protocol       = "evolvbft/state-sync-receipt/v2"
	StateSyncStatementV2Version      = uint64(2)
	StateSyncReceiptV2Version        = uint64(2)
)

// StateSyncAcknowledgement is the successor-domain statement signed by the
// target identity after it has atomically installed the exact snapshot. It is
// a readiness statement, never a consensus vote.
type StateSyncAcknowledgement struct {
	TransitionVersion uint64        `json:"transition_version"`
	OldConfigID       uint64        `json:"old_config_id"`
	NewConfigID       uint64        `json:"new_config_id"`
	CommittedHeight   uint64        `json:"committed_height"`
	StateRoot         []byte        `json:"state_root"`
	SnapshotDigest    []byte        `json:"snapshot_digest"`
	TransitionDigest  []byte        `json:"transition_digest"`
	TargetIdentity    uint64        `json:"target_identity"`
	OldDomain         SigningDomain `json:"old_domain"`
	NewDomain         SigningDomain `json:"new_domain"`
}

type stateSyncAcknowledgementPayload struct {
	Protocol          string        `json:"protocol"`
	TransitionVersion uint64        `json:"transition_version"`
	OldConfigID       uint64        `json:"old_config_id"`
	NewConfigID       uint64        `json:"new_config_id"`
	CommittedHeight   uint64        `json:"committed_height"`
	StateRoot         []byte        `json:"state_root"`
	SnapshotDigest    []byte        `json:"snapshot_digest"`
	TransitionDigest  []byte        `json:"transition_digest"`
	TargetIdentity    uint64        `json:"target_identity"`
	OldDomain         SigningDomain `json:"old_domain"`
	NewDomain         SigningDomain `json:"new_domain"`
}

// StateSyncCertificate is an old-configuration quorum statement that one
// successor identity has installed an exact committed snapshot.  It is
// deliberately identity-, transition-, state-, and domain-bound; a local
// boolean cannot be converted into this authority-bearing object.
type StateSyncCertificate struct {
	TransitionVersion     uint64            `json:"transition_version"`
	OldConfigID           uint64            `json:"old_config_id"`
	NewConfigID           uint64            `json:"new_config_id"`
	CommittedHeight       uint64            `json:"committed_height"`
	StateRoot             []byte            `json:"state_root"`
	SnapshotDigest        []byte            `json:"snapshot_digest"`
	TransitionDigest      []byte            `json:"transition_digest"`
	TargetIdentity        uint64            `json:"target_identity"`
	OldDomain             SigningDomain     `json:"old_domain"`
	NewDomain             SigningDomain     `json:"new_domain"`
	Quorum                int               `json:"quorum"`
	TargetAcknowledgement DomainSignature   `json:"target_acknowledgement"`
	Signatures            []DomainSignature `json:"signatures"`
	// V2 is intentionally optional on the compatibility certificate.  The
	// legacy fields above remain available to isolated historical fixtures, but
	// certified production callers must use V2Certificate and therefore cannot
	// silently upgrade an unbound Boolean or digest into authority.
	V2          *StateSyncCertificateV2 `json:"v2,omitempty"`
	StatementV2 *StateSyncStatementV2   `json:"statement_v2,omitempty"`
	ReceiptV2   *StateSyncReceiptV2     `json:"receipt_v2,omitempty"`
}

type stateSyncCertificatePayload struct {
	Protocol                    string        `json:"protocol"`
	TransitionVersion           uint64        `json:"transition_version"`
	OldConfigID                 uint64        `json:"old_config_id"`
	NewConfigID                 uint64        `json:"new_config_id"`
	CommittedHeight             uint64        `json:"committed_height"`
	StateRoot                   []byte        `json:"state_root"`
	SnapshotDigest              []byte        `json:"snapshot_digest"`
	TransitionDigest            []byte        `json:"transition_digest"`
	TargetIdentity              uint64        `json:"target_identity"`
	OldDomain                   SigningDomain `json:"old_domain"`
	NewDomain                   SigningDomain `json:"new_domain"`
	Quorum                      int           `json:"quorum"`
	TargetAcknowledgementDigest []byte        `json:"target_acknowledgement_digest"`
}

func ValidateStateSyncAcknowledgementShape(a StateSyncAcknowledgement) error {
	if a.TransitionVersion == 0 || a.NewConfigID <= a.OldConfigID || a.TargetIdentity == 0 {
		return errors.New("state-sync acknowledgement has an incomplete transition")
	}
	if a.OldDomain.ConfigID != a.OldConfigID || a.NewDomain.ConfigID != a.NewConfigID || !a.NewDomain.IsSuccessorOf(a.OldDomain) {
		return errors.New("state-sync acknowledgement domains do not bind the old/new configurations")
	}
	for name, digest := range map[string][]byte{
		"state root": a.StateRoot,
		"snapshot":   a.SnapshotDigest,
		"transition": a.TransitionDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("state-sync acknowledgement %s digest has size %d", name, len(digest))
		}
	}
	return nil
}

func StateSyncAcknowledgementSigningBytes(a StateSyncAcknowledgement) ([]byte, error) {
	if err := ValidateStateSyncAcknowledgementShape(a); err != nil {
		return nil, err
	}
	return json.Marshal(stateSyncAcknowledgementPayload{
		Protocol:          stateSyncAcknowledgementProtocol,
		TransitionVersion: a.TransitionVersion, OldConfigID: a.OldConfigID, NewConfigID: a.NewConfigID,
		CommittedHeight: a.CommittedHeight, StateRoot: append([]byte(nil), a.StateRoot...),
		SnapshotDigest: append([]byte(nil), a.SnapshotDigest...), TransitionDigest: append([]byte(nil), a.TransitionDigest...),
		TargetIdentity: a.TargetIdentity, OldDomain: a.OldDomain, NewDomain: a.NewDomain,
	})
}

func StateSyncAcknowledgementForCertificate(c StateSyncCertificate) StateSyncAcknowledgement {
	return StateSyncAcknowledgement{
		TransitionVersion: c.TransitionVersion, OldConfigID: c.OldConfigID, NewConfigID: c.NewConfigID,
		CommittedHeight: c.CommittedHeight, StateRoot: append([]byte(nil), c.StateRoot...),
		SnapshotDigest: append([]byte(nil), c.SnapshotDigest...), TransitionDigest: append([]byte(nil), c.TransitionDigest...),
		TargetIdentity: c.TargetIdentity, OldDomain: c.OldDomain, NewDomain: c.NewDomain,
	}
}

func SignedStateSyncAcknowledgementDigest(a StateSyncAcknowledgement, signature DomainSignature) [32]byte {
	payload, err := StateSyncAcknowledgementSigningBytes(a)
	if err != nil || signature.SignerID != a.TargetIdentity || signature.Domain != a.NewDomain || signature.Purpose != SigningPurposeStateSyncAck || len(signature.Signature) == 0 {
		return [32]byte{}
	}
	domainPayload, err := DomainSigningBytes(signature.Domain, signature.Purpose, payload)
	if err != nil {
		return [32]byte{}
	}
	buf := bytes.NewBuffer(domainPayload)
	_ = binary.Write(buf, binary.BigEndian, uint32(len(signature.Signature)))
	buf.Write(signature.Signature)
	return sha256.Sum256(buf.Bytes())
}

// ValidateStateSyncCertificateShape checks only canonical structure.  Quorum
// membership and signatures must additionally be checked against the
// installed old-configuration KeyRegistry at the activation boundary.
func ValidateStateSyncCertificateShape(c StateSyncCertificate) error {
	// CommittedHeight zero denotes the certified genesis/empty prefix.  It is
	// valid only when the remaining state and transition digests are present;
	// production consumers still compare it with their exact local prefix.
	if c.TransitionVersion == 0 || c.NewConfigID <= c.OldConfigID || c.TargetIdentity == 0 || c.Quorum <= 0 {
		return errors.New("state-sync certificate has an incomplete transition or quorum")
	}
	if c.OldDomain.ConfigID != c.OldConfigID || c.NewDomain.ConfigID != c.NewConfigID || !c.NewDomain.IsSuccessorOf(c.OldDomain) {
		return errors.New("state-sync certificate domains do not bind the old/new configurations")
	}
	if c.TargetAcknowledgement.SignerID != c.TargetIdentity || c.TargetAcknowledgement.Domain != c.NewDomain || c.TargetAcknowledgement.Purpose != SigningPurposeStateSyncAck || len(c.TargetAcknowledgement.Signature) == 0 {
		return errors.New("state-sync certificate lacks a successor-domain target acknowledgement")
	}
	for name, digest := range map[string][]byte{
		"state root": c.StateRoot,
		"snapshot":   c.SnapshotDigest,
		"transition": c.TransitionDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("state-sync certificate %s digest has size %d", name, len(digest))
		}
	}
	return nil
}

// StateSyncCertificateSigningBytes is the exact payload signed by every old
// configuration witness with purpose SigningPurposeStateSync.
func StateSyncCertificateSigningBytes(c StateSyncCertificate) ([]byte, error) {
	if err := ValidateStateSyncCertificateShape(c); err != nil {
		return nil, err
	}
	acknowledgementDigest := SignedStateSyncAcknowledgementDigest(StateSyncAcknowledgementForCertificate(c), c.TargetAcknowledgement)
	if acknowledgementDigest == ([32]byte{}) {
		return nil, errors.New("state-sync certificate has an invalid target acknowledgement")
	}
	return json.Marshal(stateSyncCertificatePayload{
		Protocol:                    stateSyncCertificateProtocol,
		TransitionVersion:           c.TransitionVersion,
		OldConfigID:                 c.OldConfigID,
		NewConfigID:                 c.NewConfigID,
		CommittedHeight:             c.CommittedHeight,
		StateRoot:                   append([]byte(nil), c.StateRoot...),
		SnapshotDigest:              append([]byte(nil), c.SnapshotDigest...),
		TransitionDigest:            append([]byte(nil), c.TransitionDigest...),
		TargetIdentity:              c.TargetIdentity,
		OldDomain:                   c.OldDomain,
		NewDomain:                   c.NewDomain,
		Quorum:                      c.Quorum,
		TargetAcknowledgementDigest: acknowledgementDigest[:],
	})
}

// StateSyncCertificateDigest commits to both the canonical statement and its
// identity-bearing signature shares.  Signatures are sorted by identity so
// the digest is independent of wire order.
func StateSyncCertificateDigest(c StateSyncCertificate) [32]byte {
	if c.V2 != nil || c.StatementV2 != nil || c.ReceiptV2 != nil {
		v2, err := c.V2Certificate()
		if err != nil {
			return [32]byte{}
		}
		return StateSyncCertificateV2Digest(v2)
	}
	payload, err := StateSyncCertificateSigningBytes(c)
	if err != nil {
		return [32]byte{}
	}
	signatures := append([]DomainSignature(nil), c.Signatures...)
	sort.Slice(signatures, func(i, j int) bool { return signatures[i].SignerID < signatures[j].SignerID })
	buf := bytes.NewBuffer(payload)
	for _, signature := range signatures {
		_ = binary.Write(buf, binary.BigEndian, signature.SignerID)
		_ = binary.Write(buf, binary.BigEndian, uint32(len(signature.Signature)))
		buf.Write(signature.Signature)
	}
	return sha256.Sum256(buf.Bytes())
}

// StateSyncStatementV2 is the production state-transfer statement.  It is a
// statement, rather than a readiness flag: every field below is included in
// the old-domain signing transcript and in StatementV2Digest.  The complete
// signing domains are carried instead of only configuration numbers so that a
// share cannot move between deployments, epochs, or GBC lanes.
//
// Version is the statement format version and must be
// StateSyncStatementV2Version.  TransitionVersion is the logical
// reconfiguration version.  StatementVersion, BlockHash, SnapshotStartHeight,
// and SnapshotEndHeight are decode-time aliases retained for callers that used
// those names before the V2 API was finalized; canonical bytes contain only
// Version, CommittedBlockHash, SnapshotStart, and SnapshotEnd.
type StateSyncStatementV2 struct {
	Version                 uint64        `json:"version"`
	TransitionVersion       uint64        `json:"transition_version"`
	OldDomain               SigningDomain `json:"old_domain"`
	NewDomain               SigningDomain `json:"new_domain"`
	TransitionDigest        []byte        `json:"transition_digest"`
	CommittedHeight         uint64        `json:"committed_height"`
	CommittedBlockHash      []byte        `json:"committed_block_hash"`
	StateRoot               []byte        `json:"state_root"`
	SnapshotDigest          []byte        `json:"snapshot_digest"`
	SnapshotStart           uint64        `json:"snapshot_start"`
	SnapshotEnd             uint64        `json:"snapshot_end"`
	PredecessorPrefixDigest []byte        `json:"predecessor_prefix_digest"`
	// Node identities are zero-based in the artifact, so identity 0 is a
	// valid target rather than a missing-value sentinel.
	TargetIdentity uint64 `json:"target_identity"`
	RequestID      []byte `json:"request_id"`

	// Compatibility aliases are never encoded into the canonical transcript.
	// If both an alias and its canonical field are supplied they must agree.
	StatementVersion    uint64 `json:"statement_version,omitempty"`
	BlockHash           []byte `json:"block_hash,omitempty"`
	SnapshotStartHeight uint64 `json:"snapshot_start_height,omitempty"`
	SnapshotEndHeight   uint64 `json:"snapshot_end_height,omitempty"`
}

// StateSyncAuthorityContextV2 is the verifier-owned context for one
// production state-transfer request.  It is reconstructed from the durable
// transition/commit authority, not supplied by the certificate being
// verified.  Consequently a certificate cannot choose an "expected"
// statement that merely agrees with itself and thereby turn an unbound
// receipt into installation authority.
type StateSyncAuthorityContextV2 struct {
	TransitionVersion       uint64
	OldConfigID             uint64
	NewConfigID             uint64
	OldDomain               SigningDomain
	NewDomain               SigningDomain
	TransitionDigest        []byte
	CommittedHeight         uint64
	CommittedBlockHash      []byte
	StateRoot               []byte
	SnapshotStart           uint64
	SnapshotEnd             uint64
	SnapshotDigest          []byte
	PredecessorPrefixDigest []byte
	TargetIdentity          uint64
	RequestID               []byte
	OldMembers              []uint64
	ExpectedQuorum          int
}

func (context StateSyncAuthorityContextV2) Validate() error {
	if context.TransitionVersion == 0 || context.OldConfigID == context.NewConfigID || context.NewConfigID <= context.OldConfigID {
		return errors.New("state-sync authority context has an incomplete transition")
	}
	if context.OldDomain.Validate() != nil || context.NewDomain.Validate() != nil ||
		context.OldDomain.ConfigID != context.OldConfigID || context.NewDomain.ConfigID != context.NewConfigID ||
		!context.NewDomain.IsSuccessorOf(context.OldDomain) {
		return errors.New("state-sync authority context domains do not bind the transition")
	}
	for name, digest := range map[string][]byte{
		"transition":         context.TransitionDigest,
		"committed block":    context.CommittedBlockHash,
		"state root":         context.StateRoot,
		"snapshot":           context.SnapshotDigest,
		"predecessor prefix": context.PredecessorPrefixDigest,
		"request":            context.RequestID,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("state-sync authority context %s digest has size %d", name, len(digest))
		}
	}
	if context.SnapshotEnd < context.SnapshotStart {
		return errors.New("state-sync authority context snapshot interval is reversed")
	}
	if context.ExpectedQuorum <= 0 || len(context.OldMembers) < context.ExpectedQuorum {
		return errors.New("state-sync authority context has an invalid old-domain quorum")
	}
	seen := make(map[uint64]struct{}, len(context.OldMembers))
	for _, identityID := range context.OldMembers {
		if _, duplicate := seen[identityID]; duplicate {
			return fmt.Errorf("state-sync authority context duplicates old member %d", identityID)
		}
		seen[identityID] = struct{}{}
	}
	return nil
}

func (context StateSyncAuthorityContextV2) CanonicalStatement() (StateSyncStatementV2, error) {
	if err := context.Validate(); err != nil {
		return StateSyncStatementV2{}, err
	}
	statement := StateSyncStatementV2{
		Version:                 StateSyncStatementV2Version,
		TransitionVersion:       context.TransitionVersion,
		OldDomain:               context.OldDomain,
		NewDomain:               context.NewDomain,
		TransitionDigest:        append([]byte(nil), context.TransitionDigest...),
		CommittedHeight:         context.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), context.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), context.StateRoot...),
		SnapshotDigest:          append([]byte(nil), context.SnapshotDigest...),
		SnapshotStart:           context.SnapshotStart,
		SnapshotEnd:             context.SnapshotEnd,
		PredecessorPrefixDigest: append([]byte(nil), context.PredecessorPrefixDigest...),
		TargetIdentity:          context.TargetIdentity,
		RequestID:               append([]byte(nil), context.RequestID...),
	}
	return statement, nil
}

// EqualStateSyncStatementV2 compares all canonical statement fields after
// validating compatibility aliases.  It is intentionally field-wise rather
// than digest-only: the verifier first checks the authoritative tuple and
// only then relies on the canonical digest for signature binding.
func EqualStateSyncStatementV2(left, right StateSyncStatementV2) bool {
	left, leftErr := normalizeStateSyncStatementV2(left)
	right, rightErr := normalizeStateSyncStatementV2(right)
	if leftErr != nil || rightErr != nil || ValidateStateSyncStatementV2(left) != nil || ValidateStateSyncStatementV2(right) != nil {
		return false
	}
	return left.Version == right.Version && left.TransitionVersion == right.TransitionVersion &&
		left.OldDomain == right.OldDomain && left.NewDomain == right.NewDomain &&
		bytes.Equal(left.TransitionDigest, right.TransitionDigest) && left.CommittedHeight == right.CommittedHeight &&
		bytes.Equal(left.CommittedBlockHash, right.CommittedBlockHash) && bytes.Equal(left.StateRoot, right.StateRoot) &&
		bytes.Equal(left.SnapshotDigest, right.SnapshotDigest) && left.SnapshotStart == right.SnapshotStart &&
		left.SnapshotEnd == right.SnapshotEnd && bytes.Equal(left.PredecessorPrefixDigest, right.PredecessorPrefixDigest) &&
		left.TargetIdentity == right.TargetIdentity && bytes.Equal(left.RequestID, right.RequestID)
}

// StateSyncReceiptV2 is the target's durable post-install evidence.  It binds
// the exact statement digest, replay identity, target acknowledgement, and
// the roots recomputed from the bytes actually installed.  ReceiptDigest is a
// self-excluding digest: the field itself is not part of the transcript and is
// checked against StateSyncReceiptV2Digest.
type StateSyncReceiptV2 struct {
	FormatVersion            uint64          `json:"format_version"`
	StatementDigest          []byte          `json:"statement_digest"`
	RequestID                []byte          `json:"request_id"`
	TargetIdentity           uint64          `json:"target_identity"`
	OldDomain                SigningDomain   `json:"old_domain"`
	NewDomain                SigningDomain   `json:"new_domain"`
	RecomputedStateRoot      []byte          `json:"recomputed_state_root"`
	RecomputedSnapshotDigest []byte          `json:"recomputed_snapshot_digest"`
	TargetAcknowledgement    DomainSignature `json:"target_acknowledgement"`
	ReceiptDigest            []byte          `json:"receipt_digest"`
	Durable                  bool            `json:"durable"`

	// Older callers called these values CertificateDigest, StateRoot, and
	// SnapshotDigest.  They are accepted only as aliases and are normalized
	// into the V2 names before validation/canonicalization.
	CertificateDigest []byte `json:"certificate_digest,omitempty"`
	StateRoot         []byte `json:"state_root,omitempty"`
	SnapshotDigest    []byte `json:"snapshot_digest,omitempty"`
}

// StateSyncCertificateV2 groups the canonical statement, old-domain witness
// quorum, successor readiness signature, and durable target receipt.  The
// quorum signs StatementV2SigningBytes; the acknowledgement signs the
// statement digest under the successor domain and SigningPurposeStateSyncAck.
type StateSyncCertificateV2 struct {
	Statement             StateSyncStatementV2 `json:"statement"`
	Quorum                int                  `json:"quorum"`
	TargetAcknowledgement DomainSignature      `json:"target_acknowledgement"`
	Signatures            []DomainSignature    `json:"signatures"`
	Receipt               StateSyncReceiptV2   `json:"receipt"`
}

// StateSyncReplayIdentity is the stable identity used to fence a request
// replay.  The statement digest is deliberately not part of the identity: a
// second statement for the same request/target/domain is a conflict, rather
// than a new request that can be admitted under another digest.
type StateSyncReplayIdentity struct {
	RequestID      []byte        `json:"request_id"`
	TargetIdentity uint64        `json:"target_identity"`
	OldDomain      SigningDomain `json:"old_domain"`
	NewDomain      SigningDomain `json:"new_domain"`
}

func cloneStateSyncStatementV2(statement StateSyncStatementV2) StateSyncStatementV2 {
	statement.TransitionDigest = append([]byte(nil), statement.TransitionDigest...)
	statement.CommittedBlockHash = append([]byte(nil), statement.CommittedBlockHash...)
	statement.StateRoot = append([]byte(nil), statement.StateRoot...)
	statement.SnapshotDigest = append([]byte(nil), statement.SnapshotDigest...)
	statement.PredecessorPrefixDigest = append([]byte(nil), statement.PredecessorPrefixDigest...)
	statement.RequestID = append([]byte(nil), statement.RequestID...)
	statement.BlockHash = append([]byte(nil), statement.BlockHash...)
	return statement
}

func cloneStateSyncReceiptV2(receipt StateSyncReceiptV2) StateSyncReceiptV2 {
	receipt.StatementDigest = append([]byte(nil), receipt.StatementDigest...)
	receipt.RequestID = append([]byte(nil), receipt.RequestID...)
	receipt.RecomputedStateRoot = append([]byte(nil), receipt.RecomputedStateRoot...)
	receipt.RecomputedSnapshotDigest = append([]byte(nil), receipt.RecomputedSnapshotDigest...)
	receipt.ReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	receipt.CertificateDigest = append([]byte(nil), receipt.CertificateDigest...)
	receipt.StateRoot = append([]byte(nil), receipt.StateRoot...)
	receipt.SnapshotDigest = append([]byte(nil), receipt.SnapshotDigest...)
	receipt.TargetAcknowledgement.Signature = append([]byte(nil), receipt.TargetAcknowledgement.Signature...)
	return receipt
}

func cloneStateSyncV2DomainSignature(signature DomainSignature) DomainSignature {
	signature.Signature = append([]byte(nil), signature.Signature...)
	return signature
}

func sameStateSyncV2DomainSignature(left, right DomainSignature) bool {
	return left.SignerID == right.SignerID && left.Domain == right.Domain && left.Purpose == right.Purpose && bytes.Equal(left.Signature, right.Signature)
}

func normalizeStateSyncStatementV2(statement StateSyncStatementV2) (StateSyncStatementV2, error) {
	statement = cloneStateSyncStatementV2(statement)
	if statement.Version == 0 {
		statement.Version = statement.StatementVersion
	}
	if statement.StatementVersion != 0 && statement.Version != statement.StatementVersion {
		return StateSyncStatementV2{}, errors.New("state-sync v2 statement has conflicting version aliases")
	}
	if len(statement.CommittedBlockHash) == 0 {
		statement.CommittedBlockHash = append([]byte(nil), statement.BlockHash...)
	} else if len(statement.BlockHash) != 0 && !bytes.Equal(statement.CommittedBlockHash, statement.BlockHash) {
		return StateSyncStatementV2{}, errors.New("state-sync v2 statement has conflicting block-hash aliases")
	}
	if statement.SnapshotStart == 0 && statement.SnapshotStartHeight != 0 {
		statement.SnapshotStart = statement.SnapshotStartHeight
	} else if statement.SnapshotStartHeight != 0 && statement.SnapshotStart != statement.SnapshotStartHeight {
		return StateSyncStatementV2{}, errors.New("state-sync v2 statement has conflicting snapshot-start aliases")
	}
	if statement.SnapshotEnd == 0 && statement.SnapshotEndHeight != 0 {
		statement.SnapshotEnd = statement.SnapshotEndHeight
	} else if statement.SnapshotEndHeight != 0 && statement.SnapshotEnd != statement.SnapshotEndHeight {
		return StateSyncStatementV2{}, errors.New("state-sync v2 statement has conflicting snapshot-end aliases")
	}
	return statement, nil
}

// ValidateStateSyncStatementV2 checks the complete field shape.  It permits a
// zero committed height and a zero interval start for the certified genesis
// prefix, but never permits a missing digest or request identity.
func ValidateStateSyncStatementV2(statement StateSyncStatementV2) error {
	statement, err := normalizeStateSyncStatementV2(statement)
	if err != nil {
		return err
	}
	if statement.Version != StateSyncStatementV2Version || statement.TransitionVersion == 0 {
		return errors.New("state-sync v2 statement has an invalid statement or transition version")
	}
	if statement.OldDomain.Validate() != nil || statement.NewDomain.Validate() != nil ||
		statement.OldDomain.ConfigID == statement.NewDomain.ConfigID ||
		statement.NewDomain.ConfigID <= statement.OldDomain.ConfigID ||
		!statement.NewDomain.IsSuccessorOf(statement.OldDomain) {
		return errors.New("state-sync v2 statement domains do not bind one successor transition")
	}
	for name, digest := range map[string][]byte{
		"transition":         statement.TransitionDigest,
		"committed block":    statement.CommittedBlockHash,
		"state root":         statement.StateRoot,
		"snapshot":           statement.SnapshotDigest,
		"predecessor prefix": statement.PredecessorPrefixDigest,
		"request":            statement.RequestID,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("state-sync v2 statement %s digest has size %d", name, len(digest))
		}
	}
	if statement.SnapshotEnd < statement.SnapshotStart {
		return errors.New("state-sync v2 statement snapshot interval is reversed")
	}
	return nil
}

func writeStateSyncV2LengthPrefixed(w io.Writer, fieldName string, field []byte) error {
	if uint64(len(field)) > uint64(^uint32(0)) {
		return fmt.Errorf("state-sync v2 %s field is too large", fieldName)
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(field)))
	if _, err := w.Write(length[:]); err != nil {
		return err
	}
	if _, err := w.Write(field); err != nil {
		return err
	}
	return nil
}

func writeStateSyncV2Uint64(w io.Writer, value uint64) error {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, err := w.Write(encoded[:])
	return err
}

func stateSyncV2DomainBytes(domain SigningDomain) []byte {
	encoded := make([]byte, 32)
	binary.BigEndian.PutUint64(encoded[0:8], domain.DeploymentVersion)
	binary.BigEndian.PutUint64(encoded[8:16], domain.ConfigID)
	binary.BigEndian.PutUint64(encoded[16:24], domain.Epoch)
	binary.BigEndian.PutUint64(encoded[24:32], domain.Lane)
	return encoded
}

// StateSyncStatementV2SigningBytes is the canonical, length-delimited
// transcript signed by each old-domain witness.  Every variable-width value
// is prefixed with a uint32 length and every numeric value is fixed-width
// big-endian; no JSON map or caller-controlled field order is involved.
func StateSyncStatementV2SigningBytes(statement StateSyncStatementV2) ([]byte, error) {
	statement, err := normalizeStateSyncStatementV2(statement)
	if err != nil {
		return nil, err
	}
	if err := ValidateStateSyncStatementV2(statement); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	fields := []struct {
		name string
		data []byte
	}{
		{"protocol", []byte(stateSyncStatementV2Protocol)},
		{"old domain", stateSyncV2DomainBytes(statement.OldDomain)},
		{"new domain", stateSyncV2DomainBytes(statement.NewDomain)},
		{"transition digest", statement.TransitionDigest},
		{"committed block hash", statement.CommittedBlockHash},
		{"state root", statement.StateRoot},
		{"snapshot digest", statement.SnapshotDigest},
		{"predecessor prefix digest", statement.PredecessorPrefixDigest},
		{"request id", statement.RequestID},
	}
	if err := writeStateSyncV2Uint64(&buf, statement.Version); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, statement.TransitionVersion); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, statement.CommittedHeight); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, statement.SnapshotStart); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, statement.SnapshotEnd); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, statement.TargetIdentity); err != nil {
		return nil, err
	}
	for _, field := range fields {
		if err := writeStateSyncV2LengthPrefixed(&buf, field.name, field.data); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// StateSyncStatementV2Digest is the sole digest used by both the witness
// certificate and the target acknowledgement.  A zero digest denotes an
// invalid statement.
func StateSyncStatementV2Digest(statement StateSyncStatementV2) [32]byte {
	payload, err := StateSyncStatementV2SigningBytes(statement)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

// StateSyncStatementV2AcknowledgementSigningBytes returns the exact payload
// that the target signs in the successor domain.  Signing the statement digest
// prevents a target acknowledgement from being reinterpreted as a vote over a
// different serialization while still binding all statement fields.
func StateSyncStatementV2AcknowledgementSigningBytes(statement StateSyncStatementV2) ([]byte, error) {
	digest := StateSyncStatementV2Digest(statement)
	if digest == ([32]byte{}) {
		return nil, errors.New("state-sync v2 statement has no valid digest")
	}
	return append([]byte(nil), digest[:]...), nil
}

func StateSyncStatementV2ReplayIdentityOf(statement StateSyncStatementV2) (StateSyncReplayIdentity, error) {
	statement, err := normalizeStateSyncStatementV2(statement)
	if err != nil {
		return StateSyncReplayIdentity{}, err
	}
	if err := ValidateStateSyncStatementV2(statement); err != nil {
		return StateSyncReplayIdentity{}, err
	}
	return StateSyncReplayIdentity{
		RequestID: append([]byte(nil), statement.RequestID...), TargetIdentity: statement.TargetIdentity,
		OldDomain: statement.OldDomain, NewDomain: statement.NewDomain,
	}, nil
}

func (statement StateSyncStatementV2) ReplayIdentity() (StateSyncReplayIdentity, error) {
	return StateSyncStatementV2ReplayIdentityOf(statement)
}

func stateSyncV2ReplayIdentityBytes(identity StateSyncReplayIdentity) ([]byte, error) {
	if len(identity.RequestID) != sha256.Size {
		return nil, errors.New("state-sync replay identity has an invalid request id")
	}
	var buf bytes.Buffer
	if err := writeStateSyncV2LengthPrefixed(&buf, "protocol", []byte(stateSyncStatementV2Protocol+"/replay")); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2LengthPrefixed(&buf, "request id", identity.RequestID); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, identity.TargetIdentity); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2LengthPrefixed(&buf, "old domain", stateSyncV2DomainBytes(identity.OldDomain)); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2LengthPrefixed(&buf, "new domain", stateSyncV2DomainBytes(identity.NewDomain)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// StateSyncStatementV2ReplayDigest is stable across retransmission but
// distinct across target/domain changes.  A replay guard can therefore reject
// a conflicting statement without treating a target change as the same local
// installation.
func StateSyncStatementV2ReplayDigest(statement StateSyncStatementV2) [32]byte {
	identity, err := StateSyncStatementV2ReplayIdentityOf(statement)
	if err != nil {
		return [32]byte{}
	}
	payload, err := stateSyncV2ReplayIdentityBytes(identity)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

// StateSyncReplayGuard is a small in-memory admission fence for one process.
// Re-registering the exact same statement is idempotent; reusing the same
// request/target/domain identity for another statement is rejected. Durable
// callers must persist the same key/value relation alongside their activation
// journal before treating registration as complete.
type StateSyncReplayGuard struct {
	mu      sync.Mutex
	entries map[[32]byte][32]byte
}

func NewStateSyncReplayGuard() *StateSyncReplayGuard {
	return &StateSyncReplayGuard{entries: make(map[[32]byte][32]byte)}
}

func (g *StateSyncReplayGuard) Register(statement StateSyncStatementV2) error {
	if g == nil {
		return errors.New("state-sync replay guard is unavailable")
	}
	statementDigest := StateSyncStatementV2Digest(statement)
	if statementDigest == ([32]byte{}) {
		return errors.New("state-sync replay guard received an invalid statement")
	}
	replayDigest := StateSyncStatementV2ReplayDigest(statement)
	if replayDigest == ([32]byte{}) {
		return errors.New("state-sync replay guard received an invalid replay identity")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.entries == nil {
		g.entries = make(map[[32]byte][32]byte)
	}
	if existing, ok := g.entries[replayDigest]; ok {
		if existing != statementDigest {
			return errors.New("state-sync request replay conflicts with an existing statement")
		}
		return nil
	}
	g.entries[replayDigest] = statementDigest
	return nil
}

func ValidateStateSyncStatementV2Signers(statement StateSyncStatementV2, signatures []DomainSignature, oldMembers []uint64, expectedQuorum int) error {
	if err := ValidateStateSyncStatementV2(statement); err != nil {
		return err
	}
	if expectedQuorum <= 0 || len(oldMembers) == 0 {
		return errors.New("state-sync v2 witness quorum is incomplete")
	}
	allowed := make(map[uint64]struct{}, len(oldMembers))
	for _, identityID := range oldMembers {
		if _, duplicate := allowed[identityID]; duplicate {
			return fmt.Errorf("state-sync v2 old committee duplicates signer %d", identityID)
		}
		allowed[identityID] = struct{}{}
	}
	seen := make(map[uint64]struct{}, len(signatures))
	for _, signature := range signatures {
		if _, member := allowed[signature.SignerID]; !member {
			return fmt.Errorf("state-sync v2 signer %d is outside old committee", signature.SignerID)
		}
		if _, duplicate := seen[signature.SignerID]; duplicate {
			return fmt.Errorf("state-sync v2 signer %d is duplicated", signature.SignerID)
		}
		if signature.Domain != statement.OldDomain || signature.Purpose != SigningPurposeStateSync || len(signature.Signature) == 0 {
			return fmt.Errorf("state-sync v2 signer %d has the wrong domain, purpose, or signature", signature.SignerID)
		}
		seen[signature.SignerID] = struct{}{}
	}
	if len(seen) < expectedQuorum {
		return fmt.Errorf("state-sync v2 witness quorum has %d signers, need %d", len(seen), expectedQuorum)
	}
	return nil
}

func ValidateStateSyncStatementV2Acknowledgement(statement StateSyncStatementV2, acknowledgement DomainSignature) error {
	if err := ValidateStateSyncStatementV2(statement); err != nil {
		return err
	}
	if acknowledgement.SignerID != statement.TargetIdentity || acknowledgement.Domain != statement.NewDomain || acknowledgement.Purpose != SigningPurposeStateSyncAck || len(acknowledgement.Signature) == 0 {
		return errors.New("state-sync v2 target acknowledgement is not bound to the successor target")
	}
	return nil
}

func normalizeStateSyncReceiptV2(receipt StateSyncReceiptV2) (StateSyncReceiptV2, error) {
	receipt = cloneStateSyncReceiptV2(receipt)
	if len(receipt.StatementDigest) == 0 {
		receipt.StatementDigest = append([]byte(nil), receipt.CertificateDigest...)
	} else if len(receipt.CertificateDigest) != 0 && !bytes.Equal(receipt.StatementDigest, receipt.CertificateDigest) {
		return StateSyncReceiptV2{}, errors.New("state-sync v2 receipt has conflicting statement-digest aliases")
	}
	if len(receipt.RecomputedStateRoot) == 0 {
		receipt.RecomputedStateRoot = append([]byte(nil), receipt.StateRoot...)
	} else if len(receipt.StateRoot) != 0 && !bytes.Equal(receipt.RecomputedStateRoot, receipt.StateRoot) {
		return StateSyncReceiptV2{}, errors.New("state-sync v2 receipt has conflicting state-root aliases")
	}
	if len(receipt.RecomputedSnapshotDigest) == 0 {
		receipt.RecomputedSnapshotDigest = append([]byte(nil), receipt.SnapshotDigest...)
	} else if len(receipt.SnapshotDigest) != 0 && !bytes.Equal(receipt.RecomputedSnapshotDigest, receipt.SnapshotDigest) {
		return StateSyncReceiptV2{}, errors.New("state-sync v2 receipt has conflicting snapshot-digest aliases")
	}
	return receipt, nil
}

func ValidateStateSyncReceiptV2Shape(receipt StateSyncReceiptV2) error {
	receipt, err := normalizeStateSyncReceiptV2(receipt)
	if err != nil {
		return err
	}
	if receipt.FormatVersion != StateSyncReceiptV2Version {
		return fmt.Errorf("state-sync v2 receipt has format version %d", receipt.FormatVersion)
	}
	for name, digest := range map[string][]byte{
		"statement":           receipt.StatementDigest,
		"request":             receipt.RequestID,
		"recomputed root":     receipt.RecomputedStateRoot,
		"recomputed snapshot": receipt.RecomputedSnapshotDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("state-sync v2 receipt %s digest has size %d", name, len(digest))
		}
	}
	if receipt.OldDomain.Validate() != nil || receipt.NewDomain.Validate() != nil || !receipt.NewDomain.IsSuccessorOf(receipt.OldDomain) {
		return errors.New("state-sync v2 receipt domains are incomplete")
	}
	if err := ValidateStateSyncStatementV2Acknowledgement(StateSyncStatementV2{
		Version: StateSyncStatementV2Version, TransitionVersion: 1, OldDomain: receipt.OldDomain, NewDomain: receipt.NewDomain,
		TransitionDigest: bytes.Repeat([]byte{1}, sha256.Size), CommittedBlockHash: bytes.Repeat([]byte{2}, sha256.Size),
		StateRoot: bytes.Repeat([]byte{3}, sha256.Size), SnapshotDigest: bytes.Repeat([]byte{4}, sha256.Size),
		PredecessorPrefixDigest: bytes.Repeat([]byte{5}, sha256.Size), RequestID: receipt.RequestID,
		TargetIdentity: receipt.TargetIdentity,
	}, receipt.TargetAcknowledgement); err != nil {
		return err
	}
	if len(receipt.ReceiptDigest) != sha256.Size {
		return fmt.Errorf("state-sync v2 receipt digest has size %d", len(receipt.ReceiptDigest))
	}
	return nil
}

func stateSyncV2SignatureBytes(signature DomainSignature) []byte {
	var buf bytes.Buffer
	_ = writeStateSyncV2Uint64(&buf, signature.SignerID)
	_ = writeStateSyncV2LengthPrefixed(&buf, "domain", stateSyncV2DomainBytes(signature.Domain))
	_ = writeStateSyncV2LengthPrefixed(&buf, "purpose", []byte(signature.Purpose))
	_ = writeStateSyncV2LengthPrefixed(&buf, "signature", signature.Signature)
	return buf.Bytes()
}

type stateSyncReceiptV2Payload struct {
	Protocol                 string
	FormatVersion            uint64
	StatementDigest          []byte
	RequestID                []byte
	TargetIdentity           uint64
	OldDomain                SigningDomain
	NewDomain                SigningDomain
	RecomputedStateRoot      []byte
	RecomputedSnapshotDigest []byte
	TargetAcknowledgement    []byte
	Durable                  bool
}

func StateSyncReceiptV2SigningBytes(receipt StateSyncReceiptV2) ([]byte, error) {
	receipt, err := normalizeStateSyncReceiptV2(receipt)
	if err != nil {
		return nil, err
	}
	if err := ValidateStateSyncReceiptV2Shape(receipt); err != nil {
		return nil, err
	}
	payload := stateSyncReceiptV2Payload{
		Protocol: stateSyncReceiptV2Protocol, FormatVersion: receipt.FormatVersion,
		StatementDigest: append([]byte(nil), receipt.StatementDigest...), RequestID: append([]byte(nil), receipt.RequestID...),
		TargetIdentity: receipt.TargetIdentity, OldDomain: receipt.OldDomain, NewDomain: receipt.NewDomain,
		RecomputedStateRoot: append([]byte(nil), receipt.RecomputedStateRoot...), RecomputedSnapshotDigest: append([]byte(nil), receipt.RecomputedSnapshotDigest...),
		TargetAcknowledgement: stateSyncV2SignatureBytes(receipt.TargetAcknowledgement), Durable: receipt.Durable,
	}
	var buf bytes.Buffer
	if err := writeStateSyncV2LengthPrefixed(&buf, "protocol", []byte(payload.Protocol)); err != nil {
		return nil, err
	}
	if err := writeStateSyncV2Uint64(&buf, payload.FormatVersion); err != nil {
		return nil, err
	}
	for _, field := range []struct {
		name string
		data []byte
	}{
		{"statement digest", payload.StatementDigest}, {"request id", payload.RequestID},
		{"old domain", stateSyncV2DomainBytes(payload.OldDomain)}, {"new domain", stateSyncV2DomainBytes(payload.NewDomain)},
		{"recomputed state root", payload.RecomputedStateRoot}, {"recomputed snapshot digest", payload.RecomputedSnapshotDigest},
		{"target acknowledgement", payload.TargetAcknowledgement},
	} {
		if err := writeStateSyncV2LengthPrefixed(&buf, field.name, field.data); err != nil {
			return nil, err
		}
	}
	if err := writeStateSyncV2Uint64(&buf, payload.TargetIdentity); err != nil {
		return nil, err
	}
	if payload.Durable {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}
	return buf.Bytes(), nil
}

func StateSyncReceiptV2Digest(receipt StateSyncReceiptV2) [32]byte {
	payload, err := StateSyncReceiptV2SigningBytes(receipt)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

func (receipt StateSyncReceiptV2) ValidateFor(statement StateSyncStatementV2) error {
	statement, err := normalizeStateSyncStatementV2(statement)
	if err != nil {
		return err
	}
	if err := ValidateStateSyncStatementV2(statement); err != nil {
		return err
	}
	receipt, err = normalizeStateSyncReceiptV2(receipt)
	if err != nil {
		return err
	}
	if err := ValidateStateSyncReceiptV2Shape(receipt); err != nil {
		return err
	}
	statementDigest := StateSyncStatementV2Digest(statement)
	if !bytes.Equal(receipt.StatementDigest, statementDigest[:]) || !bytes.Equal(receipt.RequestID, statement.RequestID) || receipt.TargetIdentity != statement.TargetIdentity || receipt.OldDomain != statement.OldDomain || receipt.NewDomain != statement.NewDomain || !bytes.Equal(receipt.RecomputedStateRoot, statement.StateRoot) || !bytes.Equal(receipt.RecomputedSnapshotDigest, statement.SnapshotDigest) {
		return errors.New("state-sync v2 receipt is bound to another statement or recomputed root")
	}
	if err := ValidateStateSyncStatementV2Acknowledgement(statement, receipt.TargetAcknowledgement); err != nil {
		return err
	}
	receiptDigest := StateSyncReceiptV2Digest(receipt)
	if receiptDigest == ([32]byte{}) || !bytes.Equal(receipt.ReceiptDigest, receiptDigest[:]) {
		return errors.New("state-sync v2 receipt digest is invalid")
	}
	return nil
}

// NewStateSyncReceiptV2 constructs the only receipt form that can be accepted
// by ValidateFor.  The caller must supply roots recomputed from the installed
// bytes; no receipt constructor hashes an unverified payload on the caller's
// behalf.
func NewStateSyncReceiptV2(statement StateSyncStatementV2, acknowledgement DomainSignature, recomputedRoot, recomputedSnapshotDigest []byte, durable bool) (StateSyncReceiptV2, error) {
	if err := ValidateStateSyncStatementV2Acknowledgement(statement, acknowledgement); err != nil {
		return StateSyncReceiptV2{}, err
	}
	statementDigest := StateSyncStatementV2Digest(statement)
	receipt := StateSyncReceiptV2{
		FormatVersion: StateSyncReceiptV2Version, StatementDigest: statementDigest[:], RequestID: append([]byte(nil), statement.RequestID...),
		TargetIdentity: statement.TargetIdentity, OldDomain: statement.OldDomain, NewDomain: statement.NewDomain,
		RecomputedStateRoot: append([]byte(nil), recomputedRoot...), RecomputedSnapshotDigest: append([]byte(nil), recomputedSnapshotDigest...),
		TargetAcknowledgement: cloneStateSyncV2DomainSignature(acknowledgement), ReceiptDigest: make([]byte, sha256.Size), Durable: durable,
	}
	if err := ValidateStateSyncReceiptV2Shape(receipt); err != nil {
		return StateSyncReceiptV2{}, err
	}
	receiptDigest := StateSyncReceiptV2Digest(receipt)
	receipt.ReceiptDigest = receiptDigest[:]
	if err := receipt.ValidateFor(statement); err != nil {
		return StateSyncReceiptV2{}, err
	}
	return receipt, nil
}

func validateStateSyncCertificateV2Shape(certificate StateSyncCertificateV2) error {
	if err := ValidateStateSyncStatementV2(certificate.Statement); err != nil {
		return err
	}
	if certificate.Quorum <= 0 {
		return errors.New("state-sync v2 certificate has an invalid quorum")
	}
	if err := ValidateStateSyncStatementV2Acknowledgement(certificate.Statement, certificate.TargetAcknowledgement); err != nil {
		return err
	}
	if err := certificate.Receipt.ValidateFor(certificate.Statement); err != nil {
		return err
	}
	if !sameStateSyncV2DomainSignature(certificate.TargetAcknowledgement, certificate.Receipt.TargetAcknowledgement) {
		return errors.New("state-sync v2 certificate acknowledgement differs from durable receipt")
	}
	return ValidateStateSyncStatementV2Signers(certificate.Statement, certificate.Signatures, nil, certificate.Quorum)
}

// ValidateStateSyncCertificateV2Shape validates structure but intentionally
// does not validate public-key signatures or committee membership.  Those
// checks belong to KeyRegistry, where the installed authority is available.
func ValidateStateSyncCertificateV2Shape(certificate StateSyncCertificateV2) error {
	if err := ValidateStateSyncStatementV2(certificate.Statement); err != nil {
		return err
	}
	if certificate.Quorum <= 0 {
		return errors.New("state-sync v2 certificate has an invalid quorum")
	}
	if err := ValidateStateSyncStatementV2Acknowledgement(certificate.Statement, certificate.TargetAcknowledgement); err != nil {
		return err
	}
	if err := certificate.Receipt.ValidateFor(certificate.Statement); err != nil {
		return err
	}
	if !sameStateSyncV2DomainSignature(certificate.TargetAcknowledgement, certificate.Receipt.TargetAcknowledgement) {
		return errors.New("state-sync v2 certificate acknowledgement differs from durable receipt")
	}
	seen := make(map[uint64]struct{}, len(certificate.Signatures))
	for _, signature := range certificate.Signatures {
		if _, duplicate := seen[signature.SignerID]; duplicate {
			return fmt.Errorf("state-sync v2 certificate duplicates signer %d", signature.SignerID)
		}
		if signature.Domain != certificate.Statement.OldDomain || signature.Purpose != SigningPurposeStateSync || len(signature.Signature) == 0 {
			return fmt.Errorf("state-sync v2 certificate signer %d has the wrong domain, purpose, or signature", signature.SignerID)
		}
		seen[signature.SignerID] = struct{}{}
	}
	if len(seen) < certificate.Quorum {
		return fmt.Errorf("state-sync v2 certificate has %d signers, need %d", len(seen), certificate.Quorum)
	}
	return nil
}

func StateSyncCertificateV2SigningBytes(certificate StateSyncCertificateV2) ([]byte, error) {
	if err := ValidateStateSyncCertificateV2Shape(certificate); err != nil {
		return nil, err
	}
	return StateSyncStatementV2SigningBytes(certificate.Statement)
}

func StateSyncCertificateV2Digest(certificate StateSyncCertificateV2) [32]byte {
	statementBytes, err := StateSyncStatementV2SigningBytes(certificate.Statement)
	if err != nil || ValidateStateSyncCertificateV2Shape(certificate) != nil {
		return [32]byte{}
	}
	var buf bytes.Buffer
	_ = writeStateSyncV2LengthPrefixed(&buf, "statement", statementBytes)
	_ = writeStateSyncV2Uint64(&buf, uint64(certificate.Quorum))
	signatures := append([]DomainSignature(nil), certificate.Signatures...)
	sort.Slice(signatures, func(i, j int) bool { return signatures[i].SignerID < signatures[j].SignerID })
	for _, signature := range signatures {
		_ = writeStateSyncV2LengthPrefixed(&buf, "witness", stateSyncV2SignatureBytes(signature))
	}
	_ = writeStateSyncV2LengthPrefixed(&buf, "target acknowledgement", stateSyncV2SignatureBytes(certificate.TargetAcknowledgement))
	_ = writeStateSyncV2LengthPrefixed(&buf, "receipt", certificate.Receipt.ReceiptDigest)
	return sha256.Sum256(buf.Bytes())
}

func (c StateSyncCertificate) V2Certificate() (StateSyncCertificateV2, error) {
	var v2 StateSyncCertificateV2
	if c.V2 != nil {
		v2 = *c.V2
	} else {
		if c.StatementV2 == nil || c.ReceiptV2 == nil {
			return StateSyncCertificateV2{}, errors.New("state-sync certificate has no explicit v2 statement and receipt")
		}
		v2 = StateSyncCertificateV2{
			Statement: *c.StatementV2, Quorum: c.Quorum, TargetAcknowledgement: cloneStateSyncV2DomainSignature(c.TargetAcknowledgement),
			Signatures: append([]DomainSignature(nil), c.Signatures...), Receipt: cloneStateSyncReceiptV2(*c.ReceiptV2),
		}
	}
	if err := validateStateSyncV2EnvelopeAliases(c, v2); err != nil {
		return StateSyncCertificateV2{}, err
	}
	return v2, nil
}

// validateStateSyncV2EnvelopeAliases prevents a compatibility envelope from
// carrying one V2 statement while downstream readers observe contradictory
// legacy fields.  Empty legacy fields remain allowed for canonical V2-only
// envelopes; once an alias is populated it must agree with the V2 statement,
// quorum, witness set, acknowledgement, and receipt.
func validateStateSyncV2EnvelopeAliases(c StateSyncCertificate, v2 StateSyncCertificateV2) error {
	statement := v2.Statement
	if c.TransitionVersion != 0 && c.TransitionVersion != statement.TransitionVersion {
		return errors.New("state-sync v2 envelope conflicts on transition version")
	}
	if c.OldConfigID != 0 && c.OldConfigID != statement.OldDomain.ConfigID {
		return errors.New("state-sync v2 envelope conflicts on old configuration")
	}
	if c.NewConfigID != 0 && c.NewConfigID != statement.NewDomain.ConfigID {
		return errors.New("state-sync v2 envelope conflicts on new configuration")
	}
	if c.CommittedHeight != 0 && c.CommittedHeight != statement.CommittedHeight {
		return errors.New("state-sync v2 envelope conflicts on committed height")
	}
	for _, field := range []struct {
		name             string
		alias, canonical []byte
	}{
		{name: "state root", alias: c.StateRoot, canonical: statement.StateRoot},
		{name: "snapshot digest", alias: c.SnapshotDigest, canonical: statement.SnapshotDigest},
		{name: "transition digest", alias: c.TransitionDigest, canonical: statement.TransitionDigest},
	} {
		if len(field.alias) != 0 && !bytes.Equal(field.alias, field.canonical) {
			return fmt.Errorf("state-sync v2 envelope conflicts on %s", field.name)
		}
	}
	if c.TargetIdentity != 0 && c.TargetIdentity != statement.TargetIdentity {
		return errors.New("state-sync v2 envelope conflicts on target identity")
	}
	if c.OldDomain != (SigningDomain{}) && c.OldDomain != statement.OldDomain {
		return errors.New("state-sync v2 envelope conflicts on old signing domain")
	}
	if c.NewDomain != (SigningDomain{}) && c.NewDomain != statement.NewDomain {
		return errors.New("state-sync v2 envelope conflicts on new signing domain")
	}
	if c.Quorum != 0 && c.Quorum != v2.Quorum {
		return errors.New("state-sync v2 envelope conflicts on quorum")
	}
	if len(c.Signatures) != 0 && !sameStateSyncV2DomainSignatureSet(c.Signatures, v2.Signatures) {
		return errors.New("state-sync v2 envelope conflicts on witness signatures")
	}
	if hasStateSyncV2DomainSignature(c.TargetAcknowledgement) && !sameStateSyncV2DomainSignature(c.TargetAcknowledgement, v2.TargetAcknowledgement) {
		return errors.New("state-sync v2 envelope conflicts on target acknowledgement")
	}
	if c.StatementV2 != nil {
		if StateSyncStatementV2Digest(*c.StatementV2) != StateSyncStatementV2Digest(statement) {
			return errors.New("state-sync v2 envelope conflicts on statement alias")
		}
	}
	if c.ReceiptV2 != nil {
		if StateSyncReceiptV2Digest(*c.ReceiptV2) != StateSyncReceiptV2Digest(v2.Receipt) {
			return errors.New("state-sync v2 envelope conflicts on receipt alias")
		}
	}
	return nil
}

func hasStateSyncV2DomainSignature(signature DomainSignature) bool {
	return signature.SignerID != 0 || signature.Domain != (SigningDomain{}) || signature.Purpose != "" || len(signature.Signature) != 0
}

func sameStateSyncV2DomainSignatureSet(left, right []DomainSignature) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !sameStateSyncV2DomainSignature(left[i], right[i]) {
			return false
		}
	}
	return true
}

// ValidateStateSyncCertificateV2 is the explicit production validation entry
// point for the compatibility envelope.  A legacy certificate with no V2
// statement/receipt is rejected rather than being inferred from its digests.
func ValidateStateSyncCertificateV2(c StateSyncCertificate) error {
	v2, err := c.V2Certificate()
	if err != nil {
		return err
	}
	return ValidateStateSyncCertificateV2Shape(v2)
}

func (c StateSyncCertificate) IsProductionV2() bool {
	return ValidateStateSyncCertificateV2(c) == nil
}

// WithV2 returns a compatibility envelope carrying explicit V2 evidence.  It
// does not erase legacy fields, allowing old persistence readers to produce a
// deterministic rejection instead of silently accepting V2 as v1.
func (c StateSyncCertificate) WithV2(v2 StateSyncCertificateV2) StateSyncCertificate {
	c.V2 = &v2
	return c
}
