package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

const gbcNodeStateFormatVersion uint64 = 5
const gbcOriginalEvidenceStateVersion uint64 = 6

const rotationAuthorityRecordV1Version uint64 = 1

const rotationAuthorityRecordV1Protocol = "evolvbft/gbc-rotation-authority/v1"

// SignedEntryRecord is the durable no-double-vote lock for one GBC height.
// Honest committee members persist this record before emitting an attestation.
type SignedEntryRecord struct {
	Height    uint64           `json:"height"`
	View      uint64           `json:"view"`
	Phase     AttestationPhase `json:"phase"`
	DigestHex string           `json:"digest_hex"`
}

// DurableTimeoutVote records the safety-relevant part of a timeout vote before
// its signature is released. The signature is public wire evidence, so it is
// retained as well: a crash after the barrier write but before broadcast can
// reconstruct and retransmit the exact same vote without issuing a second
// signature or risking a conflicting timeout.
type DurableTimeoutVote struct {
	Height            uint64 `json:"height"`
	View              uint64 `json:"view"`
	DeploymentVersion uint64 `json:"deployment_version"`
	Epoch             uint64 `json:"epoch"`
	ConfigID          uint64 `json:"config_id"`
	Lane              uint64 `json:"lane"`
	PreparedHeight    uint64 `json:"prepared_height,omitempty"`
	PreparedView      uint64 `json:"prepared_view,omitempty"`
	PreparedDigestHex string `json:"prepared_digest_hex,omitempty"`
	SignatureHex      string `json:"signature_hex,omitempty"`
}

// CommitteePublicKeyRecord avoids a map in the durable representation and
// therefore gives state snapshots an unambiguous canonical JSON encoding.
type CommitteePublicKeyRecord struct {
	NodeID       uint64 `json:"node_id"`
	PublicKeyHex string `json:"public_key_hex"`
}

// PersistedCommittee is the identity-bearing committee history required to
// verify an append-only prefix across predecessor-certified rotations.
type PersistedCommittee struct {
	Version          uint64                     `json:"version"`
	MemberIDs        []uint64                   `json:"member_ids"`
	Faults           int                        `json:"faults"`
	Quorum           int                        `json:"quorum"`
	GenesisDigestHex string                     `json:"genesis_digest_hex"`
	PublicKeys       []CommitteePublicKeyRecord `json:"public_keys"`
}

// RotationAuthorityRecordV1 is the durable verifier-owned authority for one
// target in one certified committee rotation.  The candidate certificate is
// intentionally not persisted here: replay obtains the certificate from the
// committed entry and compares its digests and canonical statement with this
// record before historical verification.
type RotationAuthorityRecordV1 struct {
	FormatVersion                  uint64                            `json:"format_version"`
	EntryDigestHex                 string                            `json:"entry_digest_hex"`
	EntryHeight                    uint64                            `json:"entry_height"`
	PredecessorHeight              uint64                            `json:"predecessor_height"`
	PredecessorPrefixDigestHex     string                            `json:"predecessor_prefix_digest_hex"`
	OldCommitteeVersion            uint64                            `json:"old_committee_version"`
	NewCommitteeVersion            uint64                            `json:"new_committee_version"`
	NewCommitteeDigestHex          string                            `json:"new_committee_digest_hex"`
	TargetIdentity                 uint64                            `json:"target_identity"`
	Context                        types.StateSyncAuthorityContextV2 `json:"context"`
	StatementDigestHex             string                            `json:"statement_digest_hex"`
	CertificateDigestHex           string                            `json:"certificate_digest_hex"`
	ReceiptDigestHex               string                            `json:"receipt_digest_hex"`
	TargetAcknowledgementDigestHex string                            `json:"target_acknowledgement_digest_hex"`
	RecordDigestHex                string                            `json:"record_digest_hex"`
	ChecksumHex                    string                            `json:"checksum_hex"`
}

const pendingHistoricalPrefixV1Version uint64 = 1

// PendingHistoricalPrefixV1 is the durable hand-off record for a node that
// has installed a successor committee before it has recovered the predecessor
// GBC prefix.  The rotation entry is retained in full, rather than represented
// only by a digest: recovery must verify the old-domain certificate and the
// exact successor boundary before it can publish that entry.
//
// While this record is present, CommittedEntries may contain only a strict
// prefix ending before EntryHeight.  The record is cleared in the same durable
// snapshot that appends RotationEntry, so a restart never treats an
// unauthenticated successor boundary as a committed prefix.
type PendingHistoricalPrefixV1 struct {
	FormatVersion              uint64              `json:"format_version"`
	RotationEntry              Entry               `json:"rotation_entry"`
	EntryDigestHex             string              `json:"entry_digest_hex"`
	EntryHeight                uint64              `json:"entry_height"`
	PredecessorHeight          uint64              `json:"predecessor_height"`
	PredecessorPrefixDigestHex string              `json:"predecessor_prefix_digest_hex"`
	OldCommitteeVersion        uint64              `json:"old_committee_version"`
	NewCommitteeVersion        uint64              `json:"new_committee_version"`
	NewCommitteeDigestHex      string              `json:"new_committee_digest_hex"`
	PredecessorDomain          types.SigningDomain `json:"predecessor_domain"`
	SuccessorDomain            types.SigningDomain `json:"successor_domain"`
}

func clonePendingHistoricalPrefix(pending *PendingHistoricalPrefixV1) *PendingHistoricalPrefixV1 {
	if pending == nil {
		return nil
	}
	copyPending := *pending
	copyPending.RotationEntry = cloneEntry(pending.RotationEntry)
	return &copyPending
}

func samePendingHistoricalPrefix(left, right *PendingHistoricalPrefixV1) bool {
	if left == nil || right == nil {
		return left == right
	}
	return reflect.DeepEqual(left, right)
}

func decodePendingDigest(name, encoded string) ([]byte, error) {
	digest, err := hex.DecodeString(encoded)
	if err != nil || len(digest) != sha256.Size {
		return nil, fmt.Errorf("gbc: pending historical prefix %s digest is invalid", name)
	}
	return digest, nil
}

// Validate checks the self-contained, canonical selector carried by a
// pending historical hand-off.  It deliberately does not authorize the
// embedded rotation entry; that requires the predecessor committee binding
// held by Node during restore or historical append.
func (pending PendingHistoricalPrefixV1) Validate() error {
	if pending.FormatVersion != pendingHistoricalPrefixV1Version {
		return fmt.Errorf("gbc: unsupported pending historical prefix version %d", pending.FormatVersion)
	}
	if pending.RotationEntry.Type != EntryCommitteeRotation || pending.RotationEntry.Height == 0 {
		return errors.New("gbc: pending historical prefix has no rotation entry")
	}
	entryDigest := digestForEntry(pending.RotationEntry)
	providedEntryDigest, err := decodePendingDigest("entry", pending.EntryDigestHex)
	if err != nil || !bytes.Equal(providedEntryDigest, entryDigest[:]) {
		return errors.New("gbc: pending historical prefix rotation entry digest mismatch")
	}
	predecessorPrefixDigest, err := decodePendingDigest("predecessor prefix", pending.PredecessorPrefixDigestHex)
	if err != nil {
		return err
	}
	newCommitteeDigest, err := decodePendingDigest("successor committee", pending.NewCommitteeDigestHex)
	if err != nil {
		return err
	}
	if pending.EntryHeight != pending.RotationEntry.Height || pending.EntryHeight == 0 || pending.PredecessorHeight+1 != pending.EntryHeight {
		return errors.New("gbc: pending historical prefix has a non-consecutive rotation boundary")
	}
	if pending.OldCommitteeVersion == ^uint64(0) || pending.NewCommitteeVersion != pending.OldCommitteeVersion+1 {
		return errors.New("gbc: pending historical prefix has a non-consecutive committee boundary")
	}
	if pending.RotationEntry.CommitteeVersion != pending.OldCommitteeVersion || pending.RotationEntry.Lane != GBCLane {
		return errors.New("gbc: pending historical prefix rotation entry is outside the predecessor GBC domain")
	}
	if err := pending.PredecessorDomain.Validate(); err != nil {
		return fmt.Errorf("gbc: pending historical prefix predecessor domain: %w", err)
	}
	if err := pending.SuccessorDomain.Validate(); err != nil {
		return fmt.Errorf("gbc: pending historical prefix successor domain: %w", err)
	}
	if pending.PredecessorDomain.ConfigID != pending.OldCommitteeVersion || pending.SuccessorDomain.ConfigID != pending.NewCommitteeVersion ||
		pending.PredecessorDomain.DeploymentVersion != pending.SuccessorDomain.DeploymentVersion || pending.PredecessorDomain.Epoch != pending.SuccessorDomain.Epoch ||
		pending.PredecessorDomain.Lane != GBCLane || pending.SuccessorDomain.Lane != GBCLane ||
		!pending.SuccessorDomain.IsSuccessorOf(pending.PredecessorDomain) {
		return errors.New("gbc: pending historical prefix domains do not bind one successor transition")
	}
	if pending.RotationEntry.DeploymentVersion != pending.PredecessorDomain.DeploymentVersion || pending.RotationEntry.Epoch != pending.PredecessorDomain.Epoch {
		return errors.New("gbc: pending historical prefix rotation entry has the wrong signing domain")
	}
	_ = predecessorPrefixDigest
	_ = newCommitteeDigest
	return nil
}

type rotationAuthorityRecordV1Payload struct {
	Protocol                       string                            `json:"protocol"`
	FormatVersion                  uint64                            `json:"format_version"`
	EntryDigestHex                 string                            `json:"entry_digest_hex"`
	EntryHeight                    uint64                            `json:"entry_height"`
	PredecessorHeight              uint64                            `json:"predecessor_height"`
	PredecessorPrefixDigestHex     string                            `json:"predecessor_prefix_digest_hex"`
	OldCommitteeVersion            uint64                            `json:"old_committee_version"`
	NewCommitteeVersion            uint64                            `json:"new_committee_version"`
	NewCommitteeDigestHex          string                            `json:"new_committee_digest_hex"`
	TargetIdentity                 uint64                            `json:"target_identity"`
	Context                        types.StateSyncAuthorityContextV2 `json:"context"`
	StatementDigestHex             string                            `json:"statement_digest_hex"`
	CertificateDigestHex           string                            `json:"certificate_digest_hex"`
	ReceiptDigestHex               string                            `json:"receipt_digest_hex"`
	TargetAcknowledgementDigestHex string                            `json:"target_acknowledgement_digest_hex"`
	RecordDigestHex                string                            `json:"record_digest_hex"`
}

func cloneStateSyncAuthorityContext(context types.StateSyncAuthorityContextV2) types.StateSyncAuthorityContextV2 {
	context.TransitionDigest = append([]byte(nil), context.TransitionDigest...)
	context.CommittedBlockHash = append([]byte(nil), context.CommittedBlockHash...)
	context.StateRoot = append([]byte(nil), context.StateRoot...)
	context.SnapshotDigest = append([]byte(nil), context.SnapshotDigest...)
	context.PredecessorPrefixDigest = append([]byte(nil), context.PredecessorPrefixDigest...)
	context.RequestID = append([]byte(nil), context.RequestID...)
	context.OldMembers = append([]uint64(nil), context.OldMembers...)
	return context
}

func (record RotationAuthorityRecordV1) payload(includeRecordDigest bool) rotationAuthorityRecordV1Payload {
	recordDigest := ""
	if includeRecordDigest {
		recordDigest = record.RecordDigestHex
	}
	return rotationAuthorityRecordV1Payload{
		Protocol: rotationAuthorityRecordV1Protocol, FormatVersion: record.FormatVersion,
		EntryDigestHex: record.EntryDigestHex, EntryHeight: record.EntryHeight,
		PredecessorHeight: record.PredecessorHeight, PredecessorPrefixDigestHex: record.PredecessorPrefixDigestHex,
		OldCommitteeVersion: record.OldCommitteeVersion, NewCommitteeVersion: record.NewCommitteeVersion,
		NewCommitteeDigestHex: record.NewCommitteeDigestHex, TargetIdentity: record.TargetIdentity,
		Context: cloneStateSyncAuthorityContext(record.Context), StatementDigestHex: record.StatementDigestHex,
		CertificateDigestHex: record.CertificateDigestHex, ReceiptDigestHex: record.ReceiptDigestHex,
		TargetAcknowledgementDigestHex: record.TargetAcknowledgementDigestHex, RecordDigestHex: recordDigest,
	}
}

func (record RotationAuthorityRecordV1) recordDigest() ([32]byte, error) {
	payload, err := json.Marshal(record.payload(false))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

func (record RotationAuthorityRecordV1) checksumDigest() ([32]byte, error) {
	payload, err := json.Marshal(record.payload(true))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

func newRotationAuthorityRecordV1(entry Entry, context types.StateSyncAuthorityContextV2, newCommitteeDigest []byte, certificate types.StateSyncCertificateV2) (RotationAuthorityRecordV1, error) {
	if len(newCommitteeDigest) != sha256.Size {
		return RotationAuthorityRecordV1{}, errors.New("gbc: rotation authority successor digest is invalid")
	}
	statement, err := context.CanonicalStatement()
	if err != nil {
		return RotationAuthorityRecordV1{}, err
	}
	if !types.EqualStateSyncStatementV2(statement, certificate.Statement) {
		return RotationAuthorityRecordV1{}, errors.New("gbc: rotation authority context does not match certificate statement")
	}
	entryDigest := digestForEntry(entry)
	statementDigest := types.StateSyncStatementV2Digest(certificate.Statement)
	certificateDigest := types.StateSyncCertificateV2Digest(certificate)
	receiptDigest := types.StateSyncReceiptV2Digest(certificate.Receipt)
	acknowledgementDigest, err := stateSyncV2AcknowledgementDigest(certificate.Statement, certificate.TargetAcknowledgement)
	if err != nil {
		return RotationAuthorityRecordV1{}, fmt.Errorf("gbc: rotation authority target acknowledgement: %w", err)
	}
	for name, digest := range map[string][32]byte{
		"entry": entryDigest, "statement": statementDigest, "certificate": certificateDigest,
		"receipt": receiptDigest, "target acknowledgement": acknowledgementDigest,
	} {
		if digest == ([32]byte{}) {
			return RotationAuthorityRecordV1{}, fmt.Errorf("gbc: rotation authority %s digest is invalid", name)
		}
	}
	record := RotationAuthorityRecordV1{
		FormatVersion: rotationAuthorityRecordV1Version, EntryDigestHex: hex.EncodeToString(entryDigest[:]), EntryHeight: entry.Height,
		PredecessorHeight: context.CommittedHeight, PredecessorPrefixDigestHex: hex.EncodeToString(context.PredecessorPrefixDigest),
		OldCommitteeVersion: context.OldConfigID, NewCommitteeVersion: context.NewConfigID,
		NewCommitteeDigestHex: hex.EncodeToString(newCommitteeDigest),
		TargetIdentity:        context.TargetIdentity, Context: cloneStateSyncAuthorityContext(context),
		StatementDigestHex: hex.EncodeToString(statementDigest[:]), CertificateDigestHex: hex.EncodeToString(certificateDigest[:]),
		ReceiptDigestHex: hex.EncodeToString(receiptDigest[:]), TargetAcknowledgementDigestHex: hex.EncodeToString(acknowledgementDigest[:]),
	}
	// The entry carries the canonical successor digest in its rotation record;
	// callers replace this selector with the exact decoded committee digest.
	if digest, err := record.recordDigest(); err != nil {
		return RotationAuthorityRecordV1{}, err
	} else {
		record.RecordDigestHex = hex.EncodeToString(digest[:])
	}
	if checksum, err := record.checksumDigest(); err != nil {
		return RotationAuthorityRecordV1{}, err
	} else {
		record.ChecksumHex = hex.EncodeToString(checksum[:])
	}
	return record, nil
}

func (record RotationAuthorityRecordV1) Validate() error {
	if record.FormatVersion != rotationAuthorityRecordV1Version {
		return fmt.Errorf("gbc: unsupported rotation authority record version %d", record.FormatVersion)
	}
	if err := record.Context.Validate(); err != nil {
		return fmt.Errorf("gbc: invalid rotation authority context: %w", err)
	}
	for name, value := range map[string]string{
		"entry": record.EntryDigestHex, "predecessor prefix": record.PredecessorPrefixDigestHex,
		"new committee": record.NewCommitteeDigestHex, "statement": record.StatementDigestHex,
		"certificate": record.CertificateDigestHex, "receipt": record.ReceiptDigestHex,
		"target acknowledgement": record.TargetAcknowledgementDigestHex, "record": record.RecordDigestHex,
		"checksum": record.ChecksumHex,
	} {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("gbc: rotation authority %s digest is invalid", name)
		}
	}
	if record.EntryHeight == 0 || record.PredecessorHeight >= record.EntryHeight ||
		record.OldCommitteeVersion != record.Context.OldConfigID || record.NewCommitteeVersion != record.Context.NewConfigID ||
		record.TargetIdentity != record.Context.TargetIdentity || record.PredecessorHeight != record.Context.CommittedHeight ||
		!bytes.Equal(mustDecodeDigest(record.PredecessorPrefixDigestHex), record.Context.PredecessorPrefixDigest) {
		return errors.New("gbc: rotation authority selector does not match its context")
	}
	recordDigest, err := record.recordDigest()
	if err != nil || record.RecordDigestHex != hex.EncodeToString(recordDigest[:]) {
		return errors.New("gbc: rotation authority record digest mismatch")
	}
	checksum, err := record.checksumDigest()
	if err != nil || record.ChecksumHex != hex.EncodeToString(checksum[:]) {
		return errors.New("gbc: rotation authority checksum mismatch")
	}
	return nil
}

func (record RotationAuthorityRecordV1) ValidateFor(entry Entry, certificate types.StateSyncCertificateV2) error {
	if err := record.Validate(); err != nil {
		return err
	}
	statement, err := record.Context.CanonicalStatement()
	if err != nil || !types.EqualStateSyncStatementV2(statement, certificate.Statement) {
		return errors.New("gbc: durable rotation authority statement mismatch")
	}
	entryDigest := digestForEntry(entry)
	if record.EntryHeight != entry.Height || record.EntryDigestHex != hex.EncodeToString(entryDigest[:]) {
		return errors.New("gbc: durable rotation authority entry mismatch")
	}
	statementDigest := types.StateSyncStatementV2Digest(certificate.Statement)
	certificateDigest := types.StateSyncCertificateV2Digest(certificate)
	receiptDigest := types.StateSyncReceiptV2Digest(certificate.Receipt)
	acknowledgementDigest, err := stateSyncV2AcknowledgementDigest(certificate.Statement, certificate.TargetAcknowledgement)
	if err != nil {
		return errors.New("gbc: durable rotation authority target acknowledgement is invalid")
	}
	if record.StatementDigestHex != hex.EncodeToString(statementDigest[:]) || record.CertificateDigestHex != hex.EncodeToString(certificateDigest[:]) ||
		record.ReceiptDigestHex != hex.EncodeToString(receiptDigest[:]) || record.TargetAcknowledgementDigestHex != hex.EncodeToString(acknowledgementDigest[:]) {
		return errors.New("gbc: durable rotation authority certificate digest mismatch")
	}
	return nil
}

func stateSyncV2AcknowledgementDigest(statement types.StateSyncStatementV2, acknowledgement types.DomainSignature) ([32]byte, error) {
	payload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
	if err != nil {
		return [32]byte{}, err
	}
	if acknowledgement.SignerID != statement.TargetIdentity || acknowledgement.Domain != statement.NewDomain || acknowledgement.Purpose != types.SigningPurposeStateSyncAck || len(acknowledgement.Signature) == 0 {
		return [32]byte{}, errors.New("target acknowledgement is not bound to the V2 statement")
	}
	domainPayload, err := types.DomainSigningBytes(statement.NewDomain, types.SigningPurposeStateSyncAck, payload)
	if err != nil {
		return [32]byte{}, err
	}
	var buf bytes.Buffer
	buf.Write(domainPayload)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(acknowledgement.Signature)))
	buf.Write(length[:])
	buf.Write(acknowledgement.Signature)
	return sha256.Sum256(buf.Bytes()), nil
}

// NodeState is the durable safety state of one GBC replica. CommittedEntries
// contains quorum-certified records only; proposals never enter this prefix.
type NodeState struct {
	FormatVersion             uint64                      `json:"format_version"`
	OriginalEvidenceBinding   []byte                      `json:"original_evidence_v3,omitempty"`
	OriginalEntrySelection    *Entry                      `json:"original_entry_selection_v3,omitempty"`
	OriginalPreparedHistory   []Entry                     `json:"original_prepared_history_v3,omitempty"`
	NodeID                    uint64                      `json:"node_id"`
	DeploymentVersion         uint64                      `json:"deployment_version"`
	Epoch                     uint64                      `json:"epoch"`
	CurrentView               uint64                      `json:"current_view"`
	HighestTimeoutCertificate *types.TimeoutCertificate   `json:"highest_timeout_certificate,omitempty"`
	HighestPrepared           *Entry                      `json:"highest_prepared,omitempty"`
	CurrentCommitteeVersion   uint64                      `json:"current_committee_version"`
	Committees                []PersistedCommittee        `json:"committees"`
	CommittedEntries          []Entry                     `json:"committed_entries"`
	PendingHistoricalPrefix   *PendingHistoricalPrefixV1  `json:"pending_historical_prefix,omitempty"`
	RotationAuthoritySeeds    []RotationAuthoritySeedV1   `json:"rotation_authority_seeds,omitempty"`
	RotationAuthorityRecords  []RotationAuthorityRecordV1 `json:"rotation_authority_records,omitempty"`
	SignedEntries             []SignedEntryRecord         `json:"signed_entries"`
	TimeoutVotes              []DurableTimeoutVote        `json:"timeout_votes"`
}

// NodeStateStore is the crash-recovery boundary for GBC signing and commit
// state. Save must not return until the snapshot is durable.
type NodeStateStore interface {
	Load() (*NodeState, error)
	Save(NodeState) error
}

type stateFramePayload struct {
	Sequence uint64    `json:"sequence"`
	State    NodeState `json:"state"`
}

const (
	gbcStateCheckpointProtocol = "evolvbft/gbc-state-checkpoint/v1"
	gbcStateDeltaProtocol      = "evolvbft/gbc-state-delta/v1"
	stateFrameCheckpoint       = "checkpoint"
	stateFrameDelta            = "delta"
)

// errStateDeltaRequiresCheckpoint means the durable safety history is still
// append-only, but its canonical in-memory ordering changed (for example when
// a newly inserted signed-entry key sorts before an existing key).  A complete
// checksummed checkpoint is safe here; treating the ordering change as a
// history rewrite would fence a correct node after ordinary multi-message
// progress.
var errStateDeltaRequiresCheckpoint = errors.New("gbc: durable state delta requires a complete checkpoint")

type nodeStateDelta struct {
	FormatVersion             uint64                      `json:"format_version"`
	NodeID                    uint64                      `json:"node_id"`
	DeploymentVersion         uint64                      `json:"deployment_version"`
	Epoch                     uint64                      `json:"epoch"`
	CurrentView               uint64                      `json:"current_view"`
	HighestTimeoutCertificate *types.TimeoutCertificate   `json:"highest_timeout_certificate"`
	HighestPrepared           *Entry                      `json:"highest_prepared"`
	CurrentCommitteeVersion   uint64                      `json:"current_committee_version"`
	PendingHistoricalPrefix   *PendingHistoricalPrefixV1  `json:"pending_historical_prefix,omitempty"`
	AppendCommittees          []PersistedCommittee        `json:"append_committees,omitempty"`
	AppendCommittedEntries    []Entry                     `json:"append_committed_entries,omitempty"`
	AppendRotationSeeds       []RotationAuthoritySeedV1   `json:"append_rotation_seeds,omitempty"`
	AppendRotationAuthorities []RotationAuthorityRecordV1 `json:"append_rotation_authorities,omitempty"`
	AppendSignedEntries       []SignedEntryRecord         `json:"append_signed_entries,omitempty"`
	AppendTimeoutVotes        []DurableTimeoutVote        `json:"append_timeout_votes,omitempty"`
	CompleteTimeoutVotes      []timeoutVoteCompletion     `json:"complete_timeout_votes,omitempty"`
}

type timeoutVoteCompletion struct {
	Index  int                `json:"index"`
	Record DurableTimeoutVote `json:"record"`
}

type checkpointFramePayload struct {
	Protocol string    `json:"protocol"`
	Sequence uint64    `json:"sequence"`
	State    NodeState `json:"state"`
}

type deltaFramePayload struct {
	Protocol string         `json:"protocol"`
	Sequence uint64         `json:"sequence"`
	Delta    nodeStateDelta `json:"delta"`
}

type stateFrame struct {
	Sequence    uint64          `json:"sequence"`
	Kind        string          `json:"kind,omitempty"`
	State       *NodeState      `json:"state,omitempty"`
	Delta       *nodeStateDelta `json:"delta,omitempty"`
	ChecksumHex string          `json:"checksum_hex"`
}

// FileNodeStateStore is an append-only, checksummed state journal. A torn final
// frame is ignored in favour of the previous fsync-complete frame; corruption
// of any complete frame fails closed.
type FileNodeStateStore struct {
	mu                    sync.Mutex
	path                  string
	loaded                bool
	sequence              uint64
	state                 *NodeState
	framesSinceCheckpoint int
	checkpointInterval    int
	maxWALBytes           int64
	syncDirectory         func(string) error
	compactionHook        func(string) error
}

func NewFileNodeStateStore(path string) (*FileNodeStateStore, error) {
	if filepath.Clean(path) == "." || path == "" {
		return nil, errors.New("gbc: durable state path is empty")
	}
	return &FileNodeStateStore{
		path: filepath.Clean(path), syncDirectory: durable.SyncDirectory,
		checkpointInterval: 256, maxWALBytes: 8 << 20,
	}, nil
}

func (s *FileNodeStateStore) Load() (*NodeState, error) {
	if s == nil {
		return nil, errors.New("gbc: nil file state store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A read must not create the journal object.  In particular, a fresh
	// production node calls Load before its initialization Save; creating an
	// empty file here would turn a clean absence into a corrupt empty journal
	// and make the constructor fail closed on every first start.
	lease, err := durable.AcquireExistingJournalLease(s.path)
	if err != nil {
		var notFound *durable.JournalNotFoundError
		if errors.As(err, &notFound) && notFound.CleanupErr == nil {
			heldLease := notFound.TakeHeldLease()
			matches, globErr := filepath.Glob(s.path + ".checkpoint.*")
			if globErr != nil {
				if heldLease != nil {
					_ = heldLease.Close()
				}
				return nil, fmt.Errorf("gbc: enumerate state checkpoints for missing journal: %w", globErr)
			}
			if len(matches) == 0 {
				if heldLease != nil {
					if releaseErr := heldLease.Close(); releaseErr != nil {
						return nil, fmt.Errorf("gbc: release missing durable state journal lease: %w", releaseErr)
					}
				}
				s.loaded = true
				s.sequence = 0
				s.framesSinceCheckpoint = 0
				s.state = nil
				return nil, nil
			}
			if heldLease != nil {
				if releaseErr := heldLease.Close(); releaseErr != nil {
					return nil, fmt.Errorf("gbc: release missing durable state journal lease: %w", releaseErr)
				}
			}
			return nil, errors.New("gbc: durable state journal is missing while a checkpoint exists")
		}
		return nil, fmt.Errorf("gbc: acquire durable state journal lease: %w", err)
	}
	state, loadErr := s.loadLocked()
	releaseErr := lease.Close()
	if loadErr != nil {
		return nil, loadErr
	}
	if releaseErr != nil {
		return nil, fmt.Errorf("gbc: release durable state journal lease: %w", releaseErr)
	}
	return state, nil
}

func (s *FileNodeStateStore) loadLocked() (*NodeState, error) {
	checkpointState, checkpointSequence, err := s.loadLatestCheckpointLocked()
	if err != nil {
		return nil, err
	}
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		s.sequence = checkpointSequence
		s.framesSinceCheckpoint = 0
		if checkpointState == nil {
			s.state = nil
			return nil, nil
		}
		copyState := cloneNodeState(*checkpointState)
		s.state = &copyState
		return &copyState, nil
	}
	if err != nil {
		return nil, fmt.Errorf("gbc: read durable state: %w", err)
	}
	if len(payload) == 0 {
		if checkpointState == nil {
			return nil, errors.New("gbc: durable state journal is empty")
		}
		s.loaded = true
		s.sequence = checkpointSequence
		s.framesSinceCheckpoint = 0
		copyState := cloneNodeState(*checkpointState)
		s.state = &copyState
		return &copyState, nil
	}

	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			if checkpointState == nil {
				return nil, errors.New("gbc: durable state journal contains only a torn frame")
			}
			complete = nil
			tornTail = true
		} else {
			complete = payload[:lastNewline+1]
			tornTail = true
		}
	}

	latest := checkpointState
	previous := checkpointSequence
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame stateFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return nil, fmt.Errorf("gbc: decode durable state frame %d: %w", lineNumber+1, err)
		}
		if frame.Sequence == 0 {
			return nil, fmt.Errorf("gbc: durable state frame %d has sequence zero", lineNumber+1)
		}
		if err := verifyStateFrameChecksumWithRaw(frame, line); err != nil {
			return nil, fmt.Errorf("gbc: verify durable state frame %d: %w", lineNumber+1, err)
		}
		if frame.Sequence <= checkpointSequence {
			continue
		}
		if frame.Sequence != previous+1 {
			return nil, fmt.Errorf("gbc: non-contiguous durable state sequence %d after %d", frame.Sequence, previous)
		}
		state, applyErr := applyStateFrameWithRaw(latest, frame, line)
		if applyErr != nil {
			return nil, fmt.Errorf("gbc: apply durable state frame %d: %w", lineNumber+1, applyErr)
		}
		latest = state
		previous = frame.Sequence
	}
	if latest == nil {
		return nil, errors.New("gbc: durable state journal has no complete frame")
	}
	// Ignoring a torn suffix without removing it is not a recovery: the next
	// O_APPEND write would be concatenated to the partial JSON frame and make
	// every subsequent restart fail.  Validate every complete frame first, then
	// durably truncate to the last newline before accepting another append.
	if tornTail {
		if err := truncateGBCStateJournal(s.path, int64(len(complete))); err != nil {
			return nil, err
		}
	}
	s.loaded = true
	s.sequence = previous
	s.framesSinceCheckpoint = int(previous - checkpointSequence)
	copyState := cloneNodeState(*latest)
	s.state = &copyState
	return &copyState, nil
}

func (s *FileNodeStateStore) loadLatestCheckpointLocked() (*NodeState, uint64, error) {
	matches, err := filepath.Glob(s.path + ".checkpoint.*")
	if err != nil {
		return nil, 0, fmt.Errorf("gbc: enumerate state checkpoints: %w", err)
	}
	type candidate struct {
		path     string
		sequence uint64
	}
	candidates := make([]candidate, 0, len(matches))
	prefix := s.path + ".checkpoint."
	for _, match := range matches {
		suffix := strings.TrimPrefix(match, prefix)
		sequence, parseErr := strconv.ParseUint(suffix, 10, 64)
		if parseErr == nil && sequence > 0 {
			candidates = append(candidates, candidate{path: match, sequence: sequence})
		}
	}
	if len(candidates) == 0 {
		return nil, 0, nil
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].sequence > candidates[j].sequence })
	selected := candidates[0]
	payload, err := os.ReadFile(selected.path)
	if err != nil {
		return nil, 0, fmt.Errorf("gbc: read state checkpoint %d: %w", selected.sequence, err)
	}
	lines := bytes.Split(bytes.TrimSpace(payload), []byte{'\n'})
	if len(lines) != 1 || len(lines[0]) == 0 {
		return nil, 0, fmt.Errorf("gbc: state checkpoint %d is not one complete frame", selected.sequence)
	}
	var frame stateFrame
	if err := json.Unmarshal(lines[0], &frame); err != nil {
		return nil, 0, fmt.Errorf("gbc: decode state checkpoint %d: %w", selected.sequence, err)
	}
	if frame.Sequence != selected.sequence || frame.Kind != stateFrameCheckpoint {
		return nil, 0, fmt.Errorf("gbc: state checkpoint filename/frame mismatch at %d", selected.sequence)
	}
	if err := verifyStateFrameChecksumWithRaw(frame, lines[0]); err != nil {
		return nil, 0, fmt.Errorf("gbc: verify state checkpoint %d: %w", selected.sequence, err)
	}
	state, err := applyStateFrameWithRaw(nil, frame, lines[0])
	if err != nil {
		return nil, 0, fmt.Errorf("gbc: verify state checkpoint %d: %w", selected.sequence, err)
	}
	return state, selected.sequence, nil
}

func truncateGBCStateJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("gbc: open torn durable state journal: %w", err)
	}
	truncateErr := file.Truncate(size)
	if truncateErr == nil {
		truncateErr = file.Sync()
	}
	closeErr := file.Close()
	if truncateErr != nil {
		return fmt.Errorf("gbc: truncate torn durable state journal: %w", truncateErr)
	}
	if closeErr != nil {
		return fmt.Errorf("gbc: close truncated durable state journal: %w", closeErr)
	}
	return nil
}

func (s *FileNodeStateStore) Save(state NodeState) (err error) {
	if s == nil {
		return errors.New("gbc: nil file state store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	createdDirectories, err := ensureStateDirectory(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	lease, err := durable.AcquireJournalLease(s.path)
	if err != nil {
		return fmt.Errorf("gbc: acquire durable state journal lease: %w", err)
	}
	defer func() {
		if releaseErr := lease.Close(); err == nil && releaseErr != nil {
			err = fmt.Errorf("gbc: release durable state journal lease: %w", releaseErr)
		}
	}()
	// A FileNodeStateStore handle may have been idle while another process (or
	// another handle in this process) appended frames.  Reload the complete
	// durable prefix on every write while holding the OS lease; otherwise the
	// cached sequence can cause duplicate/non-contiguous frames.
	created := false
	if creator, ok := lease.(interface{ CreatedJournal() bool }); ok {
		created = creator.CreatedJournal()
	}
	if created {
		// AcquireJournalLease created a new zero-length journal while holding
		// the bootstrap lock.  It is the clean initial state, not a torn
		// frame.  Save below writes the first complete checkpoint.
		s.loaded = true
		s.sequence = 0
		s.framesSinceCheckpoint = 0
		s.state = nil
	} else {
		s.loaded = false
		s.state = nil
		if _, err = s.loadLocked(); err != nil {
			return err
		}
	}
	if state.FormatVersion == 0 {
		state.FormatVersion = gbcNodeStateFormatVersion
	}
	next := s.sequence + 1
	var frame stateFrame
	if s.state == nil {
		frame, err = makeCheckpointFrame(next, state)
	} else {
		var delta nodeStateDelta
		delta, err = buildNodeStateDelta(*s.state, state)
		if errors.Is(err, errStateDeltaRequiresCheckpoint) {
			frame, err = makeCheckpointFrame(next, state)
		} else if err == nil {
			frame, err = makeDeltaFrame(next, delta)
		}
	}
	if err != nil {
		return err
	}
	frameBytes, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("gbc: encode durable state frame: %w", err)
	}
	if err := s.appendFrameLocked(frameBytes, created, createdDirectories); err != nil {
		return err
	}
	s.sequence = next
	stateCopy := cloneNodeState(state)
	s.state = &stateCopy
	s.framesSinceCheckpoint++
	if err := s.compactIfNeededLocked(); err != nil {
		return err
	}
	return nil
}

func (s *FileNodeStateStore) appendFrameLocked(frameBytes []byte, journalCreated bool, directoryHints ...[]string) error {
	var createdDirectories []string
	var err error
	if len(directoryHints) > 0 {
		createdDirectories = directoryHints[0]
	} else {
		createdDirectories, err = ensureStateDirectory(filepath.Dir(s.path))
		if err != nil {
			return err
		}
	}
	_, statErr := os.Stat(s.path)
	created := journalCreated || errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("gbc: stat durable state journal: %w", statErr)
	}
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("gbc: open durable state journal: %w", err)
	}
	writeErr := error(nil)
	if _, err := file.Write(append(frameBytes, '\n')); err != nil {
		writeErr = err
	} else if err := file.Sync(); err != nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("gbc: persist durable state frame: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("gbc: close durable state journal: %w", closeErr)
	}
	if created {
		if s.syncDirectory == nil {
			return errors.New("gbc: durable state directory sync is unavailable")
		}
		if err := s.syncDirectory(filepath.Dir(s.path)); err != nil {
			return err
		}
		for _, createdDirectory := range createdDirectories {
			if err := s.syncDirectory(filepath.Dir(createdDirectory)); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureStateDirectory(directory string) ([]string, error) {
	var missing []string
	for cursor := directory; ; cursor = filepath.Dir(cursor) {
		if _, err := os.Stat(cursor); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("gbc: stat durable state directory: %w", err)
		}
		missing = append(missing, cursor)
		parent := filepath.Dir(cursor)
		if parent == cursor {
			return nil, errors.New("gbc: durable state directory has no existing ancestor")
		}
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("gbc: create durable state directory: %w", err)
	}
	return missing, nil
}

func makeCheckpointFrame(sequence uint64, state NodeState) (stateFrame, error) {
	payload := checkpointFramePayload{Protocol: gbcStateCheckpointProtocol, Sequence: sequence, State: cloneNodeState(state)}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return stateFrame{}, fmt.Errorf("gbc: encode state checkpoint payload: %w", err)
	}
	digest := sha256.Sum256(canonical)
	stateCopy := cloneNodeState(payload.State)
	return stateFrame{Sequence: sequence, Kind: stateFrameCheckpoint, State: &stateCopy, ChecksumHex: hex.EncodeToString(digest[:])}, nil
}

func makeDeltaFrame(sequence uint64, delta nodeStateDelta) (stateFrame, error) {
	payload := deltaFramePayload{Protocol: gbcStateDeltaProtocol, Sequence: sequence, Delta: delta}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return stateFrame{}, fmt.Errorf("gbc: encode state delta payload: %w", err)
	}
	digest := sha256.Sum256(canonical)
	deltaCopy := delta
	return stateFrame{Sequence: sequence, Kind: stateFrameDelta, Delta: &deltaCopy, ChecksumHex: hex.EncodeToString(digest[:])}, nil
}

func buildNodeStateDelta(previous, next NodeState) (nodeStateDelta, error) {
	previous = cloneNodeState(previous)
	next = cloneNodeState(next)
	if err := validatePendingHistoricalPrefixState(previous); err != nil {
		return nodeStateDelta{}, err
	}
	if err := validatePendingHistoricalPrefixState(next); err != nil {
		return nodeStateDelta{}, err
	}
	if err := validatePendingHistoricalPrefixTransition(previous.PendingHistoricalPrefix, next.PendingHistoricalPrefix, next.CommittedEntries); err != nil {
		return nodeStateDelta{}, err
	}
	if err := validateRotationAuthoritySeeds(next.RotationAuthoritySeeds); err != nil {
		return nodeStateDelta{}, err
	}
	if err := validateRotationAuthorityRecordHistory(next.CommittedEntries, next.RotationAuthorityRecords, next.PendingHistoricalPrefix); err != nil {
		return nodeStateDelta{}, err
	}
	if previous.FormatVersion != next.FormatVersion || previous.NodeID != next.NodeID || previous.DeploymentVersion != next.DeploymentVersion || previous.Epoch != next.Epoch {
		return nodeStateDelta{}, errors.New("gbc: durable state delta changes immutable genesis identity/domain fields")
	}
	if !bytes.Equal(previous.OriginalEvidenceBinding, next.OriginalEvidenceBinding) {
		return nodeStateDelta{}, errors.New("gbc: original evidence binding changed")
	}
	// Original-history records use complete checkpoints when entry selection
	// or prepared history changes. Legacy delta encodings retain their meaning;
	// a delta never silently drops these additional version-six facts.
	if !reflect.DeepEqual(previous.OriginalEntrySelection, next.OriginalEntrySelection) || !reflect.DeepEqual(previous.OriginalPreparedHistory, next.OriginalPreparedHistory) {
		return nodeStateDelta{}, errStateDeltaRequiresCheckpoint
	}
	if !persistedCommitteePrefixExtends(previous.Committees, next.Committees) ||
		!entryPrefixExtends(previous.CommittedEntries, next.CommittedEntries) ||
		!rotationAuthoritySeedPrefixExtends(previous.RotationAuthoritySeeds, next.RotationAuthoritySeeds) ||
		!rotationAuthorityPrefixExtends(previous.RotationAuthorityRecords, next.RotationAuthorityRecords) ||
		len(next.SignedEntries) < len(previous.SignedEntries) ||
		len(next.TimeoutVotes) < len(previous.TimeoutVotes) {
		return nodeStateDelta{}, errors.New("gbc: durable state delta attempts to rewrite append-only safety history")
	}
	if len(previous.SignedEntries) > 0 && !reflect.DeepEqual(previous.SignedEntries, next.SignedEntries[:len(previous.SignedEntries)]) {
		if signedEntryHistoryExtendsAsSet(previous.SignedEntries, next.SignedEntries) {
			return nodeStateDelta{}, errStateDeltaRequiresCheckpoint
		}
		return nodeStateDelta{}, errors.New("gbc: durable state delta attempts to rewrite append-only safety history")
	}
	completions := make([]timeoutVoteCompletion, 0, 1)
	for index := range previous.TimeoutVotes {
		if reflect.DeepEqual(previous.TimeoutVotes[index], next.TimeoutVotes[index]) {
			continue
		}
		if !validTimeoutVoteCompletion(previous.TimeoutVotes[index], next.TimeoutVotes[index]) {
			return nodeStateDelta{}, errors.New("gbc: durable state delta rewrites a timeout-vote barrier")
		}
		completions = append(completions, timeoutVoteCompletion{Index: index, Record: next.TimeoutVotes[index]})
	}
	appendOnly := cloneNodeState(NodeState{
		Committees:               next.Committees[len(previous.Committees):],
		CommittedEntries:         next.CommittedEntries[len(previous.CommittedEntries):],
		RotationAuthoritySeeds:   next.RotationAuthoritySeeds[len(previous.RotationAuthoritySeeds):],
		RotationAuthorityRecords: next.RotationAuthorityRecords[len(previous.RotationAuthorityRecords):],
		SignedEntries:            next.SignedEntries[len(previous.SignedEntries):],
		TimeoutVotes:             next.TimeoutVotes[len(previous.TimeoutVotes):],
	})
	return nodeStateDelta{
		FormatVersion: next.FormatVersion, NodeID: next.NodeID, DeploymentVersion: next.DeploymentVersion, Epoch: next.Epoch,
		CurrentView: next.CurrentView, HighestTimeoutCertificate: cloneTimeoutCertificate(next.HighestTimeoutCertificate),
		HighestPrepared: cloneEntryPointer(next.HighestPrepared), CurrentCommitteeVersion: next.CurrentCommitteeVersion,
		PendingHistoricalPrefix: clonePendingHistoricalPrefix(next.PendingHistoricalPrefix),
		AppendCommittees:        appendOnly.Committees, AppendCommittedEntries: appendOnly.CommittedEntries,
		AppendRotationSeeds:       appendOnly.RotationAuthoritySeeds,
		AppendRotationAuthorities: appendOnly.RotationAuthorityRecords,
		AppendSignedEntries:       appendOnly.SignedEntries, AppendTimeoutVotes: appendOnly.TimeoutVotes,
		CompleteTimeoutVotes: completions,
	}, nil
}

// The durable representation may encode an empty prefix as either nil or an
// allocated zero-length slice.  Prefix checks must compare the logical
// sequence, not the Go slice header, otherwise appending the first element to
// a nil prefix is incorrectly treated as a history rewrite.
func persistedCommitteePrefixExtends(previous, next []PersistedCommittee) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !reflect.DeepEqual(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func entryPrefixExtends(previous, next []Entry) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !reflect.DeepEqual(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func rotationAuthorityPrefixExtends(previous, next []RotationAuthorityRecordV1) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !reflect.DeepEqual(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func rotationAuthoritySeedPrefixExtends(previous, next []RotationAuthoritySeedV1) bool {
	if len(previous) > len(next) {
		return false
	}
	for index := range previous {
		if !sameRotationAuthoritySeed(previous[index], next[index]) {
			return false
		}
	}
	return true
}

func signedEntryHistoryExtendsAsSet(previous, next []SignedEntryRecord) bool {
	counts := make(map[SignedEntryRecord]int, len(next))
	for _, entry := range next {
		counts[entry]++
	}
	for _, entry := range previous {
		if counts[entry] == 0 {
			return false
		}
		counts[entry]--
	}
	return true
}

func validTimeoutVoteCompletion(previous, next DurableTimeoutVote) bool {
	withoutSignaturesPrevious := previous
	withoutSignaturesNext := next
	withoutSignaturesPrevious.SignatureHex = ""
	withoutSignaturesNext.SignatureHex = ""
	return previous.SignatureHex == "" && next.SignatureHex != "" && reflect.DeepEqual(withoutSignaturesPrevious, withoutSignaturesNext)
}

// validatePendingHistoricalPrefixState checks the durable shape of a pending
// historical hand-off without consulting live process state.  Full authority
// verification (including any external key lifecycle registry) remains a Node
// restore/append responsibility, but the journal must never replay a pending
// record whose selector can already be shown to disagree with its committee
// history, rotation payload, or locally materialized prefix.
func validatePendingHistoricalPrefixState(state NodeState) error {
	pending := state.PendingHistoricalPrefix
	if pending == nil {
		return nil
	}
	if err := pending.Validate(); err != nil {
		return err
	}
	if len(state.Committees) < 2 {
		return errors.New("gbc: pending historical prefix requires predecessor and successor committees")
	}
	if state.CurrentCommitteeVersion != pending.NewCommitteeVersion {
		return errors.New("gbc: pending historical prefix does not match the installed successor version")
	}
	oldPersisted := state.Committees[len(state.Committees)-2]
	newPersisted := state.Committees[len(state.Committees)-1]
	if oldPersisted.Version != pending.OldCommitteeVersion || newPersisted.Version != pending.NewCommitteeVersion {
		return errors.New("gbc: pending historical prefix is not the final committee transition")
	}
	oldCommittee, err := committeeConfigFromPersisted(oldPersisted)
	if err != nil {
		return fmt.Errorf("gbc: decode pending predecessor committee: %w", err)
	}
	newCommittee, err := committeeConfigFromPersisted(newPersisted)
	if err != nil {
		return fmt.Errorf("gbc: decode pending successor committee: %w", err)
	}
	if oldCommittee.Version != pending.PredecessorDomain.ConfigID || newCommittee.Version != pending.SuccessorDomain.ConfigID {
		return errors.New("gbc: pending historical prefix domains do not match committee history")
	}
	if oldCommittee.Version != pending.OldCommitteeVersion || newCommittee.Version != pending.NewCommitteeVersion ||
		hex.EncodeToString(newCommittee.GenesisDigest) != pending.NewCommitteeDigestHex {
		return errors.New("gbc: pending historical prefix committee binding does not match persisted committees")
	}
	rotation, target, err := DecodeCommitteeRotationRecord(pending.RotationEntry.Payload, false)
	if err != nil {
		return fmt.Errorf("gbc: decode pending historical rotation: %w", err)
	}
	if rotation.TargetVersion != newCommittee.Version || rotation.TargetDigestHex != pending.NewCommitteeDigestHex ||
		target.Version != newCommittee.Version || !bytes.Equal(target.GenesisDigest, newCommittee.GenesisDigest) {
		return errors.New("gbc: pending historical rotation does not match persisted successor committee")
	}
	if err := verifyEntryWith(len(oldCommittee.MemberIDs), oldCommittee.Quorum, memberSet(oldCommittee.MemberIDs), verifierForCommittee(oldCommittee), pending.RotationEntry, true, true); err != nil {
		return fmt.Errorf("gbc: verify pending historical rotation: %w", err)
	}
	if pending.PredecessorHeight > uint64(len(state.CommittedEntries)) {
		// A restart may have only a strict prefix of the predecessor history; the
		// missing suffix is precisely what historical synchronization repairs.
	} else {
		prefixHeight, prefixDigest, err := CommittedPrefixDigest(state.CommittedEntries)
		if err != nil {
			return fmt.Errorf("gbc: validate pending committed prefix: %w", err)
		}
		if prefixHeight != pending.PredecessorHeight || !bytes.Equal(prefixDigest[:], mustDecodeDigest(pending.PredecessorPrefixDigestHex)) {
			return errors.New("gbc: pending historical prefix digest does not match committed entries")
		}
	}
	if uint64(len(state.CommittedEntries)) > pending.PredecessorHeight {
		return errors.New("gbc: pending historical prefix has entries beyond its predecessor boundary")
	}
	for index, entry := range state.CommittedEntries {
		if entry.Height != uint64(index+1) {
			return fmt.Errorf("gbc: pending historical committed prefix is non-contiguous at index %d height %d", index, entry.Height)
		}
		if entry.Height >= pending.EntryHeight {
			return fmt.Errorf("gbc: pending historical committed prefix contains its rotation boundary at height %d", entry.Height)
		}
	}
	return nil
}

// validatePendingHistoricalPrefixTransition is the narrow state-machine rule
// for the optional durable hand-off.  A pending identity is immutable while
// historical batches fill the prefix.  Clearing it is only valid in the same
// state transition that materializes the exact rotation entry at its declared
// height; a caller cannot clear it merely by installing a successor committee
// or by appending an unrelated entry.
func validatePendingHistoricalPrefixTransition(previous, next *PendingHistoricalPrefixV1, nextEntries []Entry) error {
	switch {
	case previous == nil && next == nil:
		return nil
	case previous == nil && next != nil:
		return nil
	case previous != nil && next != nil:
		if !samePendingHistoricalPrefix(previous, next) {
			return errors.New("gbc: durable state delta replaces pending historical prefix identity")
		}
		return nil
	case previous != nil && next == nil:
		if previous.EntryHeight == 0 || previous.EntryHeight > uint64(len(nextEntries)) || uint64(len(nextEntries)) != previous.EntryHeight {
			return errors.New("gbc: durable state delta clears pending historical prefix before its exact rotation is committed")
		}
		committed := nextEntries[previous.EntryHeight-1]
		if !sameEntry(committed, previous.RotationEntry) {
			return errors.New("gbc: durable state delta clears pending historical prefix with a different rotation entry")
		}
		return nil
	default:
		return errors.New("gbc: invalid pending historical prefix transition")
	}
}

func applyNodeStateDelta(previous NodeState, delta nodeStateDelta) (NodeState, error) {
	if previous.FormatVersion != delta.FormatVersion || previous.NodeID != delta.NodeID || previous.DeploymentVersion != delta.DeploymentVersion || previous.Epoch != delta.Epoch {
		return NodeState{}, errors.New("gbc: state delta does not extend its checkpoint identity/domain")
	}
	appendOnly := cloneNodeState(NodeState{
		Committees: delta.AppendCommittees, CommittedEntries: delta.AppendCommittedEntries,
		RotationAuthoritySeeds:   delta.AppendRotationSeeds,
		RotationAuthorityRecords: delta.AppendRotationAuthorities,
		SignedEntries:            delta.AppendSignedEntries, TimeoutVotes: delta.AppendTimeoutVotes,
	})
	next := cloneNodeState(previous)
	next.CurrentView = delta.CurrentView
	next.HighestTimeoutCertificate = cloneTimeoutCertificate(delta.HighestTimeoutCertificate)
	next.HighestPrepared = cloneEntryPointer(delta.HighestPrepared)
	next.CurrentCommitteeVersion = delta.CurrentCommitteeVersion
	next.PendingHistoricalPrefix = clonePendingHistoricalPrefix(delta.PendingHistoricalPrefix)
	for _, completion := range delta.CompleteTimeoutVotes {
		if completion.Index < 0 || completion.Index >= len(next.TimeoutVotes) || !validTimeoutVoteCompletion(next.TimeoutVotes[completion.Index], completion.Record) {
			return NodeState{}, errors.New("gbc: state delta contains an invalid timeout-vote completion")
		}
		next.TimeoutVotes[completion.Index] = completion.Record
	}
	next.Committees = append(next.Committees, appendOnly.Committees...)
	next.CommittedEntries = append(next.CommittedEntries, appendOnly.CommittedEntries...)
	next.RotationAuthoritySeeds = append(next.RotationAuthoritySeeds, appendOnly.RotationAuthoritySeeds...)
	next.RotationAuthorityRecords = append(next.RotationAuthorityRecords, appendOnly.RotationAuthorityRecords...)
	next.SignedEntries = append(next.SignedEntries, appendOnly.SignedEntries...)
	next.TimeoutVotes = append(next.TimeoutVotes, appendOnly.TimeoutVotes...)
	if err := validatePendingHistoricalPrefixTransition(previous.PendingHistoricalPrefix, next.PendingHistoricalPrefix, next.CommittedEntries); err != nil {
		return NodeState{}, err
	}
	if err := validatePendingHistoricalPrefixState(next); err != nil {
		return NodeState{}, err
	}
	return next, nil
}

func verifyStateFrameChecksum(frame stateFrame) error {
	return verifyStateFrameChecksumWithRaw(frame, nil)
}

func verifyStateFrameChecksumWithRaw(frame stateFrame, rawFrame []byte) error {
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil || len(provided) != sha256.Size {
		return errors.New("invalid checksum encoding")
	}
	var canonical []byte
	switch frame.Kind {
	case "":
		if frame.State == nil || frame.Delta != nil {
			return errors.New("legacy checkpoint frame has invalid payload fields")
		}
		canonical, err = json.Marshal(stateFramePayload{Sequence: frame.Sequence, State: *frame.State})
	case stateFrameCheckpoint:
		if frame.State == nil || frame.Delta != nil {
			return errors.New("checkpoint frame has invalid payload fields")
		}
		canonical, err = json.Marshal(checkpointFramePayload{Protocol: gbcStateCheckpointProtocol, Sequence: frame.Sequence, State: *frame.State})
	case stateFrameDelta:
		if frame.Delta == nil || frame.State != nil {
			return errors.New("delta frame has invalid payload fields")
		}
		canonical, err = json.Marshal(deltaFramePayload{Protocol: gbcStateDeltaProtocol, Sequence: frame.Sequence, Delta: *frame.Delta})
	default:
		return fmt.Errorf("unknown durable state frame kind %q", frame.Kind)
	}
	if err != nil {
		return err
	}
	digest := sha256.Sum256(canonical)
	if bytes.Equal(provided, digest[:]) {
		return nil
	}
	// A small number of early v10 recovery fixtures were emitted by a generic
	// JSON map writer.  Its deterministic encoding sorts object keys, whereas
	// the production writer preserves struct field order.  Accept that one
	// equivalent canonical form so a restart can migrate the fixture into the
	// typed NodeState schema; all values (including integer tokens) are kept
	// losslessly by UseNumber below.  No unknown fields are admitted by this
	// fallback because the typed frame has already been decoded above.
	mapCanonical, mapErr := canonicalJSONMap(canonical)
	if mapErr == nil {
		mapDigest := sha256.Sum256(mapCanonical)
		if bytes.Equal(provided, mapDigest[:]) {
			return nil
		}
	}
	if len(rawFrame) > 0 {
		if rawCanonical, rawErr := canonicalStateFrameFromRaw(rawFrame, frame); rawErr == nil {
			rawDigest := sha256.Sum256(rawCanonical)
			if bytes.Equal(provided, rawDigest[:]) {
				return nil
			}
		}
	}
	return errors.New("checksum mismatch")
}

// canonicalStateFrameFromRaw preserves the exact typed JSON values from the
// wire while applying the deterministic map-key order used by early generic
// recovery writers.  It is only a checksum compatibility fallback; the
// decoded frame still passes the typed state validation immediately after it.
func canonicalStateFrameFromRaw(rawFrame []byte, frame stateFrame) ([]byte, error) {
	var wire struct {
		Sequence uint64          `json:"sequence"`
		Kind     string          `json:"kind,omitempty"`
		State    json.RawMessage `json:"state,omitempty"`
		Delta    json.RawMessage `json:"delta,omitempty"`
	}
	if err := json.Unmarshal(rawFrame, &wire); err != nil {
		return nil, err
	}
	if wire.Sequence != frame.Sequence || wire.Kind != frame.Kind {
		return nil, errors.New("raw frame identity mismatch")
	}
	var payload map[string]json.RawMessage
	sequence, err := json.Marshal(frame.Sequence)
	if err != nil {
		return nil, err
	}
	switch frame.Kind {
	case "":
		payload = map[string]json.RawMessage{"sequence": sequence, "state": wire.State}
	case stateFrameCheckpoint:
		protocol, err := json.Marshal(gbcStateCheckpointProtocol)
		if err != nil {
			return nil, err
		}
		payload = map[string]json.RawMessage{"protocol": protocol, "sequence": sequence, "state": wire.State}
	case stateFrameDelta:
		protocol, err := json.Marshal(gbcStateDeltaProtocol)
		if err != nil {
			return nil, err
		}
		payload = map[string]json.RawMessage{"protocol": protocol, "sequence": sequence, "delta": wire.Delta}
	default:
		return nil, errors.New("unknown durable state frame kind")
	}
	return json.Marshal(payload)
}

func canonicalJSONMap(payload []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func applyStateFrame(previous *NodeState, frame stateFrame) (*NodeState, error) {
	return applyStateFrameWithRaw(previous, frame, nil)
}

func applyStateFrameWithRaw(previous *NodeState, frame stateFrame, rawFrame []byte) (*NodeState, error) {
	if err := verifyStateFrameChecksumWithRaw(frame, rawFrame); err != nil {
		return nil, err
	}
	switch frame.Kind {
	case "", stateFrameCheckpoint:
		stateCopy := cloneNodeState(*frame.State)
		if err := validatePendingHistoricalPrefixState(stateCopy); err != nil {
			return nil, err
		}
		if err := validateRotationAuthoritySeeds(stateCopy.RotationAuthoritySeeds); err != nil {
			return nil, err
		}
		if err := validateRotationAuthorityRecords(stateCopy.RotationAuthorityRecords); err != nil {
			return nil, err
		}
		if err := validateRotationAuthorityRecordHistory(stateCopy.CommittedEntries, stateCopy.RotationAuthorityRecords, stateCopy.PendingHistoricalPrefix); err != nil {
			return nil, err
		}
		return &stateCopy, nil
	case stateFrameDelta:
		if previous == nil {
			return nil, errors.New("state delta has no preceding checkpoint")
		}
		next, err := applyNodeStateDelta(*previous, *frame.Delta)
		if err != nil {
			return nil, err
		}
		if err := validateRotationAuthoritySeeds(next.RotationAuthoritySeeds); err != nil {
			return nil, err
		}
		if err := validateRotationAuthorityRecords(next.RotationAuthorityRecords); err != nil {
			return nil, err
		}
		if err := validateRotationAuthorityRecordHistory(next.CommittedEntries, next.RotationAuthorityRecords, next.PendingHistoricalPrefix); err != nil {
			return nil, err
		}
		return &next, nil
	default:
		return nil, fmt.Errorf("unknown durable state frame kind %q", frame.Kind)
	}
}

func (s *FileNodeStateStore) compactIfNeededLocked() error {
	if s.state == nil {
		return nil
	}
	stat, err := os.Stat(s.path)
	if err != nil {
		return fmt.Errorf("gbc: stat durable WAL for compaction: %w", err)
	}
	if s.framesSinceCheckpoint < s.checkpointInterval && stat.Size() < s.maxWALBytes {
		return nil
	}
	frame, err := makeCheckpointFrame(s.sequence, *s.state)
	if err != nil {
		return err
	}
	frameBytes, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("gbc: encode compacted checkpoint: %w", err)
	}
	directory := filepath.Dir(s.path)
	if _, err := ensureStateDirectory(directory); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, filepath.Base(s.path)+".checkpoint.tmp-")
	if err != nil {
		return fmt.Errorf("gbc: create checkpoint temporary file: %w", err)
	}
	temporaryPath := temporary.Name()
	removeTemporary := true
	defer func() {
		if removeTemporary {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("gbc: chmod checkpoint temporary file: %w", err)
	}
	if _, err := temporary.Write(append(frameBytes, '\n')); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("gbc: write checkpoint temporary file: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("gbc: sync checkpoint temporary file: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("gbc: close checkpoint temporary file: %w", err)
	}
	checkpointPath := fmt.Sprintf("%s.checkpoint.%020d", s.path, s.sequence)
	if err := os.Rename(temporaryPath, checkpointPath); err != nil {
		return fmt.Errorf("gbc: publish state checkpoint: %w", err)
	}
	removeTemporary = false
	if s.syncDirectory == nil {
		return errors.New("gbc: durable state directory sync is unavailable during compaction")
	}
	if err := s.syncDirectory(directory); err != nil {
		return err
	}
	if s.compactionHook != nil {
		if err := s.compactionHook("checkpoint-durable"); err != nil {
			return err
		}
	}
	wal, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("gbc: truncate compacted WAL: %w", err)
	}
	truncateErr := wal.Sync()
	closeErr := wal.Close()
	if truncateErr != nil {
		return fmt.Errorf("gbc: sync compacted WAL: %w", truncateErr)
	}
	if closeErr != nil {
		return fmt.Errorf("gbc: close compacted WAL: %w", closeErr)
	}
	if s.compactionHook != nil {
		if err := s.compactionHook("wal-truncated"); err != nil {
			return err
		}
	}
	matches, err := filepath.Glob(s.path + ".checkpoint.*")
	if err != nil {
		return fmt.Errorf("gbc: enumerate obsolete checkpoints: %w", err)
	}
	removed := false
	for _, match := range matches {
		if match == checkpointPath {
			continue
		}
		suffix := strings.TrimPrefix(match, s.path+".checkpoint.")
		if _, parseErr := strconv.ParseUint(suffix, 10, 64); parseErr != nil {
			continue
		}
		if err := os.Remove(match); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("gbc: remove obsolete state checkpoint: %w", err)
		}
		removed = true
	}
	if removed {
		if err := s.syncDirectory(directory); err != nil {
			return err
		}
	}
	s.framesSinceCheckpoint = 0
	return nil
}

// MemoryNodeStateStore is an explicit finite-test store. Production runtime
// construction uses FileNodeStateStore and never substitutes this store.
type MemoryNodeStateStore struct {
	mu    sync.Mutex
	state *NodeState
}

// finiteTestNodeStateStore marks the in-memory implementation as a bounded
// protocol-test fixture.  It is intentionally unexported so external durable
// stores cannot bypass the production StateSync authority requirement.
func (*MemoryNodeStateStore) finiteTestNodeStateStore() {}

func NewMemoryNodeStateStore() *MemoryNodeStateStore {
	return &MemoryNodeStateStore{}
}

func (s *MemoryNodeStateStore) Load() (*NodeState, error) {
	if s == nil {
		return nil, errors.New("gbc: nil memory state store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == nil {
		return nil, nil
	}
	copyState := cloneNodeState(*s.state)
	return &copyState, nil
}

func (s *MemoryNodeStateStore) Save(state NodeState) error {
	if s == nil {
		return errors.New("gbc: nil memory state store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	copyState := cloneNodeState(state)
	s.state = &copyState
	return nil
}

func cloneRotationAuthorityRecord(record RotationAuthorityRecordV1) RotationAuthorityRecordV1 {
	record.Context = cloneStateSyncAuthorityContext(record.Context)
	return record
}

func cloneRotationAuthorityRecords(records []RotationAuthorityRecordV1) []RotationAuthorityRecordV1 {
	if len(records) == 0 {
		return nil
	}
	out := make([]RotationAuthorityRecordV1, len(records))
	for i, record := range records {
		out[i] = cloneRotationAuthorityRecord(record)
	}
	return out
}

func cloneNodeState(state NodeState) NodeState {
	out := state
	out.OriginalEvidenceBinding = bytes.Clone(state.OriginalEvidenceBinding)
	out.OriginalEntrySelection = cloneEntryPointer(state.OriginalEntrySelection)
	out.OriginalPreparedHistory = nil
	for _, entry := range state.OriginalPreparedHistory {
		out.OriginalPreparedHistory = append(out.OriginalPreparedHistory, cloneEntry(entry))
	}
	// Empty and nil slices denote the same durable prefix.  Canonicalising both
	// forms to nil keeps an idle/restarted handle from treating JSON's `null`
	// and an in-memory empty slice as an append-only history rewrite.
	if len(state.Committees) > 0 {
		out.Committees = make([]PersistedCommittee, len(state.Committees))
		for i, committee := range state.Committees {
			out.Committees[i] = committee
			out.Committees[i].MemberIDs = append([]uint64(nil), committee.MemberIDs...)
			out.Committees[i].PublicKeys = append([]CommitteePublicKeyRecord(nil), committee.PublicKeys...)
		}
	} else {
		out.Committees = nil
	}
	if len(state.CommittedEntries) > 0 {
		out.CommittedEntries = make([]Entry, len(state.CommittedEntries))
		for i, entry := range state.CommittedEntries {
			out.CommittedEntries[i] = cloneEntry(entry)
		}
	} else {
		out.CommittedEntries = nil
	}
	out.RotationAuthoritySeeds = cloneRotationAuthoritySeeds(state.RotationAuthoritySeeds)
	if len(state.RotationAuthorityRecords) > 0 {
		out.RotationAuthorityRecords = make([]RotationAuthorityRecordV1, len(state.RotationAuthorityRecords))
		for i, record := range state.RotationAuthorityRecords {
			out.RotationAuthorityRecords[i] = cloneRotationAuthorityRecord(record)
		}
	} else {
		out.RotationAuthorityRecords = nil
	}
	out.PendingHistoricalPrefix = clonePendingHistoricalPrefix(state.PendingHistoricalPrefix)
	out.SignedEntries = append([]SignedEntryRecord(nil), state.SignedEntries...)
	out.TimeoutVotes = append([]DurableTimeoutVote(nil), state.TimeoutVotes...)
	out.HighestTimeoutCertificate = cloneTimeoutCertificate(state.HighestTimeoutCertificate)
	out.HighestPrepared = cloneEntryPointer(state.HighestPrepared)
	return out
}
