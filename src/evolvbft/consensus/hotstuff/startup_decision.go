package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// StartupDecisionRecordFormatVersion identifies the durable release-permit
// schema.  Keep the V1 name on the record and the version constant so a future
// schema cannot be silently replayed as a current startup decision.
const StartupDecisionRecordFormatVersion uint64 = 1

// StartupDecisionRecordFormatVersionV2 is the production startup schema.  V2
// adds the independently durable application prefix digest; V1 remains
// readable for offline audit and compatibility tests but cannot mint a new
// production release permit when the application component is required.
const StartupDecisionRecordFormatVersionV2 uint64 = 2

// StartupDecisionDisposition is the only state a startup decision may expose.
// A fenced record is terminal for that durable decision and cannot be edited
// into a ready record.  A later startup attempt may append a ready record only
// after reconciling a different complete vector; VectorDigest is the attempt
// binding that makes the distinction durable.
type StartupDecisionDisposition string

const (
	StartupDecisionReady  StartupDecisionDisposition = "ready"
	StartupDecisionFenced StartupDecisionDisposition = "fenced"

	// Short aliases make callers that already use the startup terminology less
	// verbose without changing the wire representation.
	StartupDispositionReady  = StartupDecisionReady
	StartupDispositionFenced = StartupDecisionFenced
)

var (
	ErrStartupDecisionNotDurable = errors.New("hotstuff: startup decision is not a reloaded durable record")
	ErrStartupDecisionFenced     = errors.New("hotstuff: startup decision is fenced")
	ErrStartupDecisionConflict   = errors.New("hotstuff: conflicting startup decision record")
	ErrStartupDecisionDuplicate  = errors.New("hotstuff: duplicate startup decision record")
	ErrStartupDecisionVector     = errors.New("hotstuff: startup decision does not match the complete durable vector")
	ErrStartupDecisionV2Required = errors.New("hotstuff: a V2 startup decision is required")
	ErrStartupDecisionVersion    = errors.New("hotstuff: startup decision format transition is not permitted")
)

// StartupDecisionRecordV1 is the durable release permit for one complete
// startup recovery vector.  The record deliberately repeats component
// digests as audit-friendly fields while VectorDigest binds the complete
// cross-journal vector, including executor receipts and the complete orderer
// prefix/in-flight state.
//
// durable is process-local provenance set only by FileStartupDecisionStore
// after the frame has been written, fsynced, and parsed again.  It is excluded
// from JSON and prevents an in-memory ready value from being used as a permit.
type StartupDecisionRecordV1 struct {
	FormatVersion           uint64                     `json:"format_version"`
	VectorDigest            []byte                     `json:"vector_digest"`
	Disposition             StartupDecisionDisposition `json:"disposition"`
	FenceCode               string                     `json:"fence_code,omitempty"`
	OrdererNextRank         uint64                     `json:"orderer_next_rank"`
	InstalledRank           uint64                     `json:"installed_rank"`
	GBCPrefixDigest         []byte                     `json:"gbc_prefix_digest"`
	LanePrefixDigest        []byte                     `json:"lane_prefix_digest"`
	SafetyStateDigest       []byte                     `json:"safety_state_digest"`
	ActivationHistoryDigest []byte                     `json:"activation_history_digest"`
	RecoveredAckDigest      []byte                     `json:"recovered_ack_digest"`
	ApplicationPrefixDigest []byte                     `json:"application_prefix_digest,omitempty"`
	RecordDigest            []byte                     `json:"record_digest"`

	durable         bool                      `json:"-"`
	durableStore    *FileStartupDecisionStore `json:"-"`
	durableSequence uint64                    `json:"-"`
	// compatibilityV2 is set only on the V1-shaped view returned by Load when
	// the actual latest journal frame is V2. It lets old callers inspect the
	// common fields without allowing that view to masquerade as a V1 permit.
	compatibilityV2 *StartupDecisionRecordV2 `json:"-"`
}

// StartupDecisionRecordV2 is the production startup-decision schema. It is
// deliberately a distinct Go type: a V1 value cannot be passed to the V2
// append or verification boundary by assignment. In addition to the full
// vector digest, V2 records retain independently auditable component-prefix
// digests and the lane/domain binding used by the production gate.
//
// Sequence and PreviousRecordDigest are journal-chain fields. They are zero
// on a constructor candidate and are filled by AppendV2 immediately before
// the frame is written. RecordDigest is the semantic record digest and
// RecordChecksum covers the complete record including RecordDigest.
type StartupDecisionRecordV2 struct {
	FormatVersion           uint64                     `json:"format_version"`
	VectorDigest            []byte                     `json:"vector_digest"`
	ApplicationPrefixDigest []byte                     `json:"application_prefix_digest"`
	ExecutorPrefixDigest    []byte                     `json:"executor_prefix_digest"`
	ActivationHistoryDigest []byte                     `json:"activation_history_digest"`
	OrdererAckPrefixDigest  []byte                     `json:"orderer_ack_prefix_digest"`
	LanePrefixDigest        []byte                     `json:"lane_prefix_digest"`
	SafetyStateDigest       []byte                     `json:"safety_state_digest"`
	GBCPrefixDigest         []byte                     `json:"gbc_prefix_digest"`
	LaneDomainDigest        []byte                     `json:"lane_domain_digest"`
	LaneDomains             []types.SigningDomain      `json:"lane_domains"`
	RecoveredAckDigest      []byte                     `json:"recovered_ack_digest"`
	Disposition             StartupDecisionDisposition `json:"disposition"`
	FenceCode               string                     `json:"fence_code,omitempty"`
	OrdererNextRank         uint64                     `json:"orderer_next_rank"`
	InstalledRank           uint64                     `json:"installed_rank"`
	Sequence                uint64                     `json:"sequence"`
	PreviousRecordDigest    []byte                     `json:"previous_record_digest,omitempty"`
	RecordDigest            []byte                     `json:"record_digest"`
	RecordChecksum          []byte                     `json:"record_checksum"`

	durable         bool                      `json:"-"`
	durableStore    *FileStartupDecisionStore `json:"-"`
	durableSequence uint64                    `json:"-"`
}

// ExecutorReceiptPrefixDigest returns an owned copy of the V2 executor
// prefix digest. It is a method rather than a second serialized field so
// audit callers do not accidentally create two divergent bindings.
func (record StartupDecisionRecordV2) ExecutorReceiptPrefixDigest() []byte {
	return append([]byte(nil), record.ExecutorPrefixDigest...)
}

// LaneDomainBindingDigest returns an owned copy of the lane/domain binding.
func (record StartupDecisionRecordV2) LaneDomainBindingDigest() []byte {
	return append([]byte(nil), record.LaneDomainDigest...)
}

// StartupDecisionStore is the append/reload boundary for startup decisions.
// Load returns the newest complete record, or nil when no decision has yet
// been durably appended.  Implementations must reject complete corruption and
// conflicting/duplicate history rather than choosing a convenient prefix.
// A fence terminates only its own VectorDigest-bound attempt; a later attempt
// may be ready when it carries a different, freshly reconciled vector digest.
type StartupDecisionStore interface {
	Load() (*StartupDecisionRecordV1, error)
	Append(StartupDecisionRecordV1) error
}

func cloneStartupDecisionRecord(record StartupDecisionRecordV1) StartupDecisionRecordV1 {
	record.VectorDigest = append([]byte(nil), record.VectorDigest...)
	record.GBCPrefixDigest = append([]byte(nil), record.GBCPrefixDigest...)
	record.LanePrefixDigest = append([]byte(nil), record.LanePrefixDigest...)
	record.SafetyStateDigest = append([]byte(nil), record.SafetyStateDigest...)
	record.ActivationHistoryDigest = append([]byte(nil), record.ActivationHistoryDigest...)
	record.RecoveredAckDigest = append([]byte(nil), record.RecoveredAckDigest...)
	record.ApplicationPrefixDigest = append([]byte(nil), record.ApplicationPrefixDigest...)
	record.RecordDigest = append([]byte(nil), record.RecordDigest...)
	if record.compatibilityV2 != nil {
		compatibility := cloneStartupDecisionRecordV2(*record.compatibilityV2)
		record.compatibilityV2 = &compatibility
	}
	return record
}

func cloneStartupDecisionRecordV2(record StartupDecisionRecordV2) StartupDecisionRecordV2 {
	record.VectorDigest = append([]byte(nil), record.VectorDigest...)
	record.ApplicationPrefixDigest = append([]byte(nil), record.ApplicationPrefixDigest...)
	record.ExecutorPrefixDigest = append([]byte(nil), record.ExecutorPrefixDigest...)
	record.ActivationHistoryDigest = append([]byte(nil), record.ActivationHistoryDigest...)
	record.OrdererAckPrefixDigest = append([]byte(nil), record.OrdererAckPrefixDigest...)
	record.LanePrefixDigest = append([]byte(nil), record.LanePrefixDigest...)
	record.SafetyStateDigest = append([]byte(nil), record.SafetyStateDigest...)
	record.GBCPrefixDigest = append([]byte(nil), record.GBCPrefixDigest...)
	record.LaneDomainDigest = append([]byte(nil), record.LaneDomainDigest...)
	record.LaneDomains = append([]types.SigningDomain(nil), record.LaneDomains...)
	record.RecoveredAckDigest = append([]byte(nil), record.RecoveredAckDigest...)
	record.PreviousRecordDigest = append([]byte(nil), record.PreviousRecordDigest...)
	record.RecordDigest = append([]byte(nil), record.RecordDigest...)
	record.RecordChecksum = append([]byte(nil), record.RecordChecksum...)
	return record
}

func startupDecisionDigest(value any) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	return append([]byte(nil), digest[:]...), nil
}

func startupDecisionDigestOrNil(value any) []byte {
	digest, err := startupDecisionDigest(value)
	if err != nil {
		return nil
	}
	return digest
}

// ComputeStartupDecisionRecordDigest computes the record checksum without the
// RecordDigest field itself.  It is public so offline recovery auditors can
// independently verify a decoded record.
func ComputeStartupDecisionRecordDigest(record StartupDecisionRecordV1) []byte {
	record.RecordDigest = nil
	return startupDecisionDigestOrNil(record)
}

// StartupDecisionRecordDigest is a concise alias for
// ComputeStartupDecisionRecordDigest.
func StartupDecisionRecordDigest(record StartupDecisionRecordV1) []byte {
	return ComputeStartupDecisionRecordDigest(record)
}

// ComputeStartupDecisionRecordV2Digest computes the semantic V2 record
// digest. Journal provenance is excluded, while sequence and the previous
// digest are included so a copied record cannot be moved to another frame.
func ComputeStartupDecisionRecordV2Digest(record StartupDecisionRecordV2) []byte {
	record = cloneStartupDecisionRecordV2(record)
	record.RecordDigest = nil
	record.RecordChecksum = nil
	return startupDecisionDigestOrNil(record)
}

// ComputeStartupDecisionRecordV2Checksum computes the V2 record checksum over
// the semantic record digest and all serialized fields except the checksum
// itself. This is independent from the outer frame checksum.
func ComputeStartupDecisionRecordV2Checksum(record StartupDecisionRecordV2) []byte {
	record = cloneStartupDecisionRecordV2(record)
	record.RecordChecksum = nil
	return startupDecisionDigestOrNil(record)
}

func StartupDecisionRecordV2Digest(record StartupDecisionRecordV2) []byte {
	return ComputeStartupDecisionRecordV2Digest(record)
}

func StartupDecisionRecordV2Checksum(record StartupDecisionRecordV2) []byte {
	return ComputeStartupDecisionRecordV2Checksum(record)
}

func (record StartupDecisionRecordV1) Validate() error {
	if record.FormatVersion != StartupDecisionRecordFormatVersion {
		return fmt.Errorf("hotstuff: unsupported startup decision format %d", record.FormatVersion)
	}
	if len(record.ApplicationPrefixDigest) != 0 {
		return errors.New("hotstuff: V1 startup decision cannot carry an application prefix digest")
	}
	if record.Disposition != StartupDecisionReady && record.Disposition != StartupDecisionFenced {
		return fmt.Errorf("hotstuff: unsupported startup decision disposition %q", record.Disposition)
	}
	if record.Disposition == StartupDecisionReady && record.FenceCode != "" {
		return errors.New("hotstuff: ready startup decision carries a fence code")
	}
	if record.Disposition == StartupDecisionFenced && record.FenceCode == "" {
		return errors.New("hotstuff: fenced startup decision has no fence code")
	}
	if record.Disposition == StartupDecisionReady && record.OrdererNextRank == 0 {
		return errors.New("hotstuff: ready startup decision has no orderer next rank")
	}
	for name, digest := range map[string][]byte{
		"vector":             record.VectorDigest,
		"GBC prefix":         record.GBCPrefixDigest,
		"lane prefix":        record.LanePrefixDigest,
		"safety state":       record.SafetyStateDigest,
		"activation history": record.ActivationHistoryDigest,
		"recovered ACK":      record.RecoveredAckDigest,
		"record":             record.RecordDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("hotstuff: startup decision %s digest has size %d", name, len(digest))
		}
	}
	if expected := ComputeStartupDecisionRecordDigest(record); !bytes.Equal(record.RecordDigest, expected) {
		return errors.New("hotstuff: startup decision record digest mismatch")
	}
	return nil
}

// Validate applies only the V2 schema. In particular, it does not accept a
// V1-shaped value with FormatVersion set to two; callers must construct and
// verify the independent V2 type.
func (record StartupDecisionRecordV2) Validate() error {
	if record.FormatVersion != StartupDecisionRecordFormatVersionV2 {
		return fmt.Errorf("hotstuff: unsupported V2 startup decision format %d", record.FormatVersion)
	}
	if record.Disposition != StartupDecisionReady && record.Disposition != StartupDecisionFenced {
		return fmt.Errorf("hotstuff: unsupported startup decision disposition %q", record.Disposition)
	}
	if record.Disposition == StartupDecisionReady && record.FenceCode != "" {
		return errors.New("hotstuff: ready V2 startup decision carries a fence code")
	}
	if record.Disposition == StartupDecisionFenced && record.FenceCode == "" {
		return errors.New("hotstuff: fenced V2 startup decision has no fence code")
	}
	if record.Disposition == StartupDecisionReady && record.OrdererNextRank == 0 {
		return errors.New("hotstuff: ready V2 startup decision has no orderer next rank")
	}
	for name, digest := range map[string][]byte{
		"vector":             record.VectorDigest,
		"application prefix": record.ApplicationPrefixDigest,
		"executor prefix":    record.ExecutorPrefixDigest,
		"activation history": record.ActivationHistoryDigest,
		"orderer ACK prefix": record.OrdererAckPrefixDigest,
		"lane prefix":        record.LanePrefixDigest,
		"safety state":       record.SafetyStateDigest,
		"GBC prefix":         record.GBCPrefixDigest,
		"lane domain":        record.LaneDomainDigest,
		"record":             record.RecordDigest,
		"record checksum":    record.RecordChecksum,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("hotstuff: V2 startup decision %s digest has size %d", name, len(digest))
		}
	}
	for index, domain := range record.LaneDomains {
		if err := domain.Validate(); err != nil {
			return fmt.Errorf("hotstuff: V2 startup decision lane domain %d: %w", index, err)
		}
		if index != 0 && record.LaneDomains[index-1].Lane >= domain.Lane {
			return errors.New("hotstuff: V2 startup decision lane domains are not strictly lane ordered")
		}
	}
	if record.Sequence == 0 {
		if len(record.PreviousRecordDigest) != 0 {
			return errors.New("hotstuff: V2 startup decision candidate has a previous record digest")
		}
	} else {
		if record.Sequence == 1 {
			if len(record.PreviousRecordDigest) != 0 {
				return errors.New("hotstuff: first V2 startup decision has a previous record digest")
			}
		} else if len(record.PreviousRecordDigest) != sha256.Size {
			return fmt.Errorf("hotstuff: V2 startup decision previous record digest has size %d", len(record.PreviousRecordDigest))
		}
	}
	if expected := ComputeStartupDecisionRecordV2Digest(record); !bytes.Equal(record.RecordDigest, expected) {
		return errors.New("hotstuff: V2 startup decision record digest mismatch")
	}
	if expected := ComputeStartupDecisionRecordV2Checksum(record); !bytes.Equal(record.RecordChecksum, expected) {
		return errors.New("hotstuff: V2 startup decision record checksum mismatch")
	}
	return nil
}

func startupDecisionRecordsEqual(left, right StartupDecisionRecordV1) bool {
	return left.FormatVersion == right.FormatVersion &&
		bytes.Equal(left.RecordDigest, right.RecordDigest) &&
		bytes.Equal(left.VectorDigest, right.VectorDigest) &&
		left.Disposition == right.Disposition && left.FenceCode == right.FenceCode &&
		left.OrdererNextRank == right.OrdererNextRank && left.InstalledRank == right.InstalledRank &&
		bytes.Equal(left.GBCPrefixDigest, right.GBCPrefixDigest) &&
		bytes.Equal(left.LanePrefixDigest, right.LanePrefixDigest) &&
		bytes.Equal(left.SafetyStateDigest, right.SafetyStateDigest) &&
		bytes.Equal(left.ActivationHistoryDigest, right.ActivationHistoryDigest) &&
		bytes.Equal(left.RecoveredAckDigest, right.RecoveredAckDigest) &&
		bytes.Equal(left.ApplicationPrefixDigest, right.ApplicationPrefixDigest)
}

func startupDecisionCompatibilityMatchesV2(view StartupDecisionRecordV1) bool {
	if view.compatibilityV2 == nil {
		return false
	}
	expected, err := StartupDecisionRecordV1CompatibilityView(*view.compatibilityV2)
	if err != nil {
		return false
	}
	return startupDecisionRecordsEqual(view, expected) &&
		view.durable == expected.durable && view.durableStore == expected.durableStore &&
		view.durableSequence == expected.durableSequence
}

// startupVectorDigestPayload keeps the digest contract independent of the
// record's audit fields.  Every durable source is represented: omitting the
// executor or orderer prefix here would allow a stale ready record to survive
// a cross-journal mutation.
type startupVectorDigestPayload struct {
	RequireComplete    bool                               `json:"require_complete"`
	ActivationHistory  []reconfig.ClusterActivationRecord `json:"activation_history"`
	ExecutorReceipts   []ExecutorReceipt                  `json:"executor_receipts"`
	Orderer            GlobalOrdererRecoverySnapshot      `json:"orderer"`
	LanePrefixes       []storage.CommittedPrefix          `json:"lane_prefixes"`
	SafetyStates       []ConsensusSafetyState             `json:"safety_states"`
	GBCPrefix          gbc.DurablePrefix                  `json:"gbc_prefix"`
	GBCEntries         []gbc.Entry                        `json:"gbc_entries"`
	Application        ApplicationRecoverySnapshotV1      `json:"application"`
	RequireApplication bool                               `json:"require_application"`
}

func canonicalStartupVector(vector StartupRecoveryVector) startupVectorDigestPayload {
	payload := startupVectorDigestPayload{
		RequireComplete:    vector.RequireComplete,
		ActivationHistory:  append([]reconfig.ClusterActivationRecord(nil), vector.ActivationHistory...),
		ExecutorReceipts:   make([]ExecutorReceipt, len(vector.ExecutorReceipts)),
		Orderer:            vector.Orderer,
		LanePrefixes:       append([]storage.CommittedPrefix(nil), vector.LanePrefixes...),
		SafetyStates:       make([]ConsensusSafetyState, len(vector.SafetyStates)),
		GBCPrefix:          vector.GBCPrefix,
		GBCEntries:         append([]gbc.Entry(nil), vector.GBCEntries...),
		Application:        cloneApplicationRecoverySnapshotV1(vector.Application),
		RequireApplication: vector.RequireApplication,
	}
	for i, receipt := range vector.ExecutorReceipts {
		payload.ExecutorReceipts[i] = cloneExecutorReceipt(receipt)
	}
	for i, state := range vector.SafetyStates {
		payload.SafetyStates[i] = cloneConsensusSafetyState(state)
	}
	payload.Orderer.AckedPrefix = make([]OrderedAckReceipt, len(vector.Orderer.AckedPrefix))
	for i, ack := range vector.Orderer.AckedPrefix {
		payload.Orderer.AckedPrefix[i] = cloneOrderedAckReceipt(ack)
	}
	if vector.Orderer.InFlight != nil {
		delivery := cloneOrderedDelivery(*vector.Orderer.InFlight)
		payload.Orderer.InFlight = &delivery
	}
	payload.GBCPrefix.Digest = append([]byte(nil), vector.GBCPrefix.Digest...)
	for i := range payload.LanePrefixes {
		payload.LanePrefixes[i].Hash = append([]byte(nil), payload.LanePrefixes[i].Hash...)
	}
	for i := range payload.GBCEntries {
		payload.GBCEntries[i].Payload = append([]byte(nil), payload.GBCEntries[i].Payload...)
		payload.GBCEntries[i].Attestations = cloneGBCAttestations(payload.GBCEntries[i].Attestations)
		payload.GBCEntries[i].CommitAttestations = cloneGBCAttestations(payload.GBCEntries[i].CommitAttestations)
	}
	// Preserve the recovered order of every durable prefix.  ACK and receipt
	// order is a sequence, and lane/safety/activation order is part of the
	// complete startup vector; reordering a prefix must invalidate an old
	// permit rather than be normalized away.
	return payload
}

func cloneGBCAttestations(input []gbc.Attestation) []gbc.Attestation {
	if len(input) == 0 {
		return nil
	}
	output := make([]gbc.Attestation, len(input))
	for i, attestation := range input {
		output[i] = attestation
		output[i].Signature = append([]byte(nil), attestation.Signature...)
	}
	return output
}

func startupGBCPrefixDigest(vector StartupRecoveryVector) []byte {
	canonical := struct {
		Prefix  gbc.DurablePrefix `json:"prefix"`
		Entries []gbc.Entry       `json:"entries"`
	}{
		Prefix:  vector.GBCPrefix,
		Entries: canonicalStartupVector(vector).GBCEntries,
	}
	canonical.Prefix.Digest = append([]byte(nil), vector.GBCPrefix.Digest...)
	return startupDecisionDigestOrNil(canonical)
}

func startupLanePrefixDigest(vector StartupRecoveryVector) []byte {
	return startupDecisionDigestOrNil(struct {
		Prefixes []storage.CommittedPrefix `json:"prefixes"`
	}{Prefixes: canonicalStartupVector(vector).LanePrefixes})
}

func startupSafetyStateDigest(vector StartupRecoveryVector) []byte {
	return startupDecisionDigestOrNil(struct {
		States []ConsensusSafetyState `json:"states"`
	}{States: canonicalStartupVector(vector).SafetyStates})
}

func startupActivationHistoryDigest(vector StartupRecoveryVector) []byte {
	return startupDecisionDigestOrNil(struct {
		History []reconfig.ClusterActivationRecord `json:"history"`
	}{History: canonicalStartupVector(vector).ActivationHistory})
}

func startupApplicationPrefixDigest(vector StartupRecoveryVector) []byte {
	return append([]byte(nil), vector.Application.PrefixDigest[:]...)
}

func startupExecutorPrefixDigest(vector StartupRecoveryVector) []byte {
	receipts := make([]ExecutorReceipt, len(vector.ExecutorReceipts))
	for i, receipt := range vector.ExecutorReceipts {
		receipts[i] = cloneExecutorReceipt(receipt)
	}
	return startupDecisionDigestOrNil(struct {
		Receipts []ExecutorReceipt `json:"receipts"`
	}{Receipts: receipts})
}

func startupOrdererAckPrefixDigest(vector StartupRecoveryVector) []byte {
	acks := make([]OrderedAckReceipt, len(vector.Orderer.AckedPrefix))
	for i, ack := range vector.Orderer.AckedPrefix {
		acks[i] = cloneOrderedAckReceipt(ack)
	}
	return startupDecisionDigestOrNil(struct {
		Acks []OrderedAckReceipt `json:"acks"`
	}{Acks: acks})
}

func startupLaneDomainDigest(vector StartupRecoveryVector) ([]byte, []types.SigningDomain) {
	domains := make([]types.SigningDomain, len(vector.LanePrefixes))
	for i, prefix := range vector.LanePrefixes {
		domains[i] = prefix.Domain
	}
	sort.Slice(domains, func(i, j int) bool {
		if domains[i].Lane != domains[j].Lane {
			return domains[i].Lane < domains[j].Lane
		}
		if domains[i].DeploymentVersion != domains[j].DeploymentVersion {
			return domains[i].DeploymentVersion < domains[j].DeploymentVersion
		}
		if domains[i].ConfigID != domains[j].ConfigID {
			return domains[i].ConfigID < domains[j].ConfigID
		}
		return domains[i].Epoch < domains[j].Epoch
	})
	return startupDecisionDigestOrNil(struct {
		Domains []types.SigningDomain `json:"domains"`
	}{Domains: domains}), domains
}

func startupRecoveredAckDigest(ack *OrderedAckReceipt) []byte {
	if ack == nil {
		return startupDecisionDigestOrNil(struct {
			Present bool               `json:"present"`
			Ack     *OrderedAckReceipt `json:"ack"`
		}{Present: false, Ack: nil})
	}
	copyAck := cloneOrderedAckReceipt(*ack)
	return startupDecisionDigestOrNil(struct {
		Present bool              `json:"present"`
		Ack     OrderedAckReceipt `json:"ack"`
	}{Present: true, Ack: copyAck})
}

// StartupRecoveryVectorDigest computes the canonical digest of every durable
// startup input.  In particular, the orderer snapshot and executor receipts
// are included even though they have no separate fields in the record.
func StartupRecoveryVectorDigest(vector StartupRecoveryVector) []byte {
	return startupDecisionDigestOrNil(canonicalStartupVector(vector))
}

// ComputeStartupVectorDigest is an implementation-oriented alias retained for
// callers that name the input as a vector rather than a recovery snapshot.
func ComputeStartupVectorDigest(vector StartupRecoveryVector) []byte {
	return StartupRecoveryVectorDigest(vector)
}

// StartupInstalledRank returns the greatest globally ordered rank represented
// by the durable lane/safety/activation/ACK prefixes.  An in-flight orderer
// delivery is intentionally excluded: it has not crossed the durable
// application boundary and therefore cannot become an installed rank.
func StartupInstalledRank(vector StartupRecoveryVector) uint64 {
	var installed uint64
	instances := vector.Orderer.NumInstances
	if instances != 0 {
		for _, prefix := range vector.LanePrefixes {
			rank := prefix.Height*instances + prefix.Domain.Lane
			if rank > installed {
				installed = rank
			}
		}
		for _, state := range vector.SafetyStates {
			rank := state.LastCommittedHeight*instances + state.Domain.Lane
			if rank > installed {
				installed = rank
			}
		}
	}
	for _, ack := range vector.Orderer.AckedPrefix {
		if ack.Rank > installed {
			installed = ack.Rank
		}
	}
	for _, record := range vector.ActivationHistory {
		if record.Request.ActivationRank > installed {
			installed = record.Request.ActivationRank
		}
	}
	if vector.Application.LastRank > installed {
		installed = vector.Application.LastRank
	}
	return installed
}

// ComputeStartupInstalledRank is a concise alias for StartupInstalledRank.
func ComputeStartupInstalledRank(vector StartupRecoveryVector) uint64 {
	return StartupInstalledRank(vector)
}

type startupDecisionRecordMaterial struct {
	VectorDigest            []byte
	ApplicationPrefixDigest []byte
	ExecutorPrefixDigest    []byte
	ActivationHistoryDigest []byte
	OrdererAckPrefixDigest  []byte
	LanePrefixDigest        []byte
	SafetyStateDigest       []byte
	GBCPrefixDigest         []byte
	LaneDomainDigest        []byte
	LaneDomains             []types.SigningDomain
	Disposition             StartupDecisionDisposition
	FenceCode               string
	OrdererNextRank         uint64
	InstalledRank           uint64
	RecoveredAckDigest      []byte
}

func startupDecisionRecordMaterialForVector(vector StartupRecoveryVector, decision StartupRecoveryDecision, requireApplication bool) (startupDecisionRecordMaterial, error) {
	if !decision.Ready && decision.FenceCode == "" {
		return startupDecisionRecordMaterial{}, errors.New("hotstuff: fenced startup decision has no fence code")
	}
	if decision.Ready {
		// A recovered ACK is still an in-memory consequence of reconciliation.
		// It becomes part of the authority vector only after the normal orderer
		// ACK append and a fresh snapshot; do not issue a permit across that cut.
		if decision.RecoveredAck != nil {
			return startupDecisionRecordMaterial{}, errors.New("hotstuff: recovered ACK is not durable in the startup vector")
		}
		if !vector.RequireComplete {
			return startupDecisionRecordMaterial{}, errors.New("hotstuff: ready startup decision requires a complete durable vector")
		}
		verified := ReconcileCertifiedStartup(vector)
		if !verified.Ready || verified.FenceCode != "" || verified.RecoveredAck != nil {
			return startupDecisionRecordMaterial{}, errors.New("hotstuff: ready startup decision failed fresh durable reconciliation")
		}
	}
	laneDomainDigest, laneDomains := startupLaneDomainDigest(vector)
	material := startupDecisionRecordMaterial{
		VectorDigest:            StartupRecoveryVectorDigest(vector),
		ApplicationPrefixDigest: nil,
		ExecutorPrefixDigest:    startupExecutorPrefixDigest(vector),
		ActivationHistoryDigest: startupActivationHistoryDigest(vector),
		OrdererAckPrefixDigest:  startupOrdererAckPrefixDigest(vector),
		LanePrefixDigest:        startupLanePrefixDigest(vector),
		SafetyStateDigest:       startupSafetyStateDigest(vector),
		GBCPrefixDigest:         startupGBCPrefixDigest(vector),
		LaneDomainDigest:        laneDomainDigest,
		LaneDomains:             laneDomains,
		Disposition:             StartupDecisionFenced,
		FenceCode:               decision.FenceCode,
		OrdererNextRank:         vector.Orderer.NextRank,
		InstalledRank:           StartupInstalledRank(vector),
		RecoveredAckDigest:      startupRecoveredAckDigest(decision.RecoveredAck),
	}
	if requireApplication {
		material.ApplicationPrefixDigest = startupApplicationPrefixDigest(vector)
	}
	if decision.Ready {
		material.Disposition = StartupDecisionReady
		material.FenceCode = ""
	}
	return material, nil
}

func startupDecisionRecordForVector(vector StartupRecoveryVector, decision StartupRecoveryDecision) (StartupDecisionRecordV1, error) {
	material, err := startupDecisionRecordMaterialForVector(vector, decision, false)
	if err != nil {
		return StartupDecisionRecordV1{}, err
	}
	record := StartupDecisionRecordV1{
		FormatVersion:           StartupDecisionRecordFormatVersion,
		VectorDigest:            material.VectorDigest,
		Disposition:             material.Disposition,
		FenceCode:               material.FenceCode,
		OrdererNextRank:         material.OrdererNextRank,
		InstalledRank:           material.InstalledRank,
		GBCPrefixDigest:         material.GBCPrefixDigest,
		LanePrefixDigest:        material.LanePrefixDigest,
		SafetyStateDigest:       material.SafetyStateDigest,
		ActivationHistoryDigest: material.ActivationHistoryDigest,
		RecoveredAckDigest:      material.RecoveredAckDigest,
	}
	record.RecordDigest = ComputeStartupDecisionRecordDigest(record)
	if err := record.Validate(); err != nil {
		return StartupDecisionRecordV1{}, err
	}
	return record, nil
}

// NewStartupDecisionRecordV1 creates a candidate record.  A ready candidate is
// not a permit until FileStartupDecisionStore.Append has fsynced it and the
// caller has obtained the record again through Load.
func NewStartupDecisionRecordV1(vector StartupRecoveryVector, decision StartupRecoveryDecision) (StartupDecisionRecordV1, error) {
	return startupDecisionRecordForVector(vector, decision)
}

// NewStartupDecisionRecordV2 creates the production startup record.  It is
// intentionally rejected for vectors that do not carry the application
// component, so a caller cannot obtain a superficially newer record without
// binding the independent application journal.
func NewStartupDecisionRecordV2(vector StartupRecoveryVector, decision StartupRecoveryDecision) (StartupDecisionRecordV2, error) {
	if !vector.RequireApplication {
		return StartupDecisionRecordV2{}, errors.New("hotstuff: V2 startup decision requires an application recovery component")
	}
	if err := vector.Application.Validate(); err != nil {
		return StartupDecisionRecordV2{}, err
	}
	material, err := startupDecisionRecordMaterialForVector(vector, decision, true)
	if err != nil {
		return StartupDecisionRecordV2{}, err
	}
	record := StartupDecisionRecordV2{
		FormatVersion:           StartupDecisionRecordFormatVersionV2,
		VectorDigest:            material.VectorDigest,
		ApplicationPrefixDigest: material.ApplicationPrefixDigest,
		ExecutorPrefixDigest:    material.ExecutorPrefixDigest,
		ActivationHistoryDigest: material.ActivationHistoryDigest,
		OrdererAckPrefixDigest:  material.OrdererAckPrefixDigest,
		LanePrefixDigest:        material.LanePrefixDigest,
		SafetyStateDigest:       material.SafetyStateDigest,
		GBCPrefixDigest:         material.GBCPrefixDigest,
		LaneDomainDigest:        material.LaneDomainDigest,
		LaneDomains:             append([]types.SigningDomain(nil), material.LaneDomains...),
		RecoveredAckDigest:      material.RecoveredAckDigest,
		Disposition:             material.Disposition,
		FenceCode:               material.FenceCode,
		OrdererNextRank:         material.OrdererNextRank,
		InstalledRank:           material.InstalledRank,
	}
	record.RecordDigest = ComputeStartupDecisionRecordV2Digest(record)
	record.RecordChecksum = ComputeStartupDecisionRecordV2Checksum(record)
	if err := record.Validate(); err != nil {
		return StartupDecisionRecordV2{}, err
	}
	return record, nil
}

// StartupDecisionRecordV1CompatibilityView exposes only the fields shared by
// the two schemas. The returned V1 value deliberately retains format version
// two and therefore fails StartupDecisionRecordV1.Validate; it is an audit
// view, never a downgrade or a V1 permit.
func StartupDecisionRecordV1CompatibilityView(record StartupDecisionRecordV2) (StartupDecisionRecordV1, error) {
	if err := record.Validate(); err != nil {
		return StartupDecisionRecordV1{}, err
	}
	copyRecord := cloneStartupDecisionRecordV2(record)
	view := StartupDecisionRecordV1{
		FormatVersion:           StartupDecisionRecordFormatVersionV2,
		VectorDigest:            append([]byte(nil), copyRecord.VectorDigest...),
		Disposition:             copyRecord.Disposition,
		FenceCode:               copyRecord.FenceCode,
		OrdererNextRank:         copyRecord.OrdererNextRank,
		InstalledRank:           copyRecord.InstalledRank,
		GBCPrefixDigest:         append([]byte(nil), copyRecord.GBCPrefixDigest...),
		LanePrefixDigest:        append([]byte(nil), copyRecord.LanePrefixDigest...),
		SafetyStateDigest:       append([]byte(nil), copyRecord.SafetyStateDigest...),
		ActivationHistoryDigest: append([]byte(nil), copyRecord.ActivationHistoryDigest...),
		RecoveredAckDigest:      append([]byte(nil), copyRecord.RecoveredAckDigest...),
		ApplicationPrefixDigest: append([]byte(nil), copyRecord.ApplicationPrefixDigest...),
		RecordDigest:            append([]byte(nil), copyRecord.RecordDigest...),
		durable:                 copyRecord.durable,
		durableStore:            copyRecord.durableStore,
		durableSequence:         copyRecord.durableSequence,
	}
	view.compatibilityV2 = &copyRecord
	return view, nil
}

// StartupDecisionRecordV2FromV1 refuses to promote a legacy V1 value. The
// only accepted source is the hidden V2-backed compatibility view returned by
// StartupDecisionRecordV1CompatibilityView, which preserves the complete
// production record and its provenance.
func StartupDecisionRecordV2FromV1(record StartupDecisionRecordV1) (StartupDecisionRecordV2, error) {
	if record.compatibilityV2 == nil {
		return StartupDecisionRecordV2{}, fmt.Errorf("%w: a V1 record has no V2 component digests", ErrStartupDecisionV2Required)
	}
	return cloneStartupDecisionRecordV2(*record.compatibilityV2), nil
}

func ConvertStartupDecisionRecordV1ToV2(record StartupDecisionRecordV1) (StartupDecisionRecordV2, error) {
	return StartupDecisionRecordV2FromV1(record)
}

func ConvertStartupDecisionRecordV2ToV1(record StartupDecisionRecordV2) (StartupDecisionRecordV1, error) {
	return StartupDecisionRecordV1CompatibilityView(record)
}

// NewStartupDecisionRecord is a compatibility alias for the V1 constructor.
func NewStartupDecisionRecord(vector StartupRecoveryVector, decision StartupRecoveryDecision) (StartupDecisionRecordV1, error) {
	return NewStartupDecisionRecordV1(vector, decision)
}

func verifyStartupRecordAgainstVector(record StartupDecisionRecordV1, vector StartupRecoveryVector) error {
	if !record.durable {
		return ErrStartupDecisionNotDurable
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if record.Disposition != StartupDecisionReady {
		return ErrStartupDecisionFenced
	}
	if !vector.RequireComplete {
		return fmt.Errorf("%w: vector is not marked complete", ErrStartupDecisionVector)
	}
	if vector.RequireApplication {
		return fmt.Errorf("%w: production startup requires a V2 application-bound decision", ErrStartupDecisionVector)
	}
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready || decision.FenceCode != "" || decision.RecoveredAck != nil {
		return fmt.Errorf("%w: fresh reconciliation is not a plain ready decision", ErrStartupDecisionVector)
	}
	expected := StartupDecisionRecordV1{
		FormatVersion:           StartupDecisionRecordFormatVersion,
		VectorDigest:            StartupRecoveryVectorDigest(vector),
		Disposition:             StartupDecisionReady,
		OrdererNextRank:         vector.Orderer.NextRank,
		InstalledRank:           StartupInstalledRank(vector),
		GBCPrefixDigest:         startupGBCPrefixDigest(vector),
		LanePrefixDigest:        startupLanePrefixDigest(vector),
		SafetyStateDigest:       startupSafetyStateDigest(vector),
		ActivationHistoryDigest: startupActivationHistoryDigest(vector),
		RecoveredAckDigest:      startupRecoveredAckDigest(nil),
	}
	expected.RecordDigest = ComputeStartupDecisionRecordDigest(expected)
	if !startupDecisionRecordsEqual(record, expected) {
		return ErrStartupDecisionVector
	}
	return nil
}

func startupDecisionRecordsV2Equal(left, right StartupDecisionRecordV2) bool {
	return left.FormatVersion == right.FormatVersion &&
		bytes.Equal(left.VectorDigest, right.VectorDigest) &&
		bytes.Equal(left.ApplicationPrefixDigest, right.ApplicationPrefixDigest) &&
		bytes.Equal(left.ExecutorPrefixDigest, right.ExecutorPrefixDigest) &&
		bytes.Equal(left.ActivationHistoryDigest, right.ActivationHistoryDigest) &&
		bytes.Equal(left.OrdererAckPrefixDigest, right.OrdererAckPrefixDigest) &&
		bytes.Equal(left.LanePrefixDigest, right.LanePrefixDigest) &&
		bytes.Equal(left.SafetyStateDigest, right.SafetyStateDigest) &&
		bytes.Equal(left.GBCPrefixDigest, right.GBCPrefixDigest) &&
		bytes.Equal(left.LaneDomainDigest, right.LaneDomainDigest) &&
		reflectStartupDecisionDomainsEqual(left.LaneDomains, right.LaneDomains) &&
		bytes.Equal(left.RecoveredAckDigest, right.RecoveredAckDigest) &&
		left.Disposition == right.Disposition && left.FenceCode == right.FenceCode &&
		left.OrdererNextRank == right.OrdererNextRank && left.InstalledRank == right.InstalledRank &&
		left.Sequence == right.Sequence && bytes.Equal(left.PreviousRecordDigest, right.PreviousRecordDigest) &&
		bytes.Equal(left.RecordDigest, right.RecordDigest) && bytes.Equal(left.RecordChecksum, right.RecordChecksum)
}

func startupDecisionV2SemanticsEqual(left, right StartupDecisionRecordV2) bool {
	left = cloneStartupDecisionRecordV2(left)
	right = cloneStartupDecisionRecordV2(right)
	left.Sequence, right.Sequence = 0, 0
	left.PreviousRecordDigest, right.PreviousRecordDigest = nil, nil
	left.RecordDigest, right.RecordDigest = nil, nil
	left.RecordChecksum, right.RecordChecksum = nil, nil
	return startupDecisionRecordsV2Equal(left, right)
}

func reflectStartupDecisionDomainsEqual(left, right []types.SigningDomain) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func verifyStartupRecordV2AgainstVector(record StartupDecisionRecordV2, vector StartupRecoveryVector) error {
	if !record.durable || record.durableStore == nil || record.durableSequence == 0 {
		return ErrStartupDecisionNotDurable
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if record.Sequence == 0 || record.Sequence != record.durableSequence {
		return ErrStartupDecisionNotDurable
	}
	if record.Disposition != StartupDecisionReady {
		return ErrStartupDecisionFenced
	}
	if !vector.RequireComplete || !vector.RequireApplication {
		return fmt.Errorf("%w: production V2 startup requires a complete application-bound vector", ErrStartupDecisionVector)
	}
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready || decision.FenceCode != "" || decision.RecoveredAck != nil {
		return fmt.Errorf("%w: fresh reconciliation is not a plain ready decision", ErrStartupDecisionVector)
	}
	material, err := startupDecisionRecordMaterialForVector(vector, decision, true)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrStartupDecisionVector, err)
	}
	expected := StartupDecisionRecordV2{
		FormatVersion:           StartupDecisionRecordFormatVersionV2,
		VectorDigest:            material.VectorDigest,
		ApplicationPrefixDigest: material.ApplicationPrefixDigest,
		ExecutorPrefixDigest:    material.ExecutorPrefixDigest,
		ActivationHistoryDigest: material.ActivationHistoryDigest,
		OrdererAckPrefixDigest:  material.OrdererAckPrefixDigest,
		LanePrefixDigest:        material.LanePrefixDigest,
		SafetyStateDigest:       material.SafetyStateDigest,
		GBCPrefixDigest:         material.GBCPrefixDigest,
		LaneDomainDigest:        material.LaneDomainDigest,
		LaneDomains:             append([]types.SigningDomain(nil), material.LaneDomains...),
		RecoveredAckDigest:      material.RecoveredAckDigest,
		Disposition:             material.Disposition,
		FenceCode:               material.FenceCode,
		OrdererNextRank:         material.OrdererNextRank,
		InstalledRank:           material.InstalledRank,
		Sequence:                record.Sequence,
		PreviousRecordDigest:    append([]byte(nil), record.PreviousRecordDigest...),
	}
	expected.RecordDigest = ComputeStartupDecisionRecordV2Digest(expected)
	expected.RecordChecksum = ComputeStartupDecisionRecordV2Checksum(expected)
	if !startupDecisionRecordsV2Equal(record, expected) {
		return ErrStartupDecisionVector
	}
	return nil
}

// VerifyStartupReleasePermit validates a record that was returned from a
// durable store against a freshly reconstructed complete vector.  The any
// argument intentionally accepts both a pointer returned by Load and a value
// copy while preserving the process-local durable provenance check.
func VerifyStartupReleasePermit(candidate any, vector StartupRecoveryVector) error {
	switch value := candidate.(type) {
	case *StartupDecisionRecordV2:
		if value == nil {
			return ErrStartupDecisionNotDurable
		}
		record := cloneStartupDecisionRecordV2(*value)
		if record.durableStore == nil {
			return ErrStartupDecisionNotDurable
		}
		return record.durableStore.verifyLoadedReleasePermitV2(record, vector)
	case StartupDecisionRecordV2:
		record := cloneStartupDecisionRecordV2(value)
		if record.durableStore == nil {
			return ErrStartupDecisionNotDurable
		}
		return record.durableStore.verifyLoadedReleasePermitV2(record, vector)
	case *StartupDecisionRecordV1:
		if value == nil {
			return ErrStartupDecisionNotDurable
		}
		if value.compatibilityV2 != nil {
			if !startupDecisionCompatibilityMatchesV2(*value) {
				return ErrStartupDecisionVector
			}
			record := cloneStartupDecisionRecordV2(*value.compatibilityV2)
			if record.durableStore == nil {
				return ErrStartupDecisionNotDurable
			}
			return record.durableStore.verifyLoadedReleasePermitV2(record, vector)
		}
		record := cloneStartupDecisionRecord(*value)
		if record.FormatVersion != StartupDecisionRecordFormatVersion {
			return ErrStartupDecisionV2Required
		}
		if !record.durable || record.durableStore == nil || record.durableSequence == 0 {
			return ErrStartupDecisionNotDurable
		}
		return record.durableStore.verifyLoadedReleasePermit(record, vector)
	case StartupDecisionRecordV1:
		if value.compatibilityV2 != nil {
			if !startupDecisionCompatibilityMatchesV2(value) {
				return ErrStartupDecisionVector
			}
			record := cloneStartupDecisionRecordV2(*value.compatibilityV2)
			if record.durableStore == nil {
				return ErrStartupDecisionNotDurable
			}
			return record.durableStore.verifyLoadedReleasePermitV2(record, vector)
		}
		record := cloneStartupDecisionRecord(value)
		if record.FormatVersion != StartupDecisionRecordFormatVersion {
			return ErrStartupDecisionV2Required
		}
		if !record.durable || record.durableStore == nil || record.durableSequence == 0 {
			return ErrStartupDecisionNotDurable
		}
		return record.durableStore.verifyLoadedReleasePermit(record, vector)
	default:
		return ErrStartupDecisionNotDurable
	}
}

// ValidateStartupReleasePermit is the value-taking alias used by audit tools.
func ValidateStartupReleasePermit(record StartupDecisionRecordV1, vector StartupRecoveryVector) error {
	return VerifyStartupReleasePermit(record, vector)
}

// VerifyStartupReleasePermitV2 is the typed production verifier. It accepts a
// value or pointer so callers can pass either a direct LoadLatest result or a
// retained copy without falling back to the V1 compatibility API.
func VerifyStartupReleasePermitV2(candidate any, vector StartupRecoveryVector) error {
	var record StartupDecisionRecordV2
	switch value := candidate.(type) {
	case StartupDecisionRecordV2:
		record = cloneStartupDecisionRecordV2(value)
	case *StartupDecisionRecordV2:
		if value == nil {
			return ErrStartupDecisionNotDurable
		}
		record = cloneStartupDecisionRecordV2(*value)
	default:
		return ErrStartupDecisionNotDurable
	}
	if !record.durable || record.durableStore == nil || record.durableSequence == 0 {
		return ErrStartupDecisionNotDurable
	}
	return record.durableStore.verifyLoadedReleasePermitV2(record, vector)
}

func ValidateStartupReleasePermitV2(candidate any, vector StartupRecoveryVector) error {
	return VerifyStartupReleasePermitV2(candidate, vector)
}

type startupDecisionFramePayloadV1 struct {
	Sequence uint64                  `json:"sequence"`
	Record   StartupDecisionRecordV1 `json:"record"`
}

type startupDecisionFramePayloadV2 struct {
	Sequence uint64                  `json:"sequence"`
	Record   StartupDecisionRecordV2 `json:"record"`
}

// startupDecisionFrame keeps the record raw until its format discriminator is
// read. Decoding directly into V1 would silently make a V2 frame a legacy
// compatibility value and defeat the production type boundary.
type startupDecisionFrame struct {
	Sequence    uint64          `json:"sequence"`
	Record      json.RawMessage `json:"record"`
	ChecksumHex string          `json:"checksum_hex"`
}

// decodeStartupDecisionFrameStrict is the journal's schema boundary. The
// regular encoding/json decoder is deliberately not sufficient here: it
// silently accepts duplicate object members and unknown fields, and it maps
// explicit nulls to zero values. Any ambiguity would let recovery interpret a
// byte sequence differently from an independent auditor.
func decodeStartupDecisionFrameStrict(raw []byte) (startupDecisionFrame, error) {
	if len(raw) == 0 {
		return startupDecisionFrame{}, errors.New("hotstuff: empty startup decision frame")
	}
	if err := scanStartupDecisionJSON(raw); err != nil {
		return startupDecisionFrame{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var frame startupDecisionFrame
	if err := decoder.Decode(&frame); err != nil {
		return startupDecisionFrame{}, fmt.Errorf("hotstuff: decode startup decision frame: %w", err)
	}
	if err := requireStartupDecisionEOF(decoder); err != nil {
		return startupDecisionFrame{}, err
	}
	canonical, err := json.Marshal(frame)
	if err != nil {
		return startupDecisionFrame{}, fmt.Errorf("hotstuff: marshal startup decision frame: %w", err)
	}
	if !bytes.Equal(raw, canonical) {
		return startupDecisionFrame{}, errors.New("hotstuff: startup decision frame is not canonical JSON")
	}
	if len(frame.Record) == 0 || bytes.Equal(frame.Record, []byte("null")) {
		return startupDecisionFrame{}, errors.New("hotstuff: startup decision frame record is null")
	}
	return frame, nil
}

func requireStartupDecisionEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("hotstuff: startup decision frame has trailing JSON")
		}
		return fmt.Errorf("hotstuff: startup decision frame has trailing data: %w", err)
	}
	return nil
}

// scanStartupDecisionJSON rejects duplicate and explicit-null members at any
// nesting level before the typed decoder applies the startup schema.
func scanStartupDecisionJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := scanStartupDecisionJSONValue(decoder, "frame"); err != nil {
		return err
	}
	return requireStartupDecisionEOF(decoder)
}

func scanStartupDecisionJSONValue(decoder *json.Decoder, path string) error {
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("hotstuff: startup decision %s: %w", path, err)
	}
	if token == nil {
		return fmt.Errorf("hotstuff: startup decision %s is null", path)
	}
	if delimiter, ok := token.(json.Delim); ok {
		switch delimiter {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				keyToken, keyErr := decoder.Token()
				if keyErr != nil {
					return fmt.Errorf("hotstuff: startup decision %s key: %w", path, keyErr)
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("hotstuff: startup decision %s has a non-string object key", path)
				}
				if _, exists := seen[key]; exists {
					return fmt.Errorf("hotstuff: startup decision %s has duplicate field %q", path, key)
				}
				seen[key] = struct{}{}
				if err := scanStartupDecisionJSONValue(decoder, path+"."+key); err != nil {
					return err
				}
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim('}') {
				if endErr == nil {
					endErr = errors.New("missing object terminator")
				}
				return fmt.Errorf("hotstuff: startup decision %s: %w", path, endErr)
			}
		case '[':
			index := 0
			for decoder.More() {
				if err := scanStartupDecisionJSONValue(decoder, fmt.Sprintf("%s[%d]", path, index)); err != nil {
					return err
				}
				index++
			}
			end, endErr := decoder.Token()
			if endErr != nil || end != json.Delim(']') {
				if endErr == nil {
					endErr = errors.New("missing array terminator")
				}
				return fmt.Errorf("hotstuff: startup decision %s: %w", path, endErr)
			}
		default:
			return fmt.Errorf("hotstuff: startup decision %s has unexpected delimiter %q", path, delimiter)
		}
	}
	return nil
}

// FileStartupDecisionStore is an append-only, checksummed, fsync-complete
// startup decision journal.  Every read-modify-append operation reloads the
// complete prefix while holding the same cross-process journal lease used by
// the other HotStuff durable stores.
type FileStartupDecisionStore struct {
	mu            sync.Mutex
	path          string
	loaded        bool
	sequence      uint64
	history       []StartupDecisionRecordV1
	historyV2     []StartupDecisionRecordV2
	historyFormat []uint64
	// createdDirectories is valid only while the current write lease is held.
	// syncDirectory is a package-local seam used by durability tests;
	// production constructors install durable.SyncDirectory.
	createdDirectories []string
	syncDirectory      func(string) error
}

func NewFileStartupDecisionStore(path string) (*FileStartupDecisionStore, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("hotstuff: startup decision journal path is empty")
	}
	return &FileStartupDecisionStore{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

// NewDurableStartupDecisionStore is the explicit durable constructor used by
// production startup wiring in the integration lane.
func NewDurableStartupDecisionStore(path string) (*FileStartupDecisionStore, error) {
	return NewFileStartupDecisionStore(path)
}

// OpenStartupDecisionStore is a constructor alias for restart code.
func OpenStartupDecisionStore(path string) (*FileStartupDecisionStore, error) {
	return NewFileStartupDecisionStore(path)
}

// NewStartupDecisionStore is a concise constructor alias.
func NewStartupDecisionStore(path string) (*FileStartupDecisionStore, error) {
	return NewFileStartupDecisionStore(path)
}

func (s *FileStartupDecisionStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *FileStartupDecisionStore) withLockedJournal(create bool, action func(created bool) error) (err error) {
	if s == nil {
		return errors.New("hotstuff: nil file startup decision store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, err := acquireConsensusJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, lease.Close())
	}()
	// The cache is never an authority boundary: another process may have
	// appended a decision since this handle's last call.
	s.loaded = false
	s.sequence = 0
	s.history = nil
	s.historyV2 = nil
	s.historyFormat = nil
	s.createdDirectories = nil
	if lease.missing {
		s.loaded = true
		if action == nil {
			return nil
		}
		return action(false)
	}
	if err := s.loadLocked(); err != nil {
		if !lease.created || !errors.Is(err, errStartupDecisionJournalUninitialized) {
			return err
		}
		s.loaded = true
		s.sequence = 0
		s.history = nil
		s.historyV2 = nil
		s.historyFormat = nil
	}
	s.createdDirectories = lease.CreatedDirectories()
	if len(s.history) != 0 {
		if len(s.history) == 1 && len(s.createdDirectories) != 0 {
			if err := syncCreatedJournalDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
				return fmt.Errorf("sync first startup decision directory chain: %w", err)
			}
		} else if err := s.syncExistingDirectoryLocked(); err != nil {
			return err
		}
	}
	if action == nil {
		return nil
	}
	return action(lease.created)
}

var errStartupDecisionJournalUninitialized = errors.New("hotstuff: startup decision journal is empty")
var errStartupDecisionJournalNoCompleteFrame = errors.New("hotstuff: startup decision journal has no complete frame")

func (s *FileStartupDecisionStore) Load() (*StartupDecisionRecordV1, error) {
	var record *StartupDecisionRecordV1
	err := s.withLockedJournal(false, func(bool) error {
		if len(s.history) == 0 {
			return nil
		}
		latestIndex := len(s.history) - 1
		if s.historyFormat[latestIndex] == StartupDecisionRecordFormatVersionV2 {
			copyRecord, err := StartupDecisionRecordV1CompatibilityView(s.historyV2[latestIndex])
			if err != nil {
				return err
			}
			record = &copyRecord
			return nil
		}
		copyRecord := cloneStartupDecisionRecord(s.history[latestIndex])
		copyRecord.durable = true
		copyRecord.durableStore = s
		copyRecord.durableSequence = s.sequence
		record = &copyRecord
		return nil
	})
	return record, err
}

// LoadLatest returns the actual production V2 record. A legacy V1 journal is
// never upgraded implicitly; callers must explicitly choose the offline V1
// Load path instead.
func (s *FileStartupDecisionStore) LoadLatest() (*StartupDecisionRecordV2, error) {
	var record *StartupDecisionRecordV2
	err := s.withLockedJournal(false, func(bool) error {
		if len(s.historyV2) == 0 || len(s.historyFormat) == 0 || s.historyFormat[len(s.historyFormat)-1] != StartupDecisionRecordFormatVersionV2 {
			if len(s.history) == 0 {
				return nil
			}
			return ErrStartupDecisionV2Required
		}
		copyRecord := cloneStartupDecisionRecordV2(s.historyV2[len(s.historyV2)-1])
		copyRecord.durable = true
		copyRecord.durableStore = s
		copyRecord.durableSequence = s.sequence
		record = &copyRecord
		return nil
	})
	return record, err
}

// LoadV2 is a descriptive alias for LoadLatest.
func (s *FileStartupDecisionStore) LoadV2() (*StartupDecisionRecordV2, error) {
	return s.LoadLatest()
}

// LoadLatestV2 is an explicit alias retained for callers that name the
// format in their restart API.
func (s *FileStartupDecisionStore) LoadLatestV2() (*StartupDecisionRecordV2, error) {
	return s.LoadLatest()
}

// LoadHistory is useful to offline auditors and makes duplicate/conflicting
// record checks observable without changing the two-method store interface.
func (s *FileStartupDecisionStore) LoadHistory() ([]StartupDecisionRecordV1, error) {
	var history []StartupDecisionRecordV1
	err := s.withLockedJournal(false, func(bool) error {
		history = make([]StartupDecisionRecordV1, len(s.history))
		for i, record := range s.history {
			if s.historyFormat[i] == StartupDecisionRecordFormatVersionV2 {
				view, err := StartupDecisionRecordV1CompatibilityView(s.historyV2[i])
				if err != nil {
					return err
				}
				history[i] = view
				continue
			}
			history[i] = cloneStartupDecisionRecord(record)
			history[i].durable = true
			history[i].durableStore = s
			history[i].durableSequence = uint64(i + 1)
		}
		return nil
	})
	return history, err
}

// LoadHistoryV2 exposes only actual V2 frames for production/offline audit.
// A V1 frame is not converted into a synthetic V2 value.
func (s *FileStartupDecisionStore) LoadHistoryV2() ([]StartupDecisionRecordV2, error) {
	var history []StartupDecisionRecordV2
	err := s.withLockedJournal(false, func(bool) error {
		if len(s.historyV2) == 0 {
			if len(s.history) == 0 {
				return nil
			}
			return ErrStartupDecisionV2Required
		}
		history = make([]StartupDecisionRecordV2, len(s.historyV2))
		for i, record := range s.historyV2 {
			history[i] = cloneStartupDecisionRecordV2(record)
			history[i].durable = true
			history[i].durableStore = s
			history[i].durableSequence = uint64(i + 1)
		}
		return nil
	})
	return history, err
}

func decodeStartupDecisionRecordV1Strict(raw []byte) (StartupDecisionRecordV1, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record StartupDecisionRecordV1
	if err := decoder.Decode(&record); err != nil {
		return StartupDecisionRecordV1{}, fmt.Errorf("hotstuff: decode V1 startup decision record: %w", err)
	}
	if err := requireStartupDecisionEOF(decoder); err != nil {
		return StartupDecisionRecordV1{}, err
	}
	return record, nil
}

func decodeStartupDecisionRecordV2Strict(raw []byte) (StartupDecisionRecordV2, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record StartupDecisionRecordV2
	if err := decoder.Decode(&record); err != nil {
		return StartupDecisionRecordV2{}, fmt.Errorf("hotstuff: decode V2 startup decision record: %w", err)
	}
	if err := requireStartupDecisionEOF(decoder); err != nil {
		return StartupDecisionRecordV2{}, err
	}
	return record, nil
}

func startupDecisionFrameChecksum(sequence uint64, record any) ([]byte, error) {
	var payload any
	switch value := record.(type) {
	case StartupDecisionRecordV1:
		payload = startupDecisionFramePayloadV1{Sequence: sequence, Record: cloneStartupDecisionRecord(value)}
	case StartupDecisionRecordV2:
		payload = startupDecisionFramePayloadV2{Sequence: sequence, Record: cloneStartupDecisionRecordV2(value)}
	default:
		return nil, ErrStartupDecisionVersion
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(canonical)
	return append([]byte(nil), digest[:]...), nil
}

func validateStartupDecisionFrameChecksum(frame startupDecisionFrame, digest []byte) error {
	if len(frame.ChecksumHex) != sha256.Size*2 || frame.ChecksumHex != strings.ToLower(frame.ChecksumHex) {
		return errors.New("hotstuff: startup decision frame checksum is not canonical lowercase hex")
	}
	provided, err := hex.DecodeString(frame.ChecksumHex)
	if err != nil || !bytes.Equal(provided, digest) {
		return errors.New("hotstuff: startup decision frame checksum mismatch")
	}
	return nil
}

func (s *FileStartupDecisionStore) loadLocked() error {
	if s == nil || s.path == "" {
		return errors.New("hotstuff: startup decision journal path is empty")
	}
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("hotstuff: read startup decision journal: %w", err)
	}
	if len(payload) == 0 {
		return errStartupDecisionJournalUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			complete = nil
		} else {
			complete = payload[:lastNewline+1]
		}
		tornTail = true
	}
	history := make([]StartupDecisionRecordV1, 0)
	historyV2 := make([]StartupDecisionRecordV2, 0)
	historyFormat := make([]uint64, 0)
	var previousSequence uint64
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		frame, err := decodeStartupDecisionFrameStrict(line)
		if err != nil {
			return fmt.Errorf("hotstuff: decode startup decision frame %d: %w", lineNumber+1, err)
		}
		if frame.Sequence == 0 || (previousSequence == 0 && frame.Sequence != 1) || (previousSequence != 0 && frame.Sequence != previousSequence+1) {
			return fmt.Errorf("hotstuff: non-contiguous startup decision sequence at frame %d", lineNumber+1)
		}
		var discriminator struct {
			FormatVersion uint64 `json:"format_version"`
		}
		if err := json.Unmarshal(frame.Record, &discriminator); err != nil {
			return fmt.Errorf("hotstuff: decode startup decision discriminator %d: %w", lineNumber+1, err)
		}
		if discriminator.FormatVersion != StartupDecisionRecordFormatVersion && discriminator.FormatVersion != StartupDecisionRecordFormatVersionV2 {
			return fmt.Errorf("%w %d at frame %d", ErrStartupDecisionVersion, discriminator.FormatVersion, lineNumber+1)
		}
		if len(historyFormat) != 0 && historyFormat[0] != discriminator.FormatVersion {
			return fmt.Errorf("%w: mixed V1 and V2 startup decision frames", ErrStartupDecisionVersion)
		}
		if discriminator.FormatVersion == StartupDecisionRecordFormatVersion {
			record, err := decodeStartupDecisionRecordV1Strict(frame.Record)
			if err != nil {
				return fmt.Errorf("hotstuff: invalid startup decision frame %d: %w", lineNumber+1, err)
			}
			if err := record.Validate(); err != nil {
				return fmt.Errorf("hotstuff: invalid startup decision frame %d: %w", lineNumber+1, err)
			}
			digest, err := startupDecisionFrameChecksum(frame.Sequence, record)
			if err != nil {
				return err
			}
			if err := validateStartupDecisionFrameChecksum(frame, digest); err != nil {
				return fmt.Errorf("hotstuff: startup decision frame %d: %w", lineNumber+1, err)
			}
			for _, previous := range history {
				if bytes.Equal(previous.VectorDigest, record.VectorDigest) {
					if startupDecisionRecordsEqual(previous, record) {
						return fmt.Errorf("%w at frame %d", ErrStartupDecisionDuplicate, lineNumber+1)
					}
					return fmt.Errorf("%w at frame %d", ErrStartupDecisionConflict, lineNumber+1)
				}
			}
			copyRecord := cloneStartupDecisionRecord(record)
			copyRecord.durable = true
			copyRecord.durableStore = s
			copyRecord.durableSequence = frame.Sequence
			history = append(history, copyRecord)
		} else {
			record, err := decodeStartupDecisionRecordV2Strict(frame.Record)
			if err != nil {
				return fmt.Errorf("hotstuff: invalid V2 startup decision frame %d: %w", lineNumber+1, err)
			}
			if record.Sequence != frame.Sequence {
				return fmt.Errorf("hotstuff: V2 startup decision frame %d sequence mismatch", lineNumber+1)
			}
			if len(historyV2) == 0 {
				if len(record.PreviousRecordDigest) != 0 {
					return fmt.Errorf("hotstuff: first V2 startup decision frame %d has a previous digest", lineNumber+1)
				}
			} else if !bytes.Equal(record.PreviousRecordDigest, historyV2[len(historyV2)-1].RecordDigest) {
				return fmt.Errorf("hotstuff: V2 startup decision frame %d previous digest mismatch", lineNumber+1)
			}
			if err := record.Validate(); err != nil {
				return fmt.Errorf("hotstuff: invalid V2 startup decision frame %d: %w", lineNumber+1, err)
			}
			digest, err := startupDecisionFrameChecksum(frame.Sequence, record)
			if err != nil {
				return err
			}
			if err := validateStartupDecisionFrameChecksum(frame, digest); err != nil {
				return fmt.Errorf("hotstuff: V2 startup decision frame %d: %w", lineNumber+1, err)
			}
			for _, previous := range historyV2 {
				if bytes.Equal(previous.VectorDigest, record.VectorDigest) {
					if startupDecisionRecordsV2Equal(previous, record) {
						return fmt.Errorf("%w at frame %d", ErrStartupDecisionDuplicate, lineNumber+1)
					}
					return fmt.Errorf("%w at frame %d", ErrStartupDecisionConflict, lineNumber+1)
				}
			}
			copyRecord := cloneStartupDecisionRecordV2(record)
			copyRecord.durable = true
			copyRecord.durableStore = s
			copyRecord.durableSequence = frame.Sequence
			historyV2 = append(historyV2, copyRecord)
			view, err := StartupDecisionRecordV1CompatibilityView(copyRecord)
			if err != nil {
				return fmt.Errorf("hotstuff: build V2 compatibility view %d: %w", lineNumber+1, err)
			}
			history = append(history, view)
		}
		historyFormat = append(historyFormat, discriminator.FormatVersion)
		previousSequence = frame.Sequence
	}
	if tornTail {
		if err := truncateStartupDecisionJournal(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	if len(history) == 0 {
		// Blank-only and torn-only objects are evidence of an existing
		// journal with no durable frame, not a genesis opportunity.
		return errStartupDecisionJournalNoCompleteFrame
	}
	s.history = history
	s.historyV2 = historyV2
	s.historyFormat = historyFormat
	s.sequence = previousSequence
	s.loaded = true
	return nil
}

// verifyLoadedReleasePermit reopens the journal authority boundary for a
// record returned by this store.  A record can remain in a caller's memory
// after another process appends a newer fence, so validating only its
// process-local durable bit would authorize a stale permit.
func (s *FileStartupDecisionStore) verifyLoadedReleasePermit(candidate StartupDecisionRecordV1, vector StartupRecoveryVector) error {
	if s == nil || candidate.durableStore != s || candidate.durableSequence == 0 {
		return ErrStartupDecisionNotDurable
	}
	return s.withLockedJournal(false, func(bool) error {
		if len(s.history) == 0 || len(s.historyFormat) == 0 || s.historyFormat[len(s.historyFormat)-1] != StartupDecisionRecordFormatVersion || candidate.durableSequence != s.sequence {
			// A stale fenced record remains a terminal failure signal for its
			// own attempt, but a stale ready record must never be treated as a
			// permit after another process has advanced the journal.
			if candidate.Disposition == StartupDecisionFenced {
				return ErrStartupDecisionFenced
			}
			return ErrStartupDecisionNotDurable
		}
		latest := cloneStartupDecisionRecord(s.history[len(s.history)-1])
		latest.durable = true
		latest.durableStore = s
		latest.durableSequence = s.sequence
		if !startupDecisionRecordsEqual(candidate, latest) {
			// A stale fenced record can never authorize release. Preserve the
			// existing terminal-fence result even when a newer attempt exists.
			if candidate.Disposition == StartupDecisionFenced {
				return ErrStartupDecisionFenced
			}
			return ErrStartupDecisionNotDurable
		}
		return verifyStartupRecordAgainstVector(latest, vector)
	})
}

func (s *FileStartupDecisionStore) verifyLoadedReleasePermitV2(candidate StartupDecisionRecordV2, vector StartupRecoveryVector) error {
	if s == nil || candidate.durableStore != s || candidate.durableSequence == 0 {
		return ErrStartupDecisionNotDurable
	}
	return s.withLockedJournal(false, func(bool) error {
		if len(s.historyV2) == 0 || len(s.historyFormat) == 0 || s.historyFormat[len(s.historyFormat)-1] != StartupDecisionRecordFormatVersionV2 || candidate.durableSequence != s.sequence {
			if candidate.Disposition == StartupDecisionFenced {
				return ErrStartupDecisionFenced
			}
			return ErrStartupDecisionNotDurable
		}
		latest := cloneStartupDecisionRecordV2(s.historyV2[len(s.historyV2)-1])
		latest.durable = true
		latest.durableStore = s
		latest.durableSequence = s.sequence
		if !startupDecisionRecordsV2Equal(candidate, latest) {
			if candidate.Disposition == StartupDecisionFenced {
				return ErrStartupDecisionFenced
			}
			return ErrStartupDecisionNotDurable
		}
		return verifyStartupRecordV2AgainstVector(latest, vector)
	})
}

func (s *FileStartupDecisionStore) Append(record StartupDecisionRecordV1) error {
	if s == nil {
		return errors.New("hotstuff: nil file startup decision store")
	}
	// A caller-supplied value is a candidate, not durable provenance.  The
	// reloaded copy becomes the only value accepted by VerifyStartupReleasePermit.
	record.durable = false
	return s.withLockedJournal(true, func(created bool) error {
		if err := record.Validate(); err != nil {
			return err
		}
		if len(s.historyFormat) != 0 && s.historyFormat[0] != StartupDecisionRecordFormatVersion {
			return fmt.Errorf("%w: legacy V1 append cannot extend a V2 journal", ErrStartupDecisionVersion)
		}
		for _, previous := range s.history {
			if bytes.Equal(previous.VectorDigest, record.VectorDigest) {
				if startupDecisionRecordsEqual(previous, record) {
					return ErrStartupDecisionDuplicate
				}
				return ErrStartupDecisionConflict
			}
		}
		sequence := s.sequence + 1
		payload := startupDecisionFramePayloadV1{Sequence: sequence, Record: cloneStartupDecisionRecord(record)}
		canonical, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		recordBytes, err := json.Marshal(payload.Record)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(startupDecisionFrame{Sequence: sequence, Record: recordBytes, ChecksumHex: hex.EncodeToString(digest[:])})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
			return fmt.Errorf("hotstuff: create startup decision directory: %w", err)
		}
		file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("hotstuff: open startup decision journal: %w", err)
		}
		writeErr := error(nil)
		if _, err := file.Write(append(encoded, '\n')); err != nil {
			writeErr = err
		} else if err := file.Sync(); err != nil {
			writeErr = err
		}
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return errors.Join(
				wrapOptionalError("hotstuff: persist startup decision", writeErr),
				wrapOptionalError("hotstuff: close startup decision journal", closeErr),
			)
		}
		if created {
			if err := s.syncParentDirectoryLocked(); err != nil {
				return err
			}
			syncDirectory := s.syncDirectory
			if syncDirectory == nil {
				syncDirectory = durable.SyncDirectory
			}
			for _, createdDirectory := range s.createdDirectories {
				clean := filepath.Clean(createdDirectory)
				if createdDirectory == "" || clean == "." {
					return errors.New("hotstuff: startup decision created directory path is empty")
				}
				parent := filepath.Dir(clean)
				if parent == clean {
					continue
				}
				if syncDirectory == nil {
					return errors.New("hotstuff: startup decision directory sync is unavailable")
				}
				if err := syncDirectory(parent); err != nil {
					return fmt.Errorf("hotstuff: sync startup decision parent directory: %w", err)
				}
			}
		}
		// Do not trust the write result alone.  Reconstruct the complete durable
		// prefix and only then return success, which is the release-permit cut.
		s.loaded = false
		s.sequence = 0
		s.history = nil
		s.historyV2 = nil
		s.historyFormat = nil
		if err := s.loadLocked(); err != nil {
			return fmt.Errorf("hotstuff: reload startup decision after append: %w", err)
		}
		return nil
	})
}

// AppendV2 appends a production record after assigning its journal sequence
// and previous-record link. The caller cannot select either chain field for a
// new frame; a mismatch is rejected before any bytes are written.
func (s *FileStartupDecisionStore) AppendV2(record StartupDecisionRecordV2) error {
	if s == nil {
		return errors.New("hotstuff: nil file startup decision store")
	}
	record = cloneStartupDecisionRecordV2(record)
	record.durable = false
	record.durableStore = nil
	record.durableSequence = 0
	return s.withLockedJournal(true, func(created bool) error {
		if len(s.historyFormat) != 0 && s.historyFormat[0] != StartupDecisionRecordFormatVersionV2 {
			return fmt.Errorf("%w: V2 append cannot extend a legacy V1 journal", ErrStartupDecisionVersion)
		}
		// A reloaded record is a valid duplicate even though its sequence is
		// not the next candidate sequence. Check identity before normalizing
		// the chain fields so retries remain idempotent.
		for _, previous := range s.historyV2 {
			if bytes.Equal(previous.VectorDigest, record.VectorDigest) {
				if startupDecisionRecordsV2Equal(previous, record) || startupDecisionV2SemanticsEqual(previous, record) {
					return ErrStartupDecisionDuplicate
				}
				return ErrStartupDecisionConflict
			}
		}
		sequence := s.sequence + 1
		if record.Sequence != 0 && record.Sequence != sequence {
			return fmt.Errorf("hotstuff: V2 startup decision sequence %d does not follow journal sequence %d", record.Sequence, s.sequence)
		}
		var previousDigest []byte
		if len(s.historyV2) != 0 {
			previousDigest = append([]byte(nil), s.historyV2[len(s.historyV2)-1].RecordDigest...)
		}
		if len(record.PreviousRecordDigest) != 0 && !bytes.Equal(record.PreviousRecordDigest, previousDigest) {
			return errors.New("hotstuff: V2 startup decision previous record digest does not follow journal")
		}
		record.Sequence = sequence
		record.PreviousRecordDigest = previousDigest
		record.RecordDigest = ComputeStartupDecisionRecordV2Digest(record)
		record.RecordChecksum = ComputeStartupDecisionRecordV2Checksum(record)
		if err := record.Validate(); err != nil {
			return err
		}
		canonical, err := json.Marshal(startupDecisionFramePayloadV2{Sequence: sequence, Record: cloneStartupDecisionRecordV2(record)})
		if err != nil {
			return err
		}
		frameDigest := sha256.Sum256(canonical)
		recordBytes, err := json.Marshal(record)
		if err != nil {
			return err
		}
		encoded, err := json.Marshal(startupDecisionFrame{Sequence: sequence, Record: recordBytes, ChecksumHex: hex.EncodeToString(frameDigest[:])})
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
			return fmt.Errorf("hotstuff: create startup decision directory: %w", err)
		}
		file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("hotstuff: open startup decision journal: %w", err)
		}
		writeErr := error(nil)
		if _, err := file.Write(append(encoded, '\n')); err != nil {
			writeErr = err
		} else if err := file.Sync(); err != nil {
			writeErr = err
		}
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			return errors.Join(
				wrapOptionalError("hotstuff: persist V2 startup decision", writeErr),
				wrapOptionalError("hotstuff: close V2 startup decision journal", closeErr),
			)
		}
		if created {
			if err := s.syncParentDirectoryLocked(); err != nil {
				return err
			}
			syncDirectory := s.syncDirectory
			if syncDirectory == nil {
				syncDirectory = durable.SyncDirectory
			}
			for _, createdDirectory := range s.createdDirectories {
				clean := filepath.Clean(createdDirectory)
				if createdDirectory == "" || clean == "." {
					return errors.New("hotstuff: startup decision created directory path is empty")
				}
				parent := filepath.Dir(clean)
				if parent == clean {
					continue
				}
				if syncDirectory == nil {
					return errors.New("hotstuff: startup decision directory sync is unavailable")
				}
				if err := syncDirectory(parent); err != nil {
					return fmt.Errorf("hotstuff: sync startup decision parent directory: %w", err)
				}
			}
		}
		s.loaded = false
		s.sequence = 0
		s.history = nil
		s.historyV2 = nil
		s.historyFormat = nil
		if err := s.loadLocked(); err != nil {
			return fmt.Errorf("hotstuff: reload V2 startup decision after append: %w", err)
		}
		return nil
	})
}

// AppendStartupDecisionRecordV2 is a descriptive alias for AppendV2.
func (s *FileStartupDecisionStore) AppendStartupDecisionRecordV2(record StartupDecisionRecordV2) error {
	return s.AppendV2(record)
}

// VerifyReleasePermit loads the latest durable record itself and validates it
// against a fresh vector.  This is the preferred integration boundary because
// callers cannot accidentally pass a pre-append in-memory candidate.
func (s *FileStartupDecisionStore) VerifyReleasePermit(vector StartupRecoveryVector) error {
	if s == nil {
		return ErrStartupDecisionNotDurable
	}
	if vector.RequireApplication {
		record, err := s.LoadLatest()
		if err != nil {
			return err
		}
		if record == nil {
			return ErrStartupDecisionNotDurable
		}
		return VerifyStartupReleasePermitV2(*record, vector)
	}
	record, err := s.Load()
	if err != nil {
		return err
	}
	return VerifyStartupReleasePermit(record, vector)
}

// VerifyReleasePermitV2 is the explicit production-only verification entry
// point. It never falls back to a V1 compatibility view.
func (s *FileStartupDecisionStore) VerifyReleasePermitV2(vector StartupRecoveryVector) error {
	if s == nil || !vector.RequireApplication {
		return fmt.Errorf("%w: application-bound vector is required", ErrStartupDecisionV2Required)
	}
	record, err := s.LoadLatest()
	if err != nil {
		return err
	}
	if record == nil {
		return ErrStartupDecisionNotDurable
	}
	return VerifyStartupReleasePermitV2(*record, vector)
}

// ValidateReleasePermit is an alias for VerifyReleasePermit.
func (s *FileStartupDecisionStore) ValidateReleasePermit(vector StartupRecoveryVector) error {
	return s.VerifyReleasePermit(vector)
}

func truncateStartupDecisionJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("hotstuff: open torn startup decision journal: %w", err)
	}
	operationErr := file.Truncate(size)
	if operationErr == nil {
		operationErr = file.Sync()
	}
	closeErr := file.Close()
	return errors.Join(
		wrapOptionalError("hotstuff: truncate startup decision journal", operationErr),
		wrapOptionalError("hotstuff: close truncated startup decision journal", closeErr),
	)
}

func syncStartupDecisionDirectory(path string) error {
	if err := durable.SyncDirectory(path); err != nil {
		return fmt.Errorf("hotstuff: sync startup decision directory: %w", err)
	}
	return nil
}

func (s *FileStartupDecisionStore) syncParentDirectoryLocked() error {
	if s == nil || s.path == "" {
		return errors.New("hotstuff: startup decision journal path is empty")
	}
	syncDirectory := s.syncDirectory
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	if syncDirectory == nil {
		return errors.New("hotstuff: startup decision directory sync is unavailable")
	}
	return syncDirectory(filepath.Dir(s.path))
}

func (s *FileStartupDecisionStore) syncExistingDirectoryLocked() error {
	if err := s.syncParentDirectoryLocked(); err != nil {
		return fmt.Errorf("hotstuff: sync existing startup decision directory: %w", err)
	}
	return nil
}
