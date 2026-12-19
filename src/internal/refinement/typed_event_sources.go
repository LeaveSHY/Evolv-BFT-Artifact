package refinement

// This file contains the strict, typed payload boundary for the refinement
// checker.  The V1 event carrier intentionally remains a compatibility
// adapter: it authenticates an event envelope, but does not prescribe the
// production meaning of every payload.  V2 constructors and decoders close
// that gap for the safety-critical event families that can otherwise be
// confused by a field substitution.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"evolvbft/evolvbft/types"
)

var (
	// ErrStrictCanonicalSafetyEvent identifies a V2 event whose payload is not
	// one of the closed typed forms accepted by the refinement boundary.
	ErrStrictCanonicalSafetyEvent = errors.New("refinement: strict canonical safety event rejected")
	// ErrCanonicalBlockProposalPayload identifies malformed or substituted
	// block-proposal evidence.
	ErrCanonicalBlockProposalPayload = errors.New("refinement: canonical block proposal payload rejected")
	// ErrCanonicalQCPayload identifies malformed or substituted QC evidence.
	ErrCanonicalQCPayload = errors.New("refinement: canonical QC payload rejected")
	// ErrCanonicalStateSyncPayload identifies malformed or substituted V2
	// state-transfer evidence.
	ErrCanonicalStateSyncPayload = errors.New("refinement: canonical state-sync payload rejected")
	// ErrCanonicalCrashTracePayload identifies an incomplete crash/restart
	// source record.  A missing release or reconciliation proof is rejected
	// rather than being projected as a stuttering event.
	ErrCanonicalCrashTracePayload = errors.New("refinement: canonical crash-trace payload rejected")
)

// CanonicalBlockProposalPayloadV2 is the typed payload for a proposal event.
// The block's own hash is recomputed by the validator; the explicit
// canonical_block_hash field prevents a decoder from treating a self-described
// hash as authority without checking it.
type CanonicalBlockProposalPayloadV2 struct {
	Block              *types.Block          `json:"block"`
	CanonicalBlockHash []byte                `json:"canonical_block_hash"`
	JustifyQC          *CanonicalQCPayloadV2 `json:"justify_qc,omitempty"`
}

// BlockProposalPayloadV2 is a concise compatibility spelling for callers that
// do not include the Canonical prefix in their local type names.
type BlockProposalPayloadV2 = CanonicalBlockProposalPayloadV2

// CanonicalQCPayloadV2 carries both the full canonical QC digest and the
// beacon digest used by the protocol.  The full digest binds legacy aggregate
// bytes and the signer-count field; the beacon digest binds the fields used by
// randomness derivation.
type CanonicalQCPayloadV2 struct {
	QC                    *types.QuorumCertificate `json:"qc"`
	CanonicalQCDigest     []byte                   `json:"canonical_qc_digest"`
	CanonicalBeaconDigest []byte                   `json:"canonical_beacon_digest"`
}

// QCPayloadV2 is a concise compatibility spelling.
type QCPayloadV2 = CanonicalQCPayloadV2

// NewCanonicalBlockProposalPayloadV2 validates a block and returns its
// canonical JSON payload.  The returned bytes are independent of subsequent
// caller mutation because the payload is serialized before returning.
func NewCanonicalBlockProposalPayloadV2(block *types.Block) (json.RawMessage, error) {
	if err := validateCanonicalBlockV2(block); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalBlockProposalPayload, err)
	}
	hashEvidence, err := types.NewCanonicalBlockHashEvidenceV2(block)
	if err != nil {
		return nil, fmt.Errorf("%w: canonical block hash evidence: %v", ErrCanonicalBlockProposalPayload, err)
	}
	payload := CanonicalBlockProposalPayloadV2{
		Block:              block,
		CanonicalBlockHash: append([]byte(nil), hashEvidence.CanonicalBlockHash...),
	}
	if block.Justify != nil {
		qcPayload, err := newCanonicalQCPayloadValueV2(block.Justify)
		if err != nil {
			return nil, fmt.Errorf("%w: justify QC: %v", ErrCanonicalBlockProposalPayload, err)
		}
		payload.JustifyQC = &qcPayload
	}
	encoded, err := marshalCanonicalTypedPayloadV2(payload, "block proposal payload")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalBlockProposalPayload, err)
	}
	return encoded, nil
}

// NewBlockProposalPayloadV2 is the concise constructor spelling.
func NewBlockProposalPayloadV2(block *types.Block) (json.RawMessage, error) {
	return NewCanonicalBlockProposalPayloadV2(block)
}

// DecodeCanonicalBlockProposalPayloadV2 decodes and validates a typed block
// proposal payload.  It is deliberately separate from Validate so callers
// that need the verified block do not decode it a second time.
func DecodeCanonicalBlockProposalPayloadV2(raw json.RawMessage) (CanonicalBlockProposalPayloadV2, error) {
	var payload CanonicalBlockProposalPayloadV2
	if err := decodeCanonicalTypedPayloadV2(raw, &payload, "block proposal payload",
		[]string{"block", "canonical_block_hash", "justify_qc"},
		[]string{"block", "canonical_block_hash"}); err != nil {
		return CanonicalBlockProposalPayloadV2{}, fmt.Errorf("%w: %v", ErrCanonicalBlockProposalPayload, err)
	}
	if err := validateCanonicalBlockPayloadValueV2(payload); err != nil {
		return CanonicalBlockProposalPayloadV2{}, fmt.Errorf("%w: %v", ErrCanonicalBlockProposalPayload, err)
	}
	return payload, nil
}

// ValidateCanonicalBlockProposalPayloadV2 validates a typed block proposal
// payload without returning a mutable production object.
func ValidateCanonicalBlockProposalPayloadV2(raw json.RawMessage) error {
	_, err := DecodeCanonicalBlockProposalPayloadV2(raw)
	return err
}

// NewCanonicalQCPayloadV2 validates a QC and returns its typed canonical JSON
// payload.  Signature bytes are shape-checked here; public-key verification
// remains the responsibility of the production authority registry.
func NewCanonicalQCPayloadV2(qc *types.QuorumCertificate) (json.RawMessage, error) {
	payload, err := newCanonicalQCPayloadValueV2(qc)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalQCPayload, err)
	}
	encoded, err := marshalCanonicalTypedPayloadV2(payload, "QC payload")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalQCPayload, err)
	}
	return encoded, nil
}

// NewQCPayloadV2 is the concise constructor spelling.
func NewQCPayloadV2(qc *types.QuorumCertificate) (json.RawMessage, error) {
	return NewCanonicalQCPayloadV2(qc)
}

// DecodeCanonicalQCPayloadV2 decodes and validates a typed QC payload.
func DecodeCanonicalQCPayloadV2(raw json.RawMessage) (CanonicalQCPayloadV2, error) {
	var payload CanonicalQCPayloadV2
	if err := decodeCanonicalTypedPayloadV2(raw, &payload, "QC payload",
		[]string{"qc", "canonical_qc_digest", "canonical_beacon_digest"},
		[]string{"qc", "canonical_qc_digest", "canonical_beacon_digest"}); err != nil {
		return CanonicalQCPayloadV2{}, fmt.Errorf("%w: %v", ErrCanonicalQCPayload, err)
	}
	if err := validateCanonicalQCPayloadValueV2(payload); err != nil {
		return CanonicalQCPayloadV2{}, fmt.Errorf("%w: %v", ErrCanonicalQCPayload, err)
	}
	return payload, nil
}

// ValidateCanonicalQCPayloadV2 validates a typed QC payload.
func ValidateCanonicalQCPayloadV2(raw json.RawMessage) error {
	_, err := DecodeCanonicalQCPayloadV2(raw)
	return err
}

func newCanonicalQCPayloadValueV2(qc *types.QuorumCertificate) (CanonicalQCPayloadV2, error) {
	if err := validateCanonicalQuorumCertificateV2(qc); err != nil {
		return CanonicalQCPayloadV2{}, err
	}
	fullDigest, err := canonicalQCDigestV2(qc)
	if err != nil {
		return CanonicalQCPayloadV2{}, err
	}
	beaconDigest := qc.CanonicalBeaconDigest()
	if len(beaconDigest) != digestSize {
		return CanonicalQCPayloadV2{}, errors.New("QC canonical beacon digest has an invalid size")
	}
	return CanonicalQCPayloadV2{
		QC:                    qc,
		CanonicalQCDigest:     append([]byte(nil), fullDigest[:]...),
		CanonicalBeaconDigest: append([]byte(nil), beaconDigest...),
	}, nil
}

func validateCanonicalBlockPayloadValueV2(payload CanonicalBlockProposalPayloadV2) error {
	if payload.Block == nil {
		return errors.New("block proposal has no block")
	}
	if len(payload.CanonicalBlockHash) != digestSize {
		return fmt.Errorf("canonical_block_hash has size %d, want %d", len(payload.CanonicalBlockHash), digestSize)
	}
	if err := validateCanonicalBlockV2(payload.Block); err != nil {
		return err
	}
	if !bytes.Equal(payload.CanonicalBlockHash, payload.Block.Hash) {
		return errors.New("canonical_block_hash does not match block hash")
	}
	computed := payload.Block.ComputeHash()
	if !bytes.Equal(payload.CanonicalBlockHash, computed) {
		return errors.New("canonical_block_hash does not match recomputed block hash")
	}
	if payload.Block.Justify == nil {
		if payload.JustifyQC != nil {
			return errors.New("proposal carries a justify QC payload but the block has no justify QC")
		}
		return nil
	}
	if payload.JustifyQC == nil {
		return errors.New("proposal block has a justify QC but the typed payload omits it")
	}
	if err := validateCanonicalQCPayloadValueV2(*payload.JustifyQC); err != nil {
		return fmt.Errorf("justify QC: %w", err)
	}
	if !equalQuorumCertificateV2(payload.Block.Justify, payload.JustifyQC.QC) {
		return errors.New("typed justify QC differs from the block justify QC")
	}
	return nil
}

// validateCanonicalBlockV2 is also used by the production lane WAL reader.
// It intentionally checks only evidence available in one block frame; a
// multi-block prefix checker is still needed to prove a whole deployment.
func validateCanonicalBlockV2(block *types.Block) error {
	if block == nil {
		return errors.New("block is nil")
	}
	if block.Height == 0 {
		return errors.New("block height is zero")
	}
	if len(block.Hash) != digestSize || !block.HasCanonicalHash() {
		return errors.New("block hash is absent or not canonical")
	}
	if block.Rank < 0 {
		return errors.New("block rank is negative")
	}
	if err := validateBlockPhaseV2(block.Phase); err != nil {
		return err
	}
	domain := types.SigningDomain{
		DeploymentVersion: block.DeploymentVersion,
		ConfigID:          block.ConfigID,
		Epoch:             block.Epoch,
		Lane:              block.LaneID,
	}
	if err := domain.Validate(); err != nil {
		return fmt.Errorf("block signing domain: %w", err)
	}
	if err := validateBlockParentShapeV2(block.Height, block.Parent); err != nil {
		return err
	}
	if block.Justify == nil {
		return nil
	}
	if err := validateCanonicalQuorumCertificateV2(block.Justify); err != nil {
		return fmt.Errorf("justify QC: %w", err)
	}
	qcDomain := types.SigningDomain{
		DeploymentVersion: block.Justify.DeploymentVersion,
		ConfigID:          block.Justify.ConfigID,
		Epoch:             block.Justify.Epoch,
		Lane:              block.Justify.Lane,
	}
	if qcDomain != domain {
		return fmt.Errorf("justify QC domain %+v does not match block domain %+v", qcDomain, domain)
	}
	if block.View == 0 || block.Justify.View >= block.View {
		return fmt.Errorf("justify QC view %d is not below proposal view %d", block.Justify.View, block.View)
	}
	if len(block.Parent) == digestSize && !isZeroDigestBytesV2(block.Parent) && len(block.Justify.BlockHash) == digestSize && !bytes.Equal(block.Parent, block.Justify.BlockHash) {
		return errors.New("justify QC block hash does not match the proposal parent")
	}
	return nil
}

func validateBlockParentShapeV2(height uint64, parent []byte) error {
	switch len(parent) {
	case 0:
		if height != 1 {
			return fmt.Errorf("block at height %d has no parent hash", height)
		}
	case digestSize:
		if height > 1 && isZeroDigestBytesV2(parent) {
			return errors.New("non-initial block uses an all-zero parent hash")
		}
	default:
		return fmt.Errorf("block parent hash has size %d, want 0 or %d", len(parent), digestSize)
	}
	return nil
}

func validateCanonicalQCPayloadValueV2(payload CanonicalQCPayloadV2) error {
	if err := validateCanonicalQuorumCertificateV2(payload.QC); err != nil {
		return err
	}
	if len(payload.CanonicalQCDigest) != digestSize {
		return fmt.Errorf("canonical_qc_digest has size %d, want %d", len(payload.CanonicalQCDigest), digestSize)
	}
	if len(payload.CanonicalBeaconDigest) != digestSize {
		return fmt.Errorf("canonical_beacon_digest has size %d, want %d", len(payload.CanonicalBeaconDigest), digestSize)
	}
	fullDigest, err := canonicalQCDigestV2(payload.QC)
	if err != nil {
		return err
	}
	if !bytes.Equal(payload.CanonicalQCDigest, fullDigest[:]) {
		return errors.New("canonical_qc_digest does not match the complete QC")
	}
	beaconDigest := payload.QC.CanonicalBeaconDigest()
	if !bytes.Equal(payload.CanonicalBeaconDigest, beaconDigest) {
		return errors.New("canonical_beacon_digest does not match the QC")
	}
	return nil
}

func validateCanonicalQuorumCertificateV2(qc *types.QuorumCertificate) error {
	if qc == nil {
		return errors.New("QC is nil")
	}
	if err := qcDomainV2(qc).Validate(); err != nil {
		return fmt.Errorf("QC signing domain: %w", err)
	}
	if err := validateBlockPhaseV2(qc.Phase); err != nil {
		return fmt.Errorf("QC phase: %w", err)
	}
	if len(qc.BlockHash) != 0 && len(qc.BlockHash) != digestSize {
		return fmt.Errorf("QC block hash has size %d, want 0 or %d", len(qc.BlockHash), digestSize)
	}
	if qc.View > 0 && len(qc.BlockHash) != digestSize {
		return errors.New("non-genesis QC has no block hash")
	}
	if qc.Signatures == nil {
		return errors.New("QC signer map is nil")
	}
	if qc.NumSignatures < 0 || qc.NumSignatures != len(qc.Signatures) {
		return fmt.Errorf("QC signer count %d does not match signer map size %d", qc.NumSignatures, len(qc.Signatures))
	}
	if qc.View > 0 && qc.NumSignatures == 0 {
		return errors.New("non-genesis QC has no signers")
	}
	for signerID, signature := range qc.Signatures {
		// The uint64 map key already gives each signer a unique identity.  A
		// zero identity is valid in the artifact, so only the signature shape
		// is checked here.
		_ = signerID
		if len(signature) == 0 {
			return errors.New("QC signer map contains an empty signature")
		}
	}
	return nil
}

func qcDomainV2(qc *types.QuorumCertificate) types.SigningDomain {
	return types.SigningDomain{
		DeploymentVersion: qc.DeploymentVersion,
		ConfigID:          qc.ConfigID,
		Epoch:             qc.Epoch,
		Lane:              qc.Lane,
	}
}

func validateBlockPhaseV2(phase types.Phase) error {
	if phase < types.PhasePrepare || phase > types.PhaseDecide {
		return fmt.Errorf("unsupported phase %d", phase)
	}
	return nil
}

func canonicalQCDigestV2(qc *types.QuorumCertificate) ([digestSize]byte, error) {
	if qc == nil {
		return [digestSize]byte{}, errors.New("cannot digest a nil QC")
	}
	raw, err := json.Marshal(qc)
	if err != nil {
		return [digestSize]byte{}, fmt.Errorf("marshal QC: %w", err)
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return [digestSize]byte{}, fmt.Errorf("canonicalize QC: %w", err)
	}
	return sha256.Sum256(canonical), nil
}

func equalQuorumCertificateV2(left, right *types.QuorumCertificate) bool {
	if left == nil || right == nil {
		return left == right
	}
	if left.DeploymentVersion != right.DeploymentVersion || left.Epoch != right.Epoch || left.ConfigID != right.ConfigID || left.Lane != right.Lane || left.View != right.View || left.Phase != right.Phase || left.NumSignatures != right.NumSignatures || !bytes.Equal(left.BlockHash, right.BlockHash) || !bytes.Equal(left.AggregatedSig, right.AggregatedSig) || len(left.Signatures) != len(right.Signatures) {
		return false
	}
	for signerID, signature := range left.Signatures {
		if !bytes.Equal(signature, right.Signatures[signerID]) {
			return false
		}
	}
	return true
}

// CanonicalStateSyncPayloadV2 is the typed payload for a StateSync event.
// The three explicit digest fields are redundant by design: they make a
// substituted statement or receipt visible at the event boundary instead of
// relying on an untrusted nested field alone.
type CanonicalStateSyncPayloadV2 struct {
	Certificate       types.StateSyncCertificateV2 `json:"certificate"`
	StatementDigest   []byte                       `json:"statement_digest"`
	CertificateDigest []byte                       `json:"certificate_digest"`
	ReceiptDigest     []byte                       `json:"receipt_digest"`
	Durable           bool                         `json:"durable"`
}

// StateSyncPayloadV2 is a concise compatibility spelling.
type StateSyncPayloadV2 = CanonicalStateSyncPayloadV2

// NewCanonicalStateSyncPayloadV2 constructs a payload only from a structurally
// valid V2 certificate with a durable receipt.  A non-durable receipt is useful
// as a negative test, but cannot be a strict safety/refinement event.
func NewCanonicalStateSyncPayloadV2(certificate types.StateSyncCertificateV2) (json.RawMessage, error) {
	payload := CanonicalStateSyncPayloadV2{
		Certificate:       certificate,
		StatementDigest:   nil,
		CertificateDigest: nil,
		ReceiptDigest:     append([]byte(nil), certificate.Receipt.ReceiptDigest...),
		Durable:           certificate.Receipt.Durable,
	}
	statementEvidence, err := types.NewStateSyncStatementDigestEvidenceV2(certificate.Statement)
	if err != nil {
		return nil, fmt.Errorf("%w: statement digest evidence: %v", ErrCanonicalStateSyncPayload, err)
	}
	statementDigest := statementEvidence.StatementDigest
	certificateDigest := types.StateSyncCertificateV2Digest(certificate)
	payload.StatementDigest = append([]byte(nil), statementDigest...)
	payload.CertificateDigest = append([]byte(nil), certificateDigest[:]...)
	if err := validateCanonicalStateSyncPayloadValueV2(payload); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalStateSyncPayload, err)
	}
	encoded, err := marshalCanonicalTypedPayloadV2(payload, "state-sync V2 payload")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalStateSyncPayload, err)
	}
	return encoded, nil
}

// NewStateSyncPayloadV2 is the concise constructor spelling.
func NewStateSyncPayloadV2(certificate types.StateSyncCertificateV2) (json.RawMessage, error) {
	return NewCanonicalStateSyncPayloadV2(certificate)
}

// DecodeCanonicalStateSyncPayloadV2 decodes and validates a typed V2
// certificate payload.
func DecodeCanonicalStateSyncPayloadV2(raw json.RawMessage) (CanonicalStateSyncPayloadV2, error) {
	var payload CanonicalStateSyncPayloadV2
	if err := decodeCanonicalTypedPayloadV2(raw, &payload, "state-sync V2 payload",
		[]string{"certificate", "statement_digest", "certificate_digest", "receipt_digest", "durable"},
		[]string{"certificate", "statement_digest", "certificate_digest", "receipt_digest", "durable"}); err != nil {
		return CanonicalStateSyncPayloadV2{}, fmt.Errorf("%w: %v", ErrCanonicalStateSyncPayload, err)
	}
	if err := validateCanonicalStateSyncPayloadValueV2(payload); err != nil {
		return CanonicalStateSyncPayloadV2{}, fmt.Errorf("%w: %v", ErrCanonicalStateSyncPayload, err)
	}
	return payload, nil
}

// ValidateCanonicalStateSyncPayloadV2 validates a typed V2 certificate
// payload, including its exact statement/receipt/certificate digests.
func ValidateCanonicalStateSyncPayloadV2(raw json.RawMessage) error {
	_, err := DecodeCanonicalStateSyncPayloadV2(raw)
	return err
}

func validateCanonicalStateSyncPayloadValueV2(payload CanonicalStateSyncPayloadV2) error {
	statement := payload.Certificate.Statement
	if err := types.ValidateStateSyncStatementV2(statement); err != nil {
		return fmt.Errorf("statement: %w", err)
	}
	if err := types.ValidateStateSyncCertificateV2Shape(payload.Certificate); err != nil {
		return fmt.Errorf("certificate shape: %w", err)
	}
	if err := payload.Certificate.Receipt.ValidateFor(statement); err != nil {
		return fmt.Errorf("durable receipt: %w", err)
	}
	if !payload.Certificate.Receipt.Durable {
		return errors.New("state-sync receipt is not marked durable")
	}
	statementDigest := types.StateSyncStatementV2Digest(statement)
	certificateDigest := types.StateSyncCertificateV2Digest(payload.Certificate)
	if statementDigest == ([digestSize]byte{}) || certificateDigest == ([digestSize]byte{}) {
		return errors.New("state-sync statement or certificate has no canonical digest")
	}
	if len(payload.StatementDigest) != digestSize || !bytes.Equal(payload.StatementDigest, statementDigest[:]) {
		return errors.New("statement_digest does not match the canonical V2 statement")
	}
	if len(payload.CertificateDigest) != digestSize || !bytes.Equal(payload.CertificateDigest, certificateDigest[:]) {
		return errors.New("certificate_digest does not match the complete V2 certificate")
	}
	if len(payload.ReceiptDigest) != digestSize || !bytes.Equal(payload.ReceiptDigest, payload.Certificate.Receipt.ReceiptDigest) {
		return errors.New("receipt_digest does not match the durable receipt")
	}
	if payload.Durable != payload.Certificate.Receipt.Durable {
		return errors.New("durable marker differs from the receipt")
	}
	// ValidateFor above binds request ID, target identity, both signing
	// domains, recomputed roots, acknowledgement, and the self-excluding
	// receipt digest. Keep these explicit comparisons here to make the V2
	// boundary auditable even if the production validator evolves.
	receipt := payload.Certificate.Receipt
	if !bytes.Equal(receipt.RequestID, statement.RequestID) || receipt.TargetIdentity != statement.TargetIdentity || receipt.OldDomain != statement.OldDomain || receipt.NewDomain != statement.NewDomain || !bytes.Equal(receipt.RecomputedStateRoot, statement.StateRoot) || !bytes.Equal(receipt.RecomputedSnapshotDigest, statement.SnapshotDigest) {
		return errors.New("state-sync receipt is not bound to request, target, domains, or roots")
	}
	if !sameStateSyncDomainSignatureV2(payload.Certificate.TargetAcknowledgement, receipt.TargetAcknowledgement) {
		return errors.New("state-sync acknowledgement differs between certificate and receipt")
	}
	return nil
}

func sameStateSyncDomainSignatureV2(left, right types.DomainSignature) bool {
	return left.SignerID == right.SignerID && left.Domain == right.Domain && left.Purpose == right.Purpose && bytes.Equal(left.Signature, right.Signature)
}

// CrashTraceConsumerReconciliationV2 is the explicit proof that the consumer
// replayed exactly the durable prefix observed before the crash.  Its digest
// excludes ReconciliationDigest itself.
type CrashTraceConsumerReconciliationV2 struct {
	DurablePrefixDigest  []byte `json:"durable_prefix_digest"`
	ReplayedPrefixDigest []byte `json:"replayed_prefix_digest"`
	PrefixEqual          bool   `json:"prefix_equal"`
	ReconciliationDigest []byte `json:"reconciliation_digest"`
}

// CrashTraceReleasePermitV2 binds release to the same prefix and
// reconciliation proof. Authorized is intentionally explicit; a missing or
// false permit cannot be interpreted as a safe post-restart transition.
type CrashTraceReleasePermitV2 struct {
	DurablePrefixDigest  []byte `json:"durable_prefix_digest"`
	ReconciliationDigest []byte `json:"reconciliation_digest"`
	Authorized           bool   `json:"authorized"`
}

// CrashTraceRestartFenceV2 records the fence that remains in force at the
// crash cut. It is bound to both the prefix and the reconciliation relation.
type CrashTraceRestartFenceV2 struct {
	DurablePrefixDigest  []byte `json:"durable_prefix_digest"`
	ReconciliationDigest []byte `json:"reconciliation_digest"`
	Fenced               bool   `json:"fenced"`
}

// CrashTraceRecordV2 is the closed source-open crash record. Every field is
// required, including an empty-but-explicit torn suffix (normally [] or {}).
// Prefix values remain RawMessage because a source may represent its durable
// prefix as a JSON array, digest record, or canonical event list; equality is
// nevertheless exact after canonicalization.
type CrashTraceRecordV2 struct {
	CrashPoint             string                             `json:"crash_point"`
	DurablePrefixBeforeCut json.RawMessage                    `json:"durable_prefix_before_cut"`
	TornSuffix             json.RawMessage                    `json:"torn_suffix"`
	ReplayedPrefix         json.RawMessage                    `json:"replayed_prefix"`
	ConsumerReconciliation CrashTraceConsumerReconciliationV2 `json:"consumer_reconciliation"`
	ReleasePermit          CrashTraceReleasePermitV2          `json:"release_permit"`
	RestartFence           CrashTraceRestartFenceV2           `json:"restart_fence"`
}

// CanonicalCrashTracePayloadV2 and CrashTracePayloadV2 are compatibility
// spellings for the same strict root record.
type CanonicalCrashTracePayloadV2 = CrashTraceRecordV2
type CrashTracePayloadV2 = CrashTraceRecordV2

// NewCrashTraceRecordV2 constructs all cross-field proofs from canonical
// prefix evidence.  It refuses a caller-supplied replay that differs from the
// durable prefix and emits an authorized release permit only for the proven
// relation.
func NewCrashTraceRecordV2(crashPoint string, durablePrefixBeforeCut, tornSuffix, replayedPrefix json.RawMessage) (CrashTraceRecordV2, error) {
	record := CrashTraceRecordV2{
		CrashPoint:             crashPoint,
		DurablePrefixBeforeCut: append(json.RawMessage(nil), durablePrefixBeforeCut...),
		TornSuffix:             append(json.RawMessage(nil), tornSuffix...),
		ReplayedPrefix:         append(json.RawMessage(nil), replayedPrefix...),
	}
	durable, err := canonicalCrashEvidenceV2(record.DurablePrefixBeforeCut, "durable_prefix_before_cut")
	if err != nil {
		return CrashTraceRecordV2{}, err
	}
	replayed, err := canonicalCrashEvidenceV2(record.ReplayedPrefix, "replayed_prefix")
	if err != nil {
		return CrashTraceRecordV2{}, err
	}
	if !bytes.Equal(durable, replayed) {
		return CrashTraceRecordV2{}, fmt.Errorf("%w: replayed prefix differs from durable prefix", ErrCanonicalCrashTracePayload)
	}
	if _, err := canonicalCrashEvidenceV2(record.TornSuffix, "torn_suffix"); err != nil {
		return CrashTraceRecordV2{}, err
	}
	prefixDigest := sha256.Sum256(durable)
	record.ConsumerReconciliation = CrashTraceConsumerReconciliationV2{
		DurablePrefixDigest:  append([]byte(nil), prefixDigest[:]...),
		ReplayedPrefixDigest: append([]byte(nil), prefixDigest[:]...),
		PrefixEqual:          true,
	}
	record.ConsumerReconciliation.ReconciliationDigest = crashReconciliationDigestV2(record.ConsumerReconciliation)
	record.ReleasePermit = CrashTraceReleasePermitV2{
		DurablePrefixDigest:  append([]byte(nil), prefixDigest[:]...),
		ReconciliationDigest: append([]byte(nil), record.ConsumerReconciliation.ReconciliationDigest...),
		Authorized:           true,
	}
	record.RestartFence = CrashTraceRestartFenceV2{
		DurablePrefixDigest:  append([]byte(nil), prefixDigest[:]...),
		ReconciliationDigest: append([]byte(nil), record.ConsumerReconciliation.ReconciliationDigest...),
		Fenced:               true,
	}
	if err := ValidateCrashTraceRecordV2(record); err != nil {
		return CrashTraceRecordV2{}, err
	}
	return record, nil
}

// NewCanonicalCrashTracePayloadV2 serializes a previously constructed or
// independently populated crash record after strict validation.
func NewCanonicalCrashTracePayloadV2(record CrashTraceRecordV2) (json.RawMessage, error) {
	if err := ValidateCrashTraceRecordV2(record); err != nil {
		return nil, err
	}
	encoded, err := marshalCanonicalTypedPayloadV2(record, "crash-trace payload")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCanonicalCrashTracePayload, err)
	}
	return encoded, nil
}

// NewCrashTracePayloadV2 is the concise constructor spelling for callers that
// already have a CrashTraceRecordV2.
func NewCrashTracePayloadV2(record CrashTraceRecordV2) (json.RawMessage, error) {
	return NewCanonicalCrashTracePayloadV2(record)
}

// DecodeCanonicalCrashTracePayloadV2 decodes and validates a strict crash
// record.
func DecodeCanonicalCrashTracePayloadV2(raw json.RawMessage) (CrashTraceRecordV2, error) {
	var record CrashTraceRecordV2
	if err := decodeCanonicalTypedPayloadV2(raw, &record, "crash-trace payload",
		[]string{"crash_point", "durable_prefix_before_cut", "torn_suffix", "replayed_prefix", "consumer_reconciliation", "release_permit", "restart_fence"},
		[]string{"crash_point", "durable_prefix_before_cut", "torn_suffix", "replayed_prefix", "consumer_reconciliation", "release_permit", "restart_fence"}); err != nil {
		return CrashTraceRecordV2{}, fmt.Errorf("%w: %v", ErrCanonicalCrashTracePayload, err)
	}
	if err := ValidateCrashTraceRecordV2(record); err != nil {
		return CrashTraceRecordV2{}, err
	}
	return record, nil
}

// ValidateCanonicalCrashTracePayloadV2 validates a strict crash-trace payload.
func ValidateCanonicalCrashTracePayloadV2(raw json.RawMessage) error {
	_, err := DecodeCanonicalCrashTracePayloadV2(raw)
	return err
}

// ValidateCrashTraceRecordV2 checks all six source-open fields and the
// restart fence. In particular, it will not infer reconciliation or release
// from a boolean outside the explicitly bound proof objects.
func ValidateCrashTraceRecordV2(record CrashTraceRecordV2) error {
	if strings.TrimSpace(record.CrashPoint) == "" || strings.TrimSpace(record.CrashPoint) != record.CrashPoint {
		return fmt.Errorf("%w: crash_point is empty or not trimmed", ErrCanonicalCrashTracePayload)
	}
	durable, err := canonicalCrashEvidenceV2(record.DurablePrefixBeforeCut, "durable_prefix_before_cut")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCanonicalCrashTracePayload, err)
	}
	torn, err := canonicalCrashEvidenceV2(record.TornSuffix, "torn_suffix")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCanonicalCrashTracePayload, err)
	}
	_ = torn
	replayed, err := canonicalCrashEvidenceV2(record.ReplayedPrefix, "replayed_prefix")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCanonicalCrashTracePayload, err)
	}
	if !bytes.Equal(durable, replayed) {
		return fmt.Errorf("%w: replayed_prefix differs from durable_prefix_before_cut", ErrCanonicalCrashTracePayload)
	}
	prefixDigest := sha256.Sum256(durable)
	consumer := record.ConsumerReconciliation
	if len(consumer.DurablePrefixDigest) != digestSize || len(consumer.ReplayedPrefixDigest) != digestSize || len(consumer.ReconciliationDigest) != digestSize {
		return fmt.Errorf("%w: consumer reconciliation contains an incomplete digest", ErrCanonicalCrashTracePayload)
	}
	if !consumer.PrefixEqual || !bytes.Equal(consumer.DurablePrefixDigest, prefixDigest[:]) || !bytes.Equal(consumer.ReplayedPrefixDigest, prefixDigest[:]) {
		return fmt.Errorf("%w: consumer reconciliation does not prove equal durable/replayed prefixes", ErrCanonicalCrashTracePayload)
	}
	wantReconciliation := crashReconciliationDigestV2(consumer)
	if !bytes.Equal(consumer.ReconciliationDigest, wantReconciliation) {
		return fmt.Errorf("%w: consumer reconciliation digest is invalid", ErrCanonicalCrashTracePayload)
	}
	permit := record.ReleasePermit
	if len(permit.DurablePrefixDigest) != digestSize || len(permit.ReconciliationDigest) != digestSize || !permit.Authorized {
		return fmt.Errorf("%w: release_permit is absent, unauthorized, or incomplete", ErrCanonicalCrashTracePayload)
	}
	if !bytes.Equal(permit.DurablePrefixDigest, prefixDigest[:]) || !bytes.Equal(permit.ReconciliationDigest, consumer.ReconciliationDigest) {
		return fmt.Errorf("%w: release_permit is not bound to the reconciled prefix", ErrCanonicalCrashTracePayload)
	}
	fence := record.RestartFence
	if len(fence.DurablePrefixDigest) != digestSize || len(fence.ReconciliationDigest) != digestSize || !fence.Fenced {
		return fmt.Errorf("%w: restart_fence is absent, open, or incomplete", ErrCanonicalCrashTracePayload)
	}
	if !bytes.Equal(fence.DurablePrefixDigest, prefixDigest[:]) || !bytes.Equal(fence.ReconciliationDigest, consumer.ReconciliationDigest) {
		return fmt.Errorf("%w: restart_fence is not bound to the reconciled prefix", ErrCanonicalCrashTracePayload)
	}
	return nil
}

func canonicalCrashEvidenceV2(raw json.RawMessage, label string) ([]byte, error) {
	if len(bytes.TrimSpace(raw)) == 0 || isJSONNull(raw) {
		return nil, fmt.Errorf("%s is missing or null", label)
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%s is not canonical JSON: %w", label, err)
	}
	if !bytes.Equal(raw, canonical) {
		return nil, fmt.Errorf("%s is not canonically encoded", label)
	}
	return canonical, nil
}

func crashReconciliationDigestV2(consumer CrashTraceConsumerReconciliationV2) []byte {
	transcript := struct {
		DurablePrefixDigest  []byte `json:"durable_prefix_digest"`
		ReplayedPrefixDigest []byte `json:"replayed_prefix_digest"`
		PrefixEqual          bool   `json:"prefix_equal"`
	}{
		DurablePrefixDigest:  consumer.DurablePrefixDigest,
		ReplayedPrefixDigest: consumer.ReplayedPrefixDigest,
		PrefixEqual:          consumer.PrefixEqual,
	}
	raw, err := json.Marshal(transcript)
	if err != nil {
		return nil
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return nil
	}
	digest := sha256.Sum256(canonical)
	return append([]byte(nil), digest[:]...)
}

// validateStrictCanonicalSafetyEventPayloadV2 is the closed typed dispatch
// used by New/DecodeCanonicalSafetyEventV2. Only event families with a
// complete V2 schema may cross this boundary. In particular, canonical JSON
// object shape is not a payload type: accepting it for an unmodeled event
// would allow a state-changing record to be relabelled or projected without
// a verifier for its production semantics.
func validateStrictCanonicalSafetyEventPayloadV2(kind EventKind, payload json.RawMessage) error {
	switch kind {
	case EventProposalAccepted:
		return ValidateCanonicalBlockProposalPayloadV2(payload)
	case EventQCVerified:
		return ValidateCanonicalQCPayloadV2(payload)
	case EventStateSyncVerified:
		return ValidateCanonicalStateSyncPayloadV2(payload)
	case EventCrashTrace:
		return ValidateCanonicalCrashTracePayloadV2(payload)
	case EventNoOp:
		return validateMergeAuditNoOpV1(CanonicalSafetyEventV1{Kind: EventNoOp, Payload: payload})
	default:
		return fmt.Errorf("event kind %q has no typed V2 payload schema", kind)
	}
}

// NewCanonicalSafetyEventV2 is the strict constructor counterpart to the V1
// compatibility constructor. It returns the same immutable V1 carrier so no
// second event representation is introduced.
func NewCanonicalSafetyEventV2(sequence uint64, kind EventKind, source TraceSourceV1, sourceFrameDigest []byte, previousEventDigest [digestSize]byte, payload json.RawMessage) (CanonicalSafetyEventV1, error) {
	event, err := NewCanonicalSafetyEventFromSourceV1(sequence, kind, source, sourceFrameDigest, previousEventDigest, payload)
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	if err := validateStrictCanonicalSafetyEventPayloadV2(kind, event.Payload); err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("%w: %v", ErrStrictCanonicalSafetyEvent, err)
	}
	return event, nil
}

// NewCanonicalSafetyEventStrictV2 is an explicit alias for callers that want
// the strictness visible at the call site.
func NewCanonicalSafetyEventStrictV2(sequence uint64, kind EventKind, source TraceSourceV1, sourceFrameDigest []byte, previousEventDigest [digestSize]byte, payload json.RawMessage) (CanonicalSafetyEventV1, error) {
	return NewCanonicalSafetyEventV2(sequence, kind, source, sourceFrameDigest, previousEventDigest, payload)
}

// DecodeCanonicalSafetyEventV2 validates the canonical V1 envelope and then
// applies the V2 typed payload dispatch. V1 remains intentionally generic.
func DecodeCanonicalSafetyEventV2(raw []byte) (CanonicalSafetyEventV1, error) {
	event, err := DecodeCanonicalSafetyEventV1(raw)
	if err != nil {
		return CanonicalSafetyEventV1{}, err
	}
	if err := validateStrictCanonicalSafetyEventPayloadV2(event.Kind, event.Payload); err != nil {
		return CanonicalSafetyEventV1{}, fmt.Errorf("%w: %v", ErrStrictCanonicalSafetyEvent, err)
	}
	return event, nil
}

// DecodeCanonicalSafetyEventStrictV2 is an explicit alias for the strict
// event decoder.
func DecodeCanonicalSafetyEventStrictV2(raw []byte) (CanonicalSafetyEventV1, error) {
	return DecodeCanonicalSafetyEventV2(raw)
}

// DecodeCanonicalSafetyTraceV2 reads a complete newline-terminated strict
// event journal. No partial prefix is returned after a failed frame.
func DecodeCanonicalSafetyTraceV2(path string) ([]CanonicalSafetyEventV1, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("refinement: strict canonical safety trace path is empty")
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("refinement: read strict canonical safety trace: %w", err)
	}
	if len(payload) == 0 {
		return nil, nil
	}
	if payload[len(payload)-1] != '\n' {
		return nil, errors.New("refinement: strict canonical safety trace has an unterminated tail")
	}
	lines := bytes.Split(payload, []byte{'\n'})
	trace := NewCanonicalSafetyTrace()
	var source string
	for index, line := range lines[:len(lines)-1] {
		if len(bytes.TrimSpace(line)) == 0 {
			return nil, fmt.Errorf("refinement: strict canonical safety trace frame %d is empty", index+1)
		}
		event, err := DecodeCanonicalSafetyEventV2(line)
		if err != nil {
			return nil, fmt.Errorf("refinement: strict canonical safety trace frame %d: %w", index+1, err)
		}
		wantSequence := uint64(index + 1)
		if event.Sequence != wantSequence {
			return nil, fmt.Errorf("refinement: strict canonical safety trace frame %d has sequence %d, expected %d", index+1, event.Sequence, wantSequence)
		}
		if index == 0 {
			source = event.SourceJournal
		} else if event.SourceJournal != source {
			return nil, fmt.Errorf("refinement: strict canonical safety trace mixes logical sources %q and %q", source, event.SourceJournal)
		}
		if err := trace.Append(event); err != nil {
			return nil, fmt.Errorf("refinement: append strict canonical safety trace frame %d: %w", index+1, err)
		}
		if wantSequence == ^uint64(0) {
			return nil, errors.New("refinement: strict canonical safety trace sequence overflow")
		}
	}
	return trace.Events(), nil
}

// DecodeCanonicalSafetyTraceStrictV2 is an explicit alias for the strict
// trace decoder.
func DecodeCanonicalSafetyTraceStrictV2(path string) ([]CanonicalSafetyEventV1, error) {
	return DecodeCanonicalSafetyTraceV2(path)
}

// CanonicalSafetyTraceDecoderV2 is the strict typed adapter contract.
type CanonicalSafetyTraceDecoderV2 interface {
	DecodeCanonicalSafetyTraceV2(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error)
}

// CanonicalSafetyTraceDecoderFuncV2 adapts a strict typed decoder function.
type CanonicalSafetyTraceDecoderFuncV2 func(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error)

func (decoder CanonicalSafetyTraceDecoderFuncV2) DecodeCanonicalSafetyTraceV2(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if decoder == nil {
		return nil, errors.New("refinement: nil strict canonical safety trace decoder")
	}
	return decoder(path, source)
}

// StrictCanonicalSafetyTraceDecoderV2 is the built-in canonical event-file
// decoder. Its source check is performed after decoding so an injected file
// cannot substitute a different logical source.
type StrictCanonicalSafetyTraceDecoderV2 struct{}

func (StrictCanonicalSafetyTraceDecoderV2) DecodeCanonicalSafetyTraceV2(path string, source TraceSourceV1) ([]CanonicalSafetyEventV1, error) {
	if err := source.Validate(); err != nil {
		return nil, err
	}
	events, err := DecodeCanonicalSafetyTraceV2(path)
	if err != nil {
		return nil, err
	}
	for index, event := range events {
		if event.SourceJournal != source.String() {
			return nil, fmt.Errorf("refinement: strict trace frame %d source %q, want %q", index+1, event.SourceJournal, source)
		}
	}
	return events, nil
}

// CanonicalSafetyJournalV2 binds a strict decoder to a logical source. Empty
// files are valid traces but their source descriptors still participate in
// duplicate-source rejection.
type CanonicalSafetyJournalV2 struct {
	Path    string
	Source  TraceSourceV1
	Decoder CanonicalSafetyTraceDecoderV2
}

// DecodeAndMergeCanonicalSafetyTracesV2 decodes strict typed journals and
// feeds them to the strict dependency-key merger. It never returns a partial
// merge after one source fails.
func DecodeAndMergeCanonicalSafetyTracesV2(journals ...CanonicalSafetyJournalV2) ([]CanonicalSafetyEventV1, error) {
	descriptors := make([]CanonicalSafetyTraceDescriptorV2, 0, len(journals))
	seenSources := make(map[TraceSourceV1]struct{}, len(journals))
	for index, journal := range journals {
		if err := journal.Source.Validate(); err != nil {
			return nil, fmt.Errorf("refinement: strict journal %d source: %w", index, err)
		}
		if _, exists := seenSources[journal.Source]; exists {
			return nil, fmt.Errorf("refinement: strict logical source %q appears in more than one journal descriptor", journal.Source)
		}
		seenSources[journal.Source] = struct{}{}
		if strings.TrimSpace(journal.Path) == "" {
			return nil, fmt.Errorf("refinement: strict journal %d path is empty", index)
		}
		decoder := journal.Decoder
		if decoder == nil {
			decoder = StrictCanonicalSafetyTraceDecoderV2{}
		}
		events, err := decoder.DecodeCanonicalSafetyTraceV2(journal.Path, journal.Source)
		if err != nil {
			return nil, fmt.Errorf("refinement: decode strict journal %d (%s): %w", index, journal.Source, err)
		}
		if err := validateStrictTraceForSourceV2(events, journal.Source); err != nil {
			return nil, fmt.Errorf("refinement: strict journal %d (%s) returned an unbound trace: %w", index, journal.Source, err)
		}
		descriptors = append(descriptors, CanonicalSafetyTraceDescriptorV2{Source: journal.Source, Events: events})
	}
	return MergeCanonicalSafetyTraceDescriptorsV2(descriptors...)
}

// DecodeAndMergeCanonicalSafetyTracesStrictV2 is an explicit alias.
func DecodeAndMergeCanonicalSafetyTracesStrictV2(journals ...CanonicalSafetyJournalV2) ([]CanonicalSafetyEventV1, error) {
	return DecodeAndMergeCanonicalSafetyTracesV2(journals...)
}

func validateStrictTraceForSourceV2(events []CanonicalSafetyEventV1, source TraceSourceV1) error {
	if err := source.Validate(); err != nil {
		return err
	}
	want := source.String()
	trace := NewCanonicalSafetyTrace()
	for index, event := range events {
		if event.SourceJournal != want {
			return fmt.Errorf("event %d source %q, want %q", index, event.SourceJournal, want)
		}
		if err := validateStrictCanonicalSafetyEventPayloadV2(event.Kind, event.Payload); err != nil {
			return fmt.Errorf("event %d typed payload: %w", index, err)
		}
		if err := trace.Append(event); err != nil {
			return fmt.Errorf("event %d: %w", index, err)
		}
	}
	if len(events) > 0 && events[0].Sequence != 1 {
		return errors.New("strict source trace must start at sequence 1")
	}
	return nil
}

func marshalCanonicalTypedPayloadV2(value any, label string) (json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("marshal %s: %w", label, err)
	}
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("canonicalize %s: %w", label, err)
	}
	return json.RawMessage(canonical), nil
}

func decodeCanonicalTypedPayloadV2(raw json.RawMessage, target any, label string, allowed, required []string) error {
	canonical, err := canonicalJSON(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if !bytes.Equal(raw, canonical) {
		return fmt.Errorf("%s is not canonically encoded", label)
	}
	fields, err := decodeTraceJSONObject(canonical, label)
	if err != nil {
		return err
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, field := range allowed {
		allowedSet[field] = struct{}{}
	}
	for field := range fields {
		if _, ok := allowedSet[field]; !ok {
			return fmt.Errorf("unknown %s field %q", label, field)
		}
	}
	if err := requireTraceFields(fields, required...); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	for _, field := range required {
		if isJSONNull(fields[field]) {
			return fmt.Errorf("%s field %q must not be null", label, field)
		}
	}
	if err := decodeTraceJSON(canonical, target, label); err != nil {
		return err
	}
	return nil
}

func isZeroDigestBytesV2(value []byte) bool {
	return len(value) == digestSize && bytes.Equal(value, make([]byte, digestSize))
}
