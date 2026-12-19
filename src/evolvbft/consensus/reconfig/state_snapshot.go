package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

const (
	stateSnapshotProtocol       = "evolvbft/reconfiguration-state-snapshot/v1"
	stateSnapshotRootProtocol   = "evolvbft/reconfiguration-state-root/v1"
	stateSnapshotReceiptVersion = uint64(1)
	maxStateSnapshotFileBytes   = int64(64 << 20)
)

// ReferenceBusinessSnapshotV1 separates the replayed business-history root
// from the digest of the complete transfer envelope. Empty format is legacy.
const ReferenceBusinessSnapshotV1 = "reference-business/v1"

type StateSnapshotApplication interface {
	ValidateStateSnapshot(StateSnapshot) error
	InstallStateSnapshot(StateSnapshot) error
}

// StateSnapshot is the exact opaque application/consensus snapshot transferred
// to every successor identity. Its digest is target-independent so all targets
// can acknowledge the same lane snapshot; the acknowledgement itself remains
// identity-bound in StateSyncCertificate.
type StateSnapshot struct {
	PayloadFormat           string              `json:"payload_format,omitempty"`
	TransitionVersion       uint64              `json:"transition_version"`
	OldConfigID             uint64              `json:"old_config_id"`
	NewConfigID             uint64              `json:"new_config_id"`
	CommittedHeight         uint64              `json:"committed_height"`
	CommittedBlockHash      []byte              `json:"committed_block_hash,omitempty"`
	StateRoot               []byte              `json:"state_root"`
	TransitionDigest        []byte              `json:"transition_digest"`
	SnapshotStart           uint64              `json:"snapshot_start,omitempty"`
	SnapshotEnd             uint64              `json:"snapshot_end,omitempty"`
	PredecessorPrefixDigest []byte              `json:"predecessor_prefix_digest,omitempty"`
	RequestID               []byte              `json:"request_id,omitempty"`
	OldDomain               types.SigningDomain `json:"old_domain"`
	NewDomain               types.SigningDomain `json:"new_domain"`
	Payload                 []byte              `json:"payload"`
}

type stateSnapshotPayload struct {
	Protocol          string              `json:"protocol"`
	TransitionVersion uint64              `json:"transition_version"`
	OldConfigID       uint64              `json:"old_config_id"`
	NewConfigID       uint64              `json:"new_config_id"`
	CommittedHeight   uint64              `json:"committed_height"`
	StateRoot         []byte              `json:"state_root"`
	TransitionDigest  []byte              `json:"transition_digest"`
	OldDomain         types.SigningDomain `json:"old_domain"`
	NewDomain         types.SigningDomain `json:"new_domain"`
	Payload           []byte              `json:"payload"`
}

type stateSnapshotV2Payload struct {
	Protocol                string              `json:"protocol"`
	TransitionVersion       uint64              `json:"transition_version"`
	OldConfigID             uint64              `json:"old_config_id"`
	NewConfigID             uint64              `json:"new_config_id"`
	CommittedHeight         uint64              `json:"committed_height"`
	CommittedBlockHash      []byte              `json:"committed_block_hash"`
	StateRoot               []byte              `json:"state_root"`
	TransitionDigest        []byte              `json:"transition_digest"`
	SnapshotStart           uint64              `json:"snapshot_start"`
	SnapshotEnd             uint64              `json:"snapshot_end"`
	PredecessorPrefixDigest []byte              `json:"predecessor_prefix_digest"`
	RequestID               []byte              `json:"request_id"`
	OldDomain               types.SigningDomain `json:"old_domain"`
	NewDomain               types.SigningDomain `json:"new_domain"`
	Payload                 []byte              `json:"payload"`
	PayloadFormat           string              `json:"payload_format,omitempty"`
}

// StateSnapshotRoot is the reference Artifact's deterministic state-root
// function over an opaque snapshot. A production application may replace the
// payload adapter, but it must expose the same verify-before-install contract.
func StateSnapshotRoot(payload []byte) [32]byte {
	buf := bytes.NewBuffer(make([]byte, 0, len(stateSnapshotRootProtocol)+8+len(payload)))
	buf.WriteString(stateSnapshotRootProtocol)
	_ = binary.Write(buf, binary.BigEndian, uint64(len(payload)))
	buf.Write(payload)
	return sha256.Sum256(buf.Bytes())
}

func (snapshot StateSnapshot) validateEnvelope() error {
	if snapshot.TransitionVersion == 0 || snapshot.NewConfigID <= snapshot.OldConfigID || len(snapshot.Payload) == 0 || int64(len(snapshot.Payload)) > maxStateSnapshotFileBytes {
		return errors.New("reconfig: state snapshot has an incomplete transition or payload")
	}
	if snapshot.OldDomain.ConfigID != snapshot.OldConfigID || snapshot.NewDomain.ConfigID != snapshot.NewConfigID || !snapshot.NewDomain.IsSuccessorOf(snapshot.OldDomain) {
		return errors.New("reconfig: state snapshot domains do not bind the transition")
	}
	if len(snapshot.StateRoot) != sha256.Size || len(snapshot.TransitionDigest) != sha256.Size {
		return errors.New("reconfig: state snapshot has an invalid root or transition digest")
	}
	if snapshot.hasV2Binding() {
		for name, digest := range map[string][]byte{
			"committed block":    snapshot.CommittedBlockHash,
			"predecessor prefix": snapshot.PredecessorPrefixDigest,
			"request":            snapshot.RequestID,
		} {
			if len(digest) != sha256.Size {
				return fmt.Errorf("reconfig: v2 state snapshot %s digest has size %d", name, len(digest))
			}
		}
		if snapshot.SnapshotEnd < snapshot.SnapshotStart {
			return errors.New("reconfig: v2 state snapshot interval is reversed")
		}
	}
	switch snapshot.PayloadFormat {
	case "":
		expectedRoot := StateSnapshotRoot(snapshot.Payload)
		if !bytes.Equal(snapshot.StateRoot, expectedRoot[:]) {
			return errors.New("reconfig: state snapshot payload does not match its state root")
		}
	case ReferenceBusinessSnapshotV1:
		if !snapshot.hasV2Binding() {
			return errors.New("reconfig: reference business snapshot requires the complete V2 binding")
		}
	default:
		return errors.New("reconfig: unknown state snapshot payload format")
	}
	return nil
}

func (snapshot StateSnapshot) Validate() error {
	return snapshot.ValidateWithApplication(nil)
}

func (snapshot StateSnapshot) ValidateWithApplication(application StateSnapshotApplication) error {
	if err := snapshot.validateEnvelope(); err != nil {
		return err
	}
	if snapshot.PayloadFormat != "" {
		if application == nil {
			return errors.New("reconfig: reference business snapshot replay authority is unavailable")
		}
		return application.ValidateStateSnapshot(snapshot)
	}
	return nil
}

func StateSnapshotSigningBytes(snapshot StateSnapshot) ([]byte, error) {
	// Signing bytes bind the complete envelope; application replay is a separate
	// mandatory check before installation, including on the recovery path.
	if err := snapshot.validateEnvelope(); err != nil {
		return nil, err
	}
	if snapshot.hasV2Binding() {
		return json.Marshal(stateSnapshotV2Payload{
			Protocol: stateSnapshotProtocol + "/v2", TransitionVersion: snapshot.TransitionVersion,
			OldConfigID: snapshot.OldConfigID, NewConfigID: snapshot.NewConfigID, CommittedHeight: snapshot.CommittedHeight,
			CommittedBlockHash: append([]byte(nil), snapshot.CommittedBlockHash...), StateRoot: append([]byte(nil), snapshot.StateRoot...),
			TransitionDigest: append([]byte(nil), snapshot.TransitionDigest...), SnapshotStart: snapshot.SnapshotStart, SnapshotEnd: snapshot.SnapshotEnd,
			PredecessorPrefixDigest: append([]byte(nil), snapshot.PredecessorPrefixDigest...), RequestID: append([]byte(nil), snapshot.RequestID...),
			OldDomain: snapshot.OldDomain, NewDomain: snapshot.NewDomain, Payload: append([]byte(nil), snapshot.Payload...), PayloadFormat: snapshot.PayloadFormat,
		})
	}
	return json.Marshal(stateSnapshotPayload{
		Protocol:          stateSnapshotProtocol,
		TransitionVersion: snapshot.TransitionVersion, OldConfigID: snapshot.OldConfigID, NewConfigID: snapshot.NewConfigID,
		CommittedHeight: snapshot.CommittedHeight, StateRoot: append([]byte(nil), snapshot.StateRoot...),
		TransitionDigest: append([]byte(nil), snapshot.TransitionDigest...), OldDomain: snapshot.OldDomain, NewDomain: snapshot.NewDomain,
		Payload: append([]byte(nil), snapshot.Payload...),
	})
}

func (snapshot StateSnapshot) hasV2Binding() bool {
	return len(snapshot.CommittedBlockHash) > 0 || len(snapshot.PredecessorPrefixDigest) > 0 || len(snapshot.RequestID) > 0 || snapshot.SnapshotStart != 0 || snapshot.SnapshotEnd != 0
}

func StateSnapshotDigest(snapshot StateSnapshot) [32]byte {
	payload, err := StateSnapshotSigningBytes(snapshot)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

func (snapshot StateSnapshot) ValidateFor(certificate types.StateSyncCertificate) error {
	return snapshot.ValidateForWithApplication(certificate, nil)
}

func (snapshot StateSnapshot) ValidateForWithApplication(certificate types.StateSyncCertificate, application StateSnapshotApplication) error {
	if snapshot.PayloadFormat != "" && certificate.V2 == nil && certificate.StatementV2 == nil && certificate.ReceiptV2 == nil {
		return errors.New("reconfig: reference business snapshot requires an explicit V2 certificate")
	}
	if err := snapshot.ValidateWithApplication(application); err != nil {
		return err
	}
	if certificate.V2 != nil || certificate.StatementV2 != nil || certificate.ReceiptV2 != nil {
		v2, err := certificate.V2Certificate()
		if err != nil {
			return err
		}
		statement := v2.Statement
		if !snapshot.hasV2Binding() || snapshot.TransitionVersion != statement.TransitionVersion || snapshot.OldConfigID != statement.OldDomain.ConfigID || snapshot.NewConfigID != statement.NewDomain.ConfigID || snapshot.CommittedHeight != statement.CommittedHeight || !bytes.Equal(snapshot.CommittedBlockHash, statement.CommittedBlockHash) || !bytes.Equal(snapshot.StateRoot, statement.StateRoot) || !bytes.Equal(snapshot.TransitionDigest, statement.TransitionDigest) || snapshot.SnapshotStart != statement.SnapshotStart || snapshot.SnapshotEnd != statement.SnapshotEnd || !bytes.Equal(snapshot.PredecessorPrefixDigest, statement.PredecessorPrefixDigest) || !bytes.Equal(snapshot.RequestID, statement.RequestID) || snapshot.OldDomain != statement.OldDomain || snapshot.NewDomain != statement.NewDomain {
			return errors.New("reconfig: v2 transferred snapshot is bound to another statement")
		}
		digest := StateSnapshotDigest(snapshot)
		if digest == ([32]byte{}) || !bytes.Equal(digest[:], statement.SnapshotDigest) {
			return errors.New("reconfig: v2 transferred snapshot digest does not match the statement")
		}
		return nil
	}
	if err := types.ValidateStateSyncCertificateShape(certificate); err != nil {
		return err
	}
	if snapshot.TransitionVersion != certificate.TransitionVersion || snapshot.OldConfigID != certificate.OldConfigID || snapshot.NewConfigID != certificate.NewConfigID || snapshot.CommittedHeight != certificate.CommittedHeight || snapshot.OldDomain != certificate.OldDomain || snapshot.NewDomain != certificate.NewDomain || !bytes.Equal(snapshot.StateRoot, certificate.StateRoot) || !bytes.Equal(snapshot.TransitionDigest, certificate.TransitionDigest) {
		return errors.New("reconfig: transferred snapshot is bound to another lock or signing domain")
	}
	digest := StateSnapshotDigest(snapshot)
	if digest == ([32]byte{}) || !bytes.Equal(digest[:], certificate.SnapshotDigest) {
		return errors.New("reconfig: transferred snapshot digest does not match the certificate")
	}
	return nil
}

// ValidateForAuthorityContext performs the production boundary check before
// validating a transferred snapshot. The V2 statement is reconstructed from
// verifier-owned transition metadata; the certificate cannot choose a
// self-consistent but unrelated snapshot tuple.
func (snapshot StateSnapshot) ValidateForAuthorityContext(certificate types.StateSyncCertificate, context types.StateSyncAuthorityContextV2) error {
	return snapshot.ValidateForAuthorityContextWithApplication(certificate, context, nil)
}

func (snapshot StateSnapshot) ValidateForAuthorityContextWithApplication(certificate types.StateSyncCertificate, context types.StateSyncAuthorityContextV2, application StateSnapshotApplication) error {
	expected, err := context.CanonicalStatement()
	if err != nil {
		return err
	}
	v2, err := certificate.V2Certificate()
	if err != nil {
		return err
	}
	if !types.EqualStateSyncStatementV2(v2.Statement, expected) {
		return errors.New("reconfig: state snapshot certificate does not match the authoritative V2 statement")
	}
	return snapshot.ValidateForWithApplication(certificate, application)
}

// StateSnapshotReceipt is the local crash-recovery evidence that the exact
// snapshot was durably installed before the target acknowledgement was emitted.
type StateSnapshotReceipt struct {
	FormatVersion         uint64                `json:"format_version"`
	TransitionVersion     uint64                `json:"transition_version"`
	OldConfigID           uint64                `json:"old_config_id"`
	NewConfigID           uint64                `json:"new_config_id"`
	CommittedHeight       uint64                `json:"committed_height"`
	StateRoot             []byte                `json:"state_root"`
	SnapshotDigest        []byte                `json:"snapshot_digest"`
	TransitionDigest      []byte                `json:"transition_digest"`
	TargetIdentity        uint64                `json:"target_identity"`
	OldDomain             types.SigningDomain   `json:"old_domain"`
	NewDomain             types.SigningDomain   `json:"new_domain"`
	CertificateDigest     []byte                `json:"certificate_digest"`
	TargetAcknowledgement types.DomainSignature `json:"target_acknowledgement"`
	ReceiptDigest         []byte                `json:"receipt_digest"`
	// V2 is the explicit durable receipt used by the production state-sync
	// path. Legacy fields above are accepted only by an explicitly enabled
	// legacy/test manager.
	V2 *types.StateSyncReceiptV2 `json:"v2,omitempty"`
}

type stateSnapshotReceiptPayload struct {
	Protocol              string                `json:"protocol"`
	FormatVersion         uint64                `json:"format_version"`
	TransitionVersion     uint64                `json:"transition_version"`
	OldConfigID           uint64                `json:"old_config_id"`
	NewConfigID           uint64                `json:"new_config_id"`
	CommittedHeight       uint64                `json:"committed_height"`
	StateRoot             []byte                `json:"state_root"`
	SnapshotDigest        []byte                `json:"snapshot_digest"`
	TransitionDigest      []byte                `json:"transition_digest"`
	TargetIdentity        uint64                `json:"target_identity"`
	OldDomain             types.SigningDomain   `json:"old_domain"`
	NewDomain             types.SigningDomain   `json:"new_domain"`
	CertificateDigest     []byte                `json:"certificate_digest"`
	TargetAcknowledgement types.DomainSignature `json:"target_acknowledgement"`
}

func stateSnapshotReceiptDigest(receipt StateSnapshotReceipt) [32]byte {
	payload, err := json.Marshal(stateSnapshotReceiptPayload{
		Protocol:      stateSnapshotProtocol + "/receipt",
		FormatVersion: receipt.FormatVersion, TransitionVersion: receipt.TransitionVersion,
		OldConfigID: receipt.OldConfigID, NewConfigID: receipt.NewConfigID, CommittedHeight: receipt.CommittedHeight,
		StateRoot: append([]byte(nil), receipt.StateRoot...), SnapshotDigest: append([]byte(nil), receipt.SnapshotDigest...),
		TransitionDigest: append([]byte(nil), receipt.TransitionDigest...), TargetIdentity: receipt.TargetIdentity,
		OldDomain: receipt.OldDomain, NewDomain: receipt.NewDomain, CertificateDigest: append([]byte(nil), receipt.CertificateDigest...),
		TargetAcknowledgement: cloneDomainSignature(receipt.TargetAcknowledgement),
	})
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

func (receipt StateSnapshotReceipt) ValidateFor(certificate types.StateSyncCertificate) error {
	if certificate.V2 != nil || certificate.StatementV2 != nil || certificate.ReceiptV2 != nil {
		v2, err := certificate.V2Certificate()
		if err != nil {
			return err
		}
		if err := types.ValidateStateSyncCertificateV2Shape(v2); err != nil {
			return err
		}
		if receipt.V2 == nil || !receipt.V2.Durable {
			return errors.New("reconfig: v2 state snapshot receipt is not durable")
		}
		if err := receipt.V2.ValidateFor(v2.Statement); err != nil {
			return err
		}
		if !sameDomainSignature(receipt.V2.TargetAcknowledgement, v2.TargetAcknowledgement) || !bytes.Equal(receipt.V2.ReceiptDigest, v2.Receipt.ReceiptDigest) {
			return errors.New("reconfig: v2 state snapshot receipt is not the certified durable receipt")
		}
		return nil
	}
	if receipt.FormatVersion != stateSnapshotReceiptVersion || len(receipt.StateRoot) != sha256.Size || len(receipt.SnapshotDigest) != sha256.Size || len(receipt.TransitionDigest) != sha256.Size || len(receipt.CertificateDigest) != sha256.Size || len(receipt.ReceiptDigest) != sha256.Size {
		return errors.New("reconfig: state snapshot receipt is incomplete")
	}
	certificateDigest := types.StateSyncCertificateDigest(certificate)
	wantReceiptDigest := stateSnapshotReceiptDigest(receipt)
	if certificateDigest == ([32]byte{}) || wantReceiptDigest == ([32]byte{}) || !bytes.Equal(receipt.CertificateDigest, certificateDigest[:]) || !bytes.Equal(receipt.ReceiptDigest, wantReceiptDigest[:]) {
		return errors.New("reconfig: state snapshot receipt digest is invalid")
	}
	if receipt.TransitionVersion != certificate.TransitionVersion || receipt.OldConfigID != certificate.OldConfigID || receipt.NewConfigID != certificate.NewConfigID || receipt.CommittedHeight != certificate.CommittedHeight || receipt.TargetIdentity != certificate.TargetIdentity || receipt.OldDomain != certificate.OldDomain || receipt.NewDomain != certificate.NewDomain || !bytes.Equal(receipt.StateRoot, certificate.StateRoot) || !bytes.Equal(receipt.SnapshotDigest, certificate.SnapshotDigest) || !bytes.Equal(receipt.TransitionDigest, certificate.TransitionDigest) || !sameDomainSignature(receipt.TargetAcknowledgement, certificate.TargetAcknowledgement) {
		return errors.New("reconfig: state snapshot receipt is bound to another certificate")
	}
	return nil
}

type LocalStateSnapshotManager interface {
	EnsureLocalSnapshot(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry) error
}

// AuthorityBoundStateSnapshotManager is an optional strict production
// interface. Compatibility/test managers keep the original method, while the
// file manager accepts the verifier-owned context explicitly.
type AuthorityBoundStateSnapshotManager interface {
	EnsureLocalSnapshotWithAuthorityContext(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry, context types.StateSyncAuthorityContextV2) error
}

type LocalStateSnapshotManagerFunc func(types.StateSyncCertificate, *ebcrypto.KeyRegistry) error

func (f LocalStateSnapshotManagerFunc) EnsureLocalSnapshot(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry) error {
	if f == nil {
		return errors.New("reconfig: local state snapshot manager is unavailable")
	}
	return f(certificate, registry)
}

type FileStateSnapshotManagerConfig struct {
	LocalIdentity   uint64
	SourceDirectory string
	StateDirectory  string
	SignerProvider  ebcrypto.ConsensusSignerProvider
	// AllowLegacyForTests is an explicit compatibility escape hatch. It is
	// never enabled by production runtime configuration; without it a
	// certificate lacking an explicit V2 statement/receipt is rejected.
	AllowLegacyForTests bool
	Application         StateSnapshotApplication
}

// FileStateSnapshotManager is a bounded production adapter for authenticated
// snapshot transfer. The source directory may be populated by any transport;
// filenames are digest-derived and every byte is rehashed before an atomic local
// install. The durable local receipt is rechecked during activation recovery.
type FileStateSnapshotManager struct {
	mu                  sync.Mutex
	localIdentity       uint64
	sourceDirectory     string
	stateDirectory      string
	signerProvider      ebcrypto.ConsensusSignerProvider
	allowLegacyForTests bool
	application         StateSnapshotApplication
	syncDirectory       func(string) error
}

func NewFileStateSnapshotManager(config FileStateSnapshotManagerConfig) (*FileStateSnapshotManager, error) {
	if config.SignerProvider == nil {
		return nil, errors.New("reconfig: state snapshot signer provider is unavailable")
	}
	source := filepath.Clean(config.SourceDirectory)
	state := filepath.Clean(config.StateDirectory)
	if config.SourceDirectory == "" || source == "." || config.StateDirectory == "" || state == "." {
		return nil, errors.New("reconfig: state snapshot source/state directory is empty")
	}
	info, err := os.Lstat(source)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("reconfig: state snapshot source directory is unavailable")
	}
	if err := os.MkdirAll(filepath.Join(state, "snapshots"), 0o700); err != nil {
		return nil, fmt.Errorf("reconfig: create state snapshot directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(state, "receipts"), 0o700); err != nil {
		return nil, fmt.Errorf("reconfig: create state snapshot receipt directory: %w", err)
	}
	return &FileStateSnapshotManager{localIdentity: config.LocalIdentity, sourceDirectory: source, stateDirectory: state, signerProvider: config.SignerProvider, allowLegacyForTests: config.AllowLegacyForTests, application: config.Application, syncDirectory: durable.SyncDirectory}, nil
}

func StateSnapshotFilename(digest []byte) (string, error) {
	if len(digest) != sha256.Size {
		return "", errors.New("reconfig: state snapshot digest has an invalid size")
	}
	return "state-snapshot-" + hex.EncodeToString(digest) + ".json", nil
}

func (m *FileStateSnapshotManager) EnsureLocalSnapshot(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry) error {
	return m.ensureLocalSnapshot(certificate, registry, false)
}

func (m *FileStateSnapshotManager) ensureLocalSnapshot(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry, authoritative bool) error {
	if m == nil || registry == nil || m.signerProvider == nil {
		return errors.New("reconfig: local state snapshot authority is incomplete")
	}
	if m.application != nil && !authoritative {
		return errors.New("reconfig: reference snapshot installation requires verifier-owned authority context")
	}
	v2Certificate, v2Err := certificate.V2Certificate()
	usingV2 := certificate.V2 != nil || certificate.StatementV2 != nil || certificate.ReceiptV2 != nil
	if usingV2 {
		if v2Err != nil {
			return v2Err
		}
		if v2Certificate.Statement.TargetIdentity != m.localIdentity {
			return errors.New("reconfig: v2 state snapshot certificate targets another identity")
		}
		if !registry.VerifyStateSyncReceiptV2(v2Certificate.Statement, v2Certificate.Receipt) {
			return errors.New("reconfig: v2 target receipt failed successor-key verification")
		}
	} else {
		if !m.allowLegacyForTests {
			return errors.New("reconfig: legacy state-sync certificate is disabled in the production snapshot manager")
		}
		if certificate.TargetIdentity != m.localIdentity {
			return errors.New("reconfig: state snapshot certificate targets another identity")
		}
		if !registry.VerifyStateSyncTargetAcknowledgement(certificate) {
			return errors.New("reconfig: target acknowledgement failed successor-key verification")
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if installed, err := m.verifyInstalled(certificate); err != nil {
		return err
	} else if installed {
		return nil
	}

	snapshot, snapshotInstalled, err := m.loadInstalledSnapshot(certificate)
	if err != nil {
		return err
	}
	if !snapshotInstalled {
		snapshotDigest := certificate.SnapshotDigest
		if usingV2 {
			snapshotDigest = v2Certificate.Statement.SnapshotDigest
		}
		snapshot, err = m.loadSourceSnapshot(snapshotDigest)
		if err != nil {
			return err
		}
		if err := snapshot.ValidateForWithApplication(certificate, m.application); err != nil {
			return err
		}
		if err := m.installSnapshot(snapshot, snapshotDigest); err != nil {
			return err
		}
	}
	if err := m.installApplication(snapshot); err != nil {
		return err
	}
	newDomain := certificate.NewDomain
	if usingV2 {
		newDomain = v2Certificate.Statement.NewDomain
	}
	publicKey, keyState, exists := registry.ResolvePublicKey(m.localIdentity, newDomain)
	if !exists || (keyState != types.KeyStateRekeyCertified && keyState != types.KeyStateInstalledVoting) {
		return errors.New("reconfig: local successor key is unavailable for state-sync acknowledgement")
	}
	signer, err := m.signerProvider.SignerFor(m.localIdentity, newDomain, publicKey)
	if err != nil {
		return err
	}
	if signer == nil || signer.IdentityID() != m.localIdentity || signer.Domain() != newDomain || !bytes.Equal(signer.PublicKey(), publicKey) {
		return errors.New("reconfig: state snapshot signer provider returned mismatched authority")
	}
	var acknowledgementPayload []byte
	if usingV2 {
		acknowledgementPayload, err = types.StateSyncStatementV2AcknowledgementSigningBytes(v2Certificate.Statement)
	} else {
		acknowledgementPayload, err = types.StateSyncAcknowledgementSigningBytes(types.StateSyncAcknowledgementForCertificate(certificate))
	}
	if err != nil {
		return err
	}
	acknowledgement, err := signer.Sign(types.SigningPurposeStateSyncAck, acknowledgementPayload)
	if err != nil {
		return err
	}
	expectedAcknowledgement := certificate.TargetAcknowledgement
	if usingV2 {
		expectedAcknowledgement = v2Certificate.TargetAcknowledgement
	}
	if !sameDomainSignature(acknowledgement, expectedAcknowledgement) {
		return errors.New("reconfig: certified target acknowledgement was not emitted by the local post-install signer")
	}
	if usingV2 {
		statementDigest := types.StateSyncStatementV2Digest(v2Certificate.Statement)
		snapshotDigest := StateSnapshotDigest(snapshot)
		generatedReceipt, receiptErr := types.NewStateSyncReceiptV2(v2Certificate.Statement, acknowledgement, snapshot.StateRoot, snapshotDigest[:], true)
		if receiptErr != nil {
			return receiptErr
		}
		if err := generatedReceipt.ValidateFor(v2Certificate.Statement); err != nil || !bytes.Equal(generatedReceipt.StatementDigest, statementDigest[:]) {
			return errors.New("reconfig: generated v2 receipt lost statement binding")
		}
		if err := generatedReceipt.ValidateFor(v2Certificate.Statement); err != nil {
			return err
		}
		if err := v2Certificate.Receipt.ValidateFor(v2Certificate.Statement); err != nil || !bytes.Equal(v2Certificate.Receipt.ReceiptDigest, generatedReceipt.ReceiptDigest) {
			return errors.New("reconfig: local v2 receipt differs from the certified durable receipt")
		}
		receipt := StateSnapshotReceipt{V2: &generatedReceipt}
		return m.installReceipt(receipt, certificate)
	}
	certificateDigest := types.StateSyncCertificateDigest(certificate)
	receipt := StateSnapshotReceipt{
		FormatVersion: stateSnapshotReceiptVersion, TransitionVersion: certificate.TransitionVersion,
		OldConfigID: certificate.OldConfigID, NewConfigID: certificate.NewConfigID, CommittedHeight: certificate.CommittedHeight,
		StateRoot: append([]byte(nil), certificate.StateRoot...), SnapshotDigest: append([]byte(nil), certificate.SnapshotDigest...),
		TransitionDigest: append([]byte(nil), certificate.TransitionDigest...), TargetIdentity: certificate.TargetIdentity,
		OldDomain: certificate.OldDomain, NewDomain: certificate.NewDomain, CertificateDigest: certificateDigest[:],
		TargetAcknowledgement: cloneDomainSignature(certificate.TargetAcknowledgement),
	}
	receiptDigest := stateSnapshotReceiptDigest(receipt)
	receipt.ReceiptDigest = receiptDigest[:]
	if err := receipt.ValidateFor(certificate); err != nil {
		return err
	}
	return m.installReceipt(receipt, certificate)
}

func (m *FileStateSnapshotManager) EnsureLocalSnapshotWithAuthorityContext(certificate types.StateSyncCertificate, registry *ebcrypto.KeyRegistry, context types.StateSyncAuthorityContextV2) error {
	if v2, err := certificate.V2Certificate(); err != nil {
		return err
	} else {
		expected, expectedErr := context.CanonicalStatement()
		if expectedErr != nil || !types.EqualStateSyncStatementV2(v2.Statement, expected) {
			if expectedErr != nil {
				return expectedErr
			}
			return errors.New("reconfig: local state snapshot certificate does not match the authoritative V2 statement")
		}
		if registry == nil || (!registry.VerifyStateSyncCertificateV2WithAuthorityContext(v2, context) && !registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(v2, context)) {
			return errors.New("reconfig: state snapshot certificate failed authoritative witness or target verification")
		}
	}
	return m.ensureLocalSnapshot(certificate, registry, true)
}

// PrepareLocalSnapshotWithAuthorityContext is the target-side issuance path.
// Old-domain witnesses authenticate the exact verifier-owned statement first.
// The target receipt is generated only after both transfer and business state
// are durable; an input certificate with a pre-existing target receipt is not
// needed. This method grants no voting or membership installation permission.
func (m *FileStateSnapshotManager) PrepareLocalSnapshotWithAuthorityContext(context types.StateSyncAuthorityContextV2, witnesses []types.DomainSignature, registry *ebcrypto.KeyRegistry) (types.StateSyncCertificate, error) {
	if m == nil || registry == nil || m.signerProvider == nil {
		return types.StateSyncCertificate{}, errors.New("reconfig: snapshot preparation authority is incomplete")
	}
	statement, err := context.CanonicalStatement()
	if err != nil {
		return types.StateSyncCertificate{}, err
	}
	if statement.TargetIdentity != m.localIdentity || (!registry.VerifyStateSyncWitnessQuorumV2(statement, witnesses, context.OldMembers, context.ExpectedQuorum) && !registry.VerifyHistoricalStateSyncWitnessQuorumV2(statement, witnesses, context.OldMembers, context.ExpectedQuorum)) {
		return types.StateSyncCertificate{}, errors.New("reconfig: snapshot preparation lacks the exact old-domain witness quorum")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	envelope := types.StateSyncCertificate{V2: &types.StateSyncCertificateV2{Statement: statement, Quorum: context.ExpectedQuorum}}
	snapshot, installed, err := m.loadInstalledSnapshot(envelope)
	if err != nil {
		return types.StateSyncCertificate{}, err
	}
	if !installed {
		snapshot, err = m.loadSourceSnapshot(statement.SnapshotDigest)
		if err != nil {
			return types.StateSyncCertificate{}, err
		}
		if err := snapshot.ValidateForWithApplication(envelope, m.application); err != nil {
			return types.StateSyncCertificate{}, err
		}
		if err := m.installSnapshot(snapshot, statement.SnapshotDigest); err != nil {
			return types.StateSyncCertificate{}, err
		}
	}
	if err := m.installApplication(snapshot); err != nil {
		return types.StateSyncCertificate{}, err
	}
	publicKey, keyState, exists := registry.ResolvePublicKey(m.localIdentity, statement.NewDomain)
	if !exists || (keyState != types.KeyStateRekeyCertified && keyState != types.KeyStateInstalledVoting) {
		return types.StateSyncCertificate{}, errors.New("reconfig: snapshot preparation has no certified successor acknowledgement key")
	}
	signer, err := m.signerProvider.SignerFor(m.localIdentity, statement.NewDomain, publicKey)
	if err != nil {
		return types.StateSyncCertificate{}, err
	}
	if signer == nil || signer.IdentityID() != m.localIdentity || signer.Domain() != statement.NewDomain || !bytes.Equal(signer.PublicKey(), publicKey) {
		return types.StateSyncCertificate{}, errors.New("reconfig: snapshot preparation signer has another identity or domain")
	}
	signingBytes, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
	if err != nil {
		return types.StateSyncCertificate{}, err
	}
	acknowledgement, err := signer.Sign(types.SigningPurposeStateSyncAck, signingBytes)
	if err != nil {
		return types.StateSyncCertificate{}, err
	}
	digest := StateSnapshotDigest(snapshot)
	receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, snapshot.StateRoot, digest[:], true)
	if err != nil {
		return types.StateSyncCertificate{}, err
	}
	envelope.V2.TargetAcknowledgement, envelope.V2.Receipt = acknowledgement, receipt
	for _, witness := range witnesses {
		envelope.V2.Signatures = append(envelope.V2.Signatures, cloneDomainSignature(witness))
	}
	if !registry.VerifyStateSyncCertificateV2WithAuthorityContext(*envelope.V2, context) && !registry.VerifyHistoricalStateSyncCertificateV2WithAuthorityContext(*envelope.V2, context) {
		return types.StateSyncCertificate{}, errors.New("reconfig: locally prepared certificate failed complete verification")
	}
	if err := m.installReceipt(StateSnapshotReceipt{V2: &receipt}, envelope); err != nil {
		return types.StateSyncCertificate{}, err
	}
	return envelope, nil
}

func (m *FileStateSnapshotManager) loadSourceSnapshot(digest []byte) (StateSnapshot, error) {
	name, err := StateSnapshotFilename(digest)
	if err != nil {
		return StateSnapshot{}, err
	}
	return readStrictStateSnapshotWithApplication(filepath.Join(m.sourceDirectory, name), m.application)
}

func readStrictStateSnapshot(path string) (StateSnapshot, error) {
	return readStrictStateSnapshotWithApplication(path, nil)
}

func readStrictStateSnapshotWithApplication(path string, application StateSnapshotApplication) (StateSnapshot, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return StateSnapshot{}, fmt.Errorf("reconfig: state snapshot source unavailable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maxStateSnapshotFileBytes {
		return StateSnapshot{}, errors.New("reconfig: state snapshot source is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return StateSnapshot{}, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxStateSnapshotFileBytes+1))
	if err != nil || int64(len(raw)) > maxStateSnapshotFileBytes {
		return StateSnapshot{}, errors.New("reconfig: state snapshot read failed or exceeded its size bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var snapshot StateSnapshot
	if err := decoder.Decode(&snapshot); err != nil {
		return StateSnapshot{}, fmt.Errorf("reconfig: decode state snapshot: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return StateSnapshot{}, errors.New("reconfig: state snapshot contains trailing data")
	}
	if snapshot.PayloadFormat != "" {
		canonical, err := json.Marshal(snapshot)
		if err != nil || !bytes.Equal(raw, canonical) {
			return StateSnapshot{}, errors.New("reconfig: reference state snapshot transport bytes are not canonical")
		}
	}
	return snapshot, snapshot.ValidateWithApplication(application)
}

func (m *FileStateSnapshotManager) installSnapshot(snapshot StateSnapshot, expectedDigest []byte) error {
	destination, err := m.installedSnapshotPath(expectedDigest)
	if err != nil {
		return err
	}
	if installed, readErr := readStrictStateSnapshotWithApplication(destination, m.application); readErr == nil {
		if digest := StateSnapshotDigest(installed); digest != StateSnapshotDigest(snapshot) {
			return errors.New("reconfig: installed state snapshot conflicts with the certified snapshot")
		}
		return m.syncPublishedFile(destination)
	} else if !os.IsNotExist(rootPathError(readErr)) {
		return readErr
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	return writeAtomicStateSyncFileWith(destination, encoded, m.syncPublishedFile)
}

func (m *FileStateSnapshotManager) installReceipt(receipt StateSnapshotReceipt, certificate types.StateSyncCertificate) error {
	destination := m.receiptPath(certificate)
	if existing, err := readStrictStateSnapshotReceipt(destination); err == nil {
		if err := existing.ValidateFor(certificate); err != nil {
			return err
		}
		return m.syncPublishedFile(destination)
	} else if !os.IsNotExist(rootPathError(err)) {
		return err
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeAtomicStateSyncFileWith(destination, encoded, m.syncPublishedFile)
}

func (m *FileStateSnapshotManager) verifyInstalled(certificate types.StateSyncCertificate) (bool, error) {
	receipt, err := readStrictStateSnapshotReceipt(m.receiptPath(certificate))
	if err != nil {
		if os.IsNotExist(rootPathError(err)) {
			return false, nil
		}
		return false, err
	}
	if err := receipt.ValidateFor(certificate); err != nil {
		return false, err
	}
	snapshotPath, err := m.installedSnapshotPath(certificateSnapshotDigest(certificate))
	if err != nil {
		return false, err
	}
	snapshot, err := readStrictStateSnapshotWithApplication(snapshotPath, m.application)
	if err != nil {
		return false, err
	}
	if err := snapshot.ValidateForWithApplication(certificate, m.application); err != nil {
		return false, err
	}
	// A failed directory flush can leave the exact files visible. Revalidate
	// both publication cuts before treating this cache hit as durable evidence.
	if err := m.syncPublishedFile(snapshotPath); err != nil {
		return false, err
	}
	if err := m.syncPublishedFile(m.receiptPath(certificate)); err != nil {
		return false, err
	}
	if err := m.installApplication(snapshot); err != nil {
		return false, err
	}
	return true, nil
}

func (m *FileStateSnapshotManager) installApplication(snapshot StateSnapshot) error {
	if snapshot.PayloadFormat == "" {
		if m.application != nil {
			return errors.New("reconfig: opaque snapshot cannot install a configured reference business machine")
		}
		return nil
	}
	if m.application == nil {
		return errors.New("reconfig: reference business installer is unavailable")
	}
	return m.application.InstallStateSnapshot(snapshot)
}

func (m *FileStateSnapshotManager) loadInstalledSnapshot(certificate types.StateSyncCertificate) (StateSnapshot, bool, error) {
	snapshotPath, err := m.installedSnapshotPath(certificateSnapshotDigest(certificate))
	if err != nil {
		return StateSnapshot{}, false, err
	}
	snapshot, err := readStrictStateSnapshotWithApplication(snapshotPath, m.application)
	if err != nil {
		if os.IsNotExist(rootPathError(err)) {
			return StateSnapshot{}, false, nil
		}
		return StateSnapshot{}, false, err
	}
	if err := snapshot.ValidateForWithApplication(certificate, m.application); err != nil {
		return StateSnapshot{}, false, err
	}
	if err := m.syncPublishedFile(snapshotPath); err != nil {
		return StateSnapshot{}, false, err
	}
	return snapshot, true, nil
}

// syncPublishedFile also flushes the names of the manager-owned snapshots/
// receipts directories in the state directory, including on restart. This
// does not establish the creation provenance of the configured state root or
// its ancestors; that remains the node-state bootstrap's responsibility.
func (m *FileStateSnapshotManager) syncPublishedFile(path string) error {
	return durable.SyncCreatedDirectoryChain(path, []string{filepath.Dir(path)}, func(directory string) error {
		return syncStateSnapshotDirectoryWith(directory, m.syncDirectory)
	})
}

func (m *FileStateSnapshotManager) installedSnapshotPath(digest []byte) (string, error) {
	name, err := StateSnapshotFilename(digest)
	if err != nil {
		return "", err
	}
	return filepath.Join(m.stateDirectory, "snapshots", name), nil
}

func (m *FileStateSnapshotManager) receiptPath(certificate types.StateSyncCertificate) string {
	lane, target, transition := certificate.NewDomain.Lane, certificate.TargetIdentity, certificate.TransitionVersion
	if v2, err := certificate.V2Certificate(); err == nil {
		lane, target, transition = v2.Statement.NewDomain.Lane, v2.Statement.TargetIdentity, v2.Statement.TransitionVersion
	}
	name := fmt.Sprintf("lane-%d-target-%d-transition-%d.json", lane, target, transition)
	return filepath.Join(m.stateDirectory, "receipts", name)
}

func certificateSnapshotDigest(certificate types.StateSyncCertificate) []byte {
	if v2, err := certificate.V2Certificate(); err == nil {
		return v2.Statement.SnapshotDigest
	}
	return certificate.SnapshotDigest
}

func readStrictStateSnapshotReceipt(path string) (StateSnapshotReceipt, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return StateSnapshotReceipt{}, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 1<<20 {
		return StateSnapshotReceipt{}, errors.New("reconfig: state snapshot receipt is not a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return StateSnapshotReceipt{}, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, (1<<20)+1))
	decoder.DisallowUnknownFields()
	var receipt StateSnapshotReceipt
	if err := decoder.Decode(&receipt); err != nil {
		return StateSnapshotReceipt{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return StateSnapshotReceipt{}, errors.New("reconfig: state snapshot receipt contains trailing data")
	}
	return receipt, nil
}

func writeAtomicStateSyncFile(path string, payload []byte) error {
	return writeAtomicStateSyncFileWith(path, payload, func(destination string) error {
		return syncStateSnapshotDirectory(filepath.Dir(destination))
	})
}

func writeAtomicStateSyncFileWith(path string, payload []byte, publicationBarrier func(string) error) error {
	if publicationBarrier == nil {
		return errors.New("reconfig: state snapshot publication barrier is unavailable")
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".state-sync-*.tmp")
	if err != nil {
		return err
	}
	temporaryPath := temporary.Name()
	keep := false
	defer func() {
		_ = temporary.Close()
		if !keep {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		return err
	}
	if err := temporary.Sync(); err != nil {
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if _, err := os.Stat(path); err == nil {
		return errors.New("reconfig: atomic state-sync destination appeared concurrently")
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return err
	}
	keep = true
	return publicationBarrier(path)
}

func syncStateSnapshotDirectory(path string) error {
	return syncStateSnapshotDirectoryWith(path, durable.SyncDirectory)
}

func syncStateSnapshotDirectoryWith(path string, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		return errors.New("reconfig: state snapshot directory sync is unavailable")
	}
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("reconfig: sync state snapshot directory: %w", err)
	}
	return nil
}

func sameDomainSignature(left, right types.DomainSignature) bool {
	return left.SignerID == right.SignerID && left.Domain == right.Domain && left.Purpose == right.Purpose && bytes.Equal(left.Signature, right.Signature)
}

func cloneDomainSignature(signature types.DomainSignature) types.DomainSignature {
	signature.Signature = append([]byte(nil), signature.Signature...)
	return signature
}

func rootPathError(err error) error {
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}
