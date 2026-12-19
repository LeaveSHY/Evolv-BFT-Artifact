package types

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	signingDomainProtocol        = "evolvbft/signing-domain/v1"
	recoveryCertificateDomain    = "evolvbft/recovery-certificate/v1"
	epochKeyCertificateDomain    = "evolvbft/epoch-key-certificate/v1"
	minimumRecoveryNonceByteSize = 16
)

// SigningDomain is the complete authority boundary for one consensus key.
// DeploymentVersion is mandatory. ConfigID, Epoch, and Lane may be zero only
// where the corresponding genesis/data-plane convention explicitly uses zero.
type SigningDomain struct {
	DeploymentVersion uint64 `json:"deployment_version"`
	ConfigID          uint64 `json:"config_id"`
	Epoch             uint64 `json:"epoch"`
	Lane              uint64 `json:"lane"`
}

func (d SigningDomain) Validate() error {
	if d.DeploymentVersion == 0 {
		return errors.New("signing domain has no deployment version")
	}
	return nil
}

func (d SigningDomain) Equal(other SigningDomain) bool {
	return d == other
}

// IsSuccessorOf permits a recovery only inside one deployment and lane, with
// monotone configuration/epoch coordinates and at least one strict advance.
func (d SigningDomain) IsSuccessorOf(old SigningDomain) bool {
	if d.Validate() != nil || old.Validate() != nil {
		return false
	}
	if d.DeploymentVersion != old.DeploymentVersion || d.Lane != old.Lane {
		return false
	}
	if d.ConfigID < old.ConfigID || d.Epoch < old.Epoch {
		return false
	}
	return d.ConfigID > old.ConfigID || d.Epoch > old.Epoch
}

type SigningPurpose string

const (
	SigningPurposeProposal          SigningPurpose = "proposal"
	SigningPurposeVote              SigningPurpose = "vote"
	SigningPurposeQC                SigningPurpose = "qc"
	SigningPurposeTimeout           SigningPurpose = "timeout"
	SigningPurposeNewView           SigningPurpose = "new-view"
	SigningPurposeGBCPrepare        SigningPurpose = "gbc-prepare"
	SigningPurposeGBCCommit         SigningPurpose = "gbc-commit"
	SigningPurposeGBCSync           SigningPurpose = "gbc-sync-request"
	SigningPurposeGBCSyncResponse   SigningPurpose = "gbc-sync-response"
	SigningPurposeBridge            SigningPurpose = "bridge"
	SigningPurposeStateSync         SigningPurpose = "state-sync"
	SigningPurposeStateSyncAck      SigningPurpose = "state-sync-ack"
	SigningPurposeHandoffFence      SigningPurpose = "handoff-fence"
	SigningPurposeActivation        SigningPurpose = "activation"
	SigningPurposeEpochKey          SigningPurpose = "epoch-key"
	SigningPurposeRecovery          SigningPurpose = "recovery"
	SigningPurposeBatchDoneV3       SigningPurpose = "evolvbft/batch-done/v3"
	SigningPurposeMigrationReportV3 SigningPurpose = "evolvbft/migration-report/v3"
	SigningPurposeTerminalDoneV3    SigningPurpose = "evolvbft/terminal-done/v3"
	SigningPurposeMigrationCloseV3  SigningPurpose = "evolvbft/migration-close/v3"
	// SigningPurposeRotationAuthoritySeed authenticates a verifier-owned
	// pre-rotation authority seed. It is separate from state-sync witness and
	// acknowledgement purposes so a seed share cannot be reinterpreted as a
	// certificate share.
	SigningPurposeRotationAuthoritySeed SigningPurpose = "evolvbft/rotation-authority-seed/v1"
)

func ValidateSigningPurpose(purpose SigningPurpose) error {
	switch purpose {
	case SigningPurposeProposal, SigningPurposeVote, SigningPurposeQC,
		SigningPurposeTimeout, SigningPurposeNewView, SigningPurposeGBCPrepare,
		SigningPurposeGBCCommit, SigningPurposeGBCSync, SigningPurposeGBCSyncResponse, SigningPurposeBridge, SigningPurposeStateSync, SigningPurposeStateSyncAck,
		SigningPurposeHandoffFence,
		SigningPurposeActivation, SigningPurposeEpochKey, SigningPurposeRecovery:
		return nil
	case SigningPurposeRotationAuthoritySeed, SigningPurposeBatchDoneV3, SigningPurposeMigrationReportV3, SigningPurposeTerminalDoneV3, SigningPurposeMigrationCloseV3:
		return nil
	default:
		return fmt.Errorf("unsupported signing purpose %q", purpose)
	}
}

const handoffFenceStatementProtocol = "evolvbft/handoff-fence-statement/v1"

// HandoffFenceStatement is the exact old-domain statement whose signature
// irrevocably closes predecessor voting above ClosingHeight.  The independent
// GBC certificate is represented by both its complete-certificate digest and
// its payload digest, so an old-domain share cannot be replayed for another
// metadata height, committee, or membership value.
type HandoffFenceStatement struct {
	TransitionVersion        uint64        `json:"transition_version"`
	ActivationRank           uint64        `json:"activation_rank"`
	ActivationHeight         uint64        `json:"activation_height"`
	ClosingHeight            uint64        `json:"closing_height"`
	OldConfigID              uint64        `json:"old_config_id"`
	NewConfigID              uint64        `json:"new_config_id"`
	OldDomain                SigningDomain `json:"old_domain"`
	NewDomain                SigningDomain `json:"new_domain"`
	TransitionDigest         []byte        `json:"transition_digest"`
	ClosingQCDigest          []byte        `json:"closing_qc_digest"`
	GBCPayloadDigest         []byte        `json:"gbc_payload_digest"`
	GBCCertificateDigest     []byte        `json:"gbc_certificate_digest"`
	StateRoot                []byte        `json:"state_root"`
	SnapshotSetDigest        []byte        `json:"snapshot_set_digest"`
	AuthorityStateDigest     []byte        `json:"authority_state_digest"`
	TargetValidatorSetDigest []byte        `json:"target_validator_set_digest"`
}

type handoffFenceStatementPayload struct {
	Protocol                 string        `json:"protocol"`
	TransitionVersion        uint64        `json:"transition_version"`
	ActivationRank           uint64        `json:"activation_rank"`
	ActivationHeight         uint64        `json:"activation_height"`
	ClosingHeight            uint64        `json:"closing_height"`
	OldConfigID              uint64        `json:"old_config_id"`
	NewConfigID              uint64        `json:"new_config_id"`
	OldDomain                SigningDomain `json:"old_domain"`
	NewDomain                SigningDomain `json:"new_domain"`
	TransitionDigest         []byte        `json:"transition_digest"`
	ClosingQCDigest          []byte        `json:"closing_qc_digest"`
	GBCPayloadDigest         []byte        `json:"gbc_payload_digest"`
	GBCCertificateDigest     []byte        `json:"gbc_certificate_digest"`
	StateRoot                []byte        `json:"state_root"`
	SnapshotSetDigest        []byte        `json:"snapshot_set_digest"`
	AuthorityStateDigest     []byte        `json:"authority_state_digest"`
	TargetValidatorSetDigest []byte        `json:"target_validator_set_digest"`
}

func ValidateHandoffFenceStatement(statement HandoffFenceStatement) error {
	if statement.TransitionVersion == 0 || statement.ActivationRank == 0 || statement.ActivationHeight == 0 || statement.ClosingHeight == 0 || statement.NewConfigID <= statement.OldConfigID {
		return errors.New("handoff fence has an incomplete transition or closing point")
	}
	if statement.OldDomain.ConfigID != statement.OldConfigID || statement.NewDomain.ConfigID != statement.NewConfigID || !statement.NewDomain.IsSuccessorOf(statement.OldDomain) {
		return errors.New("handoff fence domains do not bind one successor transition")
	}
	if statement.ClosingHeight > statement.ActivationHeight {
		return errors.New("handoff fence closes above the committed activation height")
	}
	for name, digest := range map[string][]byte{
		"transition":           statement.TransitionDigest,
		"closing QC":           statement.ClosingQCDigest,
		"GBC payload":          statement.GBCPayloadDigest,
		"GBC certificate":      statement.GBCCertificateDigest,
		"state root":           statement.StateRoot,
		"snapshot set":         statement.SnapshotSetDigest,
		"authority state":      statement.AuthorityStateDigest,
		"target validator set": statement.TargetValidatorSetDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("handoff fence %s digest has size %d", name, len(digest))
		}
	}
	return nil
}

func HandoffFenceStatementSigningBytes(statement HandoffFenceStatement) ([]byte, error) {
	if err := ValidateHandoffFenceStatement(statement); err != nil {
		return nil, err
	}
	return json.Marshal(handoffFenceStatementPayload{
		Protocol:                 handoffFenceStatementProtocol,
		TransitionVersion:        statement.TransitionVersion,
		ActivationRank:           statement.ActivationRank,
		ActivationHeight:         statement.ActivationHeight,
		ClosingHeight:            statement.ClosingHeight,
		OldConfigID:              statement.OldConfigID,
		NewConfigID:              statement.NewConfigID,
		OldDomain:                statement.OldDomain,
		NewDomain:                statement.NewDomain,
		TransitionDigest:         append([]byte(nil), statement.TransitionDigest...),
		ClosingQCDigest:          append([]byte(nil), statement.ClosingQCDigest...),
		GBCPayloadDigest:         append([]byte(nil), statement.GBCPayloadDigest...),
		GBCCertificateDigest:     append([]byte(nil), statement.GBCCertificateDigest...),
		StateRoot:                append([]byte(nil), statement.StateRoot...),
		SnapshotSetDigest:        append([]byte(nil), statement.SnapshotSetDigest...),
		AuthorityStateDigest:     append([]byte(nil), statement.AuthorityStateDigest...),
		TargetValidatorSetDigest: append([]byte(nil), statement.TargetValidatorSetDigest...),
	})
}

func HandoffFenceStatementDigest(statement HandoffFenceStatement) [32]byte {
	payload, err := HandoffFenceStatementSigningBytes(statement)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

// HandoffFenceRecord is the minimum monotone state a signer must recover
// before it may answer any old-domain signing request after a crash.
type HandoffFenceRecord struct {
	OldDomain         SigningDomain `json:"old_domain"`
	TransitionVersion uint64        `json:"transition_version"`
	ActivationRank    uint64        `json:"activation_rank"`
	ClosingHeight     uint64        `json:"closing_height"`
	StatementDigest   []byte        `json:"statement_digest"`
}

func ValidateHandoffFenceRecord(record HandoffFenceRecord) error {
	if err := record.OldDomain.Validate(); err != nil {
		return err
	}
	if record.TransitionVersion == 0 || record.ActivationRank == 0 || record.ClosingHeight == 0 || len(record.StatementDigest) != sha256.Size {
		return errors.New("handoff fence record is incomplete")
	}
	return nil
}

// DomainSigningBytes authenticates both the complete key domain and the
// semantic purpose. Payloads from different certificate classes cannot be
// reinterpreted even when their raw bytes happen to match.
func DomainSigningBytes(domain SigningDomain, purpose SigningPurpose, payload []byte) ([]byte, error) {
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateSigningPurpose(purpose); err != nil {
		return nil, err
	}
	purposeBytes := []byte(purpose)
	if len(purposeBytes) > 0xffff {
		return nil, errors.New("signing purpose is too long")
	}
	payloadDigest := sha256.Sum256(payload)
	buf := bytes.NewBuffer(make([]byte, 0, len(signingDomainProtocol)+2+len(purposeBytes)+64))
	buf.WriteString(signingDomainProtocol)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(purposeBytes)))
	buf.Write(purposeBytes)
	_ = binary.Write(buf, binary.BigEndian, domain.DeploymentVersion)
	_ = binary.Write(buf, binary.BigEndian, domain.ConfigID)
	_ = binary.Write(buf, binary.BigEndian, domain.Epoch)
	_ = binary.Write(buf, binary.BigEndian, domain.Lane)
	buf.Write(payloadDigest[:])
	return buf.Bytes(), nil
}

// DomainSignature carries the signer and exact domain alongside a raw
// signature. Verifiers still compare the expected domain rather than trusting
// these self-described fields.
type DomainSignature struct {
	SignerID  uint64         `json:"signer_id"`
	Domain    SigningDomain  `json:"domain"`
	Purpose   SigningPurpose `json:"purpose"`
	Signature Signature      `json:"signature"`
}

type ReplicaKeyState uint8

const (
	KeyStateUnknown ReplicaKeyState = iota
	KeyStateInstalledVoting
	KeyStateCompromised
	KeyStateCuredNonVoting
	KeyStateStateSynced
	KeyStateRekeyCertified
	KeyStateHistoricalOnly
)

func (s ReplicaKeyState) String() string {
	switch s {
	case KeyStateInstalledVoting:
		return "InstalledVoting"
	case KeyStateCompromised:
		return "Compromised"
	case KeyStateCuredNonVoting:
		return "CuredNonVoting"
	case KeyStateStateSynced:
		return "StateSynced"
	case KeyStateRekeyCertified:
		return "RekeyCertified"
	case KeyStateHistoricalOnly:
		return "HistoricalOnly"
	default:
		return "Unknown"
	}
}

// RecoveryCertificate binds clean recovery evidence to old and successor key
// domains. Real secure erasure and clean boot remain deployment assumptions;
// software validates only this authority-bearing evidence.
type RecoveryCertificate struct {
	IdentityID            uint64        `json:"identity_id"`
	OldDomain             SigningDomain `json:"old_domain"`
	NewDomain             SigningDomain `json:"new_domain"`
	StateSyncDigest       []byte        `json:"state_sync_digest"`
	OldKeyDigest          []byte        `json:"old_key_digest"`
	NewKeyDigest          []byte        `json:"new_key_digest"`
	AuthorizationQCDigest []byte        `json:"authorization_qc_digest"`
	GBCDigest             []byte        `json:"gbc_digest"`
	RecoveryNonce         []byte        `json:"recovery_nonce"`
	IssuerKeyID           string        `json:"issuer_key_id"`
	Signature             Signature     `json:"signature"`
}

type recoveryCertificatePayload struct {
	Domain                string        `json:"domain"`
	IdentityID            uint64        `json:"identity_id"`
	OldDomain             SigningDomain `json:"old_domain"`
	NewDomain             SigningDomain `json:"new_domain"`
	StateSyncDigest       []byte        `json:"state_sync_digest"`
	OldKeyDigest          []byte        `json:"old_key_digest"`
	NewKeyDigest          []byte        `json:"new_key_digest"`
	AuthorizationQCDigest []byte        `json:"authorization_qc_digest"`
	GBCDigest             []byte        `json:"gbc_digest"`
	RecoveryNonce         []byte        `json:"recovery_nonce"`
	IssuerKeyID           string        `json:"issuer_key_id"`
}

func validateRecoveryShape(c RecoveryCertificate) error {
	if !c.NewDomain.IsSuccessorOf(c.OldDomain) {
		return errors.New("recovery certificate has invalid identity or domain transition")
	}
	for name, digest := range map[string][]byte{
		"state sync": c.StateSyncDigest, "old key": c.OldKeyDigest,
		"new key": c.NewKeyDigest, "authorization QC": c.AuthorizationQCDigest,
		"GBC": c.GBCDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("recovery certificate %s digest has size %d", name, len(digest))
		}
	}
	if len(c.RecoveryNonce) < minimumRecoveryNonceByteSize {
		return errors.New("recovery certificate nonce is too short")
	}
	if strings.TrimSpace(c.IssuerKeyID) == "" || strings.TrimSpace(c.IssuerKeyID) != c.IssuerKeyID {
		return errors.New("recovery certificate issuer key ID is invalid")
	}
	return nil
}

func RecoveryCertificateSigningBytes(c RecoveryCertificate) ([]byte, error) {
	if err := validateRecoveryShape(c); err != nil {
		return nil, err
	}
	return json.Marshal(recoveryCertificatePayload{
		Domain: recoveryCertificateDomain, IdentityID: c.IdentityID,
		OldDomain: c.OldDomain, NewDomain: c.NewDomain,
		StateSyncDigest:       append([]byte(nil), c.StateSyncDigest...),
		OldKeyDigest:          append([]byte(nil), c.OldKeyDigest...),
		NewKeyDigest:          append([]byte(nil), c.NewKeyDigest...),
		AuthorizationQCDigest: append([]byte(nil), c.AuthorizationQCDigest...),
		GBCDigest:             append([]byte(nil), c.GBCDigest...),
		RecoveryNonce:         append([]byte(nil), c.RecoveryNonce...), IssuerKeyID: c.IssuerKeyID,
	})
}

func SignRecoveryCertificate(c *RecoveryCertificate, privateKey ed25519.PrivateKey) error {
	if c == nil {
		return errors.New("recovery certificate is nil")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("recovery authority private key has invalid size")
	}
	payload, err := RecoveryCertificateSigningBytes(*c)
	if err != nil {
		return err
	}
	c.Signature = ed25519.Sign(privateKey, payload)
	return nil
}

func VerifyRecoveryCertificate(c RecoveryCertificate, authorities map[string]ed25519.PublicKey) bool {
	if len(c.Signature) != ed25519.SignatureSize {
		return false
	}
	payload, err := RecoveryCertificateSigningBytes(c)
	if err != nil {
		return false
	}
	publicKey, ok := authorities[c.IssuerKeyID]
	return ok && len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(publicKey, payload, c.Signature)
}

func RecoveryCertificateDigest(c RecoveryCertificate) [32]byte {
	payload, err := RecoveryCertificateSigningBytes(c)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(append(payload, c.Signature...))
}

// EpochKeyCertificate authorizes exactly one new public key after recovery.
// It binds the same QC/GBC evidence and nonce as RecoveryCertificate.
type EpochKeyCertificate struct {
	IdentityID    uint64        `json:"identity_id"`
	PublicKey     PublicKey     `json:"public_key"`
	OldDomain     SigningDomain `json:"old_domain"`
	NewDomain     SigningDomain `json:"new_domain"`
	RecoveryNonce []byte        `json:"recovery_nonce"`
	// StateSyncDigest binds the key to a concrete, quorum-certified snapshot.
	// RecoveryDigest is present only for a cured identity; a fresh/carry-over
	// successor key uses an empty recovery digest and is installed through the
	// non-recovery provisioning path.
	StateSyncDigest       []byte    `json:"state_sync_digest"`
	RecoveryDigest        []byte    `json:"recovery_digest,omitempty"`
	AuthorizationQCDigest []byte    `json:"authorization_qc_digest"`
	GBCDigest             []byte    `json:"gbc_digest"`
	IssuerKeyID           string    `json:"issuer_key_id"`
	Signature             Signature `json:"signature"`
}

type epochKeyCertificatePayload struct {
	Domain                string        `json:"domain"`
	IdentityID            uint64        `json:"identity_id"`
	PublicKey             []byte        `json:"public_key"`
	OldDomain             SigningDomain `json:"old_domain"`
	NewDomain             SigningDomain `json:"new_domain"`
	RecoveryNonce         []byte        `json:"recovery_nonce"`
	StateSyncDigest       []byte        `json:"state_sync_digest"`
	RecoveryDigest        []byte        `json:"recovery_digest,omitempty"`
	AuthorizationQCDigest []byte        `json:"authorization_qc_digest"`
	GBCDigest             []byte        `json:"gbc_digest"`
	IssuerKeyID           string        `json:"issuer_key_id"`
}

func validateEpochKeyShape(c EpochKeyCertificate) error {
	if len(c.PublicKey) != ed25519.PublicKeySize || !c.NewDomain.IsSuccessorOf(c.OldDomain) {
		return errors.New("epoch key certificate has invalid identity, public key, or domain transition")
	}
	for name, digest := range map[string][]byte{
		"state sync": c.StateSyncDigest, "authorization QC": c.AuthorizationQCDigest, "GBC": c.GBCDigest,
	} {
		if len(digest) != sha256.Size {
			return fmt.Errorf("epoch key certificate %s digest has size %d", name, len(digest))
		}
	}
	if len(c.RecoveryDigest) != 0 && len(c.RecoveryDigest) != sha256.Size {
		return fmt.Errorf("epoch key certificate recovery digest has size %d", len(c.RecoveryDigest))
	}
	if len(c.RecoveryNonce) < minimumRecoveryNonceByteSize {
		return errors.New("epoch key certificate nonce is too short")
	}
	if strings.TrimSpace(c.IssuerKeyID) == "" || strings.TrimSpace(c.IssuerKeyID) != c.IssuerKeyID {
		return errors.New("epoch key certificate issuer key ID is invalid")
	}
	return nil
}

func EpochKeyCertificateSigningBytes(c EpochKeyCertificate) ([]byte, error) {
	if err := validateEpochKeyShape(c); err != nil {
		return nil, err
	}
	return json.Marshal(epochKeyCertificatePayload{
		Domain: epochKeyCertificateDomain, IdentityID: c.IdentityID,
		PublicKey: append([]byte(nil), c.PublicKey...), OldDomain: c.OldDomain, NewDomain: c.NewDomain,
		RecoveryNonce: append([]byte(nil), c.RecoveryNonce...), StateSyncDigest: append([]byte(nil), c.StateSyncDigest...),
		RecoveryDigest:        append([]byte(nil), c.RecoveryDigest...),
		AuthorizationQCDigest: append([]byte(nil), c.AuthorizationQCDigest...),
		GBCDigest:             append([]byte(nil), c.GBCDigest...), IssuerKeyID: c.IssuerKeyID,
	})
}

func SignEpochKeyCertificate(c *EpochKeyCertificate, privateKey ed25519.PrivateKey) error {
	if c == nil {
		return errors.New("epoch key certificate is nil")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return errors.New("epoch key authority private key has invalid size")
	}
	payload, err := EpochKeyCertificateSigningBytes(*c)
	if err != nil {
		return err
	}
	c.Signature = ed25519.Sign(privateKey, payload)
	return nil
}

func VerifyEpochKeyCertificate(c EpochKeyCertificate, authorities map[string]ed25519.PublicKey) bool {
	if len(c.Signature) != ed25519.SignatureSize {
		return false
	}
	payload, err := EpochKeyCertificateSigningBytes(c)
	if err != nil {
		return false
	}
	publicKey, ok := authorities[c.IssuerKeyID]
	return ok && len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(publicKey, payload, c.Signature)
}
