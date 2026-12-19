package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

const handoffFenceCertificateProtocol = "evolvbft/handoff-fence-certificate/v1"

// HandoffFenceCertificate is an old-domain quorum whose correct signers have
// durably and irreversibly stopped producing predecessor consensus messages.
// It is formed only after the independent GBC has committed the exact
// membership payload and before any successor voting key is activated.
type HandoffFenceCertificate struct {
	Statement  types.HandoffFenceStatement `json:"statement"`
	Signatures []types.DomainSignature     `json:"signatures"`
	Quorum     int                         `json:"quorum"`
}

// HandoffFenceAuthority forms one old-domain quorum certificate. A production
// implementation must not sign a network request until the local ordered
// coordinator has independently authorized the exact statement.
type HandoffFenceAuthority interface {
	Certify(statement types.HandoffFenceStatement, oldMembers []uint64, expectedQuorum int, registry *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error)
}

type HandoffFenceAuthorityFunc func(types.HandoffFenceStatement, []uint64, int, *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error)

func (f HandoffFenceAuthorityFunc) Certify(statement types.HandoffFenceStatement, oldMembers []uint64, expectedQuorum int, registry *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
	if f == nil {
		return HandoffFenceCertificate{}, errors.New("reconfig: handoff fence authority is unavailable")
	}
	return f(statement, oldMembers, expectedQuorum, registry)
}

type handoffFenceCertificatePayload struct {
	Protocol   string                      `json:"protocol"`
	Statement  types.HandoffFenceStatement `json:"statement"`
	Signatures []types.DomainSignature     `json:"signatures"`
	Quorum     int                         `json:"quorum"`
}

func cloneHandoffFenceCertificate(certificate HandoffFenceCertificate) HandoffFenceCertificate {
	certificate.Statement = cloneHandoffFenceStatement(certificate.Statement)
	certificate.Signatures = cloneDomainSignatures(certificate.Signatures)
	return certificate
}

func cloneHandoffFenceStatement(statement types.HandoffFenceStatement) types.HandoffFenceStatement {
	statement.TransitionDigest = append([]byte(nil), statement.TransitionDigest...)
	statement.ClosingQCDigest = append([]byte(nil), statement.ClosingQCDigest...)
	statement.GBCPayloadDigest = append([]byte(nil), statement.GBCPayloadDigest...)
	statement.GBCCertificateDigest = append([]byte(nil), statement.GBCCertificateDigest...)
	statement.StateRoot = append([]byte(nil), statement.StateRoot...)
	statement.SnapshotSetDigest = append([]byte(nil), statement.SnapshotSetDigest...)
	statement.AuthorityStateDigest = append([]byte(nil), statement.AuthorityStateDigest...)
	statement.TargetValidatorSetDigest = append([]byte(nil), statement.TargetValidatorSetDigest...)
	return statement
}

func canonicalHandoffFenceCertificateBytes(certificate HandoffFenceCertificate) ([]byte, error) {
	if err := validateHandoffFenceCertificateShape(certificate); err != nil {
		return nil, err
	}
	canonical := cloneHandoffFenceCertificate(certificate)
	sort.Slice(canonical.Signatures, func(i, j int) bool {
		return canonical.Signatures[i].SignerID < canonical.Signatures[j].SignerID
	})
	return json.Marshal(handoffFenceCertificatePayload{
		Protocol: handoffFenceCertificateProtocol, Statement: canonical.Statement,
		Signatures: canonical.Signatures, Quorum: canonical.Quorum,
	})
}

func HandoffFenceCertificateDigest(certificate HandoffFenceCertificate) [32]byte {
	payload, err := canonicalHandoffFenceCertificateBytes(certificate)
	if err != nil {
		return [32]byte{}
	}
	return sha256.Sum256(payload)
}

func validateHandoffFenceCertificateShape(certificate HandoffFenceCertificate) error {
	if err := types.ValidateHandoffFenceStatement(certificate.Statement); err != nil {
		return err
	}
	if certificate.Quorum <= 0 || len(certificate.Signatures) < certificate.Quorum {
		return errors.New("reconfig: handoff fence certificate lacks a quorum")
	}
	seen := make(map[uint64]struct{}, len(certificate.Signatures))
	for _, signature := range certificate.Signatures {
		if signature.Domain != certificate.Statement.OldDomain || signature.Purpose != types.SigningPurposeHandoffFence || len(signature.Signature) == 0 {
			return errors.New("reconfig: handoff fence share has the wrong domain or purpose")
		}
		if _, duplicate := seen[signature.SignerID]; duplicate {
			return errors.New("reconfig: handoff fence certificate duplicates a signer")
		}
		seen[signature.SignerID] = struct{}{}
	}
	return nil
}

// VerifyHandoffFenceCertificate requires exactly the old installed membership
// and its certified quorum. Historical verification is intentional: the
// durable signer fence is installed before a share is released, so the old
// key is no longer voting-active when a completed certificate is rechecked.
func VerifyHandoffFenceCertificate(registry *ebcrypto.KeyRegistry, certificate HandoffFenceCertificate, oldMembers []uint64, expectedQuorum int) bool {
	if registry == nil || expectedQuorum <= 0 || certificate.Quorum != expectedQuorum || validateHandoffFenceCertificateShape(certificate) != nil {
		return false
	}
	allowed := setOf(oldMembers)
	if len(allowed) != len(oldMembers) {
		return false
	}
	for _, signature := range certificate.Signatures {
		if _, member := allowed[signature.SignerID]; !member || !validHandoffFenceShare(registry, certificate.Statement, signature) {
			return false
		}
	}
	return len(certificate.Signatures) >= expectedQuorum
}

func validHandoffFenceShare(registry *ebcrypto.KeyRegistry, statement types.HandoffFenceStatement, signature types.DomainSignature) bool {
	if registry == nil || types.ValidateHandoffFenceStatement(statement) != nil || signature.Domain != statement.OldDomain || signature.Purpose != types.SigningPurposeHandoffFence {
		return false
	}
	payload, err := types.HandoffFenceStatementSigningBytes(statement)
	return err == nil && registry.VerifyHistorical(statement.OldDomain, types.SigningPurposeHandoffFence, payload, signature)
}

func decisionCertificateDigest(certificate DecisionCertificate) [32]byte {
	canonical := cloneDecisionCertificate(certificate)
	canonicalizeDecisionCertificate(&canonical)
	payload, _ := json.Marshal(canonical)
	return sha256.Sum256(payload)
}

func gbcCommitCertificateDigest(certificate GBCCommitCertificate) [32]byte {
	canonical := cloneGBCCert(certificate)
	sort.Slice(canonical.Signers, func(i, j int) bool { return canonical.Signers[i] < canonical.Signers[j] })
	type signatureEntry struct {
		IdentityID uint64 `json:"identity_id"`
		Signature  []byte `json:"signature"`
	}
	signatures := make([]signatureEntry, 0, len(canonical.Signatures))
	for identityID, signature := range canonical.Signatures {
		signatures = append(signatures, signatureEntry{IdentityID: identityID, Signature: append([]byte(nil), signature...)})
	}
	sort.Slice(signatures, func(i, j int) bool { return signatures[i].IdentityID < signatures[j].IdentityID })
	payload, _ := json.Marshal(struct {
		Certificate GBCCommitCertificate `json:"certificate"`
		Signatures  []signatureEntry     `json:"canonical_signatures"`
	}{Certificate: func() GBCCommitCertificate {
		canonical.Signatures = nil
		return canonical
	}(), Signatures: signatures})
	return sha256.Sum256(payload)
}

func stateSyncCertificateSetDigest(certificates []types.StateSyncCertificate) [32]byte {
	digests := make([][32]byte, len(certificates))
	for index, certificate := range certificates {
		digests[index] = types.StateSyncCertificateDigest(certificate)
	}
	sort.Slice(digests, func(i, j int) bool { return bytes.Compare(digests[i][:], digests[j][:]) < 0 })
	payload, _ := json.Marshal(digests)
	return sha256.Sum256(payload)
}

func buildHandoffFenceStatement(request ActivationRequest, authorityState []byte, gbcCertificate GBCCommitCertificate, tx Transition, evidence LaneActivationEvidence) (types.HandoffFenceStatement, error) {
	if err := request.Validate(); err != nil {
		return types.HandoffFenceStatement{}, err
	}
	if len(authorityState) == 0 || len(evidence.Preparation.StateSyncCertificates) == 0 || request.TargetValidatorSet == nil {
		return types.HandoffFenceStatement{}, errors.New("reconfig: handoff fence lacks authority, state-sync, or target-set evidence")
	}
	first, err := stateSyncCertificateViewOf(evidence.Preparation.StateSyncCertificates[0], true)
	if err != nil {
		return types.HandoffFenceStatement{}, err
	}
	for _, certificate := range evidence.Preparation.StateSyncCertificates {
		view, viewErr := stateSyncCertificateViewOf(certificate, true)
		if viewErr != nil {
			return types.HandoffFenceStatement{}, viewErr
		}
		if view.committedHeight != evidence.OldDecisionQC.Height || view.oldDomain != evidence.OldDecisionQC.Domain || view.newDomain != evidence.Preparation.Bridge.NewPrepareQC.Domain || !bytes.Equal(view.stateRoot, first.stateRoot) || !bytes.Equal(view.snapshotDigest, first.snapshotDigest) {
			return types.HandoffFenceStatement{}, errors.New("reconfig: handoff fence does not name one closing QC and synchronized snapshot")
		}
	}
	transitionDigest := CanonicalTransitionDigest(tx)
	closingQCDigest := decisionCertificateDigest(evidence.OldDecisionQC)
	gbcDigest := gbcCommitCertificateDigest(gbcCertificate)
	snapshotSetDigest := stateSyncCertificateSetDigest(evidence.Preparation.StateSyncCertificates)
	authorityDigest := sha256.Sum256(authorityState)
	targetDigest := request.TargetValidatorSet.Hash()
	statement := types.HandoffFenceStatement{
		TransitionVersion: request.TransitionVersion, ActivationRank: request.ActivationRank,
		ActivationHeight: request.ActivationHeight, ClosingHeight: evidence.OldDecisionQC.Height,
		OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID,
		OldDomain: evidence.OldDecisionQC.Domain, NewDomain: evidence.Preparation.Bridge.NewPrepareQC.Domain,
		TransitionDigest: transitionDigest[:], ClosingQCDigest: closingQCDigest[:],
		GBCPayloadDigest: append([]byte(nil), gbcCertificate.PayloadDigest...), GBCCertificateDigest: gbcDigest[:],
		StateRoot: append([]byte(nil), first.stateRoot...), SnapshotSetDigest: snapshotSetDigest[:],
		AuthorityStateDigest: authorityDigest[:], TargetValidatorSetDigest: append([]byte(nil), targetDigest...),
	}
	if err := types.ValidateHandoffFenceStatement(statement); err != nil {
		return types.HandoffFenceStatement{}, fmt.Errorf("reconfig: build handoff fence statement: %w", err)
	}
	return statement, nil
}

// handoffFenceMatchesActivation checks that the fence names the exact
// state-sync set carried by an activation certificate.  Production managers
// pass requireV2=true; the explicit compatibility constructor used by
// isolated legacy tests may pass false.  Keeping this mode at the manager
// boundary prevents a legacy fixture from weakening the production path.
func handoffFenceMatchesActivation(certificate HandoffFenceCertificate, tx Transition, activation ActivationCertificate, requireV2 bool) bool {
	if validateHandoffFenceCertificateShape(certificate) != nil || len(activation.StateSyncCertificates) == 0 {
		return false
	}
	statement := certificate.Statement
	transitionDigest := CanonicalTransitionDigest(tx)
	closingQCDigest := decisionCertificateDigest(activation.OldDecisionQC)
	gbcDigest := gbcCommitCertificateDigest(activation.GBC)
	snapshotSetDigest := stateSyncCertificateSetDigest(activation.StateSyncCertificates)
	first, err := stateSyncCertificateViewOf(activation.StateSyncCertificates[0], requireV2)
	if err != nil {
		return false
	}
	for _, certificate := range activation.StateSyncCertificates {
		view, viewErr := stateSyncCertificateViewOf(certificate, requireV2)
		if viewErr != nil || view.committedHeight != first.committedHeight || !bytes.Equal(view.stateRoot, first.stateRoot) {
			return false
		}
	}
	return statement.TransitionVersion == tx.Version && statement.OldConfigID == tx.OldConfigID && statement.NewConfigID == tx.NewConfigID &&
		statement.OldDomain == activation.OldDecisionQC.Domain && statement.NewDomain == activation.Bridge.NewPrepareQC.Domain &&
		statement.ClosingHeight == activation.OldDecisionQC.Height && statement.ClosingHeight == first.committedHeight &&
		bytes.Equal(statement.TransitionDigest, transitionDigest[:]) && bytes.Equal(statement.ClosingQCDigest, closingQCDigest[:]) &&
		bytes.Equal(statement.GBCPayloadDigest, activation.GBC.PayloadDigest) && bytes.Equal(statement.GBCCertificateDigest, gbcDigest[:]) &&
		bytes.Equal(statement.StateRoot, first.stateRoot) && bytes.Equal(statement.SnapshotSetDigest, snapshotSetDigest[:])
}

func handoffFenceMatchesClusterRecord(certificate HandoffFenceCertificate, request ActivationRequest, authorityState []byte, gbcCertificate GBCCommitCertificate, lane uint64) bool {
	if request.TargetValidatorSet == nil || len(authorityState) == 0 || certificate.Statement.OldDomain.Lane != lane || certificate.Statement.NewDomain.Lane != lane {
		return false
	}
	statement := certificate.Statement
	authorityDigest := sha256.Sum256(authorityState)
	targetDigest := request.TargetValidatorSet.Hash()
	gbcDigest := gbcCommitCertificateDigest(gbcCertificate)
	return statement.TransitionVersion == request.TransitionVersion && statement.ActivationRank == request.ActivationRank &&
		statement.ActivationHeight == request.ActivationHeight && statement.OldConfigID == request.OldConfigID && statement.NewConfigID == request.NewConfigID &&
		bytes.Equal(statement.AuthorityStateDigest, authorityDigest[:]) && bytes.Equal(statement.TargetValidatorSetDigest, targetDigest) &&
		bytes.Equal(statement.GBCPayloadDigest, gbcCertificate.PayloadDigest) && bytes.Equal(statement.GBCCertificateDigest, gbcDigest[:])
}

func handoffFenceCertificatesEqual(left, right HandoffFenceCertificate) bool {
	leftDigest := HandoffFenceCertificateDigest(left)
	rightDigest := HandoffFenceCertificateDigest(right)
	return leftDigest != ([32]byte{}) && leftDigest == rightDigest
}
