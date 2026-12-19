package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"evolvbft/evolvbft/types"
)

type CommitteeRotationPublicKey struct {
	NodeID       uint64 `json:"node_id"`
	PublicKeyHex string `json:"public_key_hex"`
}

// CommitteeRotationRecord is carried by an old-committee-certified GBC entry.
// The target digest binds version, identities, and fault bound; public keys
// close the runtime signature-verification boundary for the successor.
type CommitteeRotationRecord struct {
	TargetVersion              uint64                       `json:"target_version"`
	MemberIDs                  []uint64                     `json:"member_ids"`
	Faults                     int                          `json:"faults"`
	TargetDigestHex            string                       `json:"target_digest_hex"`
	PublicKeys                 []CommitteeRotationPublicKey `json:"public_keys"`
	PredecessorHeight          uint64                       `json:"predecessor_height,omitempty"`
	PredecessorPrefixDigestHex string                       `json:"predecessor_prefix_digest_hex,omitempty"`
	// Certified runtimes additionally carry every authority-signed successor
	// key, the old-committee state-sync quorum statement it is bound to, and
	// recovery evidence for identities whose predecessor key was exposed.
	// Legacy structural tests may leave these slices empty; a certified Node
	// rejects such a rotation before changing its committee.
	EpochKeyCertificates  []types.EpochKeyCertificate  `json:"epoch_key_certificates,omitempty"`
	RecoveryCertificates  []types.RecoveryCertificate  `json:"recovery_certificates,omitempty"`
	StateSyncCertificates []types.StateSyncCertificate `json:"state_sync_certificates,omitempty"`
}

func NewCommitteeRotationRecord(old GBCCommitteeConfig, memberIDs []uint64, faults int, publicKeys map[uint64]ed25519.PublicKey) (CommitteeRotationRecord, error) {
	next, err := NewCommitteeConfig(old.Version+1, memberIDs, faults, nil)
	if err != nil {
		return CommitteeRotationRecord{}, err
	}
	record := CommitteeRotationRecord{
		TargetVersion:   next.Version,
		MemberIDs:       append([]uint64(nil), next.MemberIDs...),
		Faults:          next.Faults,
		TargetDigestHex: hex.EncodeToString(next.GenesisDigest),
		PublicKeys:      make([]CommitteeRotationPublicKey, 0, len(publicKeys)),
	}
	for id, publicKey := range publicKeys {
		if len(publicKey) != ed25519.PublicKeySize {
			return CommitteeRotationRecord{}, fmt.Errorf("gbc: target member %d has invalid public key", id)
		}
		record.PublicKeys = append(record.PublicKeys, CommitteeRotationPublicKey{NodeID: id, PublicKeyHex: hex.EncodeToString(publicKey)})
	}
	sort.Slice(record.PublicKeys, func(i, j int) bool { return record.PublicKeys[i].NodeID < record.PublicKeys[j].NodeID })
	if len(old.PublicKeys) > 0 && len(record.PublicKeys) != len(record.MemberIDs) {
		return CommitteeRotationRecord{}, errors.New("gbc: certified runtime rotation must provide every successor public key")
	}
	if _, err := record.committee(len(old.PublicKeys) > 0); err != nil {
		return CommitteeRotationRecord{}, err
	}
	return record, nil
}

// NewCertifiedCommitteeRotationRecord builds the self-contained rotation
// payload required by a domain-bound runtime. Cryptographic signatures are
// re-verified against the installed registries by Node at commit and restart;
// this constructor enforces the cross-certificate shape and key equality.
func NewCertifiedCommitteeRotationRecord(
	old GBCCommitteeConfig,
	memberIDs []uint64,
	faults int,
	publicKeys map[uint64]ed25519.PublicKey,
	predecessorHeight uint64,
	predecessorPrefixDigest []byte,
	epochKeys []types.EpochKeyCertificate,
	recoveries []types.RecoveryCertificate,
	stateSync []types.StateSyncCertificate,
) (CommitteeRotationRecord, error) {
	record, err := NewCommitteeRotationRecord(old, memberIDs, faults, publicKeys)
	if err != nil {
		return CommitteeRotationRecord{}, err
	}
	if len(predecessorPrefixDigest) != sha256.Size {
		return CommitteeRotationRecord{}, errors.New("gbc: certified rotation has an invalid predecessor prefix digest")
	}
	record.PredecessorHeight = predecessorHeight
	record.PredecessorPrefixDigestHex = hex.EncodeToString(predecessorPrefixDigest)
	record.EpochKeyCertificates = append([]types.EpochKeyCertificate(nil), epochKeys...)
	record.RecoveryCertificates = append([]types.RecoveryCertificate(nil), recoveries...)
	record.StateSyncCertificates = append([]types.StateSyncCertificate(nil), stateSync...)
	if err := record.validateCertifiedBundle(old.Version); err != nil {
		return CommitteeRotationRecord{}, err
	}
	return record, nil
}

func (r CommitteeRotationRecord) Marshal() ([]byte, error) {
	committee, err := r.committee(len(r.PublicKeys) > 0)
	if err != nil {
		return nil, err
	}
	r.MemberIDs = append([]uint64(nil), committee.MemberIDs...)
	r.TargetDigestHex = hex.EncodeToString(committee.GenesisDigest)
	sort.Slice(r.PublicKeys, func(i, j int) bool { return r.PublicKeys[i].NodeID < r.PublicKeys[j].NodeID })
	if len(r.EpochKeyCertificates) > 0 || len(r.RecoveryCertificates) > 0 || len(r.StateSyncCertificates) > 0 {
		if err := r.validateCertifiedBundle(r.TargetVersion - 1); err != nil {
			return nil, err
		}
	}
	return json.Marshal(r)
}

func DecodeCommitteeRotationRecord(payload []byte, requirePublicKeys bool) (CommitteeRotationRecord, GBCCommitteeConfig, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var record CommitteeRotationRecord
	if err := decoder.Decode(&record); err != nil {
		return CommitteeRotationRecord{}, GBCCommitteeConfig{}, fmt.Errorf("gbc: decode committee rotation: %w", err)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return CommitteeRotationRecord{}, GBCCommitteeConfig{}, err
	}
	committee, err := record.committee(requirePublicKeys)
	if err != nil {
		return CommitteeRotationRecord{}, GBCCommitteeConfig{}, err
	}
	if len(record.EpochKeyCertificates) > 0 || len(record.RecoveryCertificates) > 0 || len(record.StateSyncCertificates) > 0 {
		if err := record.validateCertifiedBundle(record.TargetVersion - 1); err != nil {
			return CommitteeRotationRecord{}, GBCCommitteeConfig{}, err
		}
	}
	canonical, err := NewCommitteeRotationRecord(GBCCommitteeConfig{Version: record.TargetVersion - 1}, committee.MemberIDs, committee.Faults, publicKeysAsEd25519(committee.PublicKeys))
	if err == nil {
		record.MemberIDs = canonical.MemberIDs
		record.PublicKeys = canonical.PublicKeys
		record.TargetDigestHex = canonical.TargetDigestHex
	}
	return record, committee, nil
}

func (r CommitteeRotationRecord) validateCertifiedBundle(oldVersion uint64) error {
	if r.TargetVersion != oldVersion+1 || len(r.MemberIDs) == 0 {
		return errors.New("gbc: certified rotation does not follow its predecessor")
	}
	if len(r.EpochKeyCertificates) != len(r.MemberIDs) || len(r.StateSyncCertificates) != len(r.MemberIDs) {
		return errors.New("gbc: certified rotation must carry one epoch key and state-sync certificate per successor member")
	}
	predecessorPrefixDigest, err := hex.DecodeString(r.PredecessorPrefixDigestHex)
	if err != nil || len(predecessorPrefixDigest) != sha256.Size {
		return errors.New("gbc: certified rotation has an invalid predecessor prefix digest")
	}
	publicKeys := make(map[uint64][]byte, len(r.PublicKeys))
	for _, publicKey := range r.PublicKeys {
		decoded, err := hex.DecodeString(publicKey.PublicKeyHex)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return fmt.Errorf("gbc: certified rotation has invalid public key for %d", publicKey.NodeID)
		}
		publicKeys[publicKey.NodeID] = decoded
	}
	members := make(map[uint64]struct{}, len(r.MemberIDs))
	for _, identityID := range r.MemberIDs {
		members[identityID] = struct{}{}
	}
	recoveryByIdentity := make(map[uint64]types.RecoveryCertificate, len(r.RecoveryCertificates))
	for _, recovery := range r.RecoveryCertificates {
		if _, duplicate := recoveryByIdentity[recovery.IdentityID]; duplicate {
			return fmt.Errorf("gbc: duplicate recovery certificate for %d", recovery.IdentityID)
		}
		recoveryByIdentity[recovery.IdentityID] = recovery
	}
	syncByIdentity := make(map[uint64]types.StateSyncCertificate, len(r.StateSyncCertificates))
	var commonSnapshotDigest []byte
	for _, certificate := range r.StateSyncCertificates {
		v2, err := certificate.V2Certificate()
		if err != nil {
			return fmt.Errorf("gbc: state-sync certificate is not an explicit V2 object: %w", err)
		}
		if err := types.ValidateStateSyncCertificateV2Shape(v2); err != nil {
			return fmt.Errorf("gbc: state-sync certificate V2 shape: %w", err)
		}
		statement := v2.Statement
		if _, duplicate := syncByIdentity[statement.TargetIdentity]; duplicate {
			return fmt.Errorf("gbc: duplicate state-sync certificate for %d", statement.TargetIdentity)
		}
		if statement.TransitionVersion != r.TargetVersion || statement.OldDomain.ConfigID != oldVersion || statement.NewDomain.ConfigID != r.TargetVersion {
			return fmt.Errorf("gbc: state-sync certificate for %d is bound to another rotation", statement.TargetIdentity)
		}
		// StateRoot is the application state root and may legitimately differ
		// from the ordered-log prefix.  The GBC rotation record is bound to the
		// latter through the dedicated V2 PredecessorPrefixDigest field; checking
		// StateRoot here would reject valid snapshots and, worse, would leave the
		// actual prefix binding unchecked.
		if statement.CommittedHeight != r.PredecessorHeight || !bytes.Equal(statement.PredecessorPrefixDigest, predecessorPrefixDigest) {
			return fmt.Errorf("gbc: state-sync certificate for %d is not bound to the predecessor committed prefix", statement.TargetIdentity)
		}
		if commonSnapshotDigest == nil {
			commonSnapshotDigest = append([]byte(nil), statement.SnapshotDigest...)
		} else if !bytes.Equal(commonSnapshotDigest, statement.SnapshotDigest) {
			return errors.New("gbc: certified rotation successor members name different snapshot digests")
		}
		syncByIdentity[statement.TargetIdentity] = certificate
	}
	seenKeys := make(map[uint64]struct{}, len(r.EpochKeyCertificates))
	for _, epochKey := range r.EpochKeyCertificates {
		if _, member := members[epochKey.IdentityID]; !member {
			return fmt.Errorf("gbc: epoch key identity %d is outside the successor committee", epochKey.IdentityID)
		}
		if _, duplicate := seenKeys[epochKey.IdentityID]; duplicate {
			return fmt.Errorf("gbc: duplicate epoch key certificate for %d", epochKey.IdentityID)
		}
		seenKeys[epochKey.IdentityID] = struct{}{}
		if epochKey.OldDomain.ConfigID != oldVersion || epochKey.NewDomain.ConfigID != r.TargetVersion || !epochKey.NewDomain.IsSuccessorOf(epochKey.OldDomain) {
			return fmt.Errorf("gbc: epoch key for %d is bound to another committee domain", epochKey.IdentityID)
		}
		if !bytes.Equal(publicKeys[epochKey.IdentityID], epochKey.PublicKey) {
			return fmt.Errorf("gbc: epoch key for %d differs from the certified committee key", epochKey.IdentityID)
		}
		stateSync, ok := syncByIdentity[epochKey.IdentityID]
		if !ok {
			return fmt.Errorf("gbc: epoch key for %d has no state-sync certificate", epochKey.IdentityID)
		}
		stateSyncDigest := types.StateSyncCertificateDigest(stateSync)
		if !bytes.Equal(stateSyncDigest[:], epochKey.StateSyncDigest) {
			return fmt.Errorf("gbc: epoch key for %d is not bound to its state-sync certificate", epochKey.IdentityID)
		}
		recovery, hasRecovery := recoveryByIdentity[epochKey.IdentityID]
		if len(epochKey.RecoveryDigest) == 0 {
			if hasRecovery {
				return fmt.Errorf("gbc: non-recovery epoch key for %d carries unexpected recovery evidence", epochKey.IdentityID)
			}
			continue
		}
		if !hasRecovery {
			return fmt.Errorf("gbc: recovered epoch key for %d lacks recovery evidence", epochKey.IdentityID)
		}
		recoveryDigest := types.RecoveryCertificateDigest(recovery)
		if !bytes.Equal(recoveryDigest[:], epochKey.RecoveryDigest) {
			return fmt.Errorf("gbc: epoch key for %d binds a different recovery certificate", epochKey.IdentityID)
		}
	}
	if len(seenKeys) != len(members) {
		return errors.New("gbc: certified rotation key set does not cover the successor committee")
	}
	return nil
}

func (r CommitteeRotationRecord) committee(requirePublicKeys bool) (GBCCommitteeConfig, error) {
	if r.TargetVersion == 0 {
		return GBCCommitteeConfig{}, errors.New("gbc: target committee version is zero")
	}
	digest, err := hex.DecodeString(r.TargetDigestHex)
	if err != nil {
		return GBCCommitteeConfig{}, fmt.Errorf("gbc: decode target committee digest: %w", err)
	}
	committee, err := NewCommitteeConfig(r.TargetVersion, r.MemberIDs, r.Faults, digest)
	if err != nil {
		return GBCCommitteeConfig{}, err
	}
	keys := make(map[uint64][]byte, len(r.PublicKeys))
	for _, record := range r.PublicKeys {
		if _, duplicate := keys[record.NodeID]; duplicate {
			return GBCCommitteeConfig{}, fmt.Errorf("gbc: duplicate target public key for member %d", record.NodeID)
		}
		decoded, err := hex.DecodeString(record.PublicKeyHex)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return GBCCommitteeConfig{}, fmt.Errorf("gbc: invalid target public key for member %d", record.NodeID)
		}
		keys[record.NodeID] = decoded
	}
	if requirePublicKeys && len(keys) != len(committee.MemberIDs) {
		return GBCCommitteeConfig{}, errors.New("gbc: target public-key set does not cover the successor committee")
	}
	if len(keys) > 0 {
		if err := committee.SetPublicKeys(keys); err != nil {
			return GBCCommitteeConfig{}, err
		}
	}
	return committee, nil
}

func prepareCommitteeRotation(old GBCCommitteeConfig, entry Entry) (GBCCommitteeConfig, error) {
	return prepareCommitteeRotationWithVerifier(old, entry, verifierForCommittee(old))
}

func prepareCommitteeRotationWithVerifier(old GBCCommitteeConfig, entry Entry, verifier AttestationVerifier) (GBCCommitteeConfig, error) {
	if entry.Type != EntryCommitteeRotation {
		return GBCCommitteeConfig{}, errors.New("gbc: entry is not a committee rotation")
	}
	record, target, err := DecodeCommitteeRotationRecord(entry.Payload, len(old.PublicKeys) > 0)
	if err != nil {
		return GBCCommitteeConfig{}, err
	}
	if record.TargetVersion != old.Version+1 {
		return GBCCommitteeConfig{}, fmt.Errorf("gbc: target committee version %d does not follow %d", record.TargetVersion, old.Version)
	}
	certificate, err := commitCertificateFromEntryWithVerifier(old, entry, verifier)
	if err != nil {
		return GBCCommitteeConfig{}, err
	}
	certificate.TargetCommitteeVersion = target.Version
	certificate.TargetCommitteeDigest = append([]byte(nil), target.GenesisDigest...)
	rotated, err := RotateCommittee(old, target.MemberIDs, target.Faults, certificate)
	if err != nil {
		return GBCCommitteeConfig{}, err
	}
	if len(target.PublicKeys) > 0 {
		if err := rotated.SetPublicKeys(target.PublicKeys); err != nil {
			return GBCCommitteeConfig{}, err
		}
	}
	return rotated, nil
}

func commitCertificateFromEntry(committee GBCCommitteeConfig, entry Entry) (GBCCommitCertificate, error) {
	return commitCertificateFromEntryWithVerifier(committee, entry, verifierForCommittee(committee))
}

func commitCertificateFromEntryWithVerifier(committee GBCCommitteeConfig, entry Entry, verifier AttestationVerifier) (GBCCommitCertificate, error) {
	if entry.CommitteeVersion != committee.Version || entry.Lane != GBCLane {
		return GBCCommitCertificate{}, errors.New("gbc: entry is not bound to the predecessor committee")
	}
	if err := verifyEntryWith(len(committee.MemberIDs), committee.Quorum, memberSet(committee.MemberIDs), verifier, entry, true, true); err != nil {
		return GBCCommitCertificate{}, err
	}
	digest := commitDigestForEntry(entry)
	payloadDigest := sha256.Sum256(entry.Payload)
	signers := make([]uint64, 0, len(entry.CommitAttestations))
	signatures := make(map[uint64][]byte, len(entry.CommitAttestations))
	for _, attestation := range entry.CommitAttestations {
		signers = append(signers, attestation.SignerID)
		signatures[attestation.SignerID] = append([]byte(nil), attestation.Signature...)
	}
	sort.Slice(signers, func(i, j int) bool { return signers[i] < signers[j] })
	return GBCCommitCertificate{
		DeploymentVersion: entry.DeploymentVersion,
		Epoch:             entry.Epoch,
		CommitteeVersion:  entry.CommitteeVersion,
		MetadataHeight:    entry.Height,
		MetadataView:      entry.View,
		EntryType:         string(entry.Type),
		Payload:           append([]byte(nil), entry.Payload...),
		Lane:              entry.Lane,
		Digest:            append([]byte(nil), digest[:]...),
		PayloadDigest:     append([]byte(nil), payloadDigest[:]...),
		Signers:           signers,
		Signatures:        signatures,
		Quorum:            committee.Quorum,
	}, nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return fmt.Errorf("gbc: decode trailing rotation payload: %w", err)
	}
	return errors.New("gbc: rotation payload contains trailing JSON")
}

func publicKeysAsEd25519(keys map[uint64][]byte) map[uint64]ed25519.PublicKey {
	out := make(map[uint64]ed25519.PublicKey, len(keys))
	for id, key := range keys {
		out[id] = append(ed25519.PublicKey(nil), key...)
	}
	return out
}
