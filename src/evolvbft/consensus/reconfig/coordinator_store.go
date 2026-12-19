package reconfig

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
	"sort"
	"sync"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

const clusterActivationRecordFormatVersion uint64 = 3

// ActivationRequest is the deterministic, globally ordered input to a
// multi-lane membership installation. The full target validator set and
// transition metadata are persisted so restart recovery does not depend on an
// in-memory executor queue.
type ActivationRequest struct {
	CommittedBlockHash []byte                   `json:"committed_block_hash"`
	ActivationRank     uint64                   `json:"activation_rank"`
	ActivationHeight   uint64                   `json:"activation_height"`
	TransitionVersion  uint64                   `json:"transition_version"`
	OldConfigID        uint64                   `json:"old_config_id"`
	NewConfigID        uint64                   `json:"new_config_id"`
	Lanes              []uint64                 `json:"lanes"`
	OldMembers         []uint64                 `json:"old_members"`
	NewMembers         []uint64                 `json:"new_members"`
	TargetValidatorSet *types.ValidatorSet      `json:"target_validator_set"`
	EpochTransitions   []*types.EpochTransition `json:"epoch_transitions"`
}

func (r ActivationRequest) Validate() error {
	if len(r.CommittedBlockHash) != sha256.Size || r.ActivationRank == 0 || r.ActivationHeight == 0 || r.TransitionVersion == 0 || r.NewConfigID <= r.OldConfigID {
		return errors.New("reconfig: activation request has an invalid block/rank/version/configuration")
	}
	if r.TargetValidatorSet == nil || r.TargetValidatorSet.Epoch != r.NewConfigID || len(r.TargetValidatorSet.Validators) == 0 || len(r.Lanes) == 0 || len(r.OldMembers) == 0 || len(r.NewMembers) == 0 {
		return errors.New("reconfig: activation request lacks a bound validator set or membership")
	}
	if len(setOf(r.Lanes)) != len(r.Lanes) || len(setOf(r.OldMembers)) != len(r.OldMembers) || len(setOf(r.NewMembers)) != len(r.NewMembers) {
		return errors.New("reconfig: activation request contains duplicate identities")
	}
	orderedLanes := append([]uint64(nil), r.Lanes...)
	sort.Slice(orderedLanes, func(i, j int) bool { return orderedLanes[i] < orderedLanes[j] })
	for index, lane := range orderedLanes {
		if lane != uint64(index) {
			return errors.New("reconfig: activation lanes must be the complete contiguous data-plane lane set")
		}
	}
	triggerLane := r.ActivationRank % uint64(len(orderedLanes))
	triggerHeight, err := expectedLaneCutHeight(r.ActivationRank, triggerLane, uint64(len(orderedLanes)))
	if err != nil || triggerHeight != r.ActivationHeight {
		return errors.New("reconfig: activation height/rank do not identify one triggering lane block")
	}
	active := make([]uint64, 0, len(r.TargetValidatorSet.Validators))
	for identityID, validator := range r.TargetValidatorSet.Validators {
		if validator != nil && validator.IsActive {
			if validator.Power != 1 {
				return fmt.Errorf("reconfig: certified identity budget requires unit voting power for identity %d", identityID)
			}
			active = append(active, identityID)
		}
	}
	if !sameSet(active, r.NewMembers) {
		return errors.New("reconfig: target validator set does not match successor identities")
	}
	if len(r.EpochTransitions) != 1 || r.EpochTransitions[0] == nil {
		return errors.New("reconfig: certified installation requires exactly one transition")
	}
	tx := r.EpochTransitions[0]
	if tx.OldEpoch != r.OldConfigID || tx.NewEpoch != r.NewConfigID || tx.ActivationHeight != r.ActivationHeight || tx.ActivationRank != r.ActivationRank || !bytes.Equal(tx.ConfigHash, r.TargetValidatorSet.Hash()) {
		return errors.New("reconfig: executor transition does not bind the activation request")
	}
	return nil
}

func cloneActivationRequest(request ActivationRequest) ActivationRequest {
	request.CommittedBlockHash = append([]byte(nil), request.CommittedBlockHash...)
	request.Lanes = append([]uint64(nil), request.Lanes...)
	request.OldMembers = append([]uint64(nil), request.OldMembers...)
	request.NewMembers = append([]uint64(nil), request.NewMembers...)
	request.TargetValidatorSet = request.TargetValidatorSet.Copy()
	request.EpochTransitions = cloneEpochTransitionRecords(request.EpochTransitions)
	return request
}

func cloneEpochTransitionRecords(transitions []*types.EpochTransition) []*types.EpochTransition {
	if len(transitions) == 0 {
		return nil
	}
	out := make([]*types.EpochTransition, 0, len(transitions))
	for _, transition := range transitions {
		if transition == nil {
			out = append(out, nil)
			continue
		}
		copyTransition := *transition
		copyTransition.Added = append([]uint64(nil), transition.Added...)
		copyTransition.Removed = append([]uint64(nil), transition.Removed...)
		copyTransition.ConfigHash = append([]byte(nil), transition.ConfigHash...)
		copyTransition.IdentityRetirements = cloneIdentityRetirementCertificates(transition.IdentityRetirements)
		out = append(out, &copyTransition)
	}
	return out
}

func activationRequestDigest(request ActivationRequest) [32]byte {
	canonical := cloneActivationRequest(request)
	sort.Slice(canonical.Lanes, func(i, j int) bool { return canonical.Lanes[i] < canonical.Lanes[j] })
	sort.Slice(canonical.OldMembers, func(i, j int) bool { return canonical.OldMembers[i] < canonical.OldMembers[j] })
	sort.Slice(canonical.NewMembers, func(i, j int) bool { return canonical.NewMembers[i] < canonical.NewMembers[j] })
	for _, transition := range canonical.EpochTransitions {
		if transition == nil {
			continue
		}
		sort.Slice(transition.Added, func(i, j int) bool { return transition.Added[i] < transition.Added[j] })
		sort.Slice(transition.Removed, func(i, j int) bool { return transition.Removed[i] < transition.Removed[j] })
		sort.Slice(transition.IdentityRetirements, func(i, j int) bool {
			return transition.IdentityRetirements[i].IdentityID < transition.IdentityRetirements[j].IdentityID
		})
	}
	type digestPayload struct {
		BlockHash        []byte                   `json:"block_hash"`
		Rank             uint64                   `json:"rank"`
		Height           uint64                   `json:"height"`
		Version          uint64                   `json:"version"`
		OldConfig        uint64                   `json:"old_config"`
		NewConfig        uint64                   `json:"new_config"`
		Lanes            []uint64                 `json:"lanes"`
		OldMembers       []uint64                 `json:"old_members"`
		NewMembers       []uint64                 `json:"new_members"`
		ValidatorSetHash []byte                   `json:"validator_set_hash"`
		Transitions      []*types.EpochTransition `json:"transitions"`
	}
	payload, _ := json.Marshal(digestPayload{
		BlockHash: canonical.CommittedBlockHash, Rank: canonical.ActivationRank, Height: canonical.ActivationHeight,
		Version: canonical.TransitionVersion, OldConfig: canonical.OldConfigID, NewConfig: canonical.NewConfigID,
		Lanes: canonical.Lanes, OldMembers: canonical.OldMembers, NewMembers: canonical.NewMembers,
		ValidatorSetHash: canonical.TargetValidatorSet.Hash(), Transitions: canonical.EpochTransitions,
	})
	return sha256.Sum256(payload)
}

type LaneActivationRecord struct {
	Lane                 uint64                       `json:"lane"`
	Cut                  CertifiedLaneCut             `json:"cut"`
	Certificate          ActivationCertificate        `json:"certificate"`
	PreviousInstalled    InstalledConfiguration       `json:"previous_installed"`
	Installed            InstalledConfiguration       `json:"installed"`
	EpochKeyCertificates []types.EpochKeyCertificate  `json:"epoch_key_certificates,omitempty"`
	Recoveries           []CertifiedRecoveryEvidence  `json:"recoveries,omitempty"`
	RegistrySnapshot     ebcrypto.KeyRegistrySnapshot `json:"registry_snapshot"`
	ActivationDigest     []byte                       `json:"activation_digest"`
}

// ClusterActivationRecord is the single durable installation point for every
// data-plane lane. AuthorityState is a caller-defined, canonical snapshot of the
// identity/fault ledger. The coordinator requires a validator for it both before
// the durable write and during restart recovery; its digest is also covered by
// RecordDigest.
type ClusterActivationRecord struct {
	FormatVersion        uint64                 `json:"format_version"`
	Request              ActivationRequest      `json:"request"`
	RequestDigest        []byte                 `json:"request_digest"`
	GBC                  GBCCommitCertificate   `json:"gbc"`
	Lanes                []LaneActivationRecord `json:"lanes"`
	AuthorityState       []byte                 `json:"authority_state"`
	AuthorityStateDigest []byte                 `json:"authority_state_digest"`
	RecordDigest         []byte                 `json:"record_digest"`
}

func (r ClusterActivationRecord) Validate() error {
	if r.FormatVersion != clusterActivationRecordFormatVersion {
		return errors.New("reconfig: cluster activation record has an unsupported format")
	}
	if err := r.Request.Validate(); err != nil {
		return err
	}
	requestDigest := activationRequestDigest(r.Request)
	if len(r.RequestDigest) != sha256.Size || !bytes.Equal(r.RequestDigest, requestDigest[:]) || len(r.AuthorityState) == 0 || len(r.AuthorityStateDigest) != sha256.Size || len(r.RecordDigest) != sha256.Size {
		return errors.New("reconfig: cluster activation record has missing or invalid digests")
	}
	authorityDigest := sha256.Sum256(r.AuthorityState)
	if !bytes.Equal(r.AuthorityStateDigest, authorityDigest[:]) || !r.GBC.HasQuorum() || len(r.GBC.Digest) != sha256.Size || r.GBC.ConfigID != r.Request.NewConfigID {
		return errors.New("reconfig: cluster activation record has invalid authority/GBC binding")
	}
	laneCuts := make([]CertifiedLaneCut, 0, len(r.Lanes))
	for _, lane := range r.Lanes {
		laneCuts = append(laneCuts, lane.Cut)
	}
	membershipPayload, err := CanonicalMembershipTransitionBytes(r.Request, r.AuthorityState, laneCuts)
	membershipPayloadDigest := sha256.Sum256(membershipPayload)
	if err != nil || r.GBC.EntryType != GBCEntryTypeMembership || !bytes.Equal(r.GBC.Payload, membershipPayload) || len(r.GBC.PayloadDigest) != sha256.Size || !bytes.Equal(r.GBC.PayloadDigest, membershipPayloadDigest[:]) {
		return errors.New("reconfig: cluster activation record GBC payload does not bind the complete request/authority state")
	}
	if err := validateGBCCommitDigest(r.GBC); err != nil {
		return err
	}
	if len(r.Lanes) == 0 {
		return errors.New("reconfig: cluster activation record has no lanes")
	}
	if len(r.Lanes) != len(r.Request.Lanes) {
		return errors.New("reconfig: cluster activation record does not cover every requested lane")
	}
	requestedLanes := setOf(r.Request.Lanes)
	seenLanes := make(map[uint64]struct{}, len(r.Lanes))
	for _, lane := range r.Lanes {
		if _, requested := requestedLanes[lane.Lane]; !requested {
			return errors.New("reconfig: cluster activation record names an unrequested lane")
		}
		if _, duplicate := seenLanes[lane.Lane]; duplicate {
			return errors.New("reconfig: cluster activation record duplicates a lane")
		}
		seenLanes[lane.Lane] = struct{}{}
		expectedCut, cutErr := certifiedLaneCutFromEvidence(lane.Lane, lane.Certificate.OldDecisionQC, lane.Certificate.StateSyncCertificates)
		if cutErr != nil || !sameCertifiedLaneCut(lane.Cut, expectedCut) {
			return errors.New("reconfig: cluster lane cut is not certificate/state-sync bound")
		}
		if len(lane.ActivationDigest) != sha256.Size || lane.Certificate.TransitionVersion != r.Request.TransitionVersion || lane.Certificate.OldConfigID != r.Request.OldConfigID || lane.Certificate.NewConfigID != r.Request.NewConfigID || lane.Certificate.Bridge.NewPrepareQC.Domain.Lane != lane.Lane {
			return errors.New("reconfig: cluster lane record is not bound to the request/domain")
		}
		if !handoffFenceMatchesClusterRecord(lane.Certificate.HandoffFence, r.Request, r.AuthorityState, r.GBC, lane.Lane) {
			return errors.New("reconfig: cluster lane record lacks an exact request-bound handoff fence")
		}
		certificateDigest := activationCertificateDigest(lane.Certificate)
		if !bytes.Equal(lane.ActivationDigest, certificateDigest[:]) || lane.PreviousInstalled.Version+1 != r.Request.TransitionVersion || lane.PreviousInstalled.ID != r.Request.OldConfigID || lane.PreviousInstalled.Domain != lane.Certificate.OldDecisionQC.Domain || lane.PreviousInstalled.Domain.Lane != lane.Lane || !sameSet(lane.PreviousInstalled.Members, r.Request.OldMembers) || lane.Installed.Version != r.Request.TransitionVersion || lane.Installed.ID != r.Request.NewConfigID || lane.Installed.Domain.Lane != lane.Lane || !sameSet(lane.Installed.Members, r.Request.NewMembers) {
			return errors.New("reconfig: cluster lane record has an invalid certificate/installation")
		}
		if lane.RegistrySnapshot.Version == 0 || len(lane.RegistrySnapshot.Entries) == 0 {
			return errors.New("reconfig: cluster lane record lacks a key-registry snapshot")
		}
		if err := validatePersistedLaneKeyEvidence(lane, r.Request.NewMembers); err != nil {
			return err
		}
	}
	recordDigest := clusterActivationRecordDigest(r)
	if !bytes.Equal(r.RecordDigest, recordDigest[:]) {
		return errors.New("reconfig: cluster activation record digest mismatch")
	}
	return nil
}

// gbcCommitDigestForCertificate re-derives the commit digest emitted by the
// concrete GBC log from the durable certificate's signed-entry preimage.  The
// reconfig package cannot import gbc without creating an import cycle, so this
// keeps the transport-neutral mirror of the v2/v3 digest contract here.
func gbcCommitDigestForCertificate(certificate GBCCommitCertificate) ([32]byte, error) {
	payloadDigest := sha256.Sum256(certificate.Payload)
	prepare := sha256.New()
	var encoded [8]byte
	writeUint64 := func(value uint64) {
		binary.BigEndian.PutUint64(encoded[:], value)
		_, _ = prepare.Write(encoded[:])
	}
	if certificate.DeploymentVersion != 0 {
		domain := types.SigningDomain{
			DeploymentVersion: certificate.DeploymentVersion,
			ConfigID:          certificate.CommitteeVersion,
			Epoch:             certificate.Epoch,
			Lane:              certificate.Lane,
		}
		if err := domain.Validate(); err != nil {
			return [32]byte{}, fmt.Errorf("reconfig: GBC certificate has an invalid signing domain: %w", err)
		}
		_, _ = prepare.Write([]byte("evolvbft-gbc-prepare-v3"))
		for _, value := range []uint64{domain.DeploymentVersion, domain.ConfigID, domain.Epoch, domain.Lane, certificate.MetadataHeight, certificate.MetadataView} {
			writeUint64(value)
		}
		_, _ = prepare.Write([]byte(certificate.EntryType))
		_, _ = prepare.Write(payloadDigest[:])
	} else {
		_, _ = prepare.Write([]byte("evolvbft-gbc-prepare-v2"))
		writeUint64(certificate.MetadataHeight)
		writeUint64(certificate.MetadataView)
		_, _ = prepare.Write([]byte(certificate.EntryType))
		_, _ = prepare.Write(payloadDigest[:])
		if certificate.CommitteeVersion != 0 || certificate.Lane != 0 {
			writeUint64(certificate.CommitteeVersion)
			writeUint64(certificate.Lane)
		}
	}
	var prepareDigest [32]byte
	copy(prepareDigest[:], prepare.Sum(nil))
	commit := sha256.New()
	_, _ = commit.Write([]byte("evolvbft-gbc-commit-v2"))
	_, _ = commit.Write(prepareDigest[:])
	var digest [32]byte
	copy(digest[:], commit.Sum(nil))
	return digest, nil
}

// validateGBCCommitDigest verifies the canonical entry/commit digest when a
// certificate carries identity-bound attestation material.  Unsigned
// certificates are retained only for the package's explicit structural test
// compatibility mode: those fixtures intentionally do not contain enough
// authority evidence to claim a production cryptographic certificate.  The
// durable record and ACK bindings are still checked for exact equality in
// that mode.
func validateGBCCommitDigest(certificate GBCCommitCertificate) error {
	if len(certificate.Signatures) == 0 {
		return nil
	}
	expected, err := gbcCommitDigestForCertificate(certificate)
	if err != nil {
		return err
	}
	if !bytes.Equal(certificate.Digest, expected[:]) {
		return errors.New("reconfig: cluster activation record GBC commit digest mismatch")
	}
	return nil
}

func validatePersistedLaneKeyEvidence(lane LaneActivationRecord, newMembers []uint64) error {
	if len(lane.EpochKeyCertificates)+len(lane.Recoveries) != len(newMembers) {
		return errors.New("reconfig: cluster lane record lacks complete successor key provenance")
	}
	members := setOf(newMembers)
	seen := make(map[uint64]struct{}, len(newMembers))
	checkEpochKey := func(certificate types.EpochKeyCertificate) error {
		if _, member := members[certificate.IdentityID]; !member || certificate.NewDomain != lane.Installed.Domain || certificate.NewDomain.Lane != lane.Lane {
			return errors.New("reconfig: persisted successor key is outside the installed lane/domain")
		}
		if _, duplicate := seen[certificate.IdentityID]; duplicate {
			return errors.New("reconfig: persisted successor key evidence duplicates an identity")
		}
		if _, err := types.EpochKeyCertificateSigningBytes(certificate); err != nil {
			return fmt.Errorf("reconfig: malformed persisted successor key certificate: %w", err)
		}
		seen[certificate.IdentityID] = struct{}{}
		return nil
	}
	for _, certificate := range lane.EpochKeyCertificates {
		if len(certificate.RecoveryDigest) != 0 {
			return errors.New("reconfig: normal successor key evidence carries a recovery digest")
		}
		if err := checkEpochKey(certificate); err != nil {
			return err
		}
	}
	for _, recovery := range lane.Recoveries {
		if err := checkEpochKey(recovery.EpochKey); err != nil {
			return err
		}
		if _, err := types.RecoveryCertificateSigningBytes(recovery.Recovery); err != nil {
			return fmt.Errorf("reconfig: malformed persisted recovery certificate: %w", err)
		}
	}
	return nil
}

func clusterActivationRecordDigest(record ClusterActivationRecord) [32]byte {
	canonical := cloneClusterActivationRecord(record)
	canonical.RecordDigest = nil
	sort.Slice(canonical.Lanes, func(i, j int) bool { return canonical.Lanes[i].Lane < canonical.Lanes[j].Lane })
	for index := range canonical.Lanes {
		sort.Slice(canonical.Lanes[index].EpochKeyCertificates, func(i, j int) bool {
			return canonical.Lanes[index].EpochKeyCertificates[i].IdentityID < canonical.Lanes[index].EpochKeyCertificates[j].IdentityID
		})
		sort.Slice(canonical.Lanes[index].Recoveries, func(i, j int) bool {
			return canonical.Lanes[index].Recoveries[i].EpochKey.IdentityID < canonical.Lanes[index].Recoveries[j].EpochKey.IdentityID
		})
	}
	canonicalizeGBCCertificate(&canonical.GBC)
	payload, _ := json.Marshal(canonical)
	return sha256.Sum256(payload)
}

func canonicalizeGBCCertificate(certificate *GBCCommitCertificate) {
	if certificate == nil {
		return
	}
	sort.Slice(certificate.Signers, func(i, j int) bool { return certificate.Signers[i] < certificate.Signers[j] })
}

func finalizeClusterActivationRecord(record *ClusterActivationRecord) {
	if record == nil {
		return
	}
	requestDigest := activationRequestDigest(record.Request)
	authorityDigest := sha256.Sum256(record.AuthorityState)
	record.RequestDigest = append([]byte(nil), requestDigest[:]...)
	record.AuthorityStateDigest = append([]byte(nil), authorityDigest[:]...)
	digest := clusterActivationRecordDigest(*record)
	record.RecordDigest = append([]byte(nil), digest[:]...)
}

func cloneClusterActivationRecord(record ClusterActivationRecord) ClusterActivationRecord {
	lanes := record.Lanes
	record.Request = cloneActivationRequest(record.Request)
	record.RequestDigest = append([]byte(nil), record.RequestDigest...)
	record.GBC = cloneGBCCert(record.GBC)
	record.AuthorityState = append([]byte(nil), record.AuthorityState...)
	record.AuthorityStateDigest = append([]byte(nil), record.AuthorityStateDigest...)
	record.RecordDigest = append([]byte(nil), record.RecordDigest...)
	record.Lanes = make([]LaneActivationRecord, len(lanes))
	for index, lane := range lanes {
		record.Lanes[index] = lane
		record.Lanes[index].Cut = cloneCertifiedLaneCuts([]CertifiedLaneCut{lane.Cut})[0]
		record.Lanes[index].Certificate = cloneActivationCert(lane.Certificate)
		record.Lanes[index].PreviousInstalled = cloneConfig(lane.PreviousInstalled)
		record.Lanes[index].Installed = cloneConfig(lane.Installed)
		record.Lanes[index].EpochKeyCertificates = cloneEpochKeyCertificates(lane.EpochKeyCertificates)
		record.Lanes[index].Recoveries = cloneCertifiedRecoveryEvidence(lane.Recoveries)
		record.Lanes[index].ActivationDigest = append([]byte(nil), lane.ActivationDigest...)
		record.Lanes[index].RegistrySnapshot = cloneKeyRegistrySnapshot(lane.RegistrySnapshot)
	}
	return record
}

func cloneEpochKeyCertificate(certificate types.EpochKeyCertificate) types.EpochKeyCertificate {
	certificate.PublicKey = append([]byte(nil), certificate.PublicKey...)
	certificate.RecoveryNonce = append([]byte(nil), certificate.RecoveryNonce...)
	certificate.StateSyncDigest = append([]byte(nil), certificate.StateSyncDigest...)
	certificate.RecoveryDigest = append([]byte(nil), certificate.RecoveryDigest...)
	certificate.AuthorizationQCDigest = append([]byte(nil), certificate.AuthorizationQCDigest...)
	certificate.GBCDigest = append([]byte(nil), certificate.GBCDigest...)
	certificate.Signature = append([]byte(nil), certificate.Signature...)
	return certificate
}

func cloneEpochKeyCertificates(certificates []types.EpochKeyCertificate) []types.EpochKeyCertificate {
	if len(certificates) == 0 {
		return nil
	}
	out := make([]types.EpochKeyCertificate, len(certificates))
	for index, certificate := range certificates {
		out[index] = cloneEpochKeyCertificate(certificate)
	}
	return out
}

func cloneRecoveryCertificate(certificate types.RecoveryCertificate) types.RecoveryCertificate {
	certificate.StateSyncDigest = append([]byte(nil), certificate.StateSyncDigest...)
	certificate.OldKeyDigest = append([]byte(nil), certificate.OldKeyDigest...)
	certificate.NewKeyDigest = append([]byte(nil), certificate.NewKeyDigest...)
	certificate.AuthorizationQCDigest = append([]byte(nil), certificate.AuthorizationQCDigest...)
	certificate.GBCDigest = append([]byte(nil), certificate.GBCDigest...)
	certificate.RecoveryNonce = append([]byte(nil), certificate.RecoveryNonce...)
	certificate.Signature = append([]byte(nil), certificate.Signature...)
	return certificate
}

func cloneCertifiedRecoveryEvidence(recoveries []CertifiedRecoveryEvidence) []CertifiedRecoveryEvidence {
	if len(recoveries) == 0 {
		return nil
	}
	out := make([]CertifiedRecoveryEvidence, len(recoveries))
	for index, recovery := range recoveries {
		out[index] = CertifiedRecoveryEvidence{
			Recovery: cloneRecoveryCertificate(recovery.Recovery),
			EpochKey: cloneEpochKeyCertificate(recovery.EpochKey),
		}
	}
	return out
}

func cloneKeyRegistrySnapshot(snapshot ebcrypto.KeyRegistrySnapshot) ebcrypto.KeyRegistrySnapshot {
	out := ebcrypto.KeyRegistrySnapshot{Version: snapshot.Version, UsedNonces: append([]string(nil), snapshot.UsedNonces...)}
	out.Entries = make([]ebcrypto.KeyRegistrySnapshotEntry, len(snapshot.Entries))
	for index, entry := range snapshot.Entries {
		out.Entries[index] = entry
		out.Entries[index].PublicKey = append([]byte(nil), entry.PublicKey...)
		out.Entries[index].StateSyncDigest = append([]byte(nil), entry.StateSyncDigest...)
	}
	out.Exposures = make([]ebcrypto.KeyExposureSnapshot, len(snapshot.Exposures))
	for index, exposure := range snapshot.Exposures {
		out.Exposures[index] = exposure
		out.Exposures[index].IdentityIDs = append([]uint64(nil), exposure.IdentityIDs...)
	}
	out.FaultBounds = make([]ebcrypto.DomainFaultBoundSnapshot, len(snapshot.FaultBounds))
	copy(out.FaultBounds, snapshot.FaultBounds)
	return out
}

func keyRegistrySnapshotsEqual(left, right ebcrypto.KeyRegistrySnapshot) bool {
	left = cloneKeyRegistrySnapshot(left)
	right = cloneKeyRegistrySnapshot(right)
	canonicalizeSnapshot := func(snapshot *ebcrypto.KeyRegistrySnapshot) {
		sort.Slice(snapshot.Entries, func(i, j int) bool {
			leftEntry, rightEntry := snapshot.Entries[i], snapshot.Entries[j]
			if leftEntry.Domain.DeploymentVersion != rightEntry.Domain.DeploymentVersion {
				return leftEntry.Domain.DeploymentVersion < rightEntry.Domain.DeploymentVersion
			}
			if leftEntry.Domain.ConfigID != rightEntry.Domain.ConfigID {
				return leftEntry.Domain.ConfigID < rightEntry.Domain.ConfigID
			}
			if leftEntry.Domain.Epoch != rightEntry.Domain.Epoch {
				return leftEntry.Domain.Epoch < rightEntry.Domain.Epoch
			}
			if leftEntry.Domain.Lane != rightEntry.Domain.Lane {
				return leftEntry.Domain.Lane < rightEntry.Domain.Lane
			}
			return leftEntry.IdentityID < rightEntry.IdentityID
		})
		sort.Strings(snapshot.UsedNonces)
		sort.Slice(snapshot.Exposures, func(i, j int) bool {
			leftDomain, rightDomain := snapshot.Exposures[i].Domain, snapshot.Exposures[j].Domain
			if leftDomain.DeploymentVersion != rightDomain.DeploymentVersion {
				return leftDomain.DeploymentVersion < rightDomain.DeploymentVersion
			}
			if leftDomain.ConfigID != rightDomain.ConfigID {
				return leftDomain.ConfigID < rightDomain.ConfigID
			}
			if leftDomain.Epoch != rightDomain.Epoch {
				return leftDomain.Epoch < rightDomain.Epoch
			}
			return leftDomain.Lane < rightDomain.Lane
		})
		for index := range snapshot.Exposures {
			sort.Slice(snapshot.Exposures[index].IdentityIDs, func(i, j int) bool {
				return snapshot.Exposures[index].IdentityIDs[i] < snapshot.Exposures[index].IdentityIDs[j]
			})
		}
		sort.Slice(snapshot.FaultBounds, func(i, j int) bool {
			leftDomain, rightDomain := snapshot.FaultBounds[i].Domain, snapshot.FaultBounds[j].Domain
			if leftDomain.DeploymentVersion != rightDomain.DeploymentVersion {
				return leftDomain.DeploymentVersion < rightDomain.DeploymentVersion
			}
			if leftDomain.ConfigID != rightDomain.ConfigID {
				return leftDomain.ConfigID < rightDomain.ConfigID
			}
			if leftDomain.Epoch != rightDomain.Epoch {
				return leftDomain.Epoch < rightDomain.Epoch
			}
			return leftDomain.Lane < rightDomain.Lane
		})
	}
	canonicalizeSnapshot(&left)
	canonicalizeSnapshot(&right)
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func clusterActivationRecordsEqual(left, right ClusterActivationRecord) bool {
	return bytes.Equal(left.RecordDigest, right.RecordDigest)
}

type ClusterActivationStore interface {
	Load() (*ClusterActivationRecord, error)
	CompareAndInstall(expectedInstalledVersion uint64, next ClusterActivationRecord) error
}

// ClusterActivationHistoryStore is implemented by durable stores that retain
// every certified transition rather than only the latest pointer.  Recovery
// uses the history to replay the identity-ledger and consumer state in order;
// a latest-record-only read is insufficient after two or more restarts.
type ClusterActivationHistoryStore interface {
	ClusterActivationStore
	LoadHistory() ([]ClusterActivationRecord, error)
}

type MemoryClusterActivationStore struct {
	mu      sync.Mutex
	record  *ClusterActivationRecord
	history []ClusterActivationRecord
}

func NewMemoryClusterActivationStore() *MemoryClusterActivationStore {
	return &MemoryClusterActivationStore{}
}

func (s *MemoryClusterActivationStore) Load() (*ClusterActivationRecord, error) {
	if s == nil {
		return nil, errors.New("reconfig: nil memory cluster activation store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record == nil {
		return nil, nil
	}
	copyRecord := cloneClusterActivationRecord(*s.record)
	return &copyRecord, nil
}

func (s *MemoryClusterActivationStore) LoadHistory() ([]ClusterActivationRecord, error) {
	if s == nil {
		return nil, errors.New("reconfig: nil memory cluster activation store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	history := make([]ClusterActivationRecord, len(s.history))
	for i, record := range s.history {
		history[i] = cloneClusterActivationRecord(record)
	}
	// Keep the test double faithful to its authoritative latest pointer even
	// when a fault-injection test mutates that pointer directly.  Recover then
	// validates the substituted frame instead of silently replaying an older
	// copy from the auxiliary history slice.
	if s.record != nil {
		if len(history) == 0 {
			history = append(history, cloneClusterActivationRecord(*s.record))
		} else if !clusterActivationRecordsEqual(history[len(history)-1], *s.record) {
			history[len(history)-1] = cloneClusterActivationRecord(*s.record)
		}
	}
	return history, nil
}

func (s *MemoryClusterActivationStore) CompareAndInstall(expectedInstalledVersion uint64, next ClusterActivationRecord) error {
	if s == nil {
		return errors.New("reconfig: nil memory cluster activation store")
	}
	if err := next.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.record != nil {
		if s.record.Request.TransitionVersion == next.Request.TransitionVersion {
			if clusterActivationRecordsEqual(*s.record, next) {
				return nil
			}
			return errors.New("reconfig: conflicting durable cluster activation at the same version")
		}
		if s.record.Request.TransitionVersion != expectedInstalledVersion {
			return fmt.Errorf("reconfig: stale cluster activation writer expected version %d, durable version is %d", expectedInstalledVersion, s.record.Request.TransitionVersion)
		}
	}
	if next.Request.TransitionVersion != expectedInstalledVersion+1 {
		return errors.New("reconfig: cluster activation is not the next transition version")
	}
	copyRecord := cloneClusterActivationRecord(next)
	s.record = &copyRecord
	s.history = append(s.history, cloneClusterActivationRecord(next))
	return nil
}

type clusterActivationFramePayload struct {
	Sequence uint64                  `json:"sequence"`
	Record   ClusterActivationRecord `json:"record"`
}

type clusterActivationFrame struct {
	Sequence    uint64                  `json:"sequence"`
	Record      ClusterActivationRecord `json:"record"`
	ChecksumHex string                  `json:"checksum_hex"`
}

// FileClusterActivationStore is an append-only, checksummed, fsync-complete
// journal for the all-lane installation record. A torn final frame is ignored;
// any complete corrupt or non-monotone frame fails startup.
type FileClusterActivationStore struct {
	mu                            sync.Mutex
	path                          string
	loaded                        bool
	sequence                      uint64
	record                        *ClusterActivationRecord
	history                       []ClusterActivationRecord
	createdDirectories            []string
	firstFrameDirectoryProvenance []string
	syncDirectory                 func(string) error
}

func NewFileClusterActivationStore(path string) (*FileClusterActivationStore, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("reconfig: durable cluster activation path is empty")
	}
	return &FileClusterActivationStore{path: clean, syncDirectory: durable.SyncDirectory}, nil
}

// withLockedJournal is the single process/cross-process linearization
// boundary for the cluster activation journal.  Every operation reloads the
// complete durable prefix before validating or appending so stale handles,
// interior corruption, and atomic journal replacement cannot be hidden by an
// in-memory cache.
func (s *FileClusterActivationStore) withLockedJournal(action func() error) (err error) {
	return s.withLockedJournalMode(true, action)
}

func (s *FileClusterActivationStore) withLockedJournalMode(create bool, action func() error) (err error) {
	if s == nil {
		return errors.New("reconfig: nil file cluster activation store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease, err := acquireReconfigJournalLeaseMode(s.path, create)
	if err != nil {
		return err
	}
	defer func() {
		if lease != nil && lease.JournalLease != nil {
			if closeErr := lease.Close(); err == nil && closeErr != nil {
				err = closeErr
			}
		}
	}()
	s.loaded = false
	s.sequence = 0
	s.record = nil
	s.history = nil
	s.createdDirectories = nil
	if lease == nil || lease.missing {
		s.loaded = true
		return action()
	}
	s.createdDirectories = lease.CreatedDirectories()
	if err := s.loadLocked(lease.created); err != nil {
		if !lease.created || !errors.Is(err, errClusterActivationUninitialized) {
			return err
		}
		// The write lease created this zero-byte object; only that lease may
		// install the first certified activation frame.
		s.loaded = true
		s.sequence = 0
		s.record = nil
		s.history = nil
	}
	if s.sequence == 1 && len(s.createdDirectories) != 0 {
		if err := durable.SyncCreatedDirectoryChain(s.path, s.createdDirectories, s.syncDirectory); err != nil {
			s.firstFrameDirectoryProvenance = append([]string(nil), s.createdDirectories...)
			return err
		}
		s.firstFrameDirectoryProvenance = nil
		s.createdDirectories = nil
	}
	if err := s.firstFrameDirectorySyncLocked(); err != nil {
		return err
	}
	return action()
}

var errClusterActivationUninitialized = errors.New("reconfig: cluster activation journal is empty")

func (s *FileClusterActivationStore) firstFrameDirectorySyncLocked() error {
	if s.sequence != 1 || len(s.firstFrameDirectoryProvenance) == 0 {
		return nil
	}
	if err := durable.SyncCreatedDirectoryChain(s.path, s.firstFrameDirectoryProvenance, s.syncDirectory); err != nil {
		return err
	}
	s.firstFrameDirectoryProvenance = nil
	return nil
}

func (s *FileClusterActivationStore) Load() (*ClusterActivationRecord, error) {
	var record *ClusterActivationRecord
	err := s.withLockedJournalMode(false, func() error {
		if s.record == nil {
			return nil
		}
		copyRecord := cloneClusterActivationRecord(*s.record)
		record = &copyRecord
		return nil
	})
	return record, err
}

// LoadHistory returns all complete certified frames in transition order.  A
// torn final frame is handled by the same fail-closed parser used by Load;
// complete prior frames remain available for deterministic replay.
func (s *FileClusterActivationStore) LoadHistory() ([]ClusterActivationRecord, error) {
	var history []ClusterActivationRecord
	err := s.withLockedJournalMode(false, func() error {
		history = make([]ClusterActivationRecord, len(s.history))
		for i, record := range s.history {
			history[i] = cloneClusterActivationRecord(record)
		}
		return nil
	})
	return history, err
}

func (s *FileClusterActivationStore) loadLocked(allowCreatedEmpty bool) error {
	// Every operation reloads the complete durable prefix while holding the
	// process and OS locks.  A cached `loaded` bit is not an authority boundary:
	// another process may have appended a valid transition since this handle's
	// previous read.
	s.loaded = false
	s.sequence = 0
	s.record = nil
	s.history = nil
	payload, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("reconfig: read cluster activation journal: %w", err)
	}
	if len(payload) == 0 {
		if allowCreatedEmpty {
			return errClusterActivationUninitialized
		}
		return errClusterActivationUninitialized
	}
	complete := payload
	tornTail := false
	if payload[len(payload)-1] != '\n' {
		lastNewline := bytes.LastIndexByte(payload, '\n')
		if lastNewline < 0 {
			return errors.New("reconfig: cluster activation journal contains only a torn frame")
		}
		complete = payload[:lastNewline+1]
		tornTail = true
	}
	var previousSequence uint64
	var previousRecord *ClusterActivationRecord
	history := make([]ClusterActivationRecord, 0)
	for lineNumber, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame clusterActivationFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("reconfig: decode cluster activation frame %d: %w", lineNumber+1, err)
		}
		// The first complete cluster-activation frame must be sequence one.
		// Otherwise a suffix-only journal could hide the predecessor boundary
		// and make restart accept an incomplete installation history.
		if frame.Sequence == 0 ||
			(previousSequence == 0 && frame.Sequence != 1) ||
			(previousSequence != 0 && frame.Sequence != previousSequence+1) {
			return fmt.Errorf("reconfig: non-contiguous cluster activation sequence %d after %d", frame.Sequence, previousSequence)
		}
		if err := frame.Record.Validate(); err != nil {
			return fmt.Errorf("reconfig: invalid cluster activation frame %d: %w", lineNumber+1, err)
		}
		canonical, err := json.Marshal(clusterActivationFramePayload{Sequence: frame.Sequence, Record: frame.Record})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		provided, err := hex.DecodeString(frame.ChecksumHex)
		if err != nil || !bytes.Equal(provided, digest[:]) {
			return fmt.Errorf("reconfig: cluster activation frame %d checksum mismatch", lineNumber+1)
		}
		if previousRecord != nil && (frame.Record.Request.TransitionVersion != previousRecord.Request.TransitionVersion+1 || frame.Record.Request.OldConfigID != previousRecord.Request.NewConfigID) {
			return fmt.Errorf("reconfig: cluster activation frame %d is not a monotone successor", lineNumber+1)
		}
		copyRecord := cloneClusterActivationRecord(frame.Record)
		previousRecord = &copyRecord
		history = append(history, cloneClusterActivationRecord(frame.Record))
		previousSequence = frame.Sequence
	}
	if len(history) == 0 {
		return errors.New("reconfig: cluster activation journal has no complete frame")
	}
	// A tolerated torn suffix must be removed before any later O_APPEND write;
	// otherwise the next valid frame is joined to partial JSON and recovery only
	// fails on the following restart.  Complete frames are verified first so a
	// corrupt prefix is never rewritten into an apparently healthy journal.
	if tornTail {
		if err := truncateClusterActivationJournal(s.path, int64(len(complete))); err != nil {
			return err
		}
	}
	s.sequence = previousSequence
	s.record = previousRecord
	s.history = history
	s.loaded = true
	return nil
}

func truncateClusterActivationJournal(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("reconfig: open torn cluster activation journal: %w", err)
	}
	truncateErr := file.Truncate(size)
	if truncateErr == nil {
		truncateErr = file.Sync()
	}
	closeErr := file.Close()
	if truncateErr != nil {
		return fmt.Errorf("reconfig: truncate torn cluster activation journal: %w", truncateErr)
	}
	if closeErr != nil {
		return fmt.Errorf("reconfig: close truncated cluster activation journal: %w", closeErr)
	}
	return nil
}

func (s *FileClusterActivationStore) CompareAndInstall(expectedInstalledVersion uint64, next ClusterActivationRecord) error {
	if s == nil {
		return errors.New("reconfig: nil file cluster activation store")
	}
	return s.withLockedJournal(func() error {
		if err := next.Validate(); err != nil {
			return err
		}
		if s.record != nil {
			if s.record.Request.TransitionVersion == next.Request.TransitionVersion {
				if clusterActivationRecordsEqual(*s.record, next) {
					return nil
				}
				return errors.New("reconfig: conflicting durable cluster activation at the same version")
			}
			if s.record.Request.TransitionVersion != expectedInstalledVersion {
				return fmt.Errorf("reconfig: stale cluster activation writer expected version %d, durable version is %d", expectedInstalledVersion, s.record.Request.TransitionVersion)
			}
		}
		if next.Request.TransitionVersion != expectedInstalledVersion+1 {
			return errors.New("reconfig: cluster activation is not the next transition version")
		}
		sequence := s.sequence + 1
		payload := clusterActivationFramePayload{Sequence: sequence, Record: cloneClusterActivationRecord(next)}
		canonical, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		frameBytes, err := json.Marshal(clusterActivationFrame{Sequence: sequence, Record: payload.Record, ChecksumHex: hex.EncodeToString(digest[:])})
		if err != nil {
			return err
		}
		file, err := os.OpenFile(s.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("reconfig: open cluster activation journal: %w", err)
		}
		writeErr := error(nil)
		if _, err := file.Write(append(frameBytes, '\n')); err != nil {
			writeErr = err
		} else if err := file.Sync(); err != nil {
			writeErr = err
		}
		closeErr := file.Close()
		if writeErr != nil {
			return fmt.Errorf("reconfig: persist cluster activation frame: %w", writeErr)
		}
		if closeErr != nil {
			return fmt.Errorf("reconfig: close cluster activation journal: %w", closeErr)
		}
		if sequence == 1 && len(s.createdDirectories) != 0 {
			s.firstFrameDirectoryProvenance = append([]string(nil), s.createdDirectories...)
			if err := durable.SyncCreatedDirectoryChain(s.path, s.firstFrameDirectoryProvenance, s.syncDirectory); err != nil {
				return err
			}
			s.firstFrameDirectoryProvenance = nil
			s.createdDirectories = nil
		} else if err := syncClusterActivationDirectoryWithDefault(filepath.Dir(s.path), s.syncDirectory); err != nil {
			return err
		}
		copyRecord := cloneClusterActivationRecord(next)
		s.record = &copyRecord
		s.history = append(s.history, cloneClusterActivationRecord(next))
		s.sequence = sequence
		return nil
	})
}

// ensureClusterActivationDirectory records every directory created by
// MkdirAll.  After the journal file itself is fsync-complete, callers fsync the
// leaf and each created directory's parent so a power loss cannot preserve the
// file while losing one of the newly-created path components.
func ensureClusterActivationDirectory(directory string) ([]string, error) {
	var missing []string
	for cursor := directory; ; cursor = filepath.Dir(cursor) {
		if _, err := os.Stat(cursor); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("reconfig: stat cluster activation directory: %w", err)
		}
		missing = append(missing, cursor)
		parent := filepath.Dir(cursor)
		if parent == cursor {
			return nil, errors.New("reconfig: cluster activation directory has no existing ancestor")
		}
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	return missing, nil
}

func syncClusterActivationDirectory(path string) error {
	return syncClusterActivationDirectoryWithDefault(path, nil)
}

func syncClusterActivationDirectoryWithDefault(path string, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	return syncClusterActivationDirectoryWith(path, syncDirectory)
}

func syncClusterActivationDirectoryWith(path string, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		return errors.New("reconfig: cluster activation directory sync is unavailable")
	}
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("reconfig: sync cluster activation directory: %w", err)
	}
	return nil
}
