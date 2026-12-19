package adaptive

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

const deploymentFaultLedgerEncodingVersion uint64 = 1

type deploymentFaultLedgerKeyRecord struct {
	KeyID     string `json:"key_id"`
	PublicKey []byte `json:"public_key"`
}

type deploymentFaultLedgerAuthorityRecord struct {
	DeploymentVersion uint64                           `json:"deployment_version"`
	ConfigVersion     uint64                           `json:"config_version"`
	IssuerKeyID       string                           `json:"issuer_key_id"`
	CanonicalDigest   []byte                           `json:"canonical_digest"`
	PublicKeys        []deploymentFaultLedgerKeyRecord `json:"public_keys"`
}

type deploymentFaultLedgerPipelineRecord struct {
	InstanceID uint64               `json:"instance_id"`
	Members    []uint64             `json:"members"`
	Budget     CertifiedFaultBudget `json:"budget"`
}

type deploymentFaultLedgerRecord struct {
	FormatVersion          uint64                                `json:"format_version"`
	GlobalReplicaMembers   []uint64                              `json:"global_replica_members"`
	GlobalReplicaBudget    int                                   `json:"global_replica_budget"`
	Pipelines              []deploymentFaultLedgerPipelineRecord `json:"pipelines"`
	GBCCommitteeMembers    []uint64                              `json:"gbc_committee_members"`
	GBCFaultBudget         int                                   `json:"gbc_fault_budget"`
	ApplicationFaultBudget int                                   `json:"application_fault_budget"`
	Authority              deploymentFaultLedgerAuthorityRecord  `json:"authority"`
}

// MarshalCanonical encodes the complete identity/fault authority without Go
// maps. Every set and key record is sorted before encoding, making the bytes a
// stable input to the durable activation record on every replica.
func (l DeploymentFaultLedger) MarshalCanonical() ([]byte, error) {
	if err := l.Validate(); err != nil {
		return nil, err
	}
	record := deploymentFaultLedgerRecord{
		FormatVersion:          deploymentFaultLedgerEncodingVersion,
		GlobalReplicaMembers:   canonicalIDs(l.GlobalReplicaMembers),
		GlobalReplicaBudget:    l.GlobalReplicaBudget,
		GBCCommitteeMembers:    canonicalIDs(l.GBCCommitteeMembers),
		GBCFaultBudget:         l.GBCFaultBudget,
		ApplicationFaultBudget: l.ApplicationFaultBudget,
		Authority: deploymentFaultLedgerAuthorityRecord{
			DeploymentVersion: l.Authority.DeploymentVersion,
			ConfigVersion:     l.Authority.ConfigVersion,
			IssuerKeyID:       l.Authority.IssuerKeyID,
			CanonicalDigest:   append([]byte(nil), l.Authority.CanonicalDigest...),
		},
	}
	instanceIDs := make([]uint64, 0, len(l.PipelineMembers))
	for instanceID := range l.PipelineMembers {
		instanceIDs = append(instanceIDs, instanceID)
	}
	sort.Slice(instanceIDs, func(i, j int) bool { return instanceIDs[i] < instanceIDs[j] })
	for _, instanceID := range instanceIDs {
		budget := cloneCertifiedBudget(l.PipelineBudgets[instanceID])
		budget.ProvenByzantine = canonicalIDs(budget.ProvenByzantine)
		record.Pipelines = append(record.Pipelines, deploymentFaultLedgerPipelineRecord{
			InstanceID: instanceID,
			Members:    canonicalIDs(l.PipelineMembers[instanceID]),
			Budget:     budget,
		})
	}
	keyIDs := make([]string, 0, len(l.Authority.PublicKeys))
	for keyID := range l.Authority.PublicKeys {
		keyIDs = append(keyIDs, keyID)
	}
	sort.Strings(keyIDs)
	for _, keyID := range keyIDs {
		record.Authority.PublicKeys = append(record.Authority.PublicKeys, deploymentFaultLedgerKeyRecord{
			KeyID:     keyID,
			PublicKey: append([]byte(nil), l.Authority.PublicKeys[keyID]...),
		})
	}
	return json.Marshal(record)
}

// DecodeDeploymentFaultLedger accepts only the exact canonical representation.
// This rejects semantically equivalent but byte-distinct authority states,
// duplicate JSON fields hidden by map decoding, unknown fields, and trailing
// payloads before the state can enter the durable journal.
func DecodeDeploymentFaultLedger(payload []byte) (DeploymentFaultLedger, error) {
	if len(payload) == 0 {
		return DeploymentFaultLedger{}, errors.New("adaptive: deployment fault ledger payload is empty")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var record deploymentFaultLedgerRecord
	if err := decoder.Decode(&record); err != nil {
		return DeploymentFaultLedger{}, fmt.Errorf("adaptive: decode deployment fault ledger: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return DeploymentFaultLedger{}, errors.New("adaptive: deployment fault ledger has trailing data")
	}
	if record.FormatVersion != deploymentFaultLedgerEncodingVersion || len(record.Pipelines) == 0 || len(record.Authority.PublicKeys) == 0 {
		return DeploymentFaultLedger{}, errors.New("adaptive: deployment fault ledger format or authority is incomplete")
	}
	authorityKeys := make(map[string]ed25519.PublicKey, len(record.Authority.PublicKeys))
	for _, key := range record.Authority.PublicKeys {
		if key.KeyID == "" || len(key.PublicKey) != ed25519.PublicKeySize {
			return DeploymentFaultLedger{}, errors.New("adaptive: deployment fault ledger contains an invalid authority key")
		}
		if _, duplicate := authorityKeys[key.KeyID]; duplicate {
			return DeploymentFaultLedger{}, fmt.Errorf("adaptive: deployment fault ledger duplicates authority key %q", key.KeyID)
		}
		authorityKeys[key.KeyID] = append(ed25519.PublicKey(nil), key.PublicKey...)
	}
	pipelines := make([]PipelineIdentityRecord, 0, len(record.Pipelines))
	seenPipelines := make(map[uint64]struct{}, len(record.Pipelines))
	for _, pipeline := range record.Pipelines {
		if _, duplicate := seenPipelines[pipeline.InstanceID]; duplicate {
			return DeploymentFaultLedger{}, fmt.Errorf("adaptive: deployment fault ledger duplicates pipeline %d", pipeline.InstanceID)
		}
		seenPipelines[pipeline.InstanceID] = struct{}{}
		pipelines = append(pipelines, PipelineIdentityRecord{
			InstanceID: pipeline.InstanceID,
			Members:    append([]uint64(nil), pipeline.Members...),
			Budget:     cloneCertifiedBudget(pipeline.Budget),
		})
	}
	ledger, err := NewDeploymentFaultLedger(
		pipelines,
		record.GlobalReplicaBudget,
		record.GBCCommitteeMembers,
		record.GBCFaultBudget,
		record.ApplicationFaultBudget,
		DeploymentFaultAuthority{
			DeploymentVersion: record.Authority.DeploymentVersion,
			ConfigVersion:     record.Authority.ConfigVersion,
			IssuerKeyID:       record.Authority.IssuerKeyID,
			CanonicalDigest:   append([]byte(nil), record.Authority.CanonicalDigest...),
			PublicKeys:        authorityKeys,
		},
	)
	if err != nil {
		return DeploymentFaultLedger{}, err
	}
	if !sameIdentitySet(ledger.GlobalReplicaMembers, record.GlobalReplicaMembers) {
		return DeploymentFaultLedger{}, errors.New("adaptive: encoded global identities do not match the pipeline union")
	}
	canonical, err := ledger.MarshalCanonical()
	if err != nil {
		return DeploymentFaultLedger{}, err
	}
	if !bytes.Equal(canonical, payload) {
		return DeploymentFaultLedger{}, errors.New("adaptive: deployment fault ledger payload is not canonical")
	}
	return ledger, nil
}

// DeriveDeploymentFaultLedgerSuccessor recomputes the all-lane authority
// state from the installed ledger. No caller-provided successor snapshot is
// trusted until it equals this recurrence byte-for-byte.
func DeriveDeploymentFaultLedgerSuccessor(installed DeploymentFaultLedger, request reconfig.ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate) (DeploymentFaultLedger, error) {
	if err := installed.Validate(); err != nil {
		return DeploymentFaultLedger{}, err
	}
	if err := request.Validate(); err != nil {
		return DeploymentFaultLedger{}, err
	}
	if installed.Authority.ConfigVersion != request.OldConfigID || request.NewConfigID != request.OldConfigID+1 {
		return DeploymentFaultLedger{}, errors.New("adaptive: activation request is not adjacent to the installed ledger")
	}
	pipelineIDs := make([]uint64, 0, len(installed.PipelineMembers))
	for instanceID, members := range installed.PipelineMembers {
		pipelineIDs = append(pipelineIDs, instanceID)
		if !sameIdentitySet(members, request.OldMembers) {
			return DeploymentFaultLedger{}, fmt.Errorf("adaptive: request predecessor membership does not match pipeline %d", instanceID)
		}
	}
	if !sameIdentitySet(pipelineIDs, request.Lanes) {
		return DeploymentFaultLedger{}, errors.New("adaptive: activation request does not cover the complete deployment ledger")
	}
	sort.Slice(pipelineIDs, func(i, j int) bool { return pipelineIDs[i] < pipelineIDs[j] })
	candidate := installed.Copy()
	for _, instanceID := range pipelineIDs {
		if err := candidate.ValidateIdentityTransition(
			instanceID,
			request.OldConfigID,
			request.NewConfigID,
			request.NewMembers,
			cloneCertifiedBudget(budget),
			cloneRetirementCertificates(retirements),
		); err != nil {
			return DeploymentFaultLedger{}, fmt.Errorf("adaptive: pipeline %d authority recurrence: %w", instanceID, err)
		}
	}
	if err := candidate.FinalizeConfigTransition(request.OldConfigID, request.NewConfigID); err != nil {
		return DeploymentFaultLedger{}, err
	}
	return candidate, nil
}

// DeploymentFaultLedgerAuthority serializes validation and publication of the
// currently installed identity/fault state. ValidateAuthorityState implements
// reconfiguration's mandatory validator hook; CommitAuthorityState repeats
// the recurrence before publishing, so validation cannot be separated from a
// later substituted byte string.
type DeploymentFaultLedgerAuthority struct {
	mu        sync.RWMutex
	installed DeploymentFaultLedger
}

func NewDeploymentFaultLedgerAuthority(installed DeploymentFaultLedger) (*DeploymentFaultLedgerAuthority, error) {
	if err := installed.Validate(); err != nil {
		return nil, err
	}
	return &DeploymentFaultLedgerAuthority{installed: installed.Copy()}, nil
}

func (a *DeploymentFaultLedgerAuthority) Snapshot() (DeploymentFaultLedger, error) {
	if a == nil {
		return DeploymentFaultLedger{}, errors.New("adaptive: deployment fault ledger authority is unavailable")
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if err := a.installed.Validate(); err != nil {
		return DeploymentFaultLedger{}, err
	}
	return a.installed.Copy(), nil
}

func (a *DeploymentFaultLedgerAuthority) BuildSuccessorState(request reconfig.ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate) ([]byte, error) {
	if a == nil {
		return nil, errors.New("adaptive: deployment fault ledger authority is unavailable")
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	successor, err := DeriveDeploymentFaultLedgerSuccessor(a.installed, request, budget, retirements)
	if err != nil {
		return nil, err
	}
	return successor.MarshalCanonical()
}

func (a *DeploymentFaultLedgerAuthority) ValidateAuthorityState(request reconfig.ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
	if a == nil {
		return errors.New("adaptive: deployment fault ledger authority is unavailable")
	}
	candidate, err := DecodeDeploymentFaultLedger(state)
	if err != nil {
		return err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return validateLedgerAuthorityCandidate(a.installed, candidate, request, budget, retirements)
}

func (a *DeploymentFaultLedgerAuthority) CommitAuthorityState(request reconfig.ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
	if a == nil {
		return errors.New("adaptive: deployment fault ledger authority is unavailable")
	}
	candidate, err := DecodeDeploymentFaultLedger(state)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := validateLedgerAuthorityCandidate(a.installed, candidate, request, budget, retirements); err != nil {
		return err
	}
	a.installed = candidate.Copy()
	return nil
}

func validateLedgerAuthorityCandidate(installed, candidate DeploymentFaultLedger, request reconfig.ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate) error {
	if candidate.Authority.DeploymentVersion != installed.Authority.DeploymentVersion || !bytes.Equal(candidate.Authority.CanonicalDigest, installed.Authority.CanonicalDigest) {
		return errors.New("adaptive: successor ledger changed the deployment root of trust")
	}
	if installed.Authority.ConfigVersion == request.NewConfigID {
		installedBytes, err := installed.MarshalCanonical()
		if err != nil {
			return err
		}
		candidateBytes, err := candidate.MarshalCanonical()
		if err != nil {
			return err
		}
		if !bytes.Equal(installedBytes, candidateBytes) {
			return errors.New("adaptive: replayed authority state conflicts with the installed ledger")
		}
		return nil
	}
	expected, err := DeriveDeploymentFaultLedgerSuccessor(installed, request, budget, retirements)
	if err != nil {
		return err
	}
	expectedBytes, err := expected.MarshalCanonical()
	if err != nil {
		return err
	}
	candidateBytes, err := candidate.MarshalCanonical()
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedBytes, candidateBytes) {
		return errors.New("adaptive: authority state does not equal the identity-bound successor recurrence")
	}
	return nil
}

func canonicalIDs(ids []uint64) []uint64 {
	out := append([]uint64(nil), ids...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
