package main

// This file retains the pre-coordinator installer solely as a regression
// oracle for historical tests. It is intentionally excluded from production
// builds: the only production installation authority is
// CertifiedActivationCoordinator.AuthorizeAndInstall.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"sort"

	"go.dedis.ch/kyber/v3"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/types"
)

func installCommittedValidatorSet(newValSet *types.ValidatorSet, transitions []*types.EpochTransition, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topicBase string, hydraMgr *hydra.HydraManager, ledgers ...*adaptive.DeploymentFaultLedger) error {
	if newValSet == nil {
		return fmt.Errorf("validator set is nil")
	}
	if memberMgr == nil {
		return fmt.Errorf("membership manager is nil")
	}
	var deploymentLedger *adaptive.DeploymentFaultLedger
	if len(ledgers) > 1 {
		return fmt.Errorf("multiple deployment ledgers supplied")
	}
	if len(ledgers) == 1 {
		deploymentLedger = ledgers[0]
		if deploymentLedger == nil {
			return fmt.Errorf("deployment identity ledger is unavailable")
		}
		if err := deploymentLedger.Validate(); err != nil {
			return fmt.Errorf("deployment identity ledger rejected: %w", err)
		}
	}
	installCommittedValidatorSetMu.Lock()
	defer installCommittedValidatorSetMu.Unlock()
	decodedVRFPubKeys := make(map[uint64]kyber.Point, len(newValSet.Validators))
	for validatorID, validator := range newValSet.Validators {
		if validator == nil || len(validator.VRFPublicKey) == 0 {
			continue
		}
		pubKey, err := hotstuff.DecodeVRFPublicKey(validator.VRFPublicKey)
		if err != nil {
			return fmt.Errorf("decode vrf pubkey for validator %d: %w", validatorID, err)
		}
		decodedVRFPubKeys[validatorID] = pubKey
	}

	targetConfig := &types.Configuration{
		ID:         newValSet.Epoch,
		Validators: make(map[uint64]*types.Validator, len(newValSet.Validators)),
		QuorumSize: newValSet.QuorumSize,
	}
	for id, validator := range newValSet.Validators {
		if validator == nil {
			continue
		}
		copyVal := *validator
		targetConfig.Validators[id] = &copyVal
	}
	if targetConfig.QuorumSize == 0 {
		targetConfig.QuorumSize = uint64((2*len(targetConfig.Validators))/3 + 1)
	}
	currentConfig := memberMgr.GetCurrentConfig()
	if currentConfig != nil {
		if bytes.Equal(currentConfig.Hash(), targetConfig.Hash()) {
			engineBarrier, err := acquireEngineInstallationBarrier(engines)
			if err != nil {
				return err
			}
			if engineBarrier != nil {
				defer engineBarrier.Abort()
				if err := engineBarrier.ValidateWithVRFKeys(newValSet); err != nil {
					return fmt.Errorf("preflight reconciled engine voting view: %w", err)
				}
			}
			if hydraMgr != nil {
				if err := hydraMgr.InstallCommittedConfiguration(targetConfig); err != nil {
					return fmt.Errorf("reconcile hydra committed configuration: %w", err)
				}
			}
			if engineBarrier != nil {
				if err := engineBarrier.ApplyWithVRFKeys(newValSet, decodedVRFPubKeys); err != nil {
					return fmt.Errorf("prepare reconciled engine voting view: %w", err)
				}
				if err := engineBarrier.Commit(); err != nil {
					return fmt.Errorf("publish reconciled engine voting view: %w", err)
				}
			}
			return nil
		}
		if targetConfig.ID < currentConfig.ID {
			return nil
		}
		if targetConfig.ID == currentConfig.ID {
			return fmt.Errorf("conflicting committed validator set for epoch %d", targetConfig.ID)
		}
	}
	if len(transitions) > 0 {
		transition := transitions[len(transitions)-1]
		if transition != nil {
			oldEpoch := uint64(0)
			if currentConfig != nil {
				oldEpoch = currentConfig.ID
			}
			added, removed := membershipDiffValidatorIDs(currentConfig, targetConfig)
			if transition.OldEpoch != oldEpoch || transition.NewEpoch != targetConfig.ID || transition.QuorumSize != targetConfig.QuorumSize || !bytes.Equal(transition.ConfigHash, targetConfig.Hash()) || !uint64SlicesEqual(transition.Added, added) || !uint64SlicesEqual(transition.Removed, removed) {
				return fmt.Errorf("transition metadata does not match committed validator set for epoch %d", targetConfig.ID)
			}
		}
	}
	var candidateLedger *adaptive.DeploymentFaultLedger
	if deploymentLedger != nil && currentConfig != nil && !bytes.Equal(currentConfig.Hash(), targetConfig.Hash()) {
		if len(transitions) != 1 || transitions[0] == nil {
			return fmt.Errorf("certified deployment ledger requires exactly one identity-bound transition per installation, got %d", len(transitions))
		}
		transition := transitions[0]
		targetMembers := make([]uint64, 0, len(targetConfig.Validators))
		for id := range targetConfig.Validators {
			targetMembers = append(targetMembers, id)
		}
		sort.Slice(targetMembers, func(i, j int) bool { return targetMembers[i] < targetMembers[j] })
		removedSet := make(map[uint64]struct{}, len(transition.Removed))
		for _, id := range transition.Removed {
			removedSet[id] = struct{}{}
		}
		retirements := make([]types.IdentityRetirementCertificate, len(transition.IdentityRetirements))
		seenRetirements := make(map[uint64]struct{}, len(transition.IdentityRetirements))
		for i, certificate := range transition.IdentityRetirements {
			if _, removed := removedSet[certificate.IdentityID]; !removed {
				return fmt.Errorf("identity retirement certificate for %d is not bound to an identity removed by this transition", certificate.IdentityID)
			}
			if _, duplicate := seenRetirements[certificate.IdentityID]; duplicate {
				return fmt.Errorf("duplicate identity retirement certificate for %d", certificate.IdentityID)
			}
			seenRetirements[certificate.IdentityID] = struct{}{}
			retirements[i] = certificate
			retirements[i].EvidenceDigest = append([]byte(nil), certificate.EvidenceDigest...)
			retirements[i].Signature = append([]byte(nil), certificate.Signature...)
		}
		pipelineIDs := make([]uint64, 0, len(deploymentLedger.PipelineMembers))
		for instanceID := range deploymentLedger.PipelineMembers {
			pipelineIDs = append(pipelineIDs, instanceID)
		}
		sort.Slice(pipelineIDs, func(i, j int) bool { return pipelineIDs[i] < pipelineIDs[j] })
		candidate := deploymentLedger.Copy()
		for _, instanceID := range pipelineIDs {
			if _, ok := candidate.PipelineMembers[instanceID]; !ok {
				return fmt.Errorf("deployment ledger has no identity/budget record for pipeline %d", instanceID)
			}
			nextBudget, err := candidate.NextPipelineBudget(instanceID, currentConfig.ID, targetConfig.ID, targetMembers, retirements)
			if err != nil {
				return fmt.Errorf("pipeline %d identity transition rejected: %w", instanceID, err)
			}
			if err := candidate.ValidateIdentityTransition(instanceID, currentConfig.ID, targetConfig.ID, targetMembers, nextBudget, retirements); err != nil {
				return fmt.Errorf("pipeline %d deployment identity transition rejected: %w", instanceID, err)
			}
		}
		if err := candidate.FinalizeConfigTransition(currentConfig.ID, targetConfig.ID); err != nil {
			return fmt.Errorf("finalize deployment identity transition: %w", err)
		}
		candidateLedger = &candidate
	}
	engineBarrier, err := acquireEngineInstallationBarrier(engines)
	if err != nil {
		return err
	}
	if engineBarrier != nil {
		defer engineBarrier.Abort()
		if err := engineBarrier.ValidateWithVRFKeys(newValSet); err != nil {
			return fmt.Errorf("preflight engine voting view: %w", err)
		}
	}
	if err := memberMgr.ValidateValidatorSetFromTransitions(newValSet, transitions); err != nil {
		return fmt.Errorf("preflight membership installation: %w", err)
	}
	if hydraMgr != nil {
		if err := hydraMgr.ValidateCommittedConfiguration(targetConfig); err != nil {
			return fmt.Errorf("preflight hydra committed configuration: %w", err)
		}
		if err := hydraMgr.InstallCommittedConfiguration(targetConfig); err != nil {
			return fmt.Errorf("install hydra committed configuration: %w", err)
		}
	}
	config, event, changed, err := memberMgr.InstallValidatorSetFromTransitions(newValSet, transitions)
	if err != nil || !changed || config == nil {
		return err
	}
	if candidateLedger != nil {
		*deploymentLedger = *candidateLedger
	}
	if engineBarrier != nil {
		if err := engineBarrier.ApplyWithVRFKeys(newValSet, decodedVRFPubKeys); err != nil {
			return fmt.Errorf("prepare atomic engine voting view: %w", err)
		}
		if err := engineBarrier.Commit(); err != nil {
			return fmt.Errorf("publish atomic engine voting view: %w", err)
		}
	}
	if event != nil {
		if payload, err := json.Marshal(event); err == nil && net != nil {
			_ = net.PublishReconfig(topicBase, payload)
		}
		log.Printf("Config changed epoch %d -> %d added=%v removed=%v quorum=%d", event.OldEpoch, event.NewEpoch, event.Added, event.Removed, event.QuorumSize)
	}
	return nil
}

func acquireEngineInstallationBarrier(engines []*hotstuff.Engine) (*hotstuff.ValidatorSetInstallationBarrier, error) {
	hasEngine := false
	for _, engine := range engines {
		if engine != nil {
			hasEngine = true
			break
		}
	}
	if !hasEngine {
		return nil, nil
	}
	barrier, err := hotstuff.BeginValidatorSetInstallation(engines)
	if err != nil {
		return nil, fmt.Errorf("acquire atomic engine installation barrier: %w", err)
	}
	return barrier, nil
}

func membershipDiffValidatorIDs(oldConfig *types.Configuration, newConfig *types.Configuration) ([]uint64, []uint64) {
	added := make([]uint64, 0)
	removed := make([]uint64, 0)
	if newConfig != nil {
		for id := range newConfig.Validators {
			if oldConfig == nil {
				added = append(added, id)
				continue
			}
			if _, exists := oldConfig.Validators[id]; !exists {
				added = append(added, id)
			}
		}
	}
	if oldConfig != nil {
		for id := range oldConfig.Validators {
			if newConfig == nil {
				removed = append(removed, id)
				continue
			}
			if _, exists := newConfig.Validators[id]; !exists {
				removed = append(removed, id)
			}
		}
	}
	sort.Slice(added, func(i, j int) bool { return added[i] < added[j] })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
	return added, removed
}
