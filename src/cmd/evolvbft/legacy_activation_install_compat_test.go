package main

import (
	"encoding/json"
	"fmt"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/network/libp2p"
	"evolvbft/evolvbft/types"
)

func init() {
	certifiedActivationCompatibilityAdapter = installCertifiedClusterActivationCompatibilityForTests
}

// installCertifiedClusterActivation is a test-only compatibility shim for
// pre-v5 unit fixtures.  The production runtime calls the permit-bearing
// function from activation_runtime.go; this shim deliberately passes a nil
// permit so legacy fixtures exercise only the compatibility adapter.  It is
// never compiled into the node binary and must not be used by production
// startup or the certified coordinator.
func installCertifiedClusterActivation(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool) error {
	return installCertifiedClusterActivationWithPermitMode(record, contexts, nil, memberMgr, engines, net, topic, hydraMgr, ledgerAuthority, recovering, false)
}

// installCertifiedClusterActivationCompatibilityForTests is the only caller of
// the legacy consumer primitives for this adapter.  It is kept in a _test.go
// file so those primitives remain unreachable from production startup.  The
// validation/barrier ordering mirrors the certified runtime; the difference is
// solely that old fixtures have no coordinator-issued permit.
func installCertifiedClusterActivationCompatibilityForTests(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, memberMgr *membership.MembershipManager, engines []*hotstuff.Engine, net *libp2p.P2PNetwork, topic string, hydraMgr *hydra.HydraManager, ledgerAuthority *adaptive.DeploymentFaultLedgerAuthority, recovering bool, executor *hotstuff.Executor) error {
	if memberMgr == nil || record.Request.TargetValidatorSet == nil || ledgerAuthority == nil {
		return fmt.Errorf("reconfig: certified cluster installer inputs are incomplete")
	}
	if len(record.Lanes) == 0 {
		return fmt.Errorf("reconfig: certified cluster installer has no lane records")
	}
	newValSet := record.Request.TargetValidatorSet.Copy()
	engineContexts := make(map[uint64]hotstuff.SuccessorSecurityContext, len(contexts))
	anchors := make(map[uint64]reconfig.LaneActivationRecord, len(record.Lanes))
	for _, laneRecord := range record.Lanes {
		anchors[laneRecord.Lane] = laneRecord
	}
	for lane, context := range contexts {
		laneRecord, ok := anchors[lane]
		if !ok {
			return fmt.Errorf("reconfig: durable activation record lacks lane %d anchor", lane)
		}
		if err := laneRecord.Cut.Validate(); err != nil {
			return fmt.Errorf("reconfig: durable activation record has invalid lane %d cut: %w", lane, err)
		}
		engineContexts[lane] = hotstuff.SuccessorSecurityContext{
			Domain: context.Domain, Signer: context.Signer, KeyRegistry: context.KeyRegistry,
			AnchorDigest: append([]byte(nil), laneRecord.ActivationDigest...), AnchorHeight: laneRecord.Cut.CommittedHeight,
		}
	}
	if executor != nil {
		installedDomains := make(map[uint64]types.SigningDomain, len(engineContexts))
		for lane, context := range engineContexts {
			installedDomains[lane] = context.Domain
		}
		if err := executor.ValidateInstalledDomains(installedDomains); err != nil {
			return fmt.Errorf("reconfig: executor successor-domain preflight: %w", err)
		}
	}
	barrier, err := hotstuff.BeginValidatorSetInstallation(engines)
	if err != nil {
		return err
	}
	defer barrier.Abort()
	vrfPublicKeys, err := decodeCommittedVRFPublicKeys(newValSet)
	if err != nil {
		return err
	}
	if recovering {
		if err := barrier.ValidateRecoveredWithVRFKeys(newValSet, vrfPublicKeys, engineContexts); err != nil {
			return err
		}
	} else if err := barrier.ValidateCertifiedWithVRFKeys(newValSet, vrfPublicKeys, engineContexts); err != nil {
		return err
	}
	if err := memberMgr.ValidateValidatorSetFromTransitions(newValSet, record.Request.EpochTransitions); err != nil {
		return fmt.Errorf("reconfig: membership preflight: %w", err)
	}
	targetConfig := &types.Configuration{ID: newValSet.Epoch, Validators: make(map[uint64]*types.Validator, len(newValSet.Validators)), QuorumSize: newValSet.QuorumSize}
	for id, validator := range newValSet.Validators {
		if validator != nil {
			copyValidator := *validator
			targetConfig.Validators[id] = &copyValidator
		}
	}
	if targetConfig.QuorumSize == 0 {
		targetConfig.QuorumSize = uint64((2*len(targetConfig.Validators))/3 + 1)
	}
	if hydraMgr != nil {
		if err := hydraMgr.ValidateCommittedConfiguration(targetConfig); err != nil {
			return err
		}
	}
	if err := ledgerAuthority.CommitAuthorityState(record.Request, record.Lanes[0].Certificate.Budget, record.Lanes[0].Certificate.IdentityRetirements, record.AuthorityState); err != nil {
		return err
	}
	if hydraMgr != nil {
		if err := hydraMgr.InstallCommittedConfiguration(targetConfig); err != nil {
			return err
		}
	}
	if _, event, _, err := memberMgr.InstallValidatorSetFromTransitions(newValSet, record.Request.EpochTransitions); err != nil {
		return err
	} else if event != nil && net != nil {
		if payload, marshalErr := json.Marshal(event); marshalErr == nil {
			_ = net.PublishReconfig(topic, payload)
		}
	}
	if recovering {
		if err := barrier.ApplyRecoveredWithVRFKeys(newValSet, vrfPublicKeys, engineContexts); err != nil {
			return err
		}
	} else if err := barrier.ApplyCertifiedWithVRFKeys(newValSet, vrfPublicKeys, engineContexts); err != nil {
		return err
	}
	for lane, engineContext := range engineContexts {
		context, ok := contexts[lane]
		if !ok || engineContext.KeyRegistry == nil {
			return fmt.Errorf("reconfig: activated lane %d has no coordinator context", lane)
		}
		context.KeyRegistry = engineContext.KeyRegistry
		contexts[lane] = context
	}
	if executor != nil {
		installedDomains := make(map[uint64]types.SigningDomain, len(engineContexts))
		for lane, context := range engineContexts {
			installedDomains[lane] = context.Domain
		}
		if err := executor.SetInstalledDomainsFromCertifiedAuthority(installedDomains); err != nil {
			return fmt.Errorf("reconfig: executor successor-domain publish: %w", err)
		}
	}
	if err := barrier.Commit(); err != nil {
		return err
	}
	return nil
}
