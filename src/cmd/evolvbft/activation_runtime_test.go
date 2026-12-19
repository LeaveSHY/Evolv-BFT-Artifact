package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"evolvbft/evolvbft/adaptive"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

type startupApplicationWriteCut struct {
	hotstuff.ReceiptStore
	writes int
	failAt int
}

func (s *startupApplicationWriteCut) AppendReceipt(receipt hotstuff.ExecutorReceipt) error {
	s.writes++
	failAt := s.failAt
	if failAt == 0 {
		failAt = 3
	}
	if s.writes == failAt {
		return errors.New("startup effect marker write cut")
	}
	return s.ReceiptStore.AppendReceipt(receipt)
}

func TestCertifiedStartupApplicationInstallsConsumersWithoutVotingRelease(t *testing.T) {
	for _, scenario := range []struct{ durableRecord, completionCut bool }{{true, false}, {false, false}, {true, true}, {false, true}} {
		t.Run(fmt.Sprintf("durable-record-%v-completion-cut-%v", scenario.durableRecord, scenario.completionCut), func(t *testing.T) {
			durableRecord := scenario.durableRecord
			fixture := newCertifiedInstallerFixtureMode(t, true)
			initial := fixture.engines[0].GetCurrentValidatorSet()
			var transaction types.Transaction
			var originalIntent types.ReconfigData
			if err := json.Unmarshal(fixture.block.Data, &transaction); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(transaction.Payload, &originalIntent); err != nil {
				t.Fatal(err)
			}
			if !originalIntent.VerifySignature() || initial.Validators[6] == nil || !bytes.Equal(originalIntent.PublicKey, initial.Validators[6].PublicKey) {
				t.Fatalf("original fixture intent is invalid: signature=%v epoch=%d membership=%v", originalIntent.VerifySignature(), initial.Epoch, initial.Validators[6])
			}
			store := hotstuff.NewMemoryReceiptStore()
			application, err := hotstuff.NewFileDurableApplication(filepath.Join(t.TempDir(), "application.wal"))
			if err != nil {
				t.Fatal(err)
			}
			executor := hotstuff.NewExecutorWithReceiptStore(initial, &startupApplicationWriteCut{ReceiptStore: store})
			if err := executor.SetInstalledDomain(fixture.record.Lanes[0].PreviousInstalled.Domain); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetDurableApplication(application); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetReconfigAuthorizer(func(intent *types.ReconfigData) bool { return intent.Type == types.ReconfigLeave && intent.NodeID == 6 }); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetCertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
				t.Fatal("installation preceded effect marker")
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := executor.ApplyOrderedBlock(fixture.block, 1); err == nil {
				t.Fatal("missing write cut")
			}
			var recoveryStore hotstuff.ReceiptStore = store
			if scenario.completionCut {
				recoveryStore = &startupApplicationWriteCut{ReceiptStore: store, failAt: 2}
			}
			executor = hotstuff.NewExecutorWithReceiptStore(initial, recoveryStore)
			if err := executor.SetInstalledDomain(fixture.record.Lanes[0].PreviousInstalled.Domain); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetDurableApplication(application); err != nil {
				t.Fatal(err)
			}
			orderer, err := hotstuff.NewDurableGlobalOrdererV3(1, time.Second, filepath.Join(t.TempDir(), "orderer.wal"))
			if err != nil {
				t.Fatal(err)
			}
			if err := orderer.SubmitCommitted(hotstuff.InstanceOutput{Rank: 1, InstanceID: 0, LocalHeight: 1, BlockHash: fixture.block.Hash, Block: fixture.block}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := orderer.NextDelivery(ctx); err != nil {
				t.Fatal(err)
			}
			vector := hotstuff.StartupRecoveryVector{RequireComplete: true, RequireApplication: true}
			vector.Orderer, err = orderer.RecoverySnapshotWithError()
			if err != nil {
				t.Fatal(err)
			}
			vector.ExecutorReceipts, err = executor.ExecutorReceipts()
			if err != nil {
				t.Fatal(err)
			}
			vector.Application, err = application.RecoverySnapshotV1()
			if err != nil {
				t.Fatal(err)
			}
			domain := fixture.record.Lanes[0].PreviousInstalled.Domain
			vector.LanePrefixes = []storage.CommittedPrefix{{Domain: domain, Height: 1, Hash: append([]byte(nil), fixture.block.Hash...)}}
			qc := types.NewQuorumCertificateForDomain(fixture.block.Hash, 1, domain, types.PhaseDecide)
			message, err := types.QCSigningBytesForDomain(fixture.block.Hash, 1, domain)
			if err != nil {
				t.Fatal(err)
			}
			for _, identity := range []uint64{1, 2, 3, 4, 5} {
				qc.AddSignature(identity, ebcrypto.Sign(message, fixture.oldPrivateKeys[identity]))
			}
			vector.SafetyStates = []hotstuff.ConsensusSafetyState{{FormatVersion: 1, NodeID: 1, Domain: domain, LastCommittedHeight: 1, HighQC: qc.Clone(), LockedQC: qc.Clone(), CommitQC: qc.Clone()}}
			vector.ActivationHistory = []reconfig.ClusterActivationRecord{fixture.record}
			entry := gbc.Entry{Height: fixture.record.GBC.MetadataHeight, View: fixture.record.GBC.MetadataView, Type: gbc.EntryType(fixture.record.GBC.EntryType), CommitteeVersion: fixture.record.GBC.CommitteeVersion, Lane: fixture.record.GBC.Lane, DeploymentVersion: domain.DeploymentVersion, Epoch: 1, Payload: fixture.record.GBC.Payload}
			vector.GBCEntries = []gbc.Entry{entry}
			height, digest, err := gbc.CommittedPrefixDigest(vector.GBCEntries)
			if err != nil {
				t.Fatal(err)
			}
			vector.GBCPrefix = gbc.DurablePrefix{Height: height, CommitteeVersion: entry.CommitteeVersion, Digest: digest[:]}
			gate := &runtimeStartupApplicationRecoveryGate{}
			config := fixture.coordinatorConfig
			if !durableRecord {
				config.Store = reconfig.NewMemoryClusterActivationStore()
				vector.ActivationHistory = nil
			}
			releaseCalls := 0
			config.UnfenceWithError = func() error { releaseCalls++; return errors.New("startup must remain fenced") }
			config.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
				return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, true, executor, gate.snapshot())
			})
			coordinator, err := reconfig.NewCertifiedActivationCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			authority := &runtimeActivationAuthority{coordinator: coordinator, applicationRecovery: gate}
			fixture.engines[0].FenceVoting()
			repaired, repairErr := executor.RecoverCertifiedStartupApplicationWithInstallation(vector, authority.RecoverStartupApplication)
			if scenario.completionCut {
				if repairErr == nil || repaired || !executor.RecoveryFenced() || !fixture.engines[0].VotingFenced() || !coordinator.IsFenced() {
					t.Fatal("completion write cut lost the installed recovery fence")
				}
				if fixture.engines[0].GetCurrentValidatorSet().Epoch != 2 {
					t.Fatal("completion cut did not follow actual consumer installation")
				}
				executor = hotstuff.NewExecutorWithReceiptStore(initial, store)
				if err := executor.SetInstalledDomain(domain); err != nil {
					t.Fatal(err)
				}
				if err := executor.SetDurableApplication(application); err != nil {
					t.Fatal(err)
				}
				vector.ExecutorReceipts, err = executor.ExecutorReceipts()
				if err != nil {
					t.Fatal(err)
				}
				vector.ActivationHistory, err = coordinator.DurableActivationHistory()
				if err != nil {
					t.Fatal(err)
				}
				repaired, repairErr = executor.RecoverCertifiedStartupApplicationWithInstallation(vector, authority.RecoverStartupApplication)
			}
			if repairErr != nil || !repaired {
				t.Fatalf("consumer repair failed: repaired=%v err=%v", repaired, repairErr)
			}
			if releaseCalls != 0 || !fixture.engines[0].VotingFenced() || !coordinator.IsFenced() {
				t.Fatal("consumer restoration published voting")
			}
			if fixture.membership.GetCurrentConfig().ID != 2 || fixture.engines[0].GetCurrentValidatorSet().Epoch != 2 || executor.GetCurrentValidatorSet().Epoch != 2 {
				t.Fatal("actual consumers were not installed before executor completion")
			}
			if gate.snapshot() != nil {
				t.Fatal("task recovery capability escaped its attempt")
			}
			vector.ExecutorReceipts, err = executor.ExecutorReceipts()
			if err != nil {
				t.Fatal(err)
			}
			vector.ActivationHistory, err = coordinator.DurableActivationHistory()
			if err != nil {
				t.Fatal(err)
			}
			if decision := hotstuff.ReconcileCertifiedStartup(vector); !decision.Ready || decision.RecoveredAck == nil {
				t.Fatalf("repaired task lacks exact ACK: %+v", decision)
			}
		})
	}
}

func TestCertifiedStartupApplicationRecoversTaskAfterPriorInstalledGeneration(t *testing.T) {
	for _, membershipTask := range []bool{false, true} {
		t.Run(fmt.Sprintf("membership-task-%v", membershipTask), func(t *testing.T) {
			testCertifiedStartupApplicationAfterPriorGeneration(t, membershipTask)
		})
	}
}

func testCertifiedStartupApplicationAfterPriorGeneration(t *testing.T, membershipTask bool) {
	testCertifiedStartupApplicationAfterPriorGenerationMode(t, membershipTask, false)
}

func testCertifiedStartupApplicationAfterPriorGenerationMode(t *testing.T, membershipTask, complete bool) {
	fixture := newCertifiedInstallerFixtureWithReserve(t, true, complete)
	initial := fixture.engines[0].GetCurrentValidatorSet()
	root := t.TempDir()
	var store hotstuff.ReceiptStore = hotstuff.NewMemoryReceiptStore()
	var err error
	if complete {
		store, err = hotstuff.NewFileReceiptStore(filepath.Join(root, "executor.wal"))
		if err != nil {
			t.Fatal(err)
		}
	}
	applicationPath := filepath.Join(root, "application.wal")
	application, err := hotstuff.NewFileDurableApplication(applicationPath)
	if err != nil {
		t.Fatal(err)
	}
	// Four successful writes complete the first task. The seventh write is
	// the second task's executor effect marker, after its application commit.
	executor := hotstuff.NewExecutorWithReceiptStore(initial, &startupApplicationWriteCut{ReceiptStore: store, failAt: 7})
	if err := executor.SetDurableApplication(application); err != nil {
		t.Fatal(err)
	}
	if err := executor.SetReconfigAuthorizer(func(intent *types.ReconfigData) bool {
		return (intent.NodeID == 6 || intent.NodeID == 5) && intent.Type == types.ReconfigLeave
	}); err != nil {
		t.Fatal(err)
	}
	var firstCoordinator *reconfig.CertifiedActivationCoordinator
	if complete {
		config := fixture.coordinatorConfig
		config.Store, err = reconfig.NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		journal, err := reconfig.NewFileCertifiedTransitionJournal(filepath.Join(root, "migration.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		config.RequireCertifiedTransitionJournal = true
		config.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: journal}
		config.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
			return installCertifiedClusterActivationWithPermitAndExecutor(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, executor)
		})
		firstCoordinator, err = reconfig.NewCertifiedActivationCoordinator(config)
		if err != nil {
			t.Fatal(err)
		}
		fixture.coordinatorConfig = config
	}
	if err := executor.SetCertifiedInstallationAuthority(func(block *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition) error {
		if rank != 1 || !bytes.Equal(block.Hash, fixture.block.Hash) || !bytes.Equal(target.Hash(), fixture.record.Request.TargetValidatorSet.Hash()) {
			return errors.New("unexpected original installation")
		}
		if complete {
			return firstCoordinator.AuthorizeAndInstall(fixture.record.Request)
		}
		return installCertifiedClusterActivationWithPermitAndExecutor(fixture.record, fixture.contexts, fixture.permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, false, executor)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.ApplyOrderedBlock(fixture.block, 1); err != nil {
		t.Fatal(err)
	}
	first, ok := executor.ReceiptForRank(1)
	if !ok || first.Status != hotstuff.ReceiptCommitted || executor.GetCurrentValidatorSet().Epoch != 2 {
		t.Fatal("first generation did not actually install")
	}
	domain := fixture.record.Lanes[0].Installed.Domain
	block := types.NewBlock(2, fixture.block.Hash, []byte("second-generation-business"), 2, domain.Epoch, 1, 2, nil, nil)
	block.DeploymentVersion, block.ConfigID, block.LaneID = domain.DeploymentVersion, domain.ConfigID, domain.Lane
	if membershipTask {
		intent := types.ReconfigData{Type: types.ReconfigLeave, NodeID: 5, PublicKey: initial.Validators[5].PublicKey, Epoch: 2, TargetEpoch: 3}
		intent.Sign(fixture.oldPrivateKeys[5])
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		block.Data, err = json.Marshal(types.Transaction{Type: types.TxTypeReconfig, Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
	}
	block.Hash = block.ComputeHash()
	if _, err := executor.ApplyOrderedBlock(block, 2); err == nil {
		t.Fatal("second generation effect-marker cut was not reached")
	}
	before, err := application.RecoverySnapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	fixture.engines[0].FenceVoting()
	if complete {
		store, err = hotstuff.NewFileReceiptStore(filepath.Join(root, "executor.wal"))
		if err != nil {
			t.Fatal(err)
		}
		application, err = hotstuff.NewFileDurableApplication(applicationPath)
		if err != nil {
			t.Fatal(err)
		}
	}
	executor = hotstuff.NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(application); err != nil {
		t.Fatal(err)
	}
	if !executor.RecoveryFenced() {
		t.Fatal("later generation was released before validating the activation chain")
	}
	ordererPath := filepath.Join(root, "orderer.wal")
	orderer, err := hotstuff.NewDurableGlobalOrdererV3(1, time.Second, ordererPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := orderer.SubmitCommitted(hotstuff.InstanceOutput{Rank: 1, InstanceID: 0, LocalHeight: 1, BlockHash: fixture.block.Hash, Block: fixture.block}); err != nil {
		t.Fatal(err)
	}
	delivery, err := orderer.NextDelivery(ctx)
	if err != nil {
		t.Fatal(err)
	}
	delivery.CutRank = 1
	if err := orderer.BeginActivationFence(delivery); err != nil {
		t.Fatal(err)
	}
	ack := delivery.AckReceipt()
	ack.ExecutorReceiptDigest = first.ReceiptDigest
	ack.Disposition = string(first.Disposition)
	ack.ActivationRecordDigest = fixture.record.RecordDigest
	cut, err := reconfig.LaneCutsDigest([]reconfig.CertifiedLaneCut{fixture.record.Lanes[0].Cut})
	if err != nil {
		t.Fatal(err)
	}
	ack.LaneCutDigest = cut[:]
	ack.GBCCommitDigest = fixture.record.GBC.Digest
	ack.TransitionDigest = fixture.record.GBC.PayloadDigest
	if err := orderer.Ack(ack); err != nil {
		t.Fatal(err)
	}
	if err := orderer.SubmitCommitted(hotstuff.InstanceOutput{Rank: 2, InstanceID: 0, LocalHeight: 2, BlockHash: block.Hash, Block: block}); err != nil {
		t.Fatal(err)
	}
	if _, err := orderer.NextDelivery(ctx); err != nil {
		t.Fatal(err)
	}
	if complete {
		orderer, err = hotstuff.NewDurableGlobalOrdererV3(1, time.Second, ordererPath)
		if err != nil {
			t.Fatal(err)
		}
	}
	vector := hotstuff.StartupRecoveryVector{RequireComplete: true, RequireApplication: true, Application: before, ActivationHistory: []reconfig.ClusterActivationRecord{fixture.record}}
	vector.ExecutorReceipts, err = executor.ExecutorReceipts()
	if err != nil {
		t.Fatal(err)
	}
	vector.Orderer, err = orderer.RecoverySnapshotWithError()
	if err != nil {
		t.Fatal(err)
	}
	vector.LanePrefixes = []storage.CommittedPrefix{{Domain: domain, Height: 2, Hash: block.Hash}}
	qc := types.NewQuorumCertificateForDomain(block.Hash, 2, domain, types.PhaseDecide)
	message, err := types.QCSigningBytesForDomain(block.Hash, 2, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, identity := range []uint64{1, 2, 3, 4, 5} {
		qc.AddSignature(identity, ebcrypto.Sign(message, fixture.newPrivateKeys[identity]))
	}
	vector.SafetyStates = []hotstuff.ConsensusSafetyState{{FormatVersion: 1, NodeID: 1, Domain: domain, LastCommittedHeight: 2, HighQC: qc.Clone(), LockedQC: qc.Clone(), CommitQC: qc.Clone()}}
	entry := gbc.Entry{Height: fixture.record.GBC.MetadataHeight, View: fixture.record.GBC.MetadataView, Type: gbc.EntryType(fixture.record.GBC.EntryType), CommitteeVersion: fixture.record.GBC.CommitteeVersion, Lane: fixture.record.GBC.Lane, DeploymentVersion: domain.DeploymentVersion, Epoch: fixture.record.GBC.Epoch, Payload: fixture.record.GBC.Payload}
	vector.GBCEntries = []gbc.Entry{entry}
	height, digest, err := gbc.CommittedPrefixDigest(vector.GBCEntries)
	if err != nil {
		t.Fatal(err)
	}
	vector.GBCPrefix = gbc.DurablePrefix{Height: height, CommitteeVersion: entry.CommitteeVersion, Digest: digest[:]}
	bad := vector
	bad.ActivationHistory = nil
	if repaired, err := executor.RecoverCertifiedStartupApplication(bad); err == nil || repaired || !executor.RecoveryFenced() {
		t.Fatal("missing original activation chain was accepted")
	}
	if membershipTask {
		if complete {
			config := thirdGenerationRecoveryConfig(t, fixture, block)
			config.Store, err = reconfig.NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			journal, err := reconfig.NewFileCertifiedTransitionJournal(filepath.Join(root, "migration.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			config.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: journal}
			gate := &runtimeStartupApplicationRecoveryGate{}
			releases := 0
			config.UnfenceWithError = func() error { releases++; return errors.New("startup remains fenced") }
			config.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
				return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, true, executor, gate.snapshot())
			})
			coordinator, err := reconfig.NewCertifiedActivationCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			authority := &runtimeActivationAuthority{coordinator: coordinator, applicationRecovery: gate}
			if repaired, err := executor.RecoverCertifiedStartupApplicationWithInstallation(vector, authority.RecoverStartupApplication); err != nil || !repaired {
				t.Fatalf("third-generation runtime recovery: repaired=%v err=%v", repaired, err)
			}
			if fixture.membership.GetCurrentConfig().ID != 3 || fixture.engines[0].GetCurrentValidatorSet().Epoch != 3 || executor.GetCurrentValidatorSet().Epoch != 3 || releases != 0 || !fixture.engines[0].VotingFenced() || !coordinator.IsFenced() {
				t.Fatal("third-generation consumers/completion/voting disagree")
			}
			retained, ok := executor.ReceiptForRank(1)
			if !ok || !bytes.Equal(retained.ReceiptDigest, first.ReceiptDigest) {
				t.Fatal("third generation replaced prior completion")
			}
			finished, ok := executor.ReceiptForRank(2)
			if !ok || finished.Status != hotstuff.ReceiptCommitted || !bytes.Equal(finished.BlockHash, block.Hash) {
				t.Fatal("third generation lost the original task")
			}
			after, err := application.RecoverySnapshotV1()
			if err != nil || after.PrefixDigest != before.PrefixDigest {
				t.Fatal("third-generation recovery repeated business effects")
			}
			if gate.snapshot() != nil {
				t.Fatal("recovery permit escaped the task")
			}
			// Reopen the completed logs and revalidate the installed boundary.
			// Voting release remains a separate startup decision.
			receiptsAgain, err := hotstuff.NewFileReceiptStore(filepath.Join(root, "executor.wal"))
			if err != nil {
				t.Fatal(err)
			}
			applicationAgain, err := hotstuff.NewFileDurableApplication(applicationPath)
			if err != nil {
				t.Fatal(err)
			}
			executorAgain := hotstuff.NewExecutorWithReceiptStore(initial, receiptsAgain)
			if err := executorAgain.SetDurableApplication(applicationAgain); err != nil {
				t.Fatal(err)
			}
			again, ok := executorAgain.ReceiptForRank(2)
			if !ok || again.Status != hotstuff.ReceiptCommitted || !bytes.Equal(again.ReceiptDigest, finished.ReceiptDigest) {
				t.Fatal("completed task changed after log reopen")
			}
			effectsAgain, err := applicationAgain.RecoverySnapshotV1()
			if err != nil || effectsAgain.PrefixDigest != before.PrefixDigest {
				t.Fatal("log reopen changed business effects")
			}
			clusterAgain, err := reconfig.NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			history, err := clusterAgain.LoadHistory()
			if err != nil || len(history) != 2 {
				t.Fatal("completed configuration history changed")
			}
			latest := history[len(history)-1]
			config.Store = clusterAgain
			config.InstalledByLane = map[uint64]reconfig.InstalledConfiguration{0: latest.Lanes[0].Installed}
			registryAgain, err := ebcrypto.RestoreKeyRegistry(latest.Lanes[0].RegistrySnapshot, config.AuthorityKeys)
			if err != nil {
				t.Fatal(err)
			}
			config.RegistriesByLane = map[uint64]*ebcrypto.KeyRegistry{0: registryAgain}
			journalAgain, err := reconfig.NewFileCertifiedTransitionJournal(filepath.Join(root, "migration.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			config.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: journalAgain}
			config.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(reconfig.ClusterActivationRecord, map[uint64]reconfig.LaneSecurityContext, reconfig.CertifiedInstallPermit, bool) error {
				return errors.New("installed boundary must remain idempotent")
			})
			coordinatorAgain, err := reconfig.NewCertifiedActivationCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := coordinatorAgain.RecoverConsumers(); err != nil || !coordinatorAgain.IsFenced() || releases != 0 {
				t.Fatalf("completed boundary revalidation: %v", err)
			}
			return
		}
		installs := 0
		incomplete := errors.New("second-generation installation remains incomplete")
		if repaired, err := executor.RecoverCertifiedStartupApplicationWithInstallation(vector, func(original *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition, permit hotstuff.StartupApplicationRecoveryPermit) error {
			installs++
			if rank != 2 || !bytes.Equal(original.Hash, block.Hash) || target.Epoch != 3 || len(transitions) != 1 {
				t.Fatal("later generation lost its original task binding")
			}
			if err := hotstuff.ValidateStartupApplicationRecoveryPermit(permit, fixture.record); err != nil {
				t.Fatalf("confirmed historical installation was excluded: %v", err)
			}
			changed := fixture.record
			changed.Request.ActivationRank++
			if err := hotstuff.ValidateStartupApplicationRecoveryPermit(permit, changed); err == nil {
				t.Fatal("substituted historical installation obtained recovery authority")
			}
			recoveredRegistry, err := ebcrypto.RestoreKeyRegistry(fixture.record.Lanes[0].RegistrySnapshot, fixture.coordinatorConfig.AuthorityKeys)
			if err != nil {
				t.Fatal(err)
			}
			recoveredContext := fixture.contexts[0]
			recoveredContext.KeyRegistry = recoveredRegistry
			if err := installCertifiedClusterActivationWithRecoveryPermit(fixture.record, map[uint64]reconfig.LaneSecurityContext{0: recoveredContext}, fixture.recoveryPermit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, true, true, executor, permit); err != nil {
				t.Fatalf("confirmed historical consumers did not restore: %v", err)
			}
			return incomplete
		}); !errors.Is(err, incomplete) || repaired || installs != 1 || !executor.RecoveryFenced() {
			t.Fatalf("historical restoration completed the new installation: repaired=%v err=%v installs=%d", repaired, err, installs)
		}
		pending, ok := executor.ReceiptForRank(2)
		if !ok || pending.Status != hotstuff.ReceiptPrepared || hotstuff.ReconcileCertifiedStartup(vector).Ready || !fixture.engines[0].VotingFenced() {
			t.Fatal("partial historical replay released the unfinished new task")
		}
		return
	}
	if repaired, err := executor.RecoverCertifiedStartupApplication(vector); err != nil || !repaired {
		t.Fatalf("second generation task did not recover: repaired=%v err=%v", repaired, err)
	}
	vector.ExecutorReceipts, err = executor.ExecutorReceipts()
	if err != nil {
		t.Fatal(err)
	}
	if decision := hotstuff.ReconcileCertifiedStartup(vector); !decision.Ready || decision.RecoveredAck == nil || decision.RecoveredAck.Rank != 2 {
		t.Fatalf("second generation did not retain its exact position: %+v", decision)
	}
	retained, ok := executor.ReceiptForRank(1)
	after, err := application.RecoverySnapshotV1()
	if !ok || !bytes.Equal(retained.ReceiptDigest, first.ReceiptDigest) || err != nil || before.PrefixDigest != after.PrefixDigest || !fixture.engines[0].VotingFenced() {
		t.Fatal("later recovery changed prior completion, business effects or voting")
	}
}

type certifiedInstallerFixture struct {
	record            reconfig.ClusterActivationRecord
	permit            reconfig.CertifiedInstallPermit
	recoveryPermit    reconfig.CertifiedInstallPermit
	contexts          map[uint64]reconfig.LaneSecurityContext
	membership        *membership.MembershipManager
	engines           []*hotstuff.Engine
	ledgerAuthority   *adaptive.DeploymentFaultLedgerAuthority
	block             *types.Block
	oldPrivateKeys    map[uint64]ed25519.PrivateKey
	newPrivateKeys    map[uint64]ed25519.PrivateKey
	coordinatorConfig reconfig.CertifiedActivationCoordinatorConfig
	authorityPrivate  ed25519.PrivateKey
}

func TestCertifiedRuntimeUsesPermitBoundConsumerMutations(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed while locating activation runtime source")
	}
	sourcePath := filepath.Join(filepath.Dir(thisFile), "activation_runtime.go")
	source, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatalf("read certified runtime source: %v", err)
	}
	text := string(source)
	for _, required := range []string{
		"hydraMgr.InstallCommittedConfigurationWithPermit(",
		"memberMgr.InstallValidatorSetFromCertifiedPermit(",
		"barrier.ApplyRecoveredWithVRFKeysWithPermit(",
		"barrier.ApplyCertifiedWithVRFKeysWithPermit(",
		"executor.SetInstalledDomainsFromCertifiedAuthorityWithPermit(",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("production certified runtime does not call %s", required)
		}
	}
	for _, forbidden := range []string{
		"hydraMgr.InstallCommittedConfiguration(",
		"memberMgr.InstallValidatorSetFromTransitions(",
		"barrier.ApplyRecoveredWithVRFKeys(",
		"barrier.ApplyCertifiedWithVRFKeys(",
		"executor.SetInstalledDomainsFromCertifiedAuthority(",
		"_ = startupGate.Unfence(",
	} {
		if strings.Contains(text, forbidden) {
			t.Errorf("production certified runtime still calls legacy mutation %s", forbidden)
		}
	}
}

func newCertifiedInstallerFixture(t *testing.T) certifiedInstallerFixture {
	return newCertifiedInstallerFixtureMode(t, false)
}

func newCertifiedInstallerFixtureMode(t *testing.T, originalRecoveryTask bool) certifiedInstallerFixture {
	return newCertifiedInstallerFixtureWithReserve(t, originalRecoveryTask, false)
}

func newCertifiedInstallerFixtureWithReserve(t *testing.T, originalRecoveryTask, reserve bool) certifiedInstallerFixture {
	t.Helper()
	activationPosition := uint64(10)
	if originalRecoveryTask {
		activationPosition = 1
	}
	deploymentVersion := uint64(17)
	if originalRecoveryTask {
		deploymentVersion = 1
	}
	const lane uint64 = 0
	oldDomain := types.SigningDomain{DeploymentVersion: deploymentVersion, ConfigID: 1, Epoch: 1, Lane: lane}
	newDomain := types.SigningDomain{DeploymentVersion: deploymentVersion, ConfigID: 2, Epoch: 2, Lane: lane}
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldValidators := make(map[uint64]*types.Validator, 5)
	newValidators := make(map[uint64]*types.Validator, 5)
	oldPrivateKeys := make(map[uint64]ed25519.PrivateKey, 5)
	newPrivateKeys := make(map[uint64]ed25519.PrivateKey, 5)
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	// Identity zero is reserved by the V2 authority-context contract as the
	// zero value for an absent target.  Use the first four real identities so
	// every target-bound state-sync statement can be reconstructed strictly.
	oldMembers := []uint64{1, 2, 3, 4, 5}
	if originalRecoveryTask {
		oldMembers = append(oldMembers, 6)
	}
	if reserve {
		oldMembers = []uint64{1, 2, 3, 4, 7, 5, 6}
	}
	newMembers := append([]uint64(nil), oldMembers...)
	for _, identityID := range oldMembers {
		oldPublic, oldPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		newPublic, newPrivate, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		oldPrivateKeys[identityID] = oldPrivate
		newPrivateKeys[identityID] = newPrivate
		oldValidators[identityID] = &types.Validator{ID: identityID, PublicKey: oldPublic, Power: 1, IsActive: true}
		newValidators[identityID] = &types.Validator{ID: identityID, PublicKey: newPublic, Power: 1, IsActive: true}
		if err := registry.InstallGenesis(identityID, oldDomain, oldPublic); err != nil {
			t.Fatal(err)
		}
	}
	oldSet := types.NewValidatorSet(1, oldValidators)
	if originalRecoveryTask {
		newMembers = append([]uint64(nil), oldMembers[:len(oldMembers)-1]...)
		delete(newValidators, 6)
		for identityID, validator := range newValidators {
			validator.PublicKey = append([]byte(nil), oldValidators[identityID].PublicKey...)
		}
	}
	newSet := types.NewValidatorSet(2, newValidators)
	oldSigner, err := ebcrypto.NewEd25519ConsensusSigner(1, oldDomain, oldPrivateKeys[1])
	if err != nil {
		t.Fatal(err)
	}
	votingGroup := hotstuff.NewCertifiedVotingGroup()
	options := hotstuff.DefaultEngineOptions()
	options.DeploymentVersion = deploymentVersion
	options.ConsensusSigner = oldSigner
	options.KeyRegistry = registry
	options.ConsensusSafetyStore = hotstuff.NewMemoryConsensusSafetyStore()
	options.VotingGroup = votingGroup
	options.AllowLegacyExperimentKeys = false
	engine := hotstuff.NewEngineWithInstanceAndOptions(
		1,
		&types.Keypair{PublicKey: oldSigner.PublicKey(), PrivateKey: oldPrivateKeys[1]},
		oldSet,
		nil,
		storage.NewStorageManager(0),
		lane,
		1,
		"certified-installer-test",
		nil,
		options,
	)
	transition := &types.EpochTransition{
		OldEpoch:         1,
		NewEpoch:         2,
		ActivationHeight: activationPosition,
		ActivationRank:   activationPosition,
		QuorumSize:       newSet.QuorumSize,
		ConfigHash:       newSet.Hash(),
	}
	// Build the ordered-block digest from the production canonical encoder. The
	// lane cut and every V2 state-sync statement below reuse this exact digest;
	// no test-only hash label can drift from the request-bound block identity.
	committedBlock := &types.Block{
		Height: activationPosition, Parent: installerFixtureDigest("certified-installer-predecessor"),
		Data: []byte("certified-installer-committed-block"), View: activationPosition,
		Phase: types.PhasePrepare, Epoch: 1, DeploymentVersion: deploymentVersion,
		LeaderID: 0, Rank: int64(activationPosition), LaneID: lane, ConfigID: 1, Timestamp: 1,
		Randomness: installerFixtureDigest("certified-installer-randomness"),
	}
	if originalRecoveryTask {
		intent := types.ReconfigData{Type: types.ReconfigLeave, NodeID: 6, PublicKey: oldValidators[6].PublicKey, Epoch: 1, TargetEpoch: 2}
		intent.Sign(oldPrivateKeys[6])
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		committedBlock.Data, err = json.Marshal(types.Transaction{Type: types.TxTypeReconfig, Payload: payload})
		if err != nil {
			t.Fatal(err)
		}
		transition.Added = []uint64{}
		transition.Removed = []uint64{6}
	}
	committedBlock.Hash = committedBlock.ComputeHash()
	if !committedBlock.HasCanonicalHash() {
		t.Fatal("canonical installer block hash did not self-verify")
	}
	transitionValue := reconfig.Transition{
		Version: 2, OldConfigID: 1, NewConfigID: 2,
		OldMembers: append([]uint64(nil), oldMembers...), NewMembers: append([]uint64(nil), newMembers...),
	}
	transitionDigest := reconfig.CanonicalTransitionDigest(transitionValue)
	oldQuorum := len(oldMembers) - 1
	newQuorum := len(newMembers) - 1
	oldQC := installerDecisionCertificate(t, 1, activationPosition, transitionDigest[:], oldDomain, oldMembers[:oldQuorum], types.SigningPurposeQC, oldPrivateKeys)
	newSigners := newMembers[:newQuorum]
	if originalRecoveryTask {
		newSigners = newMembers
	}
	newQC := installerDecisionCertificate(t, 2, activationPosition, transitionDigest[:], newDomain, newSigners, types.SigningPurposeBridge, newPrivateKeys)
	newQC.Quorum = newQuorum
	stateRoot := installerFixtureDigest("certified-installer-state-root")
	snapshotDigest := installerFixtureDigest("certified-installer-snapshot")
	predecessorPrefixDigest := installerFixtureDigest("certified-installer-predecessor-prefix-v2")
	requestID := installerFixtureDigest("certified-installer-request-v2")
	request := reconfig.ActivationRequest{
		CommittedBlockHash: append([]byte(nil), committedBlock.Hash...),
		ActivationRank:     activationPosition,
		ActivationHeight:   activationPosition,
		TransitionVersion:  2,
		OldConfigID:        1,
		NewConfigID:        2,
		Lanes:              []uint64{lane},
		OldMembers:         append([]uint64(nil), oldMembers...),
		NewMembers:         append([]uint64(nil), newMembers...),
		TargetValidatorSet: newSet,
		EpochTransitions:   []*types.EpochTransition{transition},
	}
	stateSyncCertificates := installerStateSyncCertificates(t, transitionValue, oldQC, newDomain, request.CommittedBlockHash, stateRoot, snapshotDigest, predecessorPrefixDigest, requestID, oldPrivateKeys, newPrivateKeys, oldMembers[:oldQuorum])
	closingCertificateDigest := installerDecisionCertificateDigest(oldQC)
	cut := reconfig.CertifiedLaneCut{
		Lane: lane, CommittedHeight: oldQC.Height,
		CommittedBlockHash: append([]byte(nil), request.CommittedBlockHash...),
		OldDomain:          oldDomain, NewDomain: newDomain,
		ClosingCertificateDigest: closingCertificateDigest[:],
		StateRoot:                append([]byte(nil), stateRoot...), SnapshotDigest: append([]byte(nil), snapshotDigest...),
		SnapshotStart: 0, SnapshotEnd: oldQC.Height,
		PredecessorPrefixDigest: append([]byte(nil), predecessorPrefixDigest...), RequestID: append([]byte(nil), requestID...),
	}
	if err := cut.Validate(); err != nil {
		t.Fatalf("canonical installer lane cut: %v", err)
	}
	rootDigest := sha256.Sum256([]byte("certified-installer-deployment-root"))
	ledger, err := adaptive.NewDeploymentFaultLedger(
		[]adaptive.PipelineIdentityRecord{{InstanceID: lane, Members: append([]uint64(nil), oldMembers...), Budget: adaptive.CertifiedFaultBudget{Value: 1, Version: 1}}},
		1,
		[]uint64{100, 101, 102, 103},
		1,
		0,
		adaptive.DeploymentFaultAuthority{
			DeploymentVersion: deploymentVersion,
			ConfigVersion:     1,
			IssuerKeyID:       "deployment-ca",
			CanonicalDigest:   rootDigest[:],
			PublicKeys:        map[string]ed25519.PublicKey{"deployment-ca": authorityPublic},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	ledgerAuthority, err := adaptive.NewDeploymentFaultLedgerAuthority(ledger)
	if err != nil {
		t.Fatal(err)
	}
	budget := adaptive.CertifiedFaultBudget{Value: 1, Version: 2}
	authorityState, err := ledgerAuthority.BuildSuccessorState(request, budget, nil)
	if err != nil {
		t.Fatal(err)
	}
	membershipPayload, err := reconfig.CanonicalMembershipTransitionBytes(request, authorityState, []reconfig.CertifiedLaneCut{cut})
	if err != nil {
		t.Fatalf("canonical installer membership payload: %v", err)
	}
	membershipPayloadDigest := sha256.Sum256(membershipPayload)
	gbcDigest := installerFixtureDigest("certified-installer-gbc-commit-v2")
	gbcCertificate := reconfig.GBCCommitCertificate{
		DeploymentVersion: deploymentVersion, Epoch: 1, CommitteeVersion: 1, MetadataHeight: 1,
		EntryType: reconfig.GBCEntryTypeMembership, Payload: append([]byte(nil), membershipPayload...),
		ConfigID: 2, Lane: reconfig.GBCLane, Digest: append([]byte(nil), gbcDigest...),
		PayloadDigest: append([]byte(nil), membershipPayloadDigest[:]...), Signers: []uint64{100, 101, 102}, Quorum: 3,
	}
	evidence := reconfig.ActivationEvidenceBundle{
		Budget: budget, AuthorityState: append([]byte(nil), authorityState...),
		Lanes: []reconfig.LaneActivationEvidence{{
			Lane: lane, OldDecisionQC: oldQC,
			Preparation: reconfig.Preparation{StateSyncCertificates: stateSyncCertificates, Bridge: reconfig.BridgeCertificate{
				TransitionVersion: 2, OldConfigID: 1, NewConfigID: 2,
				TransitionDigest: append([]byte(nil), transitionDigest[:]...), LockDigest: append([]byte(nil), oldQC.Digest...),
				OldDecisionQC: oldQC, NewPrepareQC: newQC,
				CarryOverSigners: append([]uint64(nil), oldMembers[:oldQuorum]...), OldQuorum: oldQuorum, NewQuorum: newQuorum,
			}},
			EpochKeyCertificates: installerEpochKeyCertificates(t, oldDomain, newDomain, stateSyncCertificates, transitionDigest[:], gbcDigest, installerConsensusKeyProfiles(newValidators, newPrivateKeys), newPrivateKeys, authorityPrivate),
		}},
	}
	requestDigest := installerActivationRequestDigest(request)
	evidence.RequestDigest = requestDigest[:]

	// Let the real coordinator derive the complete durable record and sealed
	// install permits. This keeps the test fixture on the same canonical V2
	// lane-cut/record path as production instead of reconstructing private
	// digest algorithms in the command package.
	installed := map[uint64]reconfig.InstalledConfiguration{lane: {
		Version: 1, ID: 1, Domain: oldDomain, Members: append([]uint64(nil), oldMembers...),
		Budget: adaptive.CertifiedFaultBudget{Value: 1, Version: 1},
	}}
	var generatedRecord reconfig.ClusterActivationRecord
	var generatedPermit reconfig.CertifiedInstallPermit
	coordinatorStore := reconfig.NewMemoryClusterActivationStore()
	coordinatorConfig := reconfig.CertifiedActivationCoordinatorConfig{
		LocalIdentity: 1, DeploymentVersion: deploymentVersion,
		InstalledByLane: installed, RegistriesByLane: map[uint64]*ebcrypto.KeyRegistry{lane: registry},
		AuthorityKeys: map[string]ed25519.PublicKey{"deployment-ca": authorityPublic},
		SignerProvider: ebcrypto.ConsensusSignerProviderFunc(func(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
			privateKey, ok := newPrivateKeys[identityID]
			if !ok {
				return nil, fmt.Errorf("missing successor signer %d", identityID)
			}
			if !bytes.Equal(privateKey.Public().(ed25519.PublicKey), expectedPublicKey) {
				return nil, fmt.Errorf("successor signer %d has an unexpected public key", identityID)
			}
			return ebcrypto.NewEd25519ConsensusSigner(identityID, domain, privateKey)
		}),
		EvidenceProvider: reconfig.ActivationEvidenceProviderFunc(func(reconfig.ActivationRequest) (reconfig.ActivationEvidenceBundle, error) {
			return evidence, nil
		}),
		AuthorityValidator: reconfig.ActivationAuthorityStateValidatorFunc(func(request reconfig.ActivationRequest, budget reconfig.CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
			return ledgerAuthority.ValidateAuthorityState(request, budget, retirements, state)
		}),
		Anchor: reconfig.TransitionAnchorFunc(func([]byte, uint64) (reconfig.GBCCommitCertificate, error) {
			return gbcCertificate, nil
		}),
		HandoffAuthority: reconfig.HandoffFenceAuthorityFunc(func(statement types.HandoffFenceStatement, members []uint64, quorum int, verificationRegistry *ebcrypto.KeyRegistry) (reconfig.HandoffFenceCertificate, error) {
			certificate := reconfig.HandoffFenceCertificate{Statement: statement, Quorum: quorum}
			if quorum <= 0 || quorum > len(members) {
				return reconfig.HandoffFenceCertificate{}, fmt.Errorf("invalid handoff quorum %d", quorum)
			}
			for _, identityID := range members[:quorum] {
				signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, statement.OldDomain, oldPrivateKeys[identityID])
				if signerErr != nil {
					return reconfig.HandoffFenceCertificate{}, signerErr
				}
				fencer, ok := interface{}(signer).(ebcrypto.HandoffFenceSigner)
				if !ok {
					return reconfig.HandoffFenceCertificate{}, fmt.Errorf("old signer %d lacks handoff fencing", identityID)
				}
				share, shareErr := fencer.FenceAndSign(statement)
				if shareErr != nil {
					return reconfig.HandoffFenceCertificate{}, shareErr
				}
				certificate.Signatures = append(certificate.Signatures, share)
			}
			if !reconfig.VerifyHandoffFenceCertificate(verificationRegistry, certificate, members, quorum) {
				return reconfig.HandoffFenceCertificate{}, fmt.Errorf("handoff fence failed verification")
			}
			return certificate, nil
		}),
		StateSnapshots: reconfig.LocalStateSnapshotManagerFunc(func(certificate types.StateSyncCertificate, verificationRegistry *ebcrypto.KeyRegistry) error {
			v2, v2Err := certificate.V2Certificate()
			if v2Err != nil || verificationRegistry == nil || !verificationRegistry.VerifyStateSyncTargetAcknowledgementV2(v2.Statement, v2.TargetAcknowledgement) {
				return fmt.Errorf("state-sync target acknowledgement failed verification")
			}
			return nil
		}),
		Store: coordinatorStore,
		CertifiedInstaller: reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
			if recovering {
				return fmt.Errorf("unexpected recovery while creating live permit")
			}
			generatedRecord = record
			generatedPermit = permit
			for contextLane, context := range contexts {
				if err := context.KeyRegistry.ActivateSuccessorDomain(oldDomain, context.Domain, newMembers); err != nil {
					return err
				}
				contexts[contextLane] = context
			}
			return nil
		}),
		RequireCertifiedInstaller: true,
		GBCCertificateValid: func(certificate reconfig.GBCCommitCertificate) bool {
			return certificate.CommitteeVersion == 1 && certificate.Lane == reconfig.GBCLane && certificate.Quorum == 3 && certificate.HasQuorum()
		},
		RetirementValid: func(types.IdentityRetirementCertificate) bool { return false },
	}
	coordinator, err := reconfig.NewCertifiedActivationCoordinator(coordinatorConfig)
	if err != nil {
		t.Fatalf("build canonical installer coordinator: %v", err)
	}
	if err := coordinator.AuthorizeAndInstall(request); err != nil {
		t.Fatalf("derive canonical installer activation record: %v", err)
	}
	if generatedPermit == nil {
		t.Fatal("canonical installer coordinator did not issue a live permit")
	}
	if err := generatedRecord.Validate(); err != nil {
		t.Fatalf("canonical installer activation record: %v", err)
	}

	// Recreate a predecessor-side coordinator over the same durable record to
	// obtain the recovery-mode permit. The callback is intentionally a no-op:
	// Recover has already restored the installed-voting registry snapshot, and
	// the command installer below is the consumer being tested.
	var generatedRecoveryPermit reconfig.CertifiedInstallPermit
	recoveryConfig := coordinatorConfig
	recoveryConfig.InstalledByLane = installed
	recoveryConfig.RegistriesByLane = map[uint64]*ebcrypto.KeyRegistry{lane: registry}
	recoveryConfig.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, _ map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
		if !recovering {
			return fmt.Errorf("expected recovery permit")
		}
		generatedRecoveryPermit = permit
		return nil
	})
	recoveryCoordinator, err := reconfig.NewCertifiedActivationCoordinator(recoveryConfig)
	if err != nil {
		t.Fatalf("build canonical recovery coordinator: %v", err)
	}
	if err := recoveryCoordinator.Recover(); err != nil {
		t.Fatalf("derive canonical recovery permit: %v", err)
	}
	if generatedRecoveryPermit == nil {
		t.Fatal("canonical recovery coordinator did not issue a permit")
	}

	stagedRegistry, err := registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if err := stagedRegistry.InstallSuccessorKeys(generatedRecord.Lanes[0].EpochKeyCertificates); err != nil {
		t.Fatal(err)
	}
	newSigner, err := ebcrypto.NewEd25519ConsensusSigner(1, newDomain, newPrivateKeys[1])
	if err != nil {
		t.Fatal(err)
	}
	return certifiedInstallerFixture{
		record: generatedRecord, permit: generatedPermit, recoveryPermit: generatedRecoveryPermit,
		contexts:   map[uint64]reconfig.LaneSecurityContext{lane: {Domain: newDomain, Signer: newSigner, KeyRegistry: stagedRegistry}},
		membership: membership.NewMembershipManager(oldValidators), engines: []*hotstuff.Engine{engine}, ledgerAuthority: ledgerAuthority,
		block: committedBlock, oldPrivateKeys: oldPrivateKeys, newPrivateKeys: newPrivateKeys, coordinatorConfig: coordinatorConfig,
		authorityPrivate: authorityPrivate,
	}
}

// Transport membership profiles and domain-specific consensus keys have
// independent lifetimes. The recovery fixture retains the former and rekeys
// the latter through the certified installation record.
func installerConsensusKeyProfiles(validators map[uint64]*types.Validator, privateKeys map[uint64]ed25519.PrivateKey) map[uint64]*types.Validator {
	profiles := make(map[uint64]*types.Validator, len(validators))
	for identity, validator := range validators {
		copy := *validator
		copy.PublicKey = append([]byte(nil), privateKeys[identity].Public().(ed25519.PublicKey)...)
		profiles[identity] = &copy
	}
	return profiles
}

func installerFixtureDigest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return append([]byte(nil), digest[:]...)
}

// installerActivationRequestDigest mirrors the private coordinator digest so
// this command-package fixture can obtain a real coordinator-issued permit.
// Keeping the test helper's field ordering and canonical sorting identical to
// production is important: a request-bound permit must not be made valid by a
// test-only digest convention.
func installerActivationRequestDigest(request reconfig.ActivationRequest) [32]byte {
	canonical := request
	canonical.CommittedBlockHash = append([]byte(nil), request.CommittedBlockHash...)
	canonical.Lanes = append([]uint64(nil), request.Lanes...)
	canonical.OldMembers = append([]uint64(nil), request.OldMembers...)
	canonical.NewMembers = append([]uint64(nil), request.NewMembers...)
	canonical.TargetValidatorSet = request.TargetValidatorSet.Copy()
	if len(request.EpochTransitions) == 0 {
		canonical.EpochTransitions = nil
	} else {
		canonical.EpochTransitions = make([]*types.EpochTransition, len(request.EpochTransitions))
		for index, transition := range request.EpochTransitions {
			if transition == nil {
				continue
			}
			copyTransition := *transition
			copyTransition.Added = append([]uint64(nil), transition.Added...)
			copyTransition.Removed = append([]uint64(nil), transition.Removed...)
			copyTransition.ConfigHash = append([]byte(nil), transition.ConfigHash...)
			copyTransition.IdentityRetirements = make([]types.IdentityRetirementCertificate, len(transition.IdentityRetirements))
			for retirementIndex, retirement := range transition.IdentityRetirements {
				copyTransition.IdentityRetirements[retirementIndex] = retirement
				copyTransition.IdentityRetirements[retirementIndex].EvidenceDigest = append([]byte(nil), retirement.EvidenceDigest...)
				copyTransition.IdentityRetirements[retirementIndex].Signature = append([]byte(nil), retirement.Signature...)
			}
			canonical.EpochTransitions[index] = &copyTransition
		}
	}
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

func installerDecisionCertificate(t *testing.T, configID, height uint64, digest []byte, domain types.SigningDomain, signers []uint64, purpose types.SigningPurpose, privateKeys map[uint64]ed25519.PrivateKey) reconfig.DecisionCertificate {
	t.Helper()
	certificate := reconfig.DecisionCertificate{
		ConfigID: configID, Height: height, Digest: append([]byte(nil), digest...),
		Signers: append([]uint64(nil), signers...), Quorum: len(signers), Domain: domain, Purpose: purpose,
	}
	for _, identityID := range signers {
		privateKey, ok := privateKeys[identityID]
		if !ok {
			t.Fatalf("missing private key for decision signer %d", identityID)
		}
		signer, err := ebcrypto.NewEd25519ConsensusSigner(identityID, domain, privateKey)
		if err != nil {
			t.Fatalf("build decision signer %d: %v", identityID, err)
		}
		signature, err := signer.Sign(purpose, digest)
		if err != nil {
			t.Fatalf("sign decision certificate for %d: %v", identityID, err)
		}
		certificate.Signatures = append(certificate.Signatures, signature)
	}
	return certificate
}

func installerStateSyncCertificates(t *testing.T, transition reconfig.Transition, oldQC reconfig.DecisionCertificate, newDomain types.SigningDomain, committedBlockHash, stateRoot, snapshotDigest, predecessorPrefixDigest, requestID []byte, oldPrivateKeys, newPrivateKeys map[uint64]ed25519.PrivateKey, oldMembers []uint64) []types.StateSyncCertificate {
	t.Helper()
	transitionDigest := reconfig.CanonicalTransitionDigest(transition)
	certificates := make([]types.StateSyncCertificate, 0, len(transition.NewMembers))
	for _, targetID := range transition.NewMembers {
		statement := types.StateSyncStatementV2{
			Version: types.StateSyncStatementV2Version, TransitionVersion: transition.Version,
			OldDomain: oldQC.Domain, NewDomain: newDomain,
			TransitionDigest: append([]byte(nil), transitionDigest[:]...), CommittedHeight: oldQC.Height,
			CommittedBlockHash: append([]byte(nil), committedBlockHash...), StateRoot: append([]byte(nil), stateRoot...),
			SnapshotDigest: append([]byte(nil), snapshotDigest...), SnapshotStart: 0, SnapshotEnd: oldQC.Height,
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefixDigest...), TargetIdentity: targetID,
			RequestID: append([]byte(nil), requestID...),
		}
		ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
		if err != nil {
			t.Fatalf("build state-sync acknowledgement payload for %d: %v", targetID, err)
		}
		targetPrivateKey, ok := newPrivateKeys[targetID]
		if !ok {
			t.Fatalf("missing private key for state-sync target %d", targetID)
		}
		targetSigner, err := ebcrypto.NewEd25519ConsensusSigner(targetID, newDomain, targetPrivateKey)
		if err != nil {
			t.Fatalf("build state-sync target signer %d: %v", targetID, err)
		}
		acknowledgement, err := targetSigner.Sign(types.SigningPurposeStateSyncAck, ackPayload)
		if err != nil {
			t.Fatalf("sign state-sync acknowledgement for %d: %v", targetID, err)
		}
		receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, stateRoot, snapshotDigest, true)
		if err != nil {
			t.Fatalf("build durable state-sync receipt for %d: %v", targetID, err)
		}
		witnessPayload, err := types.StateSyncStatementV2SigningBytes(statement)
		if err != nil {
			t.Fatalf("build state-sync witness payload for %d: %v", targetID, err)
		}
		witnesses := make([]types.DomainSignature, 0, len(oldMembers))
		for _, signerID := range oldMembers {
			privateKey, ok := oldPrivateKeys[signerID]
			if !ok {
				t.Fatalf("missing private key for state-sync witness %d", signerID)
			}
			signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(signerID, oldQC.Domain, privateKey)
			if signerErr != nil {
				t.Fatalf("build state-sync witness signer %d: %v", signerID, signerErr)
			}
			signature, signErr := signer.Sign(types.SigningPurposeStateSync, witnessPayload)
			if signErr != nil {
				t.Fatalf("sign state-sync witness %d: %v", signerID, signErr)
			}
			witnesses = append(witnesses, signature)
		}
		v2 := types.StateSyncCertificateV2{
			Statement: statement, Quorum: len(oldMembers), TargetAcknowledgement: acknowledgement,
			Signatures: witnesses, Receipt: receipt,
		}
		if err := types.ValidateStateSyncCertificateV2Shape(v2); err != nil {
			t.Fatalf("validate state-sync V2 certificate for %d: %v", targetID, err)
		}
		certificates = append(certificates, types.StateSyncCertificate{V2: &v2})
	}
	return certificates
}

func installerEpochKeyCertificates(t *testing.T, oldDomain, newDomain types.SigningDomain, stateSyncCertificates []types.StateSyncCertificate, transitionDigest, gbcDigest []byte, newValidators map[uint64]*types.Validator, newPrivateKeys map[uint64]ed25519.PrivateKey, authorityPrivate ed25519.PrivateKey) []types.EpochKeyCertificate {
	t.Helper()
	stateSyncByTarget := make(map[uint64][32]byte, len(stateSyncCertificates))
	for _, certificate := range stateSyncCertificates {
		v2, err := certificate.V2Certificate()
		if err != nil {
			t.Fatalf("read state-sync target for epoch key: %v", err)
		}
		stateSyncByTarget[v2.Statement.TargetIdentity] = types.StateSyncCertificateDigest(certificate)
	}
	identities := make([]uint64, 0, len(newValidators))
	for identityID := range newValidators {
		identities = append(identities, identityID)
	}
	sort.Slice(identities, func(i, j int) bool { return identities[i] < identities[j] })
	certificates := make([]types.EpochKeyCertificate, 0, len(identities))
	for _, identityID := range identities {
		validator := newValidators[identityID]
		if validator == nil {
			t.Fatalf("missing successor validator %d", identityID)
		}
		privateKey, ok := newPrivateKeys[identityID]
		if !ok {
			t.Fatalf("missing successor private key %d", identityID)
		}
		stateSyncDigest, ok := stateSyncByTarget[identityID]
		if !ok {
			t.Fatalf("missing state-sync certificate for successor %d", identityID)
		}
		nonce := installerFixtureDigest(fmt.Sprintf("certified-installer-key-nonce/%d/%d/%d/%d/%d", newDomain.DeploymentVersion, newDomain.ConfigID, newDomain.Epoch, newDomain.Lane, identityID))
		certificate := types.EpochKeyCertificate{
			IdentityID: identityID, PublicKey: append([]byte(nil), validator.PublicKey...),
			OldDomain: oldDomain, NewDomain: newDomain, RecoveryNonce: nonce,
			StateSyncDigest:       append([]byte(nil), stateSyncDigest[:]...),
			AuthorizationQCDigest: append([]byte(nil), transitionDigest...), GBCDigest: append([]byte(nil), gbcDigest...),
			IssuerKeyID: "deployment-ca",
		}
		if !bytes.Equal(privateKey.Public().(ed25519.PublicKey), validator.PublicKey) {
			t.Fatalf("successor private key %d does not match validator public key", identityID)
		}
		if err := types.SignEpochKeyCertificate(&certificate, authorityPrivate); err != nil {
			t.Fatalf("sign successor key certificate %d: %v", identityID, err)
		}
		certificates = append(certificates, certificate)
	}
	return certificates
}

func installerDecisionCertificateDigest(certificate reconfig.DecisionCertificate) [32]byte {
	canonical := certificate
	canonical.Digest = append([]byte(nil), certificate.Digest...)
	canonical.Signers = append([]uint64(nil), certificate.Signers...)
	canonical.Signatures = append([]types.DomainSignature(nil), certificate.Signatures...)
	sort.Slice(canonical.Signers, func(i, j int) bool { return canonical.Signers[i] < canonical.Signers[j] })
	sort.Slice(canonical.Signatures, func(i, j int) bool { return canonical.Signatures[i].SignerID < canonical.Signatures[j].SignerID })
	payload, _ := json.Marshal(canonical)
	return sha256.Sum256(payload)
}

func TestCertifiedClusterInstallerProductionWrapperRequiresPermit(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	err := installCertifiedClusterActivationWithPermit(
		fixture.record, fixture.contexts, nil, fixture.membership, fixture.engines,
		nil, "", nil, fixture.ledgerAuthority, false,
	)
	if err == nil {
		t.Fatal("production installer accepted a missing certified install permit")
	}
	if got := fixture.engines[0].GetCurrentValidatorSet(); got == nil || got.Epoch != 1 {
		t.Fatalf("missing permit changed the voting view: %+v", got)
	}
}

func TestInstallCertifiedClusterActivationPublishesActivatedCoordinatorContexts(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	if err := installCertifiedClusterActivationWithPermit(fixture.record, fixture.contexts, fixture.permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, false); err != nil {
		t.Fatalf("install certified cluster activation: %v", err)
	}
	context := fixture.contexts[0]
	for _, identityID := range fixture.record.Request.NewMembers {
		if !context.KeyRegistry.CanVote(identityID, context.Domain) {
			t.Fatalf("coordinator context retained non-voting successor key for identity %d", identityID)
		}
	}
	if got := fixture.membership.GetCurrentConfig(); got == nil || got.ID != 2 {
		t.Fatalf("membership successor was not installed: %+v", got)
	}
	if got := fixture.engines[0].GetCurrentValidatorSet(); got == nil || got.Epoch != 2 {
		t.Fatalf("HotStuff successor was not installed: %+v", got)
	}
}

func TestCertifiedStartupVotingGateCannotClearStrictEngineWithoutPermit(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	if err := applyCertifiedStartupVotingGate(fixture.engines, false, nil); err != nil {
		t.Fatalf("fence startup engines: %v", err)
	}
	for lane, engine := range fixture.engines {
		if !engine.VotingFenced() {
			t.Fatalf("lane %d predecessor view was voting before certified recovery", lane)
		}
	}

	if err := applyCertifiedStartupVotingGate(fixture.engines, true, nil); err == nil {
		t.Fatal("startup gate released strict engines without an opaque durable permit")
	}
	for lane, engine := range fixture.engines {
		if !engine.VotingFenced() {
			t.Fatalf("lane %d was unfenced by the boolean startup gate without an opaque durable permit", lane)
		}
	}
}

func TestInstallCertifiedClusterActivationReconcilesDurableInstalledSnapshot(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	activateDurableInstallerSnapshot(t, &fixture)
	if err := installCertifiedClusterActivationWithPermit(fixture.record, fixture.contexts, fixture.recoveryPermit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, true); err != nil {
		t.Fatalf("reconcile durable installed snapshot: %v", err)
	}
	context := fixture.contexts[0]
	for _, identityID := range fixture.record.Request.NewMembers {
		if !fixture.contexts[0].KeyRegistry.CanVote(identityID, context.Domain) {
			t.Fatalf("recovered context lost installed voting key for identity %d", identityID)
		}
	}
	if got := fixture.membership.GetCurrentConfig(); got == nil || got.ID != 2 {
		t.Fatalf("recovery did not reconcile membership: %+v", got)
	}
	if got := fixture.engines[0].GetCurrentValidatorSet(); got == nil || got.Epoch != 2 {
		t.Fatalf("recovery did not reconcile HotStuff: %+v", got)
	}
}

func TestInstallCertifiedClusterActivationRecoveryRejectsStagedSnapshot(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	if err := installCertifiedClusterActivationWithPermit(fixture.record, fixture.contexts, fixture.recoveryPermit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, true); err == nil {
		t.Fatal("recovery accepted RekeyCertified keys instead of a durable InstalledVoting snapshot")
	}
	assertInstallerConsumersAtEpoch(t, fixture, 1)
}

func TestInstallCertifiedClusterActivationRecoveryRejectsExposedSuccessor(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	activateDurableInstallerSnapshot(t, &fixture)
	context := fixture.contexts[0]
	if err := context.KeyRegistry.RecordExposure(1, context.Domain); err != nil {
		t.Fatalf("record successor exposure: %v", err)
	}
	fixture.contexts[0] = context
	if err := installCertifiedClusterActivationWithPermit(fixture.record, fixture.contexts, fixture.recoveryPermit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, true); err == nil {
		t.Fatal("recovery accepted an exposed successor voting key")
	}
	assertInstallerConsumersAtEpoch(t, fixture, 1)
}

func TestInstallCertifiedClusterActivationRecoveryRejectsWrongDomain(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	activateDurableInstallerSnapshot(t, &fixture)
	context := fixture.contexts[0]
	context.Domain.Lane = 1
	fixture.contexts[0] = context
	if err := installCertifiedClusterActivationWithPermit(fixture.record, fixture.contexts, fixture.recoveryPermit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, true); err == nil {
		t.Fatal("recovery accepted a successor registry under the wrong lane domain")
	}
	assertInstallerConsumersAtEpoch(t, fixture, 1)
}

func TestInstallCertifiedClusterActivationRecoveryReconcilesPartialConsumer(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	activateDurableInstallerSnapshot(t, &fixture)
	if _, _, _, err := fixture.membership.InstallValidatorSetFromTransitions(fixture.record.Request.TargetValidatorSet, fixture.record.Request.EpochTransitions); err != nil {
		t.Fatalf("pre-install membership consumer: %v", err)
	}
	if got := fixture.engines[0].GetCurrentValidatorSet(); got == nil || got.Epoch != 1 {
		t.Fatalf("test did not establish a partial consumer state: %+v", got)
	}
	if err := installCertifiedClusterActivationWithPermit(fixture.record, fixture.contexts, fixture.recoveryPermit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, true); err != nil {
		t.Fatalf("reconcile partial consumer state: %v", err)
	}
	assertInstallerConsumersAtEpoch(t, fixture, 2)
}

func activateDurableInstallerSnapshot(t *testing.T, fixture *certifiedInstallerFixture) {
	t.Helper()
	context := fixture.contexts[0]
	oldDomain := types.SigningDomain{DeploymentVersion: context.Domain.DeploymentVersion, ConfigID: 1, Epoch: 1, Lane: 0}
	if err := context.KeyRegistry.ActivateSuccessorDomain(oldDomain, context.Domain, fixture.record.Request.NewMembers); err != nil {
		t.Fatalf("prepare durable installed snapshot: %v", err)
	}
	fixture.contexts[0] = context
}

func assertInstallerConsumersAtEpoch(t *testing.T, fixture certifiedInstallerFixture, epoch uint64) {
	t.Helper()
	if got := fixture.membership.GetCurrentConfig(); got == nil || got.ID != epoch {
		t.Fatalf("membership epoch=%+v, want %d", got, epoch)
	}
	if got := fixture.engines[0].GetCurrentValidatorSet(); got == nil || got.Epoch != epoch {
		t.Fatalf("HotStuff epoch=%+v, want %d", got, epoch)
	}
}
