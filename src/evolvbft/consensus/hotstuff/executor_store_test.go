package hotstuff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type countedRecoveryApplication struct {
	DurableApplication
	prepareCalls int
	compareCalls int
}

func (a *countedRecoveryApplication) PrepareOrdered(rank uint64, block *types.Block, root []byte) (ApplicationReceipt, error) {
	a.prepareCalls++
	return a.DurableApplication.PrepareOrdered(rank, block, root)
}

func (a *countedRecoveryApplication) CompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error) {
	a.compareCalls++
	return a.DurableApplication.CompareAndApply(rank, block, prepared)
}

func TestExecutorIndependentApplicationCommitSurvivesExecutorWriteCuts(t *testing.T) {
	for _, cut := range []int{3, 4} {
		t.Run(fmt.Sprintf("receipt-write-%d", cut), func(t *testing.T) {
			directory := t.TempDir()
			executorPath := filepath.Join(directory, "executor.wal")
			applicationPath := filepath.Join(directory, "application.wal")
			store, err := NewFileReceiptStore(executorPath)
			if err != nil {
				t.Fatal(err)
			}
			application, err := NewFileDurableApplication(applicationPath)
			if err != nil {
				t.Fatal(err)
			}
			initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
				0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
			})
			executor := NewExecutorWithReceiptStore(initial, &failNthReceiptWriteStore{
				ReceiptStore: store, failAt: cut, err: errors.New("executor write cut after application commit"),
			})
			if err := executor.SetDurableApplication(application); err != nil {
				t.Fatal(err)
			}
			tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("durable-effect")})
			if err != nil {
				t.Fatal(err)
			}
			block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
			if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
				t.Fatal("executor write cut was not reported")
			}
			before, err := application.RecoverySnapshot()
			if err != nil || len(before.Receipts) != 1 || before.Receipts[0].Status != ApplicationReceiptCommitted {
				t.Fatalf("application did not independently commit: snapshot=%+v err=%v", before, err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopenedStore, err := NewFileReceiptStore(executorPath)
			if err != nil {
				t.Fatal(err)
			}
			defer reopenedStore.Close()
			reopenedApplication, err := NewFileDurableApplication(applicationPath)
			if err != nil {
				t.Fatal(err)
			}
			counted := &countedRecoveryApplication{DurableApplication: reopenedApplication}
			restarted := NewExecutorWithReceiptStore(initial, reopenedStore)
			if err := restarted.SetDurableApplication(counted); err != nil {
				t.Fatal(err)
			}
			for retry := 0; retry < 2; retry++ {
				if _, err := restarted.ApplyOrderedBlock(block, 1); err != nil {
					t.Fatalf("durable application commit did not recover at write cut %d: %v", cut, err)
				}
			}
			changed := *block
			changed.Data = []byte("different carrier under copied digest")
			if _, err := restarted.ApplyOrderedBlock(&changed, 1); !errors.Is(err, ErrApplicationReceiptConflict) {
				t.Fatalf("changed replay carrier was accepted: %v", err)
			}
			if counted.prepareCalls != 0 || counted.compareCalls != 0 {
				t.Fatalf("completed application was invoked again: prepare=%d compare=%d", counted.prepareCalls, counted.compareCalls)
			}
			if blocks, transactions := restarted.Stats(); blocks != 0 || transactions != 0 {
				t.Fatalf("executor repeated internal application: blocks=%d transactions=%d", blocks, transactions)
			}
			after, err := reopenedApplication.RecoverySnapshot()
			if err != nil || !bytes.Equal(before.PrefixDigest, after.PrefixDigest) {
				t.Fatalf("recovery changed the application journal: before=%+v after=%+v err=%v", before, after, err)
			}
			receipt, ok, err := reopenedStore.GetReceipt(1)
			if err != nil || !ok || receipt.Status != ReceiptCommitted || !receipt.ExecutionApplied ||
				!bytes.Equal(receipt.ApplicationReceiptDigest, before.Receipts[0].ReceiptDigest) {
				t.Fatalf("recovered executor receipt lacks the exact application commit: ok=%v receipt=%+v err=%v", ok, receipt, err)
			}
		})
	}
}

func TestExecutorRecoveryRebuildsOriginalReconfigurationWithoutApplication(t *testing.T) {
	for _, cut := range []int{3, 4} {
		t.Run(fmt.Sprintf("receipt-write-%d", cut), func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "executor.wal")
			store, err := NewFileReceiptStore(path)
			if err != nil {
				t.Fatal(err)
			}
			application, err := NewFileDurableApplication(filepath.Join(directory, "application.wal"))
			if err != nil {
				t.Fatal(err)
			}
			key, err := ebcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			members := make(map[uint64]*types.Validator)
			for id := uint64(0); id < 4; id++ {
				members[id] = &types.Validator{ID: id, PublicKey: []byte{byte(id)}, Power: 1, IsActive: true}
			}
			initial := types.NewValidatorSet(1, members)
			executor := NewExecutorWithReceiptStore(initial, &failNthReceiptWriteStore{ReceiptStore: store, failAt: cut, err: errors.New("write cut")})
			if err := executor.SetDurableApplication(application); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetReconfigAuthorizer(func(data *types.ReconfigData) bool { return data.NodeID == 4 }); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetCertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
				return errors.New("installation must not precede effect marker")
			}); err != nil {
				t.Fatal(err)
			}
			block := makeReconfigBlock(t, 1, nil, &types.ReconfigData{Type: types.ReconfigJoin, NodeID: 4, PublicKey: key.PublicKey, Power: 1, Epoch: 1, TargetEpoch: 2}, key.PrivateKey)
			block.Hash = block.ComputeHash()
			if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
				t.Fatal("write cut was not reached")
			}
			before, err := application.RecoverySnapshot()
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := NewFileReceiptStore(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			counted := &countedRecoveryApplication{DurableApplication: application}
			restarted := NewExecutorWithReceiptStore(initial, reopened)
			if err := restarted.SetDurableApplication(counted); err != nil {
				t.Fatal(err)
			}
			if restarted.PendingReconfigCount() != 1 || restarted.GetCurrentValidatorSet().Epoch != 1 {
				t.Fatal("recovery lost original intent or installed without authority")
			}
			negativeStore := NewMemoryReceiptStore()
			originalReceipt, _, err := reopened.GetReceipt(1)
			if err != nil {
				t.Fatal(err)
			}
			if err := negativeStore.AppendReceipt(originalReceipt); err != nil {
				t.Fatal(err)
			}
			withoutAuthority := NewExecutorWithReceiptStore(initial, negativeStore)
			if err := withoutAuthority.SetDurableApplication(counted); err != nil {
				t.Fatal(err)
			}
			if _, err := withoutAuthority.ApplyOrderedBlock(block, 1); !errors.Is(err, ErrCertifiedInstallationAuthorityRequired) {
				t.Fatalf("missing installation authority was bypassed: %v", err)
			}
			installs := 0
			if err := restarted.SetCertifiedInstallationAuthority(func(original *types.Block, rank uint64, next *types.ValidatorSet, transitions []*types.EpochTransition) error {
				installs++
				if rank != 1 || !bytes.Equal(original.Hash, block.Hash) || next.Epoch != 2 || len(transitions) != 1 {
					t.Fatal("recovered installation changed task identity")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for retry := 0; retry < 2; retry++ {
				if _, err := restarted.ApplyOrderedBlock(block, 1); err != nil {
					t.Fatal(err)
				}
			}
			if installs != 1 || counted.prepareCalls != 0 || counted.compareCalls != 0 {
				t.Fatalf("repeated application or installation: installs=%d application=%+v", installs, counted)
			}
			if restarted.GetCurrentValidatorSet().Epoch != 2 || restarted.PendingReconfigCount() != 0 {
				t.Fatal("recovered transition did not finish")
			}
			after, err := application.RecoverySnapshot()
			if err != nil || !bytes.Equal(before.PrefixDigest, after.PrefixDigest) {
				t.Fatal("recovery changed completed application prefix")
			}
		})
	}
}

func TestExecutorRecoveryRejectsChangedCarrierAndPreservesFailureFences(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true}})
	block := types.NewBlock(1, nil, []byte("original"), 1, 1, 0, 1, nil, nil)
	for _, mode := range []string{"changed-carrier", "changed-intent", "wrong-configuration", "missing-material", "recovery-required", "recovery-write-cut"} {
		t.Run(mode, func(t *testing.T) {
			application, err := NewFileDurableApplication(filepath.Join(t.TempDir(), "application.wal"))
			if err != nil {
				t.Fatal(err)
			}
			store := NewMemoryReceiptStore()
			executor := NewExecutorWithReceiptStore(initial, &failNthReceiptWriteStore{ReceiptStore: store, failAt: 3, err: errors.New("effect marker cut")})
			if err := executor.SetDurableApplication(application); err != nil {
				t.Fatal(err)
			}
			if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
				t.Fatal("write cut missing")
			}
			receipt, _, err := store.GetReceipt(1)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "changed-carrier":
				var changed types.Block
				if err := json.Unmarshal(receipt.RecoveryMaterial.BlockJSON, &changed); err != nil {
					t.Fatal(err)
				}
				changed.Data = []byte("substitution")
				receipt.RecoveryMaterial.BlockJSON, err = json.Marshal(&changed)
				if err != nil {
					t.Fatal(err)
				}
			case "missing-material":
				receipt.RecoveryMaterial = nil
			case "changed-intent":
				receipt.RecoveryMaterial.Reconfigs = []types.ReconfigData{{Type: types.ReconfigJoin, NodeID: 7, Epoch: 1, TargetEpoch: 2}}
			case "recovery-required":
				receipt.FailureClass = reconfig.RecoveryRequired
				receipt.Disposition = ReceiptDispositionRecoveryFence
			}
			// Model a damaged input snapshot independently of the original store's
			// immutable-material guard. Recovery must still reject its carrier.
			candidate := NewMemoryReceiptStore()
			if err := candidate.AppendReceipt(receipt.WithDigest()); err != nil {
				t.Fatal(err)
			}
			if mode == "recovery-write-cut" {
				candidate.FailNextWrite(errors.New("recovery marker cut"))
			}
			original := initial.Copy()
			if mode == "wrong-configuration" {
				original.Validators[0].PublicKey = []byte("other-certified-key")
			}
			restarted := NewExecutorWithReceiptStore(original, candidate)
			_ = restarted.SetDurableApplication(application)
			if !restarted.RecoveryFenced() {
				t.Fatal("insufficient or failed recovery evidence released fence")
			}
			if mode == "recovery-write-cut" {
				second := NewExecutorWithReceiptStore(initial, candidate)
				if err := second.SetDurableApplication(application); err != nil {
					t.Fatal(err)
				}
				if _, err := second.ApplyOrderedBlock(block, 1); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestExecutorCertifiedStartupCompletesIndependentApplicationWithoutVotingRelease(t *testing.T) {
	key, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, PublicKey: key.PublicKey, Power: 1, IsActive: true}})
	block := types.NewBlock(1, nil, []byte("original"), 1, 1, 0, 1, nil, nil)
	application, err := NewFileDurableApplication(filepath.Join(t.TempDir(), "application.wal"))
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryReceiptStore()
	executor := NewExecutorWithReceiptStore(initial, &failNthReceiptWriteStore{ReceiptStore: store, failAt: 3, err: errors.New("effect marker cut")})
	if err := executor.SetDurableApplication(application); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
		t.Fatal("write cut missing")
	}
	restarted := NewExecutorWithReceiptStore(initial, store)
	if err := restarted.SetDurableApplication(application); err != nil {
		t.Fatal(err)
	}
	vector := strictStartupVector(t)
	vector.RequireApplication = true
	vector.Application, err = application.RecoverySnapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	vector.ExecutorReceipts, err = restarted.ExecutorReceipts()
	if err != nil {
		t.Fatal(err)
	}
	delivery := newOrderedDelivery(1, block.Hash, InstanceOutput{Rank: 1, BlockHash: block.Hash, Block: block, LocalHeight: block.Height, InstanceID: block.LaneID})
	vector.Orderer.InFlight = &delivery
	vector.LanePrefixes[0].Height = 1
	vector.LanePrefixes[0].Hash = append([]byte(nil), block.Hash...)
	vector.SafetyStates[0].LastCommittedHeight = 1
	vector.SafetyStates[0].CommitQC = vector.SafetyStates[0].CommitQC.Clone()
	vector.SafetyStates[0].CommitQC.BlockHash = append([]byte(nil), block.Hash...)
	vector.SafetyStates[0].CommitQC.View = 1
	signingBytes, err := types.QCSigningBytesForDomain(block.Hash, 1, vector.SafetyStates[0].Domain)
	if err != nil {
		t.Fatal(err)
	}
	vector.SafetyStates[0].CommitQC.AddSignature(0, ebcrypto.Sign(signingBytes, key.PrivateKey))
	vector.SafetyStates[0].HighQC = vector.SafetyStates[0].CommitQC.Clone()
	vector.SafetyStates[0].LockedQC = vector.SafetyStates[0].CommitQC.Clone()
	for _, change := range []string{"missing-lane", "wrong-carrier", "wrong-rank", "changed-completion"} {
		t.Run(change, func(t *testing.T) {
			bad, err := cloneStartupRecoveryVector(vector)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "missing-lane":
				bad.LanePrefixes = nil
			case "wrong-carrier":
				bad.Orderer.InFlight.Output.Block.Data = []byte("substitution")
			case "wrong-rank":
				bad.Orderer.NextRank = 2
			case "changed-completion":
				bad.Application.Receipts[0].PostStateRoot = []byte("wrong-root")
			}
			if repaired, err := restarted.RecoverCertifiedStartupApplication(bad); err == nil || repaired {
				t.Fatalf("invalid startup recovery was accepted: repaired=%v err=%v", repaired, err)
			}
			receipt, _, err := store.GetReceipt(1)
			if err != nil || receipt.Status != ReceiptPrepared {
				t.Fatal("invalid recovery changed persistent executor state")
			}
		})
	}
	if decision := ReconcileCertifiedStartup(vector); decision.Ready {
		t.Fatal("prepared task released startup")
	}
	if repaired, err := restarted.RecoverCertifiedStartupApplication(vector); err != nil || !repaired {
		t.Fatalf("authenticated startup repair failed: repaired=%v err=%v", repaired, err)
	}
	vector.ExecutorReceipts, err = restarted.ExecutorReceipts()
	if err != nil {
		t.Fatal(err)
	}
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready || decision.RecoveredAck == nil {
		t.Fatalf("exact original delivery did not recover ACK: %+v", decision)
	}
	if _, err := NewStartupReleasePermit(nil, vector); err == nil {
		t.Fatal("journal repair manufactured a voting release permit")
	}
	if repaired, err := restarted.RecoverCertifiedStartupApplication(vector); err != nil || repaired {
		t.Fatalf("terminal repair was not idempotent: repaired=%v err=%v", repaired, err)
	}
}

func TestExecutorCertifiedStartupRecoversMembershipAfterActualInstallation(t *testing.T) {
	for _, mode := range []string{"complete", "installation-failure", "terminal-write-failure", "wrong-position", "after-effect-complete", "after-effect-wrong-label", "after-effect-missing-completion"} {
		t.Run(mode, func(t *testing.T) {
			key, err := ebcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			initial := types.NewValidatorSet(1, map[uint64]*types.Validator{0: {ID: 0, PublicKey: key.PublicKey, Power: 1, IsActive: true}})
			joining, err := ebcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			block := makeReconfigBlock(t, 1, nil, &types.ReconfigData{Type: types.ReconfigJoin, NodeID: 4, PublicKey: joining.PublicKey, Power: 1, Epoch: 1, TargetEpoch: 2}, joining.PrivateKey)
			block.Hash = block.ComputeHash()
			application, err := NewFileDurableApplication(filepath.Join(t.TempDir(), "application.wal"))
			if err != nil {
				t.Fatal(err)
			}
			store := NewMemoryReceiptStore()
			afterEffect := mode == "after-effect-complete" || mode == "after-effect-wrong-label" || mode == "after-effect-missing-completion"
			var firstStore ReceiptStore = &failNthReceiptWriteStore{ReceiptStore: store, failAt: 3, err: errors.New("effect marker cut")}
			if afterEffect {
				firstStore = store
			}
			executor := NewExecutorWithReceiptStore(initial, firstStore)
			if err := executor.SetDurableApplication(application); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetReconfigAuthorizer(func(*types.ReconfigData) bool { return true }); err != nil {
				t.Fatal(err)
			}
			if err := executor.SetCertifiedInstallationAuthority(func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition) error {
				if afterEffect {
					return errors.New("injected post-effect installation refusal")
				}
				t.Fatal("installation preceded the missing effect marker")
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
				t.Fatal("write cut missing")
			}
			if afterEffect {
				original, found, err := store.GetReceipt(1)
				if err != nil || !found || !isStartupInstallationAfterEffectFailure(original) {
					t.Fatal("post-effect refusal lost the original task and completion", err)
				}
				if mode == "after-effect-wrong-label" {
					original.FailureCode = "executor.unrelated.failure"
					store = NewMemoryReceiptStore()
					if err := store.AppendReceipt(original.WithDigest()); err != nil {
						t.Fatal(err)
					}
				}
			}
			counted := &countedRecoveryApplication{DurableApplication: application}
			var recoveryStore ReceiptStore = store
			if mode == "terminal-write-failure" {
				recoveryStore = &failNthReceiptWriteStore{ReceiptStore: store, failAt: 2, err: errors.New("terminal write cut")}
			}
			restarted := NewExecutorWithReceiptStore(initial, recoveryStore)
			if err := restarted.SetDurableApplication(counted); err != nil {
				t.Fatal(err)
			}
			vector := strictStartupVector(t)
			vector.RequireApplication = true
			vector.Application, err = application.RecoverySnapshotV1()
			if err != nil {
				t.Fatal(err)
			}
			if mode == "after-effect-missing-completion" {
				vector.Application.Receipts = nil
			}
			vector.ExecutorReceipts, err = restarted.ExecutorReceipts()
			if err != nil {
				t.Fatal(err)
			}
			delivery := newOrderedDelivery(1, block.Hash, InstanceOutput{Rank: 1, BlockHash: block.Hash, Block: block, LocalHeight: 1, InstanceID: 0})
			vector.Orderer.InFlight = &delivery
			vector.LanePrefixes[0].Height = 1
			vector.LanePrefixes[0].Hash = append([]byte(nil), block.Hash...)
			vector.SafetyStates[0].LastCommittedHeight = 1
			vector.SafetyStates[0].CommitQC.BlockHash = append([]byte(nil), block.Hash...)
			vector.SafetyStates[0].CommitQC.View = 1
			payload, err := types.QCSigningBytesForDomain(block.Hash, 1, vector.SafetyStates[0].Domain)
			if err != nil {
				t.Fatal(err)
			}
			vector.SafetyStates[0].CommitQC.AddSignature(0, ebcrypto.Sign(payload, key.PrivateKey))
			vector.SafetyStates[0].HighQC = vector.SafetyStates[0].CommitQC.Clone()
			vector.SafetyStates[0].LockedQC = vector.SafetyStates[0].CommitQC.Clone()
			invalidRecovery := mode == "after-effect-wrong-label" || mode == "after-effect-missing-completion"
			if repaired, err := restarted.RecoverCertifiedStartupApplication(vector); repaired || (!invalidRecovery && err != nil) || (invalidRecovery && err == nil) {
				t.Fatalf("membership completed without installation: repaired=%v err=%v", repaired, err)
			}
			if mode == "wrong-position" {
				vector.Orderer.NextRank = 2
			}
			installs := 0
			var retainedPermit StartupApplicationRecoveryPermit
			repaired, err := restarted.RecoverCertifiedStartupApplicationWithInstallation(vector, func(original *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition, permit StartupApplicationRecoveryPermit) error {
				installs++
				if invalidRecovery {
					t.Fatal("invalid recovery obtained installation authority")
				}
				if rank != 1 || !bytes.Equal(original.Hash, block.Hash) || target.Epoch != 2 || len(transitions) != 1 {
					t.Fatal("installation changed original task")
				}
				retainedPermit = permit
				request, requestErr := StartupApplicationRecoveryRequest(permit)
				if requestErr != nil {
					t.Fatal(requestErr)
				}
				request.CommittedBlockHash[0] ^= 1
				bound, boundErr := StartupApplicationRecoveryRequest(permit)
				if boundErr != nil || !bytes.Equal(bound.CommittedBlockHash, block.Hash) {
					t.Fatal("request alias changed sealed capability")
				}
				if _, release := permit.(StartupReleasePermit); release {
					t.Fatal("recovery capability can release voting")
				}
				if mode == "installation-failure" {
					return errors.New("actual installation incomplete")
				}
				return nil // This fixture checks executor sequencing; runtime installation is tested separately.
			})
			if mode == "complete" || mode == "after-effect-complete" {
				if err != nil || !repaired || installs != 1 || restarted.RecoveryFenced() {
					t.Fatalf("recovery failed: repaired=%v installs=%d err=%v", repaired, installs, err)
				}
				if restarted.PendingReconfigCount() != 0 || restarted.GetCurrentValidatorSet().Epoch != 2 {
					t.Fatal("membership task did not finish")
				}
				vector.ExecutorReceipts, err = restarted.ExecutorReceipts()
				if err != nil {
					t.Fatal(err)
				}
				if repaired, err := restarted.RecoverCertifiedStartupApplicationWithInstallation(vector, func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition, StartupApplicationRecoveryPermit) error {
					t.Fatal("completed task repeated installation")
					return nil
				}); err != nil || repaired {
					t.Fatal("completed recovery was not idempotent")
				}
			} else {
				if err == nil || repaired {
					t.Fatal("incomplete recovery was reported complete")
				}
				receipt, _, readErr := store.GetReceipt(1)
				if readErr != nil || receipt.Status != ReceiptPrepared || ReconcileCertifiedStartup(vector).Ready {
					t.Fatal("failed recovery released prepared task")
				}
				if mode == "terminal-write-failure" {
					if !isStartupCommitWriteFailure(receipt) {
						t.Fatal("terminal write failure lost its exact recovery identity")
					}
					badStore := NewMemoryReceiptStore()
					badReceipt := cloneExecutorReceipt(receipt)
					badReceipt.FailureCode = "executor.other.failure"
					if err := badStore.AppendReceipt(badReceipt.WithDigest()); err != nil {
						t.Fatal(err)
					}
					badRestart := NewExecutorWithReceiptStore(initial, badStore)
					if err := badRestart.SetDurableApplication(counted); err != nil {
						t.Fatal(err)
					}
					badVector := vector
					badVector.ExecutorReceipts, err = badRestart.ExecutorReceipts()
					if err != nil {
						t.Fatal(err)
					}
					if repaired, err := badRestart.RecoverCertifiedStartupApplicationWithInstallation(badVector, func(*types.Block, uint64, *types.ValidatorSet, []*types.EpochTransition, StartupApplicationRecoveryPermit) error {
						t.Fatal("unrelated failure obtained installation authority")
						return nil
					}); err == nil || repaired || !badRestart.RecoveryFenced() {
						t.Fatal("unrelated recovery failure was cleared")
					}
					second := NewExecutorWithReceiptStore(initial, store)
					if err := second.SetDurableApplication(counted); err != nil {
						t.Fatal(err)
					}
					if !second.RecoveryFenced() {
						t.Fatal("commit-write failure was released before certified recovery")
					}
					vector.ExecutorReceipts, err = second.ExecutorReceipts()
					if err != nil {
						t.Fatal(err)
					}
					if repaired, err := second.RecoverCertifiedStartupApplicationWithInstallation(vector, func(original *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition, permit StartupApplicationRecoveryPermit) error {
						if rank != 1 || !bytes.Equal(original.Hash, block.Hash) || target.Epoch != 2 || len(transitions) != 1 {
							t.Fatal("retry changed original installation")
						}
						return nil
					}); err != nil || !repaired || second.RecoveryFenced() {
						t.Fatalf("exact commit-write window did not recover: repaired=%v err=%v", repaired, err)
					}
				}
			}
			if counted.prepareCalls != 0 || counted.compareCalls != 0 {
				t.Fatal("recovery repeated application effect")
			}
			if mode == "wrong-position" && (installs != 0 || retainedPermit != nil) {
				t.Fatal("invalid position reached installation")
			}
			if retainedPermit != nil {
				if _, err := StartupApplicationRecoveryRequest(retainedPermit); !errors.Is(err, ErrStartupReleasePermitInvalid) {
					t.Fatal("late callback retained a usable task installation capability")
				}
			}
		})
	}
}

type failNthReceiptWriteStore struct {
	ReceiptStore

	mu     sync.Mutex
	writes int
	failAt int
	err    error
}

// missingApplicationReceiptApplication models a crash/return path in which
// the application has run but its own durable receipt cannot be proven.  The
// executor must not treat its legacy ExecutionApplied bit as a substitute for
// this application-owned evidence.
type missingApplicationReceiptApplication struct {
	compareAndApplyCalls int
}

func (a *missingApplicationReceiptApplication) PrepareOrdered(rank uint64, block *types.Block, preStateRoot []byte) (ApplicationReceipt, error) {
	return (ApplicationReceipt{
		Rank:         rank,
		BlockHeight:  block.Height,
		BlockHash:    append([]byte(nil), block.Hash...),
		Status:       ApplicationReceiptPrepared,
		PreStateRoot: append([]byte(nil), preStateRoot...),
	}).WithDigest(), nil
}

func (a *missingApplicationReceiptApplication) CompareAndApply(_ uint64, _ *types.Block, _ ApplicationReceipt) (ApplicationReceipt, error) {
	a.compareAndApplyCalls++
	return ApplicationReceipt{}, nil
}

func (a *missingApplicationReceiptApplication) Recover(ApplicationReceipt) (ApplicationReceipt, error) {
	return ApplicationReceipt{}, nil
}

type recordingDurableApplication struct {
	mu                  sync.Mutex
	intents             map[uint64]ApplicationReceipt
	applied             map[uint64]ApplicationReceipt
	compareCalls        int
	recoverCalls        int
	wrongHash           bool
	deterministicReject bool
}

func newRecordingDurableApplication() *recordingDurableApplication {
	return &recordingDurableApplication{
		intents: make(map[uint64]ApplicationReceipt),
		applied: make(map[uint64]ApplicationReceipt),
	}
}

func (a *recordingDurableApplication) PrepareOrdered(rank uint64, block *types.Block, preStateRoot []byte) (ApplicationReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if prior, ok := a.intents[rank]; ok {
		if prior.BlockHeight != block.Height || !bytes.Equal(prior.BlockHash, block.Hash) || !bytes.Equal(prior.PreStateRoot, preStateRoot) {
			return ApplicationReceipt{}, ErrApplicationReceiptConflict
		}
		return prior, nil
	}
	intent := (ApplicationReceipt{
		Rank:         rank,
		BlockHeight:  block.Height,
		BlockHash:    append([]byte(nil), block.Hash...),
		Status:       ApplicationReceiptPrepared,
		PreStateRoot: append([]byte(nil), preStateRoot...),
	}).WithDigest()
	a.intents[rank] = intent
	return intent, nil
}

func (a *recordingDurableApplication) CompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.compareCalls++
	intent, ok := a.intents[rank]
	if !ok || !bytes.Equal(intent.ReceiptDigest, prepared.ReceiptDigest) {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	if prior, ok := a.applied[rank]; ok {
		return prior, nil
	}
	hash := append([]byte(nil), block.Hash...)
	if a.wrongHash {
		hash = []byte("wrong-application-block")
	}
	status := ApplicationReceiptApplied
	if a.deterministicReject {
		status = ApplicationReceiptRejected
	}
	applied := (ApplicationReceipt{
		Rank:         rank,
		BlockHeight:  block.Height,
		BlockHash:    hash,
		Status:       status,
		PreStateRoot: append([]byte(nil), intent.PreStateRoot...),
		PostStateRoot: func() []byte {
			if a.deterministicReject {
				return append([]byte(nil), intent.PreStateRoot...)
			}
			return []byte("application-post-state")
		}(),
		FailureClass: func() reconfig.FailureClass {
			if a.deterministicReject {
				return reconfig.DeterministicReject
			}
			return 0
		}(),
		FailureCode: func() string {
			if a.deterministicReject {
				return "application.deterministic-no-op"
			}
			return ""
		}(),
	}).WithDigest()
	a.applied[rank] = applied
	return applied, nil
}

func (a *recordingDurableApplication) Recover(expected ApplicationReceipt) (ApplicationReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.recoverCalls++
	actual, ok := a.applied[expected.Rank]
	if !ok {
		return ApplicationReceipt{}, ErrApplicationReceiptMissing
	}
	if !bytes.Equal(actual.ReceiptDigest, expected.ReceiptDigest) || !bytes.Equal(actual.BlockHash, expected.BlockHash) {
		return ApplicationReceipt{}, ErrApplicationReceiptConflict
	}
	return actual, nil
}

func TestExecutorFencesWhenApplicationReceiptCannotBeProven(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	store := NewMemoryReceiptStore()
	app := &missingApplicationReceiptApplication{}
	executor := NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(app); err != nil {
		t.Fatalf("install durable application: %v", err)
	}
	tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("application-side-effect")})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); !errors.Is(err, ErrExecutorRecoveryFence) {
		t.Fatalf("missing application receipt was not recovery-fenced: %v", err)
	}
	if app.compareAndApplyCalls != 1 {
		t.Fatalf("CompareAndApply calls=%d, want 1", app.compareAndApplyCalls)
	}
	if !executor.IsRecoveryFenced() {
		t.Fatal("executor did not retain recovery fence")
	}
	receipt, ok, err := store.GetReceipt(1)
	if err != nil || !ok {
		t.Fatalf("missing executor recovery receipt: ok=%v err=%v", ok, err)
	}
	if receipt.FailureClass != reconfig.RecoveryRequired || receipt.Disposition != ReceiptDispositionRecoveryFence {
		t.Fatalf("missing application receipt did not persist recovery disposition: %+v", receipt)
	}
}

func TestExecutorApplicationReceiptExactReplayDoesNotReapply(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	store := NewMemoryReceiptStore()
	app := newRecordingDurableApplication()
	executor := NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(app); err != nil {
		t.Fatal(err)
	}
	tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("exact-replay")})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); err != nil {
		t.Fatalf("first durable application: %v", err)
	}
	if _, err := executor.ApplyOrderedBlock(block, 1); err != nil {
		t.Fatalf("exact durable replay: %v", err)
	}
	if app.compareCalls != 1 || app.recoverCalls != 1 {
		t.Fatalf("application calls compare=%d recover=%d, want 1/1", app.compareCalls, app.recoverCalls)
	}
	receipt, ok, err := store.GetReceipt(1)
	if err != nil || !ok || len(receipt.ApplicationReceiptDigest) == 0 {
		t.Fatalf("executor receipt lacks application binding: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
	if !bytes.Equal(receipt.PostStateRoot, []byte("application-post-state")) {
		t.Fatalf("executor receipt replaced application post-state root: got=%q", receipt.PostStateRoot)
	}
	if !bytes.Equal(executor.StateRoot(), receipt.PostStateRoot) {
		t.Fatalf("executor state root is not bound to application receipt: got=%q want=%q", executor.StateRoot(), receipt.PostStateRoot)
	}
}

func TestExecutorApplicationReceiptConflictFences(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	store := NewMemoryReceiptStore()
	app := newRecordingDurableApplication()
	app.wrongHash = true
	executor := NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(app); err != nil {
		t.Fatal(err)
	}
	tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("conflict")})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); !errors.Is(err, ErrExecutorRecoveryFence) {
		t.Fatalf("application conflict was not fenced: %v", err)
	}
	receipt, ok, err := store.GetReceipt(1)
	if err != nil || !ok || receipt.FailureClass != reconfig.RecoveryRequired {
		t.Fatalf("application conflict disposition: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
}

func TestExecutorDeterministicApplicationRejectWritesTerminalNoOpReceipt(t *testing.T) {
	executorStore := NewMemoryReceiptStore()
	application := newRecordingDurableApplication()
	application.deterministicReject = true
	executor, err := newTestDurableExecutor(g2bInitialValidatorSet(), executorStore, application)
	if err != nil {
		t.Fatal(err)
	}
	executor.stateRoot = []byte("state-0")
	block := types.NewBlock(1, nil, []byte("deterministic-application-no-op"), 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); err != nil {
		t.Fatalf("deterministic application rejection was not an ACK-safe no-op: %v", err)
	}
	receipt, ok, err := executorStore.GetReceipt(1)
	if err != nil || !ok {
		t.Fatalf("missing terminal no-op receipt: ok=%v err=%v", ok, err)
	}
	if receipt.Status != ReceiptRejected || receipt.Disposition != ReceiptDispositionDeterministicNoOp {
		t.Fatalf("deterministic application rejection was not terminal no-op: %+v", receipt)
	}
}

func TestExecutorApplyOrderedReceiptRejectsLegacyAppliedMarkerWithDurableApplication(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	store := NewMemoryReceiptStore()
	executor := NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(newRecordingDurableApplication()); err != nil {
		t.Fatal(err)
	}
	receipt := testExecutorReceipt(1, []byte("legacy-applied-marker"), ReceiptPrepared)
	receipt.ExecutionApplied = true
	receipt.ApplicationReceiptDigest = nil
	receipt.ReceiptDigest = ComputeExecutorReceiptDigest(receipt)
	if err := executor.ApplyOrderedReceipt(receipt); !errors.Is(err, ErrApplicationReceiptMissing) {
		t.Fatalf("legacy applied marker was accepted by strict recovery path: %v", err)
	}
	if !executor.IsRecoveryFenced() {
		t.Fatal("strict recovery path did not retain a recovery fence")
	}
}

func TestExecutorRequireDurableApplicationRejectsLegacyCommit(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor := NewExecutor(initial)
	executor.RequireDurableApplication()
	block := types.NewBlock(1, nil, nil, 1, 1, 0, 1, nil, nil)
	if _, err := executor.CommitReconfigs(block, 1); !errors.Is(err, ErrDurableApplicationRequired) {
		t.Fatalf("legacy nil-store commit was accepted: %v", err)
	}
}

func TestExecutorRequireDurableApplicationRejectsExecutionAppliedWithoutApplicationReceipt(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	store := NewMemoryReceiptStore()
	executor := NewExecutorWithReceiptStore(initial, store)
	// This is the production bootstrap fence without installing the independent
	// application journal.  A forged/replayed executor-owned marker must not
	// become evidence for a membership commit just because the receipt store is
	// present.
	executor.RequireDurableApplication()
	block := &types.Block{Height: 1, Hash: []byte("legacy-activation-block")}
	receipt := testExecutorReceipt(1, block.Hash, ReceiptPrepared)
	receipt.BlockHeight = block.Height
	receipt.ValidatorDigest = executorValidatorDigest(initial)
	receipt.InstalledDomainDigest = executorInstalledDomainDigest(block, initial)
	receipt.ExecutionApplied = true
	receipt.PendingReconfigs = []types.ReconfigData{{
		Type:        types.ReconfigJoin,
		NodeID:      1,
		PublicKey:   []byte("pk1"),
		Power:       1,
		Epoch:       1,
		TargetEpoch: 2,
	}}
	receipt.ReceiptDigest = ComputeExecutorReceiptDigest(receipt)
	if err := executor.ApplyOrderedReceipt(receipt); err != nil {
		t.Fatalf("install prepared/applied legacy marker: %v", err)
	}
	transitions, err := executor.CommitReconfigs(block, 1)
	if !errors.Is(err, ErrDurableApplicationRequired) {
		t.Fatalf("ExecutionApplied marker without application receipt was accepted: transitions=%v err=%v", transitions, err)
	}
	if len(transitions) != 0 || executor.GetCurrentValidatorSet().Epoch != 1 {
		t.Fatalf("legacy marker changed membership state: transitions=%d epoch=%d", len(transitions), executor.GetCurrentValidatorSet().Epoch)
	}
	if !executor.IsRecoveryFenced() {
		t.Fatal("missing application receipt did not retain a recovery fence")
	}
}

func (s *failNthReceiptWriteStore) AppendReceipt(receipt ExecutorReceipt) error {
	s.mu.Lock()
	s.writes++
	writes := s.writes
	s.mu.Unlock()
	if writes == s.failAt {
		return s.err
	}
	return s.ReceiptStore.AppendReceipt(receipt)
}

func TestExecutorPreparedAppliedStatePreventsRestartDoubleExecution(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-applied-replay.wal")
	baseStore, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	fault := &failNthReceiptWriteStore{
		ReceiptStore: baseStore,
		failAt:       3,
		err:          errors.New("simulated crash before committed receipt"),
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor := NewExecutorWithReceiptStore(initial, fault)
	tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("side-effect")})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
		t.Fatal("commit write failure was not surfaced")
	}
	if blocks, txs := executor.Stats(); blocks != 1 || txs != 1 {
		t.Fatalf("initial application stats=%d/%d, want 1/1", blocks, txs)
	}
	receipt, ok, err := baseStore.GetReceipt(1)
	if err != nil || !ok {
		t.Fatalf("missing prepared/applied receipt: ok=%v err=%v", ok, err)
	}
	if receipt.Status != ReceiptPrepared || !receipt.ExecutionApplied {
		t.Fatalf("receipt did not durably record applied state: %+v", receipt)
	}
	if err := baseStore.Close(); err != nil {
		t.Fatal(err)
	}

	restartedStore, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewExecutorWithReceiptStore(initial, restartedStore)
	if restarted.RecoveryFenced() {
		t.Fatalf("ordinary applied-prepared receipt unexpectedly fenced restart: %v", restarted.RecoveryFenceError())
	}
	if _, err := restarted.ApplyOrderedBlock(block, 1); err != nil {
		t.Fatalf("restart retry did not complete the prepared rank: %v", err)
	}
	if blocks, txs := restarted.Stats(); blocks != 0 || txs != 0 {
		t.Fatalf("restart replay executed side effect again: blocks=%d txs=%d", blocks, txs)
	}
	recovered, ok, err := restartedStore.GetReceipt(1)
	if err != nil || !ok || recovered.Status != ReceiptCommitted || !recovered.ExecutionApplied {
		t.Fatalf("prepared/applied receipt was not committed after retry: ok=%v err=%v receipt=%+v", ok, err, recovered)
	}
}

func TestExecutorPreparedWithoutAppliedMarkerFencesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-ambiguous-replay.wal")
	baseStore, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	fault := &failNthReceiptWriteStore{
		ReceiptStore: baseStore,
		failAt:       2,
		err:          errors.New("simulated crash before applied marker"),
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor := NewExecutorWithReceiptStore(initial, fault)
	tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("ambiguous-side-effect")})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
		t.Fatal("applied-marker write failure was not surfaced")
	}
	receipt, ok, err := baseStore.GetReceipt(1)
	if err != nil || !ok || receipt.Status != ReceiptPrepared || receipt.ExecutionApplied {
		t.Fatalf("ambiguous prepared receipt mismatch: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
	if err := baseStore.Close(); err != nil {
		t.Fatal(err)
	}

	restartedStore, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewExecutorWithReceiptStore(initial, restartedStore)
	if !restarted.RecoveryFenced() {
		t.Fatal("restart admitted an execution-ambiguous prepared receipt")
	}
	if _, err := restarted.ApplyOrderedBlock(block, 1); !errors.Is(err, ErrExecutorRecoveryFence) {
		t.Fatalf("fenced restart allowed retry: %v", err)
	}
	if blocks, txs := restarted.Stats(); blocks != 0 || txs != 0 {
		t.Fatalf("fenced restart executed ambiguous side effect: blocks=%d txs=%d", blocks, txs)
	}
}

func TestExecutorOrdinaryPreparedReceiptStillFencesWithNoOpApplication(t *testing.T) {
	store := NewMemoryReceiptStore(2)
	if err := store.AppendReceipt(testExecutorReceipt(2, []byte("ordinary-prepared"), ReceiptPrepared)); err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor, err := NewProductionExecutor(initial, store, newG1CNoOpApplication(), g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	if !executor.RecoveryFenced() {
		t.Fatal("production restart admitted an ordinary prepared receipt")
	}
	if !errors.Is(executor.RecoveryFenceError(), ErrExecutorRecoveryFence) {
		t.Fatalf("ordinary prepared receipt fence error=%v", executor.RecoveryFenceError())
	}
}

func TestExecutorNoOpApplicationReceiptSurvivesExecutorTerminalWriteFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-no-op-terminal-failure.wal")
	baseStore, err := NewFileReceiptStore(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	fault := &failNthReceiptWriteStore{
		ReceiptStore: baseStore,
		failAt:       2,
		err:          errors.New("simulated crash before terminal no-op receipt"),
	}
	application := newG1CNoOpApplication()
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor, err := NewProductionExecutor(initial, fault, application, g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	output := g1cNoOpOutput()
	if _, err := executor.ApplyOrderedNoOp(output, "predecessor-tail"); err == nil {
		t.Fatal("executor terminal no-op write failure was not surfaced")
	}
	if got := application.calls(); got != 1 {
		t.Fatalf("initial no-op application calls=%d, want 1", got)
	}
	if err := baseStore.Close(); err != nil {
		t.Fatal(err)
	}

	restartedStore, err := NewFileReceiptStore(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewProductionExecutor(initial, restartedStore, application, g1cInstallAuthority)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.ApplyOrderedNoOp(output, "predecessor-tail")
	if err != nil {
		t.Fatalf("restart did not recover the application-owned no-op: %v", err)
	}
	if got := application.calls(); got != 1 {
		t.Fatalf("restart re-applied durable no-op %d times", got)
	}
	if recovered.ExecutorReceipt.Status != ReceiptRejected || recovered.ExecutorReceipt.Disposition != ReceiptDispositionDeterministicNoOp {
		t.Fatalf("restart did not produce a terminal executor receipt: %+v", recovered.ExecutorReceipt)
	}
	if receipt, ok, err := restartedStore.GetReceipt(output.Rank); err != nil || !ok || receipt.Status != ReceiptRejected {
		t.Fatalf("terminal no-op receipt was not repaired after restart: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
}

func TestExecutorReceiptStoreCrashRestartReplayAndRankGuards(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts.wal")
	store, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	prepared := testExecutorReceipt(4, []byte("block-4"), ReceiptPrepared)
	if err := store.AppendReceipt(prepared); err != nil {
		t.Fatalf("append prepared: %v", err)
	}
	committed := prepared
	committed.Status = ReceiptCommitted
	committed.Disposition = ReceiptDispositionCommitted
	committed.PostStateRoot = []byte("post-4")
	committed.ReceiptDigest = ComputeExecutorReceiptDigest(committed)
	if err := store.AppendReceipt(committed); err != nil {
		t.Fatalf("append committed: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatalf("restart receipt store: %v", err)
	}
	got, ok, err := restarted.GetReceipt(4)
	if err != nil || !ok {
		t.Fatalf("recovered receipt missing: ok=%v err=%v", ok, err)
	}
	if got.Status != ReceiptCommitted || !bytes.Equal(got.PostStateRoot, committed.PostStateRoot) {
		t.Fatalf("recovered receipt mismatch: %+v", got)
	}
	if err := restarted.AppendReceipt(committed); err != nil {
		t.Fatalf("exact committed replay was not idempotent: %v", err)
	}
	if err := restarted.AppendReceipt(testExecutorReceipt(6, []byte("gap"), ReceiptPrepared)); !errors.Is(err, ErrReceiptRankGap) {
		t.Fatalf("rank gap was accepted: %v", err)
	}
	conflict := committed
	conflict.BlockHash = []byte("different-block")
	conflict.ReceiptDigest = ComputeExecutorReceiptDigest(conflict)
	if err := restarted.AppendReceipt(conflict); !errors.Is(err, ErrReceiptRankConflict) {
		t.Fatalf("rank conflict was accepted: %v", err)
	}
}

func TestFileReceiptStoreRefreshesAcrossIndependentHandles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts-shared.wal")
	left, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()

	if err := left.AppendReceipt(testExecutorReceipt(1, []byte("block-1"), ReceiptCommitted)); err != nil {
		t.Fatalf("left append rank 1: %v", err)
	}
	if receipt, ok, err := right.GetReceipt(1); err != nil || !ok || receipt.Rank != 1 {
		t.Fatalf("right handle did not refresh rank 1: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
	if err := right.AppendReceipt(testExecutorReceipt(2, []byte("block-2"), ReceiptCommitted)); err != nil {
		t.Fatalf("right append rank 2: %v", err)
	}
	if err := left.AppendReceipt(testExecutorReceipt(3, []byte("block-3"), ReceiptCommitted)); err != nil {
		t.Fatalf("left stale handle did not refresh before rank 3: %v", err)
	}
	receipts, err := right.LoadReceipts()
	if err != nil {
		t.Fatal(err)
	}
	if len(receipts) != 3 || receipts[2].Rank != 3 {
		t.Fatalf("shared receipt prefix=%+v, want ranks 1..3", receipts)
	}
}

func TestFileReceiptStoreRefreshesAndTruncatesTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts-torn.wal")
	left, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	if err := left.AppendReceipt(testExecutorReceipt(1, []byte("block-1"), ReceiptCommitted)); err != nil {
		t.Fatal(err)
	}
	complete, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"sequence":2,"receipt":`); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if receipts, err := right.LoadReceipts(); err != nil || len(receipts) != 1 || receipts[0].Rank != 1 {
		t.Fatalf("torn-tail refresh=%+v err=%v, want complete rank-1 prefix", receipts, err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if after.Size() != complete.Size() {
		t.Fatalf("torn tail was not truncated: got=%d want=%d", after.Size(), complete.Size())
	}
}

func TestFileReceiptStoreOnlyTornFrameFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts-only-torn.wal")
	if err := os.WriteFile(path, []byte(`{"sequence":1,"receipt":`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewFileReceiptStore(path)
	if store != nil {
		_ = store.Close()
		t.Fatal("torn-only executor receipt journal returned a usable store")
	}
	if !errors.Is(err, errExecutorReceiptJournalUninitialized) {
		t.Fatalf("torn-only executor receipt journal error = %v, want %v", err, errExecutorReceiptJournalUninitialized)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("torn-only journal was not truncated: got %d bytes", info.Size())
	}
}

func TestFileReceiptStoreConcurrentIndependentHandlesConflictSameRank(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts-concurrent.wal")
	left, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileReceiptStore(path)
	if err != nil {
		left.Close()
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()

	start := make(chan struct{})
	results := make(chan error, 2)
	var group sync.WaitGroup
	for _, item := range []struct {
		store *FileReceiptStore
		hash  string
	}{
		{store: left, hash: "left-rank-1"},
		{store: right, hash: "right-rank-1"},
	} {
		item := item
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			results <- item.store.AppendReceipt(testExecutorReceipt(1, []byte(item.hash), ReceiptCommitted))
		}()
	}
	close(start)
	group.Wait()
	close(results)

	var succeeded, conflicted int
	for err := range results {
		switch {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrReceiptRankConflict):
			conflicted++
		default:
			t.Fatalf("concurrent same-rank append returned unexpected error: %v", err)
		}
	}
	if succeeded != 1 || conflicted != 1 {
		t.Fatalf("concurrent same-rank append outcomes succeeded=%d conflicted=%d, want 1/1", succeeded, conflicted)
	}
	store, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	receipts, err := store.LoadReceipts()
	if err != nil {
		t.Fatal(err)
	}
	if len(receipts) != 1 || receipts[0].Rank != 1 {
		t.Fatalf("concurrent append left an invalid durable prefix: %+v", receipts)
	}
}

func TestFileReceiptStoreRefreshRejectsInteriorCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts-corrupt.wal")
	left, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	if err := left.AppendReceipt(testExecutorReceipt(1, []byte("block-1"), ReceiptCommitted)); err != nil {
		t.Fatal(err)
	}
	if err := left.AppendReceipt(testExecutorReceipt(2, []byte("block-2"), ReceiptCommitted)); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) == 0 {
		t.Fatal("receipt journal unexpectedly empty")
	}
	payload[0] = 'x'
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := right.LoadReceipts(); err == nil {
		t.Fatal("stale handle accepted interior receipt-journal corruption")
	}
}

func TestExecutorReceiptLookupRefreshesCachedDurableReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-receipts-cache-refresh.wal")
	left, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	defer right.Close()
	prepared := testExecutorReceipt(1, []byte("block-1"), ReceiptPrepared)
	if err := left.AppendReceipt(prepared); err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor := NewExecutorWithReceiptStore(initial, left)
	committed := prepared
	committed.Status = ReceiptCommitted
	committed.Disposition = ReceiptDispositionCommitted
	committed.PostStateRoot = []byte("post-1")
	committed.ReceiptDigest = ComputeExecutorReceiptDigest(committed)
	if err := right.AppendReceipt(committed); err != nil {
		t.Fatal(err)
	}
	got, ok, err := executor.GetExecutorReceipt(1)
	if err != nil || !ok || got.Status != ReceiptCommitted {
		t.Fatalf("executor returned stale cached receipt: ok=%v err=%v receipt=%+v", ok, err, got)
	}
}

func TestExecutorApplyOrderedBlockReceiptRestartReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executor-apply-receipts.wal")
	store, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	executor := NewExecutorWithReceiptStore(initial, store)
	tx, err := json.Marshal(&types.Transaction{Type: types.TxTypeNormal, Payload: []byte("normal")})
	if err != nil {
		t.Fatal(err)
	}
	block := types.NewBlock(1, nil, tx, 1, 1, 0, 1, nil, nil)
	if _, err := executor.ApplyOrderedBlock(block, 1); err != nil {
		t.Fatalf("initial ordered apply: %v", err)
	}
	firstRoot := executor.StateRoot()
	receipt, ok, err := store.GetReceipt(1)
	if err != nil || !ok || receipt.Status != ReceiptCommitted {
		t.Fatalf("missing committed receipt: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restartedStore, err := NewFileReceiptStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted := NewExecutorWithReceiptStore(initial, restartedStore)
	if !bytes.Equal(firstRoot, restarted.StateRoot()) {
		t.Fatalf("restart did not recover application root: got=%x want=%x", restarted.StateRoot(), firstRoot)
	}
	if _, err := restarted.ApplyOrderedBlock(block, 1); err != nil {
		t.Fatalf("exact ordered replay after restart: %v", err)
	}
	if blocks, txs := restarted.Stats(); blocks != 0 || txs != 0 {
		t.Fatalf("replayed committed receipt executed application again: blocks=%d txs=%d", blocks, txs)
	}
}

func TestExecutorReceiptStoreRejectsDigestMismatch(t *testing.T) {
	store := NewMemoryReceiptStore()
	receipt := testExecutorReceipt(1, []byte("block-1"), ReceiptPrepared)
	receipt.ReceiptDigest = bytes.Repeat([]byte{0x7f}, 32)
	if err := store.AppendReceipt(receipt); !errors.Is(err, ErrReceiptDigestMismatch) {
		t.Fatalf("receipt digest mismatch was accepted: %v", err)
	}
}

func TestExecutorReceiptFailureClassDisposition(t *testing.T) {
	if got := ReceiptDispositionForFailure(reconfig.DeterministicReject); got != ReceiptDispositionDeterministicNoOp {
		t.Fatalf("deterministic reject disposition=%q", got)
	}
	if got := ReceiptDispositionForFailure(reconfig.TransientUnavailable); got != ReceiptDispositionKeepInFlight {
		t.Fatalf("transient disposition=%q", got)
	}
	if got := ReceiptDispositionForFailure(reconfig.RecoveryRequired); got != ReceiptDispositionRecoveryFence {
		t.Fatalf("recovery disposition=%q", got)
	}
}

func TestExecutorReceiptWriteFailureAfterInstallationFences(t *testing.T) {
	keypair, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
	store := NewMemoryReceiptStore()
	executor := NewExecutorWithReceiptStore(initial, store)
	executor.SetReconfigAuthorizer(func(data *types.ReconfigData) bool {
		return data != nil && data.Type == types.ReconfigJoin && data.NodeID == 1
	})
	installed := false
	executor.SetCertifiedInstallationAuthority(func(_ *types.Block, _ uint64, _ *types.ValidatorSet, _ []*types.EpochTransition) error {
		installed = true
		store.FailNextWrite(errors.New("executor receipt commit write failed"))
		return nil
	})
	block := makeReconfigBlock(t, 3, []byte("receipt-fence-block"), &types.ReconfigData{
		Type: types.ReconfigJoin, NodeID: 1, PublicKey: keypair.PublicKey, Power: 1,
		Epoch: 1, TargetEpoch: 2,
	}, keypair.PrivateKey)
	if _, err := executor.ApplyOrderedBlock(block, 1); err == nil {
		t.Fatal("executor hid a post-install receipt write failure")
	}
	if !installed {
		t.Fatal("installation authority was not reached before the injected receipt failure")
	}
	if !executor.IsRecoveryFenced() {
		t.Fatal("executor did not enter recovery fence after coordinator installation and receipt failure")
	}
	receipt, ok, err := store.GetReceipt(1)
	if err != nil || !ok || receipt.Status != ReceiptPrepared {
		t.Fatalf("expected prepared durable receipt after commit-write failure: ok=%v err=%v receipt=%+v", ok, err, receipt)
	}
	if receipt.Disposition != ReceiptDispositionRecoveryFence || receipt.FailureClass != reconfig.RecoveryRequired {
		t.Fatalf("post-install write failure did not persist recovery disposition: %+v", receipt)
	}
	restarted := NewExecutorWithReceiptStore(initial, store)
	if !restarted.IsRecoveryFenced() {
		t.Fatal("restart admitted an installed-but-uncommitted receipt prefix")
	}
}

func TestExecutorReceiptRecoveryFencesHashAndStateRootInconsistency(t *testing.T) {
	initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})

	store := NewMemoryReceiptStore()
	first := testExecutorReceipt(1, []byte("block-1"), ReceiptCommitted)
	first.PreStateRoot = []byte("root-0")
	first.PostStateRoot = []byte("root-1")
	first.ReceiptDigest = ComputeExecutorReceiptDigest(first)
	if err := store.AppendReceipt(first); err != nil {
		t.Fatal(err)
	}
	second := testExecutorReceipt(2, []byte("block-2"), ReceiptCommitted)
	second.PreStateRoot = []byte("wrong-root")
	second.PostStateRoot = []byte("root-2")
	second.ReceiptDigest = ComputeExecutorReceiptDigest(second)
	if err := store.AppendReceipt(second); err != nil {
		t.Fatal(err)
	}
	restarted := NewExecutorWithReceiptStore(initial, store)
	if !restarted.IsRecoveryFenced() {
		t.Fatal("restart admitted a receipt chain with inconsistent state roots")
	}
	if !errors.Is(restarted.RecoveryFenceError(), ErrExecutorRecoveryFence) {
		t.Fatalf("state-root recovery fence error=%v", restarted.RecoveryFenceError())
	}

	conflictStore := NewMemoryReceiptStore()
	if err := conflictStore.AppendReceipt(first); err != nil {
		t.Fatal(err)
	}
	gapExecutor := NewExecutorWithReceiptStore(initial, conflictStore)
	gap := testExecutorReceipt(3, []byte("gap-block"), ReceiptPrepared)
	if err := gapExecutor.ApplyOrderedReceipt(gap); !errors.Is(err, ErrReceiptRankGap) {
		t.Fatalf("rank gap returned %v", err)
	}
	if !gapExecutor.IsRecoveryFenced() {
		t.Fatal("rank gap did not enter recovery fence")
	}

	executor := NewExecutorWithReceiptStore(initial, conflictStore)
	conflict := first
	conflict.BlockHash = []byte("different-block")
	conflict.ReceiptDigest = ComputeExecutorReceiptDigest(conflict)
	if err := executor.ApplyOrderedReceipt(conflict); !errors.Is(err, ErrReceiptRankConflict) {
		t.Fatalf("hash conflict returned %v", err)
	}
	if !executor.IsRecoveryFenced() {
		t.Fatal("hash conflict did not enter recovery fence")
	}
}

func TestExecutorTypedFailureReceiptSemantics(t *testing.T) {
	classes := []struct {
		name   string
		class  reconfig.FailureClass
		fenced bool
		status ReceiptStatus
	}{
		{name: "deterministic", class: reconfig.DeterministicReject, status: ReceiptRejected},
		{name: "transient", class: reconfig.TransientUnavailable, status: ReceiptPrepared},
		{name: "recovery", class: reconfig.RecoveryRequired, fenced: true, status: ReceiptPrepared},
	}
	for _, tc := range classes {
		t.Run(tc.name, func(t *testing.T) {
			keypair, err := ebcrypto.GenerateKeyPair()
			if err != nil {
				t.Fatal(err)
			}
			initial := types.NewValidatorSet(1, map[uint64]*types.Validator{
				0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
			})
			store := NewMemoryReceiptStore()
			executor := NewExecutorWithReceiptStore(initial, store)
			executor.SetReconfigAuthorizer(func(data *types.ReconfigData) bool {
				return data != nil && data.Type == types.ReconfigJoin && data.NodeID == 1
			})
			executor.SetCertifiedInstallationAuthority(func(_ *types.Block, _ uint64, _ *types.ValidatorSet, _ []*types.EpochTransition) error {
				return reconfig.NewProtocolError(tc.class, "test.failure", errors.New("typed failure"))
			})
			block := makeReconfigBlock(t, 3, []byte("typed-failure-"+tc.name), &types.ReconfigData{
				Type: types.ReconfigJoin, NodeID: 1, PublicKey: keypair.PublicKey, Power: 1,
				Epoch: 1, TargetEpoch: 2,
			}, keypair.PrivateKey)
			_, applyErr := executor.ApplyOrderedBlock(block, 1)
			if tc.class == reconfig.DeterministicReject {
				if applyErr != nil {
					t.Fatalf("deterministic rejection should advance as durable no-op: %v", applyErr)
				}
			} else if applyErr == nil {
				t.Fatal("non-deterministic failure was incorrectly acknowledged")
			}
			receipt, ok, err := store.GetReceipt(1)
			if err != nil || !ok {
				t.Fatalf("missing typed failure receipt: ok=%v err=%v", ok, err)
			}
			if receipt.Status != tc.status || receipt.Disposition != ReceiptDispositionForFailure(tc.class) {
				t.Fatalf("typed failure receipt mismatch: %+v", receipt)
			}
			if executor.IsRecoveryFenced() != tc.fenced {
				t.Fatalf("recovery fence=%v want %v", executor.IsRecoveryFenced(), tc.fenced)
			}
		})
	}
}

func testExecutorReceipt(rank uint64, blockHash []byte, status ReceiptStatus) ExecutorReceipt {
	receipt := ExecutorReceipt{
		Rank:                  rank,
		BlockHash:             append([]byte(nil), blockHash...),
		Status:                status,
		Disposition:           ReceiptDisposition(status),
		PreStateRoot:          []byte("pre-state"),
		ValidatorDigest:       []byte("validator-digest"),
		InstalledDomainDigest: []byte("installed-domain-digest"),
	}
	receipt.ReceiptDigest = ComputeExecutorReceiptDigest(receipt)
	return receipt
}
