package hotstuff

import (
	"errors"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func g2bInitialValidatorSet() *types.ValidatorSet {
	return types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
	})
}

// newTestDurableExecutor is deliberately test-only: production callers must
// use NewProductionExecutor with a coordinator-backed installation authority.
func newTestDurableExecutor(initial *types.ValidatorSet, store ReceiptStore, application DurableApplication) (*Executor, error) {
	executor := NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(application); err != nil {
		return executor, err
	}
	return executor, nil
}

func TestNewProductionExecutorRejectsMissingDurableBoundaries(t *testing.T) {
	initial := g2bInitialValidatorSet()
	application := newRecordingDurableApplication()
	if _, err := NewProductionExecutor(initial, nil, application); !errors.Is(err, ErrDurableApplicationRequired) {
		t.Fatalf("nil receipt store was accepted by production constructor: %v", err)
	}

	store := NewMemoryReceiptStore()
	if _, err := NewProductionExecutor(initial, store, nil); !errors.Is(err, ErrDurableApplicationRequired) {
		t.Fatalf("nil durable application was accepted by production constructor: %v", err)
	}
	if _, err := NewProductionExecutor(initial, store, application); !errors.Is(err, ErrCertifiedInstallationAuthorityRequired) {
		t.Fatalf("missing certified authority was accepted by production constructor: %v", err)
	}
	if _, err := NewProductionExecutor(initial, store, application, nil); !errors.Is(err, ErrCertifiedInstallationAuthorityRequired) {
		t.Fatalf("explicit nil certified authority was accepted by production constructor: %v", err)
	}
}

func TestStrictExecutorRejectsReconfigurationWithoutCertifiedAuthority(t *testing.T) {
	keypair, err := ebcrypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	executor, err := newTestDurableExecutor(g2bInitialValidatorSet(), NewMemoryReceiptStore(), newRecordingDurableApplication())
	if err != nil {
		t.Fatal(err)
	}
	executor.SetReconfigAuthorizer(func(data *types.ReconfigData) bool {
		return data != nil && data.Type == types.ReconfigJoin && data.NodeID == 1
	})
	block := makeReconfigBlock(t, 1, []byte("g2b-authority-required"), &types.ReconfigData{
		Type: types.ReconfigJoin, NodeID: 1, PublicKey: keypair.PublicKey, Power: 1,
		Epoch: 1, TargetEpoch: 2,
	}, keypair.PrivateKey)

	_, applyErr := executor.ApplyOrderedBlock(block, 1)
	if !errors.Is(applyErr, ErrCertifiedInstallationAuthorityRequired) {
		t.Fatalf("strict executor activated without certified authority: %v", applyErr)
	}
	if !executor.IsRecoveryFenced() {
		t.Fatalf("missing authority did not retain a recovery fence: %v", applyErr)
	}
	if got := executor.GetCurrentValidatorSet(); got == nil || got.Epoch != 1 {
		t.Fatalf("missing authority changed the installed validator epoch: %+v", got)
	}
	receipt, ok := executor.ReceiptForRank(1)
	if !ok {
		t.Fatalf("missing recovery receipt after authority rejection")
	}
	if receipt.Status != ReceiptPrepared || receipt.Disposition != ReceiptDispositionRecoveryFence {
		t.Fatalf("missing authority did not persist a recovery-fence receipt: %+v", receipt)
	}
}
