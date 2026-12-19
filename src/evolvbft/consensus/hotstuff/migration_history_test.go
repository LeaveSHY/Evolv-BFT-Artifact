package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestOriginalHistoryFreezeRetainsExactReservations(t *testing.T) {
	d := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	h, err := NewOriginalConsensusHistory(filepath.Join(t.TempDir(), "history"), 0, d, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	view := types.ViewIDFromUint64(2)
	if err := h.Reserve(types.SigningPurposeVote, view, []byte("original")); err != nil {
		t.Fatal(err)
	}
	records, err := h.Freeze(bytes.Repeat([]byte{2}, 32))
	if err != nil || len(records) != 1 {
		t.Fatalf("freeze: %+v %v", records, err)
	}
	if err := h.Reserve(types.SigningPurposeVote, view, []byte("original")); err != nil {
		t.Fatal("exact retry was lost", err)
	}
	if err := h.Reserve(types.SigningPurposeVote, view, []byte("replacement")); err == nil {
		t.Fatal("original reservation replaced")
	}
	if err := h.Reserve(types.SigningPurposeVote, view.Succ(), []byte("fresh")); err == nil {
		t.Fatal("fresh ordinary vote after freeze")
	}
	if _, err := h.Freeze(bytes.Repeat([]byte{3}, 32)); err == nil {
		t.Fatal("frozen attempt replaced")
	}
}

func TestOriginalHistoryCannotUpgradeOrDetachSafetyLog(t *testing.T) {
	d := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	for _, file := range []bool{false, true} {
		var store ConsensusSafetyStore = NewMemoryConsensusSafetyStore()
		if file {
			var err error
			store, err = NewFileConsensusSafetyStore(filepath.Join(t.TempDir(), "safety"))
			if err != nil {
				t.Fatal(err)
			}
		}
		if _, err := store.InitializeGenesis(0, d); err != nil {
			t.Fatal(err)
		}
		binding := store.(originalHistoryBindingStore)
		h, err := NewOriginalConsensusHistory(filepath.Join(t.TempDir(), "history"), 0, d, bytes.Repeat([]byte{1}, 32))
		if err != nil {
			t.Fatal(err)
		}
		if err := binding.BindOriginalHistoryV3(d, h.binding()); err != nil {
			t.Fatal(err)
		}
		payload := []byte("original vote")
		if err := h.Reserve(types.SigningPurposeVote, types.ViewIDFromUint64(1), payload); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(payload)
		if err := store.ReserveStatement(d, types.SigningPurposeVote, 1, digest[:]); err != nil {
			t.Fatal(err)
		}
		state, err := store.LoadDomain(d)
		if err != nil || state.FormatVersion != originalHistorySafetyFormatVersion || h.validateSafety(*state) != nil {
			t.Fatal("same-origin recovery failed", err)
		}
		foreign, _ := NewOriginalConsensusHistory(filepath.Join(t.TempDir(), "new-empty-history"), 0, d, bytes.Repeat([]byte{9}, 32))
		if err := binding.BindOriginalHistoryV3(d, foreign.binding()); err == nil {
			t.Fatal("existing history replaced")
		}
	}
	legacy := NewMemoryConsensusSafetyStore()
	_, _ = legacy.InitializeGenesis(0, d)
	digest := sha256.Sum256([]byte("legacy vote"))
	if err := legacy.ReserveStatement(d, types.SigningPurposeVote, 1, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := legacy.BindOriginalHistoryV3(d, bytes.Repeat([]byte{4}, 32)); err == nil {
		t.Fatal("legacy history promoted to new qualification")
	}
}

func TestOriginalHistoryReturnsOriginalSignatureBytes(t *testing.T) {
	d := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	h, err := NewOriginalConsensusHistory(filepath.Join(t.TempDir(), "history"), 0, d, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	sign := func() ([]byte, error) { calls++; return []byte("first returned bytes"), nil }
	first, err := h.SignOriginal(types.SigningPurposeProposal, []byte("exact input"), sign)
	if err != nil {
		t.Fatal(err)
	}
	again, err := h.SignOriginal(types.SigningPurposeProposal, []byte("exact input"), sign)
	if err != nil || calls != 1 || !bytes.Equal(first, again) {
		t.Fatal("retry did not return original signature", calls, err)
	}
}

func TestOriginalHistoryRetainsNewViewWireAndExactRetry(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	engine := engines[0]
	history, err := NewOriginalConsensusHistory(filepath.Join(t.TempDir(), "history"), engine.nodeID, domain, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	engine.originalHistory = history
	message := notificationTestMessage(t, engine, NewViewTCNotification, types.ViewIDFromUint64(2))
	first, err := engine.retainedNewViewWire(message)
	if err != nil {
		t.Fatal(err)
	}
	again, err := engine.retainedNewViewWire(message)
	if err != nil || !bytes.Equal(first, again) {
		t.Fatalf("original notification retry: %v", err)
	}
	records, err := history.Records()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, record := range records {
		if record.Kind == "message" && bytes.Equal(record.Payload, first) {
			found = true
		}
	}
	if !found {
		t.Fatal("original outbound new-view envelope was not retained")
	}
}
