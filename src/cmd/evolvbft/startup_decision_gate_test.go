package main

import (
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/hotstuff"
)

func TestDurableStartupDecisionGatePersistsFenceBeforeRelease(t *testing.T) {
	store, err := hotstuff.NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup", "decision.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	decision := hotstuff.StartupRecoveryDecision{
		FenceCode: "test-fence",
		Cause:     errors.New("test recovery failure"),
	}
	ready, err := persistAndVerifyCertifiedStartupDecision(store, hotstuff.StartupRecoveryVector{}, decision)
	if err != nil {
		t.Fatal(err)
	}
	if ready {
		t.Fatal("fenced startup decision released voting")
	}
	record, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.Disposition != hotstuff.StartupDecisionFenced {
		t.Fatalf("fenced startup decision was not durable: %+v", record)
	}
}

func TestEnsureCertifiedStartupFencePersistsWhenReleaseWasNotVerified(t *testing.T) {
	store, err := hotstuff.NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup", "decision.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCertifiedStartupFence(store, hotstuff.StartupRecoveryVector{}, false, errors.New("GBC unavailable")); err != nil {
		t.Fatal(err)
	}
	record, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.Disposition != hotstuff.StartupDecisionFenced || record.FenceCode == "" {
		t.Fatalf("missing durable certified startup fence: %+v", record)
	}
}
