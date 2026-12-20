package main

import (
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/mpa"
)

func TestDurableStartupDecisionGatePersistsFenceBeforeRelease(t *testing.T) {
	store, err := mpa.NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup", "decision.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	decision := mpa.StartupRecoveryDecision{
		FenceCode: "test-fence",
		Cause:     errors.New("test recovery failure"),
	}
	ready, err := persistAndVerifyCertifiedStartupDecision(store, mpa.StartupRecoveryVector{}, decision)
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
	if record == nil || record.Disposition != mpa.StartupDecisionFenced {
		t.Fatalf("fenced startup decision was not durable: %+v", record)
	}
}

func TestEnsureCertifiedStartupFencePersistsWhenReleaseWasNotVerified(t *testing.T) {
	store, err := mpa.NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup", "decision.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureCertifiedStartupFence(store, mpa.StartupRecoveryVector{}, false, errors.New("GBC unavailable")); err != nil {
		t.Fatal(err)
	}
	record, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.Disposition != mpa.StartupDecisionFenced || record.FenceCode == "" {
		t.Fatalf("missing durable certified startup fence: %+v", record)
	}
}
