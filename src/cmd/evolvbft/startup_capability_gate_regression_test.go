package main

import (
	"errors"
	"testing"

	"evolvbft/evolvbft/consensus/hotstuff"
)

func TestRuntimeStartupUnfenceReportsMissingPermitToCaller(t *testing.T) {
	gate := newRuntimeStartupUnfenceGate()
	if gate == nil {
		t.Fatal("startup unfence gate is nil")
	}
	if err := gate.Unfence(nil); !errors.Is(err, hotstuff.ErrStartupReleasePermitRequired) {
		t.Fatalf("pre-permit unfence error=%v, want %v", err, hotstuff.ErrStartupReleasePermitRequired)
	}
	if gate.UnfenceError() == nil {
		t.Fatal("pre-permit unfence failure was not retained for the coordinator/process caller")
	}
	if gate.Released() {
		t.Fatal("pre-permit unfence changed the process release state")
	}
}

func TestCertifiedStartupVotingGatePreflightsAllLanesBeforeRelease(t *testing.T) {
	if err := preflightCertifiedStartupVotingGate(nil, nil); !errors.Is(err, hotstuff.ErrStartupReleasePermitRequired) {
		t.Fatalf("startup release preflight error=%v, want %v", err, hotstuff.ErrStartupReleasePermitRequired)
	}
}

func TestRuntimeStartupMutationGateDefersRecoveryMutationUntilPermit(t *testing.T) {
	gate := newRuntimeStartupMutationGate()
	if gate == nil {
		t.Fatal("startup mutation gate is nil")
	}
	applied := false
	if err := gate.Run(true, func() error {
		applied = true
		return nil
	}); err != nil {
		t.Fatalf("defer recovery mutation: %v", err)
	}
	if applied {
		t.Fatal("recovery mutation ran before the complete startup permit")
	}
	if !gate.HasPending() {
		t.Fatal("recovery mutation was not retained for post-permit application")
	}
}

func TestRuntimeStartupMutationGateRejectsLiveMutationBeforePermit(t *testing.T) {
	gate := newRuntimeStartupMutationGate()
	applied := false
	if err := gate.Run(false, func() error {
		applied = true
		return nil
	}); !errors.Is(err, hotstuff.ErrStartupReleasePermitRequired) {
		t.Fatalf("pre-startup live mutation error=%v, want %v", err, hotstuff.ErrStartupReleasePermitRequired)
	}
	if applied {
		t.Fatal("live mutation ran before the complete startup permit")
	}
	if gate.HasPending() {
		t.Fatal("live mutation was queued despite lacking recovery mode")
	}
}
