package main

import (
	"testing"
)

func TestRuntimeStartupUnfenceGateCannotClearStrictEngineWithoutPermit(t *testing.T) {
	gate := newRuntimeStartupUnfenceGate()
	if gate == nil {
		t.Fatal("startup unfence gate is nil")
	}
	if gate.Released() {
		t.Fatal("startup unfence gate released before durable startup permit")
	}
	gate.SetReleased(false)
	if gate.Released() {
		t.Fatal("startup unfence gate accepted a pre-permit release")
	}
	fixture := newCertifiedInstallerFixture(t)
	if err := applyCertifiedStartupVotingGate(fixture.engines, false, nil); err != nil {
		t.Fatalf("fence startup engines: %v", err)
	}
	gate.Unfence(fixture.engines)
	for lane, engine := range fixture.engines {
		if !engine.VotingFenced() {
			t.Fatalf("lane %d was unfenced before the durable startup permit", lane)
		}
	}
	gate.SetReleased(true)
	if !gate.Released() {
		t.Fatal("startup unfence gate did not record the durable release")
	}
	gate.Unfence(fixture.engines)
	for lane, engine := range fixture.engines {
		if !engine.VotingFenced() {
			t.Fatalf("lane %d was unfenced by a boolean startup gate without an opaque durable permit", lane)
		}
	}
}
