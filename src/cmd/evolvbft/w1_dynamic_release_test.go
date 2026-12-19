package main

import "testing"

func TestW1CertifiedActivationReleasesThroughSuccessorPermit(t *testing.T) {
	fixture := newCertifiedInstallerFixture(t)
	if !fixture.engines[0].VotingFenced() {
		t.Fatal("strict fixture unexpectedly started with voting released")
	}
	if err := installCertifiedClusterActivationWithPermit(
		fixture.record, fixture.contexts, fixture.permit, fixture.membership,
		fixture.engines, nil, "", nil, fixture.ledgerAuthority, false,
	); err != nil {
		t.Fatalf("certified successor installation: %v", err)
	}
	if fixture.engines[0].VotingFenced() {
		t.Fatal("certified successor installation did not release the shared voting group")
	}
}
