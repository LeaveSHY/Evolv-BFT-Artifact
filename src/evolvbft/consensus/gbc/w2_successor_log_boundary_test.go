package gbc

import "testing"

// TestW2HistoricalLogRejectsPredecessorAfterSuccessorEntry closes the lower-
// level log boundary as well as the Node sync-response guard.  A historical
// append must not be able to create a mixed-domain prefix merely because its
// height and predecessor-prefix digest are contiguous.  With no pending
// hand-off or durable boundary, an already present current-domain entry is
// sufficient evidence that the old-domain append is unauthorized.
func TestW2HistoricalLogRejectsPredecessorAfterSuccessorEntry(t *testing.T) {
	fixture := prepareHistoricalSyncFixture(t)
	node := fixture.node

	current := Entry{
		Height:            1,
		DeploymentVersion: fixture.response.AuthenticationDomain.DeploymentVersion,
		Epoch:             fixture.response.AuthenticationDomain.Epoch,
		Type:              EntryCheckpoint,
		Payload:           []byte("current-successor-entry"),
		CommitteeVersion:  fixture.newMembers.Version,
		Lane:              GBCLane,
	}
	prepareDigest := digestForEntry(current)
	commitDigest := commitDigestForEntry(current)
	for _, signerID := range fixture.newMembers.MemberIDs[:fixture.newMembers.Quorum] {
		current.Attestations = append(current.Attestations, Attestation{
			SignerID: signerID, Phase: AttestationPrepare, Signature: pseudoSignature(signerID, prepareDigest),
		})
		current.CommitAttestations = append(current.CommitAttestations, Attestation{
			SignerID: signerID, Phase: AttestationCommit, Signature: pseudoSignature(signerID, commitDigest),
		})
	}

	// This constructs the finite successor log image.  The historical append
	// below still uses the retained predecessor binding and therefore exercises
	// the exact lower-level bypass that a Node-only check cannot protect.
	node.log.SetVerifier(defaultVerifyFunc)
	if err := node.log.PublishCommitted(current); err != nil {
		t.Fatalf("install current-domain successor entry: %v", err)
	}
	prefixDigest, ok := node.log.PrefixDigest(1)
	if !ok {
		t.Fatal("successor prefix digest missing")
	}

	oldEntry := certifiedSyncEntry(t, fixture.oldDomain, 2, fixture.oldSigners)
	if err := node.log.appendHistoricalCommittedBatch(
		fixture.oldMembers.Version, 1, prefixDigest[:], []Entry{oldEntry},
	); err == nil {
		t.Fatal("historical predecessor append bypassed the current-domain successor boundary")
	}
	if got := node.log.Height(); got != 2 {
		t.Fatalf("rejected historical append changed log height to %d", got)
	}
	if _, exists := node.log.Retrieve(oldEntry.Height); exists {
		t.Fatal("rejected historical append published the predecessor entry")
	}
}
