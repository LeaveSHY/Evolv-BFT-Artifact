package gbc

import (
	"math/bits"
	"testing"

	"evolvbft/evolvbft/types"
)

// TestG4TechnicalQuorumSubsetEnumeration exhaustively checks the small
// committee boundary used by both the legacy count-only log and the explicit
// n-f committee path.  The test treats signer identities as a set: repeated
// wire attestations must never inflate a certificate.
func TestG4TechnicalQuorumSubsetEnumeration(t *testing.T) {
	for n := 1; n <= 8; n++ {
		for faults := 0; 3*faults+1 <= n; faults++ {
			quorum := CommitteeQuorumSize(n, faults)
			if quorum <= 0 || quorum > n {
				t.Fatalf("invalid small committee parameters n=%d f=%d quorum=%d", n, faults, quorum)
			}
			limit := uint64(1) << uint(n)
			for mask := uint64(0); mask < limit; mask++ {
				entry := Entry{}
				for signer := 0; signer < n; signer++ {
					if mask&(uint64(1)<<uint(signer)) == 0 {
						continue
					}
					entry.Attestations = append(entry.Attestations, Attestation{SignerID: uint64(signer), Phase: AttestationPrepare, Signature: []byte{1}})
					entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: uint64(signer), Phase: AttestationCommit, Signature: []byte{2}})
				}
				want := bits.OnesCount64(mask) >= quorum
				if got := entry.HasQuorumRequired(quorum); got != want {
					t.Fatalf("prepare quorum boundary n=%d f=%d mask=%b got=%v want=%v", n, faults, mask, got, want)
				}
				if got := entry.HasCommitQuorumRequired(quorum); got != want {
					t.Fatalf("commit quorum boundary n=%d f=%d mask=%b got=%v want=%v", n, faults, mask, got, want)
				}
			}

			// A short set padded with arbitrary duplicates is still short.
			if quorum > 1 {
				entry := Entry{}
				for signer := 0; signer < quorum-1; signer++ {
					entry.Attestations = append(entry.Attestations, Attestation{SignerID: uint64(signer), Phase: AttestationPrepare, Signature: []byte{1}})
				}
				for duplicate := 0; duplicate < quorum+2; duplicate++ {
					entry.Attestations = append(entry.Attestations, Attestation{SignerID: 0, Phase: AttestationPrepare, Signature: []byte{1}})
				}
				if entry.HasQuorumRequired(quorum) {
					t.Fatalf("duplicate signer inflated quorum n=%d f=%d quorum=%d", n, faults, quorum)
				}
			}
		}
	}

	for faults := 0; faults <= 2; faults++ {
		n := 3*faults + 1
		if got, want := QuorumSize(n), 2*faults+1; got != want {
			t.Fatalf("legacy quorum formula n=%d f=%d got=%d want=%d", n, faults, got, want)
		}
	}
	if CommitteeQuorumSize(3, 1) != 0 || CommitteeQuorumSize(0, 0) != 0 || CommitteeQuorumSize(4, -1) != 0 {
		t.Fatal("invalid committee parameters produced a usable quorum")
	}
}

// TestG4TechnicalVoteBindsCanonicalValue ensures that a quorum of signer IDs
// cannot be replayed over a substituted payload.  The signatures in the
// fixture are computed over the canonical entry digest; verification must
// recompute that digest from the received value before accepting the quorum.
func TestG4TechnicalVoteBindsCanonicalValue(t *testing.T) {
	committee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatalf("committee: %v", err)
	}
	log := NewLogWithCommitteeConfig(committee)
	log.SetVerifier(defaultVerifyFunc)
	entry := preparedEntryForTest(t, committee, 0, "canonical-value", 0, 1, 2)
	commitDigest := commitDigestForEntry(entry)
	for _, signerID := range []uint64{0, 1, 2} {
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{
			SignerID:  signerID,
			Phase:     AttestationCommit,
			Signature: pseudoSignature(signerID, commitDigest),
		})
	}
	if err := log.VerifyEntry(entry, true); err != nil {
		t.Fatalf("original signed value rejected: %v", err)
	}

	tampered := cloneEntry(entry)
	tampered.Payload = []byte("substituted-value")
	if err := log.VerifyEntry(tampered, true); err == nil {
		t.Fatal("payload substitution retained a prepare quorum")
	}
}

// TestG4TechnicalRetainedKeyAccumulationEnumeration models sequential
// compromise and release.  A released key remains cryptographically usable,
// but the cumulative exposure fence must prevent it from contributing to a
// new voting quorum.  With four members and quorum three, two retained keys
// are already enough to make the new quorum impossible.
func TestG4TechnicalRetainedKeyAccumulationEnumeration(t *testing.T) {
	const memberCount = 4
	for exposedMask := uint64(0); exposedMask < 1<<memberCount; exposedMask++ {
		committee, domain, registry, signers := secureGBCFixture(t)
		for identityID := uint64(0); identityID < memberCount; identityID++ {
			if exposedMask&(uint64(1)<<identityID) == 0 {
				continue
			}
			if err := registry.MarkCompromised(identityID, domain); err != nil {
				t.Fatalf("mask=%b mark identity %d compromised: %v", exposedMask, identityID, err)
			}
			if err := registry.ReleaseToCured(identityID, domain); err != nil {
				t.Fatalf("mask=%b release identity %d: %v", exposedMask, identityID, err)
			}
		}

		payload := []byte("g4-retained-key-accumulation")
		signatures := make([]types.DomainSignature, 0, memberCount)
		for identityID := uint64(0); identityID < memberCount; identityID++ {
			signature, err := signers[identityID].Sign(types.SigningPurposeGBCPrepare, payload)
			if err != nil {
				t.Fatalf("mask=%b sign identity %d: %v", exposedMask, identityID, err)
			}
			signatures = append(signatures, signature)
		}

		nonExposed := memberCount - bits.OnesCount64(exposedMask)
		wantQuorum := nonExposed >= committee.Quorum
		if got := registry.VerifyQuorum(domain, types.SigningPurposeGBCPrepare, payload, signatures, committee.Quorum); got != wantQuorum {
			t.Fatalf("exposure mask=%b quorum=%d got=%v want=%v exposed=%v", exposedMask, committee.Quorum, got, wantQuorum, registry.ExposedIdentities(domain))
		}
		if got := len(registry.ExposedIdentities(domain)); got != bits.OnesCount64(exposedMask) {
			t.Fatalf("exposure mask=%b was not cumulative: got %d identities", exposedMask, got)
		}
	}
}

// TestG4TechnicalSyncReplayAndWrongLane exercises both ends of the sync
// channel.  A response must remain correlated to the outstanding request and
// to the GBC lane, and a valid response is single-use after its batch is
// installed.
func TestG4TechnicalSyncReplayAndWrongLane(t *testing.T) {
	responder, requester, _, requesterTransport, requestMessage, responseMessage, signers := prepareSyncPair(t)

	wrongRequest := cloneSyncRequest(*requestMessage.SyncRequest)
	wrongRequest.Domain.Lane++
	responder.handleSyncReq(Message{
		Type:                    MsgSyncReq,
		SenderID:                requestMessage.SenderID,
		RemotePeerID:            requestMessage.SenderID,
		RemotePeerAuthenticated: true,
		SyncRequest:             &wrongRequest,
	})
	assertNoChannelMessage(t, requesterTransport)

	wrongLaneResponse := cloneSyncResponse(*responseMessage.SyncResponse)
	wrongLaneResponse.Domain.Lane++
	resignSyncResponseForTest(t, &wrongLaneResponse, signers[0])
	wrongLaneMessage := responseMessage
	wrongLaneMessage.SyncResponse = &wrongLaneResponse
	requester.handleSyncResp(wrongLaneMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("wrong-lane response consumed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}

	wrongEntryResponse := cloneSyncResponse(*responseMessage.SyncResponse)
	wrongEntryResponse.Entries[0].Lane++
	resignSyncResponseForTest(t, &wrongEntryResponse, signers[0])
	wrongEntryMessage := responseMessage
	wrongEntryMessage.SyncResponse = &wrongEntryResponse
	requester.handleSyncResp(wrongEntryMessage)
	if requester.log.Height() != 1 || pendingSyncCount(requester) != 1 {
		t.Fatalf("wrong-lane entry consumed sync state: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}

	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 3 || pendingSyncCount(requester) != 0 {
		t.Fatalf("valid sync batch was not installed exactly once: height=%d pending=%d", requester.log.Height(), pendingSyncCount(requester))
	}
	requester.handleSyncResp(responseMessage)
	if requester.log.Height() != 3 || pendingSyncCount(requester) != 0 {
		t.Fatal("replayed sync response changed the installed prefix")
	}
}
