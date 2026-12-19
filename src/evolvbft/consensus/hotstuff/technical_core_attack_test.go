package hotstuff

import (
	"testing"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// TestTechnicalCoreRejectsRetainedKeyDomainRelabel enumerates the smallest
// retained-key attack: a valid predecessor share is copied into a successor
// envelope, then relabeled as the successor, a stale domain, or another lane.
// The share must remain invalid because the exact signing domain is part of
// the authenticated bytes and the registry resolves keys by (identity,domain).
func TestTechnicalCoreRejectsRetainedKeyDomainRelabel(t *testing.T) {
	oldDomain := types.SigningDomain{DeploymentVersion: 7, ConfigID: 1, Epoch: 1, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 7, ConfigID: 2, Epoch: 2, Lane: 0}
	registry := crypto.NewKeyRegistry(nil)
	oldKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(1, oldDomain, oldKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallGenesis(1, newDomain, newKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	oldSigner, err := crypto.NewEd25519ConsensusSigner(1, oldDomain, oldKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	newSigner, err := crypto.NewEd25519ConsensusSigner(1, newDomain, newKey.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("technical-core-retained-key")
	oldSignature, err := oldSigner.Sign(types.SigningPurposeVote, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !registry.VerifyVoting(oldDomain, types.SigningPurposeVote, payload, oldSignature) {
		t.Fatal("the control predecessor signature was not valid")
	}
	newSignature, err := newSigner.Sign(types.SigningPurposeVote, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !registry.VerifyVoting(newDomain, types.SigningPurposeVote, payload, newSignature) {
		t.Fatal("the control successor signature was not valid")
	}

	attacks := map[string]types.SigningDomain{
		"successor": newDomain,
		"stale-epoch": {
			DeploymentVersion: oldDomain.DeploymentVersion,
			ConfigID:          oldDomain.ConfigID,
			Epoch:             oldDomain.Epoch - 1,
			Lane:              oldDomain.Lane,
		},
		"future-epoch": {
			DeploymentVersion: oldDomain.DeploymentVersion,
			ConfigID:          newDomain.ConfigID + 1,
			Epoch:             newDomain.Epoch + 1,
			Lane:              oldDomain.Lane,
		},
		"wrong-lane": {
			DeploymentVersion: oldDomain.DeploymentVersion,
			ConfigID:          newDomain.ConfigID,
			Epoch:             newDomain.Epoch,
			Lane:              oldDomain.Lane + 1,
		},
	}
	for name, attackDomain := range attacks {
		t.Run(name, func(t *testing.T) {
			relabelled := oldSignature
			relabelled.Domain = attackDomain
			relabelled.Purpose = types.SigningPurposeVote
			if registry.VerifyVoting(attackDomain, types.SigningPurposeVote, payload, relabelled) {
				t.Fatalf("retained predecessor share was accepted in domain %+v", attackDomain)
			}
		})
	}
}

func TestTechnicalCoreRejectsStaleFutureAndWrongLaneVotes(t *testing.T) {
	attacks := map[string]struct {
		domain types.SigningDomain
		reason string
	}{
		"stale": {
			domain: types.SigningDomain{DeploymentVersion: 7, ConfigID: 0, Epoch: 0, Lane: 0},
			reason: "vote_epoch_mismatch",
		},
		"future": {
			domain: types.SigningDomain{DeploymentVersion: 7, ConfigID: 2, Epoch: 2, Lane: 0},
			reason: "vote_epoch_mismatch",
		},
		"wrong-lane": {
			domain: types.SigningDomain{DeploymentVersion: 7, ConfigID: 1, Epoch: 1, Lane: 1},
			reason: "vote_lane_mismatch",
		},
	}
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			engine, keypairs, _, _ := secureEngineVoteHarness(t)
			signer, err := crypto.NewEd25519ConsensusSigner(1, attack.domain, keypairs[1].PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			engine.handleVote(secureVoteForTest(t, signer, []byte("technical-core-domain"), 1))
			if got := engine.GetRejectedStats()[attack.reason]; got != 1 {
				t.Fatalf("attack was not rejected as %s: stats=%v", attack.reason, engine.GetRejectedStats())
			}
			if len(engine.voteCollectors) != 0 {
				t.Fatalf("domain-conflicting vote reached a collector: %v", engine.voteCollectors)
			}
		})
	}
}

func TestTechnicalCoreMixedLocalRanksAreUniqueAndExact(t *testing.T) {
	const (
		numInstances = uint64(4)
		maxHeight    = uint64(8)
	)
	type coordinate struct {
		lane   uint64
		height uint64
	}
	seen := make(map[uint64]coordinate)
	for lane := uint64(0); lane < numInstances; lane++ {
		ranks := NewRankState(lane, numInstances)
		for height := uint64(0); height <= maxHeight; height++ {
			rank := ranks.ExpectedRank(height)
			if prior, exists := seen[rank]; exists {
				t.Fatalf("mixed local activation coordinates collided: rank=%d prior=%+v current={lane:%d height:%d}", rank, prior, lane, height)
			}
			seen[rank] = coordinate{lane: lane, height: height}
			if !ranks.VerifyRank(height, int64(rank)) {
				t.Fatalf("valid rank rejected: lane=%d height=%d rank=%d", lane, height, rank)
			}
			forged := []int64{int64(rank) - 1, int64(rank) + 1}
			for _, candidate := range forged {
				if candidate >= 0 && ranks.VerifyRank(height, candidate) {
					t.Fatalf("nearby forged rank accepted: lane=%d height=%d got=%d want=%d", lane, height, candidate, rank)
				}
			}
		}
	}
}
