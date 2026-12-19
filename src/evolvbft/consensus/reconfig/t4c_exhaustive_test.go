package reconfig

import (
	"crypto/sha256"
	"math/bits"
	"strings"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
)

// TestT4CExhaustiveQuorumAndBridgeWitnesses enumerates the small quorum and
// joint-bridge universes used by the identity-bound activation rules.  The
// checks are finite tests: they exercise the exact small instances below and
// do not promote the quorum arithmetic to an unbounded proof.
func TestT4CExhaustiveQuorumAndBridgeWitnesses(t *testing.T) {
	type parameters struct {
		n int
		f int
	}
	positivePairs := 0
	positiveExposureChecks := 0
	negativePairs := 0
	negativeExposureChecks := 0
	for _, parameter := range []parameters{{n: 4, f: 1}, {n: 7, f: 2}} {
		limit := uint64(1) << parameter.n
		quorum := parameter.n - parameter.f
		for first := uint64(0); first < limit; first++ {
			if bits.OnesCount64(first) < quorum {
				continue
			}
			for second := uint64(0); second < limit; second++ {
				if bits.OnesCount64(second) < quorum {
					continue
				}
				positivePairs++
				intersection := first & second
				if bits.OnesCount64(intersection) < parameter.f+1 {
					t.Fatalf("n=%d f=%d: q=n-f intersection=%b has fewer than f+1 identities", parameter.n, parameter.f, intersection)
				}
				for exposed := uint64(0); exposed < limit; exposed++ {
					if bits.OnesCount64(exposed) > parameter.f {
						continue
					}
					positiveExposureChecks++
					if intersection&^exposed == 0 {
						t.Fatalf("n=%d f=%d: exposure=%b covers q intersection=%b", parameter.n, parameter.f, exposed, intersection)
					}
				}
			}
		}

		// Negative control: weakening the quorum by one admits a pair whose
		// intersection can be fully covered by f exposed identities.
		weakQuorum := quorum - 1
		foundWeakWitness := false
		for first := uint64(0); first < limit && !foundWeakWitness; first++ {
			if bits.OnesCount64(first) < weakQuorum {
				continue
			}
			for second := uint64(0); second < limit && !foundWeakWitness; second++ {
				if bits.OnesCount64(second) < weakQuorum {
					continue
				}
				negativePairs++
				intersection := first & second
				for exposed := uint64(0); exposed < limit; exposed++ {
					if bits.OnesCount64(exposed) > parameter.f {
						continue
					}
					negativeExposureChecks++
					if intersection&^exposed == 0 {
						foundWeakWitness = true
						break
					}
				}
			}
		}
		if !foundWeakWitness {
			t.Fatalf("n=%d f=%d: weakened quorum q-1 had no finite counterexample", parameter.n, parameter.f)
		}
	}

	// Old and new views overlap on identities 1..5 (bit positions).  With
	// f_old=f_new=1, a bridge of size strictly greater than two must contain a
	// member unexposed in both exact domains.
	oldMembers := uint64(0b00111111)
	newMembers := uint64(0b01111110)
	overlap := oldMembers & newMembers
	bridgePositiveChecks := 0
	bridgeBoundaryChecks := 0
	foundBoundaryCounterexample := false
	for bridge := uint64(0); bridge < 1<<7; bridge++ {
		if bridge&^overlap != 0 {
			continue
		}
		bridgeSize := bits.OnesCount64(bridge)
		if bridgeSize > 2 {
			for exposedOld := uint64(0); exposedOld < 1<<7; exposedOld++ {
				if exposedOld&^oldMembers != 0 || bits.OnesCount64(exposedOld) > 1 {
					continue
				}
				for exposedNew := uint64(0); exposedNew < 1<<7; exposedNew++ {
					if exposedNew&^newMembers != 0 || bits.OnesCount64(exposedNew) > 1 {
						continue
					}
					bridgePositiveChecks++
					if bridge&^(exposedOld|exposedNew) == 0 {
						t.Fatalf("bridge=%b with size=%d was covered by old=%b/new=%b exposures", bridge, bridgeSize, exposedOld, exposedNew)
					}
				}
			}
			continue
		}
		if bridgeSize != 2 {
			continue
		}
		// Negative control at the exact boundary |bridge|=f_old+f_new.
		for exposedOld := uint64(0); exposedOld < 1<<7; exposedOld++ {
			if exposedOld&^oldMembers != 0 || bits.OnesCount64(exposedOld) > 1 {
				continue
			}
			for exposedNew := uint64(0); exposedNew < 1<<7; exposedNew++ {
				if exposedNew&^newMembers != 0 || bits.OnesCount64(exposedNew) > 1 {
					continue
				}
				bridgeBoundaryChecks++
				if bridge&^(exposedOld|exposedNew) == 0 {
					foundBoundaryCounterexample = true
				}
			}
		}
	}
	if !foundBoundaryCounterexample {
		t.Fatal("strict bridge boundary had no finite exposure counterexample")
	}

	t.Logf("T4-C quorum instances: positive_pairs=%d positive_exposure_checks=%d negative_pairs=%d negative_exposure_checks=%d; bridge positive_checks=%d boundary_checks=%d", positivePairs, positiveExposureChecks, negativePairs, negativeExposureChecks, bridgePositiveChecks, bridgeBoundaryChecks)
}

// TestT4CExhaustiveLaneCutCoordinates covers every small (rank,lane) pair
// accepted by expectedLaneCutHeight and explicitly enumerates invalid lane
// and zero-lane-count substitutions.
func TestT4CExhaustiveLaneCutCoordinates(t *testing.T) {
	positive := 0
	negative := 0
	for laneCount := uint64(1); laneCount <= 8; laneCount++ {
		for rank := uint64(1); rank <= 64; rank++ {
			for lane := uint64(0); lane < laneCount; lane++ {
				got, err := expectedLaneCutHeight(rank, lane, laneCount)
				if rank < lane {
					negative++
					if err == nil {
						t.Fatalf("rank=%d lane=%d laneCount=%d accepted rank-before-lane substitution with height=%d", rank, lane, laneCount, got)
					}
					continue
				}
				positive++
				if err != nil || got != (rank-lane)/laneCount {
					t.Fatalf("rank=%d lane=%d laneCount=%d got height=%d err=%v", rank, lane, laneCount, got, err)
				}
			}
			negative++
			if _, err := expectedLaneCutHeight(rank, laneCount, laneCount); err == nil {
				t.Fatalf("rank=%d lane=%d laneCount=%d accepted out-of-range lane", rank, laneCount, laneCount)
			}
			negative++
			if _, err := expectedLaneCutHeight(rank, 0, 0); err == nil {
				t.Fatalf("rank=%d accepted zero lane count", rank)
			}
		}
	}
	t.Logf("T4-C lane-cut coordinate instances: positive=%d negative_controls=%d", positive, negative)
}

// TestT4CDynamicLaneCountHistoryMutationRejects exercises a valid two-lane
// history, a valid one-lane record, and the mixed history that must be
// rejected.  The one-lane record is generated through the same coordinator
// fixture path as the two-lane record so the negative result is not caused by
// a malformed record-local digest.
func TestT4CDynamicLaneCountHistoryMutationRejects(t *testing.T) {
	firstFixture := newCoordinatorFixture(t)
	firstStore := NewMemoryClusterActivationStore()
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, firstFixture, firstStore, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(firstFixture.request); err != nil {
		t.Fatalf("install two-lane predecessor transition: %v", err)
	}
	firstRecord, err := firstStore.Load()
	if err != nil || firstRecord == nil {
		t.Fatalf("load two-lane record: record=%v err=%v", firstRecord, err)
	}

	secondFixture := newSuccessorCoordinatorFixture(t, first, firstFixture)
	secondStore := NewMemoryClusterActivationStore()
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, secondStore, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatalf("install valid two-lane successor transition: %v", err)
	}
	secondRecord, err := secondStore.Load()
	if err != nil || secondRecord == nil {
		t.Fatalf("load valid two-lane successor record: record=%v err=%v", secondRecord, err)
	}
	if err := ValidateClusterActivationHistory([]ClusterActivationRecord{*firstRecord, *secondRecord}); err != nil {
		t.Fatalf("valid fixed-lane history rejected: %v", err)
	}

	oneLaneFixture := t4cOneLaneSuccessorFixture(t, first, firstFixture)
	oneLaneStore := NewMemoryClusterActivationStore()
	oneLane, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, oneLaneFixture, oneLaneStore, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := oneLane.AuthorizeAndInstall(oneLaneFixture.request); err != nil {
		t.Fatalf("install valid one-lane mutation record: %v", err)
	}
	oneLaneRecord, err := oneLaneStore.Load()
	if err != nil || oneLaneRecord == nil {
		t.Fatalf("load valid one-lane mutation record: record=%v err=%v", oneLaneRecord, err)
	}
	if err := ValidateClusterActivationHistory([]ClusterActivationRecord{*firstRecord, *oneLaneRecord}); err == nil || !strings.Contains(err.Error(), "changes the lane count") {
		t.Fatalf("dynamic lane-count mutation was not rejected at the history gate: %v", err)
	}
	t.Logf("T4-C dynamic lane history instances: valid_fixed_count=1 rejected_mutation=1 previous_lanes=%d mutated_lanes=%d", len(firstRecord.Lanes), len(oneLaneRecord.Lanes))
}

func TestT4CDuplicateTransitionHistoryReplayRejects(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatalf("install history fixture: %v", err)
	}
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatalf("load history fixture: record=%v err=%v", record, err)
	}
	// Replaying the exact certified frame twice must not be treated as a
	// second transition.  The recurrence check must reject it before any
	// consumer can be advanced a second time.
	if err := ValidateClusterActivationHistory([]ClusterActivationRecord{*record, *record}); err == nil {
		t.Fatal("duplicate transition-history frame was accepted for replay")
	}
}

func t4cOneLaneSuccessorFixture(t *testing.T, current *CertifiedActivationCoordinator, previous coordinatorFixture) coordinatorFixture {
	t.Helper()
	fixture := newSuccessorCoordinatorFixture(t, current, previous)
	fixture.request.Lanes = []uint64{0}
	// The existing lane-0 evidence was certified at local height 39.  With
	// one lane, global rank 39 maps to that same local height.
	fixture.request.ActivationRank = fixture.request.ActivationHeight
	fixture.request.EpochTransitions[0].ActivationRank = fixture.request.ActivationRank
	fixture.request.EpochTransitions[0].ActivationHeight = fixture.request.ActivationHeight
	fixture.evidence.Lanes = append([]LaneActivationEvidence(nil), fixture.evidence.Lanes[0])
	fixture.installed = map[uint64]InstalledConfiguration{0: fixture.installed[0]}
	fixture.registries = map[uint64]*ebcrypto.KeyRegistry{0: fixture.registries[0]}
	cuts, err := certifiedLaneCutsFromEvidence(fixture.request, map[uint64]LaneActivationEvidence{0: fixture.evidence.Lanes[0]})
	if err != nil {
		t.Fatalf("derive one-lane cut: %v", err)
	}
	payload, err := CanonicalMembershipTransitionBytes(fixture.request, fixture.authorityState, cuts)
	if err != nil {
		t.Fatalf("derive one-lane membership payload: %v", err)
	}
	payloadDigest := sha256DigestBytes(payload)
	fixture.gbcCertificate.Payload = append([]byte(nil), payload...)
	fixture.gbcCertificate.PayloadDigest = append([]byte(nil), payloadDigest[:]...)
	requestDigest := activationRequestDigest(fixture.request)
	fixture.evidence.RequestDigest = append([]byte(nil), requestDigest[:]...)
	return fixture
}

func sha256DigestBytes(payload []byte) [32]byte {
	return sha256.Sum256(payload)
}
