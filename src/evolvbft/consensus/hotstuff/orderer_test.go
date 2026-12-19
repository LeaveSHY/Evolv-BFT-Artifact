package hotstuff

import (
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func TestGlobalOrderer_DeterministicOrdering(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	o := NewGlobalOrderer(2, 50*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 2, Rank: 5}

	got := make([]uint64, 0, 4)
	timeout := time.After(500 * time.Millisecond)
	for len(got) < 4 {
		select {
		case e := <-out:
			got = append(got, e.Rank)
		case <-timeout:
			t.Fatalf("timeout, got=%v", got)
		}
	}

	want := []uint64{2, 3, 4, 5}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("rank mismatch at %d: got=%v want=%v", i, got, want)
		}
	}
}

func TestGlobalOrderer_MissingRankWaitsWithoutInventingNil(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	o := NewGlobalOrderer(2, 30*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 2, Rank: 5}

	for _, want := range []uint64{2, 3} {
		select {
		case e := <-out:
			if e.Rank != want || e.IsNil {
				t.Fatalf("unexpected ordered entry: got=%+v want_rank=%d", e, want)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("timeout waiting for rank %d", want)
		}
	}

	select {
	case e := <-out:
		t.Fatalf("missing rank was filled without a certificate: %+v", e)
	case <-time.After(4 * o.barTimeout):
	}

	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4}
	for _, want := range []uint64{4, 5} {
		select {
		case e := <-out:
			if e.Rank != want || e.IsNil {
				t.Fatalf("unexpected resumed entry: got=%+v want_rank=%d", e, want)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("timeout waiting for resumed rank %d", want)
		}
	}
	_, nilled, late := o.Stats()
	if nilled != 0 || late != 0 {
		t.Fatalf("fail-closed gap handling invented or discarded an entry: nilled=%d late=%d", nilled, late)
	}
}

func TestGlobalOrderer_PendingCapPrefersLowerRank(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	o := NewGlobalOrdererWithLimit(2, 40*time.Millisecond, 2)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 1, LocalHeight: 3, Rank: 7}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 3, Rank: 6}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 2, Rank: 5}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}

	got := make([]uint64, 0, 2)
	timeout := time.After(600 * time.Millisecond)
	for len(got) < 2 {
		select {
		case e := <-out:
			got = append(got, e.Rank)
		case <-timeout:
			t.Fatalf("timeout waiting ordered outputs, got=%v", got)
		}
	}
	if got[0] != 2 || got[1] != 3 {
		t.Fatalf("unexpected ordered prefix: %v", got)
	}
	if o.Dropped() == 0 {
		t.Fatalf("expected pending cap to drop at least one entry")
	}
}

func TestGlobalOrderer_StaleDuplicateAfterRealEmitDoesNotAlterLogPrefix(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	o := NewGlobalOrderer(2, 30*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4}

	got := make([]InstanceOutput, 0, 3)
	timeout := time.After(500 * time.Millisecond)
	for len(got) < 3 {
		select {
		case entry := <-out:
			got = append(got, entry)
		case <-timeout:
			t.Fatalf("timeout waiting for initial ordered outputs, got=%+v", got)
		}
	}

	prefixBefore := o.Log()
	if len(prefixBefore) != 3 {
		t.Fatalf("expected ordered log prefix of length 3, got %d", len(prefixBefore))
	}

	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3, Block: types.NewBlock(1, nil, []byte("stale-3"), 1, 1, 1, 3, types.NewQuorumCertificate(nil, 0, 0, types.PhaseDecide), nil)}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4, Block: types.NewBlock(2, nil, []byte("stale-4"), 2, 1, 0, 4, types.NewQuorumCertificate(nil, 1, 1, types.PhasePrepare), nil)}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 2, Rank: 5}

	select {
	case entry := <-out:
		if entry.Rank != 5 {
			t.Fatalf("expected next emitted rank to remain 5 after stale duplicates, got %d", entry.Rank)
		}
	case <-timeout:
		t.Fatalf("timeout waiting for next ordered output after stale duplicates")
	}

	prefixAfter := o.Log()
	if len(prefixAfter) != 4 {
		t.Fatalf("expected log length 4 after new rank 5 emit, got %d", len(prefixAfter))
	}
	for i := 0; i < len(prefixBefore); i++ {
		if prefixAfter[i].Rank != prefixBefore[i].Rank || prefixAfter[i].IsNil != prefixBefore[i].IsNil {
			t.Fatalf("stale duplicates altered ordered log prefix at index %d: before=%+v after=%+v", i, prefixBefore[i], prefixAfter[i])
		}
	}

	emitted, nilled, late := o.Stats()
	if emitted != 4 {
		t.Fatalf("expected four emitted entries after rank 5, got %d", emitted)
	}
	if nilled != 0 {
		t.Fatalf("expected no nil fills in stale duplicate test, got %d", nilled)
	}
	if late != 2 {
		t.Fatalf("expected two stale duplicates recorded as late, got %d", late)
	}
}
func TestGlobalOrderer_DifferentArrivalTimesProduceSamePrefix(t *testing.T) {
	leftIn := make(chan InstanceOutput, 16)
	rightIn := make(chan InstanceOutput, 16)
	left := NewGlobalOrderer(2, 20*time.Millisecond)
	right := NewGlobalOrderer(2, 20*time.Millisecond)
	leftOut := left.Start(leftIn)
	rightOut := right.Start(rightIn)

	entries := []InstanceOutput{
		{InstanceID: 0, LocalHeight: 1, Rank: 2, BlockHash: []byte("r2")},
		{InstanceID: 1, LocalHeight: 1, Rank: 3, BlockHash: []byte("r3")},
		{InstanceID: 0, LocalHeight: 2, Rank: 4, BlockHash: []byte("r4")},
		{InstanceID: 1, LocalHeight: 2, Rank: 5, BlockHash: []byte("r5")},
	}
	for _, entry := range entries {
		leftIn <- entry
	}
	rightIn <- entries[0]
	rightIn <- entries[1]
	rightIn <- entries[3]
	time.Sleep(4 * right.barTimeout)
	select {
	case got := <-rightOut:
		if got.Rank != 2 {
			t.Fatalf("unexpected first rank: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("right orderer did not emit rank 2")
	}
	select {
	case got := <-rightOut:
		if got.Rank != 3 {
			t.Fatalf("unexpected second rank: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("right orderer did not emit rank 3")
	}
	select {
	case got := <-rightOut:
		t.Fatalf("right orderer invented a timeout decision for rank 4: %+v", got)
	case <-time.After(2 * right.barTimeout):
	}
	rightIn <- entries[2]

	leftPrefix := make([]InstanceOutput, 0, len(entries))
	rightPrefix := make([]InstanceOutput, 0, len(entries))
	for len(leftPrefix) < len(entries) {
		select {
		case got := <-leftOut:
			leftPrefix = append(leftPrefix, got)
		case <-time.After(time.Second):
			t.Fatalf("left prefix stalled: %+v", leftPrefix)
		}
	}
	// The first two right outputs were consumed above.
	rightPrefix = append(rightPrefix, entries[0], entries[1])
	for len(rightPrefix) < len(entries) {
		select {
		case got := <-rightOut:
			rightPrefix = append(rightPrefix, got)
		case <-time.After(time.Second):
			t.Fatalf("right prefix stalled: %+v", rightPrefix)
		}
	}
	for i := range entries {
		if leftPrefix[i].Rank != rightPrefix[i].Rank || leftPrefix[i].IsNil || rightPrefix[i].IsNil {
			t.Fatalf("arrival schedule changed the ordered prefix at %d: left=%+v right=%+v", i, leftPrefix[i], rightPrefix[i])
		}
	}
}
func TestGlobalOrderer_RejectsInconsistentInstanceRankMapping(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	o := NewGlobalOrderer(2, 30*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 2}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4}

	select {
	case entry := <-out:
		t.Fatalf("invalid rank mapping must stall, not invent a skip: %+v", entry)
	case <-time.After(4 * o.barTimeout):
	}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	for _, want := range []uint64{2, 3, 4} {
		select {
		case entry := <-out:
			if entry.Rank != want || entry.IsNil {
				t.Fatalf("unexpected recovered prefix: got=%+v want_rank=%d", entry, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("timeout waiting for rank %d", want)
		}
	}
}

func TestGlobalOrderer_RejectsInconsistentLocalHeightRankMapping(t *testing.T) {
	in := make(chan InstanceOutput, 16)
	o := NewGlobalOrderer(2, 30*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 2}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4}

	select {
	case entry := <-out:
		t.Fatalf("invalid local-height mapping must stall, not invent a skip: %+v", entry)
	case <-time.After(4 * o.barTimeout):
	}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	for _, want := range []uint64{2, 3, 4} {
		select {
		case entry := <-out:
			if entry.Rank != want || entry.IsNil {
				t.Fatalf("unexpected recovered prefix: got=%+v want_rank=%d", entry, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("timeout waiting for rank %d", want)
		}
	}
}

func TestGlobalOrderer_PreservesEpochTransitionsInLog(t *testing.T) {
	in := make(chan InstanceOutput, 4)
	o := NewGlobalOrderer(2, 50*time.Millisecond)
	out := o.Start(in)

	transition := &types.EpochTransition{
		OldEpoch:         1,
		NewEpoch:         2,
		ActivationHeight: 1,
		ActivationRank:   2,
	}
	in <- InstanceOutput{
		InstanceID:       0,
		LocalHeight:      1,
		Rank:             2,
		EpochTransitions: []*types.EpochTransition{transition},
	}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}

	select {
	case got := <-out:
		if len(got.EpochTransitions) != 1 || got.EpochTransitions[0].NewEpoch != 2 {
			t.Fatalf("epoch transitions not preserved in output: %+v", got.EpochTransitions)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timeout waiting for ordered output with epoch transition")
	}
}

func TestGlobalOrderer_StartsAtFirstCommittedWaveAndWaitsForMissingLane(t *testing.T) {
	in := make(chan InstanceOutput, 8)
	o := NewGlobalOrderer(3, 30*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 4}

	var entries []InstanceOutput
	timeout := time.After(500 * time.Millisecond)
	for len(entries) < 2 {
		select {
		case e := <-out:
			entries = append(entries, e)
		case <-timeout:
			t.Fatalf("timeout waiting for first wave, got=%+v", entries)
		}
	}

	if entries[0].Rank != 3 || entries[1].Rank != 4 {
		t.Fatalf("unexpected first ordered prefix: %+v", entries)
	}
	select {
	case entry := <-out:
		t.Fatalf("missing lane was replaced by an uncertified entry: %+v", entry)
	case <-time.After(4 * o.barTimeout):
	}
	in <- InstanceOutput{InstanceID: 2, LocalHeight: 1, Rank: 5}
	select {
	case entry := <-out:
		if entry.Rank != 5 || entry.IsNil {
			t.Fatalf("unexpected recovered lane entry: %+v", entry)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for missing lane output")
	}
}

func TestGlobalOrderer_GapRequiresEveryRealCommittedRank(t *testing.T) {
	in := make(chan InstanceOutput, 8)
	o := NewGlobalOrderer(2, 25*time.Millisecond)
	out := o.Start(in)

	in <- InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 2}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 2, Rank: 5}

	select {
	case first := <-out:
		if first.Rank != 2 || first.IsNil {
			t.Fatalf("unexpected first output: %+v", first)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for rank 2")
	}
	select {
	case entry := <-out:
		t.Fatalf("gap was advanced without ranks 3 and 4: %+v", entry)
	case <-time.After(4 * o.barTimeout):
	}
	in <- InstanceOutput{InstanceID: 1, LocalHeight: 1, Rank: 3}
	in <- InstanceOutput{InstanceID: 0, LocalHeight: 2, Rank: 4}
	for _, want := range []uint64{3, 4, 5} {
		select {
		case entry := <-out:
			if entry.Rank != want || entry.IsNil {
				t.Fatalf("unexpected recovered sequence: got=%+v want_rank=%d", entry, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("timeout waiting for rank %d", want)
		}
	}
}
