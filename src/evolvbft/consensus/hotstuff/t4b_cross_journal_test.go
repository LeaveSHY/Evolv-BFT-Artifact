package hotstuff

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func t4bActivationOutput(rank uint64, name string, newEpoch uint64) InstanceOutput {
	output := durableTestOutput(rank, name)
	output.EpochTransitions = []*types.EpochTransition{{
		OldEpoch:       newEpoch - 1,
		NewEpoch:       newEpoch,
		ActivationRank: rank,
	}}
	return output
}

func t4bOrdererWithActivationHistory(t *testing.T) (*MemoryGlobalOrdererStore, []GlobalOrdererWALRecord) {
	t.Helper()
	store := NewMemoryGlobalOrdererStore()
	orderer := NewGlobalOrdererFromStore(store, 2, time.Millisecond)
	for _, item := range []struct {
		rank  uint64
		name  string
		cut   uint64
		epoch uint64
	}{
		{rank: 2, name: "t4b-transition-1", cut: 4, epoch: 2},
		{rank: 3, name: "t4b-transition-2", cut: 5, epoch: 3},
	} {
		if err := orderer.SubmitCommitted(t4bActivationOutput(item.rank, item.name, item.epoch)); err != nil {
			t.Fatal(err)
		}
		delivery, err := orderer.NextDelivery(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		delivery.CutRank = item.cut
		if err := orderer.BeginActivationFence(delivery); err != nil {
			t.Fatal(err)
		}
		if err := orderer.Ack(delivery.AckReceipt()); err != nil {
			t.Fatal(err)
		}
	}
	return store, store.Records()
}

func t4bOrdererFromPrefix(records []GlobalOrdererWALRecord) *GlobalOrderer {
	store := NewMemoryGlobalOrdererStore()
	for _, record := range records {
		if err := store.Append(record); err != nil {
			panic(err)
		}
	}
	return NewGlobalOrdererFromStore(store, 2, time.Millisecond)
}

func TestT4BCrashEveryDurableStepPreservesOrdererPrefix(t *testing.T) {
	_, records := t4bOrdererWithActivationHistory(t)
	if len(records) < 9 {
		t.Fatalf("activation WAL too short for crash matrix: %d records", len(records))
	}
	for prefixLen := 0; prefixLen <= len(records); prefixLen++ {
		orderer := t4bOrdererFromPrefix(records[:prefixLen])
		snapshot := orderer.RecoverySnapshot()
		if snapshot.RecoveryFence {
			t.Fatalf("durable prefix %d/%d unexpectedly fenced: %+v", prefixLen, len(records), snapshot)
		}
		hasDelivery := false
		currentFenceCut := false
		ackedCount := 0
		for _, record := range records[:prefixLen] {
			if record.Event == "delivered" {
				hasDelivery = true
				currentFenceCut = false
			}
			if record.Event == "fence_cut" {
				currentFenceCut = true
			}
			if record.Event == "acked" {
				ackedCount++
			}
		}
		if snapshot.InFlight != nil {
			delivery, err := orderer.NextDelivery(context.Background())
			if err != nil {
				t.Fatalf("prefix %d redelivery: %v", prefixLen, err)
			}
			if delivery.Rank != snapshot.InFlight.Rank || !bytes.Equal(delivery.Hash, snapshot.InFlight.Hash) {
				t.Fatalf("prefix %d redelivery changed identity: delivery=%+v snapshot=%+v", prefixLen, delivery, snapshot.InFlight)
			}
			if currentFenceCut && delivery.CutRank == 0 {
				t.Fatalf("prefix %d lost durable activation cut on redelivery", prefixLen)
			}
		} else if ackedCount != 0 {
			if len(snapshot.AckedPrefix) != ackedCount || snapshot.NextRank != 2+uint64(ackedCount) {
				t.Fatalf("prefix %d lost terminal ACK prefix: %+v", prefixLen, snapshot)
			}
		} else if hasDelivery {
			t.Fatalf("prefix %d replay lost delivered state without ACK or in-flight: %+v", prefixLen, snapshot)
		}
	}
}

func TestT4BActivationCutNeverRollsBackDuringMultiTransitionReplay(t *testing.T) {
	_, records := t4bOrdererWithActivationHistory(t)
	mutated := make([]GlobalOrdererWALRecord, len(records))
	for i, record := range records {
		mutated[i] = cloneGlobalOrdererRecord(record)
		if mutated[i].Event == "fence_cut" && mutated[i].Rank == 3 {
			mutated[i].CutRank = 3
		}
	}
	rollback := t4bOrdererFromPrefix(mutated)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := rollback.NextDelivery(ctx); !errors.Is(err, ErrGlobalOrdererConflict) {
		t.Fatalf("activation cut rollback was accepted during replay: %v", err)
	}

	replayed := t4bOrdererFromPrefix(records)
	snapshot := replayed.RecoverySnapshot()
	if snapshot.RecoveryFence || snapshot.NextRank != 4 || len(snapshot.AckedPrefix) != 2 {
		t.Fatalf("valid multi-transition replay regressed: %+v", snapshot)
	}
}

func TestT4BConcurrentOldAndNewAckCannotCrossInFlightBoundary(t *testing.T) {
	orderer := NewGlobalOrderer(2, time.Millisecond)
	oldOutput := durableTestOutput(2, "t4b-old")
	if err := orderer.SubmitCommitted(oldOutput); err != nil {
		t.Fatal(err)
	}
	oldDelivery, err := orderer.NextDelivery(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	oldAck := oldDelivery.AckReceipt()
	newAck := OrderedAckReceipt{Rank: 3, Hash: []byte("t4b-new")}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for _, receipt := range []OrderedAckReceipt{oldAck, newAck} {
		receipt := receipt
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- orderer.Ack(receipt)
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var successes, staleErrors int
	for err := range results {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrGlobalOrdererReceipt) || errors.Is(err, ErrGlobalOrdererNoInFlight) {
			staleErrors++
		} else {
			t.Fatalf("concurrent old/new ACK returned unexpected error: %v", err)
		}
	}
	if successes != 1 || staleErrors != 1 {
		t.Fatalf("concurrent ACK outcome successes=%d stale=%d, want 1/1", successes, staleErrors)
	}
	if err := orderer.SubmitCommitted(durableTestOutput(3, "t4b-new")); err != nil {
		t.Fatal(err)
	}
	delivery, err := orderer.NextDelivery(context.Background())
	if err != nil || delivery.Rank != 3 {
		t.Fatalf("valid successor delivery was blocked after stale ACK: delivery=%+v err=%v", delivery, err)
	}
}
