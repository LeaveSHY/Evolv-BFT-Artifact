package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evolvbft/evolvbft/types"
)

func fullCutFixture() FullMigrationCut {
	digest := sha256.Sum256([]byte("binding"))
	cut := FullMigrationCut{FormatVersion: 3, Attempt: digest[:], SourceVersion: 1, PolicyVersion: 1, Generation: 1, SuccessorDigest: digest[:],
		AnchorSlot: 1, AnchorPurpose: "full-prefix-cut", FirstRank: 2, Height: 6, SuccessorStart: 14}
	for lane := uint64(0); lane < 2; lane++ {
		cut.Lanes = append(cut.Lanes, FullCutLane{Domain: types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: lane},
			TerminalHeight: 2 + lane, ConsumedHeight: 1 + lane, ConsumedMapping: digest[:], TerminalProof: []byte{byte(lane + 1)}, SupportHistory: []byte{byte(lane + 2)}})
	}
	for rank := uint64(2); rank < cut.SuccessorStart; rank++ {
		position := FullCutPosition{Rank: rank, Height: rank / 2, Domain: cut.Lanes[rank%2].Domain, BlockHash: digest[:]}
		if position.Height > cut.Lanes[rank%2].TerminalHeight {
			position.EmptyAuthorization = []byte{byte(rank)}
		}
		cut.Positions = append(cut.Positions, position)
	}
	cut.RankMapDigest = FullCutMappingDigest(cut.Positions)
	return cut
}

func copyFullCut(cut FullMigrationCut) FullMigrationCut {
	encoded, _ := json.Marshal(cut)
	var copy FullMigrationCut
	json.Unmarshal(encoded, &copy)
	return copy
}

func TestFullCutCoversUnequalLaneProgressAndRejectsInvalidShape(t *testing.T) {
	cut := fullCutFixture()
	if err := cut.ValidateShape(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*FullMigrationCut){
		"legacy":              func(c *FullMigrationCut) { c.FormatVersion = 2 },
		"missing-lane":        func(c *FullMigrationCut) { c.Lanes = c.Lanes[:1] },
		"missing-position":    func(c *FullMigrationCut) { c.Positions = append(c.Positions[:2], c.Positions[3:]...) },
		"wrong-empty":         func(c *FullMigrationCut) { c.Positions[len(c.Positions)-1].EmptyAuthorization = nil },
		"wrong-start":         func(c *FullMigrationCut) { c.SuccessorStart++ },
		"consumed-beyond-cut": func(c *FullMigrationCut) { c.Lanes[0].ConsumedHeight = 7 },
		"trigger-not-covered": func(c *FullMigrationCut) { c.Lanes[1].TerminalHeight = 4 },
		"overflow":            func(c *FullMigrationCut) { c.Height = ^uint64(0) },
		"wrong-rank-map":      func(c *FullMigrationCut) { c.Positions[1].BlockHash[0] ^= 1 },
		"mixed-source":        func(c *FullMigrationCut) { c.Lanes[1].Domain.ConfigID++ },
		"position-domain": func(c *FullMigrationCut) {
			c.Positions[0].Domain.ConfigID++
			c.RankMapDigest = FullCutMappingDigest(c.Positions)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := copyFullCut(cut)
			change(&candidate)
			if candidate.ValidateShape() == nil {
				t.Fatal("accepted invalid cut")
			}
		})
	}
}

func TestFullCutRejectsOversizedJournalWithoutIgnoringTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cut.wal")
	store, _ := NewFileFullCutStore(path)
	if err := store.Fix(fullCutFixture()); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A sparse tail is enough to exercise the bound without allocating a
	// second 64 MiB test buffer or accepting a valid prefix of a corrupt file.
	if err := file.Truncate(maximumFullCutJournal + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrFullCutRecovery) {
		t.Fatalf("ignored journal tail: %v", err)
	}
}

func TestFullCutFixRetainsEveryBindingAndOriginalBytes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "cut.wal")
	store, err := NewFileFullCutStore(path)
	if err != nil {
		t.Fatal(err)
	}
	cut := fullCutFixture()
	if err := store.Fix(cut); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*FullMigrationCut){
		"attempt":    func(c *FullMigrationCut) { c.Attempt[0] ^= 1 },
		"source":     func(c *FullMigrationCut) { c.SourceVersion++ },
		"policy":     func(c *FullMigrationCut) { c.PolicyVersion++ },
		"generation": func(c *FullMigrationCut) { c.Generation++ },
		"successor":  func(c *FullMigrationCut) { c.SuccessorDigest[0] ^= 1 },
		"anchor":     func(c *FullMigrationCut) { c.AnchorSlot++ },
		"terminal":   func(c *FullMigrationCut) { c.Lanes[0].TerminalProof[0] ^= 1 },
		"support":    func(c *FullMigrationCut) { c.Lanes[1].SupportHistory[0] ^= 1 },
		"consumed":   func(c *FullMigrationCut) { c.Lanes[0].ConsumedMapping[0] ^= 1 },
		"mapping": func(c *FullMigrationCut) {
			c.Positions[1].BlockHash[0] ^= 1
			c.RankMapDigest = FullCutMappingDigest(c.Positions)
		},
		"suffix": func(c *FullMigrationCut) {
			c.Positions[len(c.Positions)-1].EmptyAuthorization[0] ^= 1
			c.RankMapDigest = FullCutMappingDigest(c.Positions)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := copyFullCut(cut)
			change(&candidate)
			if err := store.Fix(candidate); !errors.Is(err, ErrFullCutConflict) {
				t.Fatalf("substitution: %v", err)
			}
		})
	}
	reopened, _ := NewFileFullCutStore(path)
	loaded, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Fix(*loaded); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(original, after) {
		t.Fatal("lookup/replay replaced original bytes")
	}
}

func TestFullCutRecoveryCompletesSameFrameButDoesNotPublishUncommitted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cut.wal")
	store, _ := NewFileFullCutStore(path)
	cut := fullCutFixture()
	if err := store.Fix(cut); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	frame := bytes.Split(raw, []byte{'\n'})[0]
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrFullCutRecovery) {
		t.Fatalf("uncommitted load: %v", err)
	}
	other := copyFullCut(cut)
	other.PolicyVersion++
	if err := store.Fix(other); !errors.Is(err, ErrFullCutConflict) {
		t.Fatalf("replaced uncommitted frame: %v", err)
	}
	if err := store.Fix(cut); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err != nil {
		t.Fatal(err)
	}
	// A directory flush failure may leave visible bytes but grants no return.
	store.syncDirectory = func(string) error { return errors.New("publication cut") }
	if err := store.Fix(cut); err == nil {
		t.Fatal("ignored publication failure")
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("visible file bypassed publication barrier")
	}
}

func TestFullCutIndependentWritersCannotReplaceAttempt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cut.wal")
	var group sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			store, _ := NewFileFullCutStore(path)
			cut := fullCutFixture()
			cut.PolicyVersion += uint64(index)
			results <- store.Fix(cut)
		}(i)
	}
	group.Wait()
	close(results)
	ok, conflict := 0, 0
	for err := range results {
		if err == nil {
			ok++
		} else if errors.Is(err, ErrFullCutConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("writers: ok=%d conflict=%d", ok, conflict)
	}
}
