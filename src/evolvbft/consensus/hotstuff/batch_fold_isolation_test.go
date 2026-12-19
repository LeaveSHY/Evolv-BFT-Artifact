package hotstuff

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

// The fold must preserve both its caller's state and already retained segment
// snapshots while later records append effects and mutate current lineages.
func TestBatchFoldPreservesInputAndSegmentSnapshots(t *testing.T) {
	app, _, f, block := batchFixture(t, filepath.Join(t.TempDir(), "application"))
	state := app.machine.initial()
	first := f.sign(t, f.open(state, "payload"))
	state = referenceApplyTest(t, app.machine, state, first)
	before, _ := json.Marshal(state)
	intent := originalBatchIntent{Rank: 2, Block: *block}
	after, _, records, err := app.fold(intent, state, app.contract.Digest())
	if err != nil || len(records) != 3 || len(after.Effects) != 1 {
		t.Fatal("original fold failed", err)
	}
	unchanged, _ := json.Marshal(state)
	if !bytes.Equal(before, unchanged) {
		t.Fatal("batch fold mutated caller-owned execution state")
	}
	// Change later segment state through every nonempty shared-history family.
	// Earlier snapshots must still reproduce the same original bytes/root.
	firstSnapshot, _ := json.Marshal(records[0])
	after.Current[0].Mode = "removed"
	after.Current[0].Consumed[0].Payload[0] ^= 1
	after.Applied[0].RawEntry[0] ^= 1
	after.Effects[0].Value.Bytes[0] ^= 1
	records[2].State.Current[0].History[0].Value.Bytes[0] ^= 1
	stillFirst, _ := json.Marshal(records[0])
	stillInput, _ := json.Marshal(state)
	if !bytes.Equal(firstSnapshot, stillFirst) || !bytes.Equal(before, stillInput) {
		t.Fatal("later fold state aliases an original earlier snapshot")
	}
}
