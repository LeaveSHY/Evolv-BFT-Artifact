package durable

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
)

func TestEffectJournalV2SeparatedAcceptanceAndCompletion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "effects")
	contract := []byte(`{"history":"fresh"}`)
	j, err := OpenEffectJournalV2(dir, contract, true)
	if err != nil {
		t.Fatal(err)
	}
	e, err := j.Begin("original", []byte(`{"value":1}`))
	if err != nil || e.Completed {
		t.Fatal(e, err)
	}
	if _, err = j.Begin("later", []byte(`{"value":2}`)); err == nil {
		t.Fatal("passed incomplete operation")
	}
	if _, err = j.Begin("original", []byte(`{"value":2}`)); err == nil {
		t.Fatal("replaced original")
	}
	_ = j.Close()
	j, err = OpenEffectJournalV2(dir, contract, false)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := j.Entries()
	if err != nil || len(entries) != 1 || entries[0].Completed {
		t.Fatal(entries, err)
	}
	if err = j.Complete("original"); err != nil {
		t.Fatal(err)
	}
	if _, err = j.Begin("later", []byte(`{"value":2}`)); err != nil {
		t.Fatal(err)
	}
	if err = j.Complete("later"); err != nil {
		t.Fatal(err)
	}
	first, err := j.Begin("original", []byte(`{"value":1}`))
	if err != nil || !first.Completed || first.Sequence != 1 {
		t.Fatal(first, err)
	}
	_ = j.Close()
	if _, err = OpenEffectJournalV2(dir, []byte(`{"history":"replacement"}`), false); err == nil {
		t.Fatal("rebound genesis")
	}
	j, err = OpenEffectJournalV2(dir, contract, false)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	entries, err = j.Entries()
	if err != nil || len(entries) != 2 || !entries[1].Completed {
		t.Fatal(entries, err)
	}
}
func TestEffectJournalV2BarrierRecovery(t *testing.T) {
	for _, name := range []string{"accepted-00000000000000000001.json", "done-00000000000000000001.json"} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "effects")
			c := []byte(`{"history":"barrier"}`)
			j, err := OpenEffectJournalV2(dir, c, true)
			if err != nil {
				t.Fatal(err)
			}
			j.beforeSave = func(n string, r *ImmutableRecord) {
				if n == name {
					r.AfterFrame = func() error { return errors.New("crash") }
				}
			}
			_, err = j.Begin("original", []byte(`{"value":1}`))
			if name[0] == 'd' {
				if err != nil {
					t.Fatal(err)
				}
				err = j.Complete("original")
			}
			if err == nil {
				t.Fatal("missing interruption")
			}
			_ = j.Close()
			j, err = OpenEffectJournalV2(dir, c, false)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			entries, err := j.Entries()
			if err != nil || len(entries) != 1 || entries[0].Completed != (name[0] == 'd') {
				t.Fatal(entries, err)
			}
		})
	}
}
func TestEffectJournalV2RejectsGapAndOrphan(t *testing.T) {
	for _, orphan := range []bool{false, true} {
		t.Run(map[bool]string{false: "gap", true: "orphan"}[orphan], func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "effects")
			c := []byte(`{"history":"gaps"}`)
			j, err := OpenEffectJournalV2(dir, c, true)
			if err != nil {
				t.Fatal(err)
			}
			name := "accepted-00000000000000000002.json"
			var object any = EffectEntryV2{Sequence: 2, Identity: "bad", Payload: json.RawMessage(`{}`)}
			if orphan {
				name = "done-00000000000000000001.json"
				object = [32]byte{}
			}
			raw, _ := json.Marshal(object)
			if err = j.cell(name).Save(raw); err != nil {
				t.Fatal(err)
			}
			_ = j.Close()
			if got, err := OpenEffectJournalV2(dir, c, false); err == nil {
				_ = got.Close()
				t.Fatal("accepted malformed history")
			}
		})
	}
}
