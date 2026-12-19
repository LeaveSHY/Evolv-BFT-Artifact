package types

import (
	"bytes"
	"encoding/gob"
	"encoding/json"
	"math"
	"math/big"
	"math/rand"
	"testing"
)

func TestViewIDSuccessorAcrossNativeWordBoundary(t *testing.T) {
	last := ViewIDFromUint64(math.MaxUint64)
	next := last.Succ()
	if next.Cmp(last) <= 0 || next.Equal(ViewID{}) || next.String() != "18446744073709551616" {
		t.Fatalf("successor of %s is %s", last, next)
	}
	if _, err := next.Uint64(); err == nil {
		t.Fatal("an extended view must not truncate to uint64")
	}
	if got, err := last.Uint64(); err != nil || got != math.MaxUint64 {
		t.Fatalf("legacy embedding returned %d, %v", got, err)
	}
}

func TestViewIDArithmeticAgainstIndependentBigInteger(t *testing.T) {
	rng := rand.New(rand.NewSource(20261008))
	for size := 1; size <= 160; size++ {
		raw := make([]byte, size)
		_, _ = rng.Read(raw)
		raw[0] |= 1
		view, err := ViewIDFromCanonicalBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		oracle := new(big.Int).SetBytes(raw)
		wantNext := new(big.Int).Add(oracle, big.NewInt(1))
		if got := view.Succ(); got.String() != wantNext.String() || got.Cmp(view) != 1 {
			t.Fatalf("size %d: successor %s, want %s", size, got, wantNext)
		}
		for _, modulus := range []uint64{1, 3, 7, 19, math.MaxUint64} {
			want := new(big.Int).Mod(oracle, new(big.Int).SetUint64(modulus)).Uint64()
			if got, err := view.ModUint64(modulus); err != nil || got != want {
				t.Fatalf("size %d: modulo %d returned %d, %v, want %d", size, modulus, got, err, want)
			}
		}
	}
}

func TestViewIDCarryThroughMultipleLimbs(t *testing.T) {
	for size := 1; size <= 64; size++ {
		raw := bytes.Repeat([]byte{255}, size)
		view, err := ViewIDFromCanonicalBytes(raw)
		if err != nil {
			t.Fatal(err)
		}
		want := make([]byte, size+1)
		want[0] = 1
		if !bytes.Equal(view.Succ().CanonicalBytes(), want) || !bytes.Equal(view.CanonicalBytes(), raw) {
			t.Fatalf("carry at %d bytes failed or mutated the prior value", size)
		}
	}
}

func TestViewIDCanonicalInputAndOwnership(t *testing.T) {
	for _, bad := range [][]byte{nil, {}, {0, 0}, {0, 1}} {
		if _, err := ViewIDFromCanonicalBytes(bad); err == nil {
			t.Fatalf("accepted noncanonical magnitude %x", bad)
		}
	}
	zero, err := ViewIDFromCanonicalBytes([]byte{0})
	if err != nil || !zero.IsZero() || zero != (ViewID{}) {
		t.Fatalf("zero was not canonical: %v, %v", zero, err)
	}
	raw := []byte{1, 2, 3}
	view, err := ViewIDFromCanonicalBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 9
	encoded := view.CanonicalBytes()
	encoded[1] = 9
	if !bytes.Equal(view.CanonicalBytes(), []byte{1, 2, 3}) {
		t.Fatal("caller modified the authoritative value")
	}
	if _, err := view.ModUint64(0); err == nil {
		t.Fatal("accepted a zero divisor")
	}
}

func TestViewIDExactJSONAndGobRoundTrip(t *testing.T) {
	values := []ViewID{{}, ViewIDFromUint64(1), ViewIDFromUint64(math.MaxUint64), ViewIDFromUint64(math.MaxUint64).Succ()}
	for _, view := range values {
		raw, err := json.Marshal(view)
		if err != nil || string(raw) != view.String() {
			t.Fatalf("view %s: JSON %s, %v", view, raw, err)
		}
		var decoded ViewID
		if err := json.Unmarshal(raw, &decoded); err != nil || decoded != view {
			t.Fatalf("view %s: JSON decode %s, %v", view, decoded, err)
		}
		var buffer bytes.Buffer
		if err := gob.NewEncoder(&buffer).Encode(view); err != nil {
			t.Fatal(err)
		}
		decoded = ViewID{}
		if err := gob.NewDecoder(&buffer).Decode(&decoded); err != nil || decoded != view {
			t.Fatalf("view %s: Gob decode %s, %v", view, decoded, err)
		}
	}
	for _, bad := range []string{"-1", "1.0", "1e3", "01", "\"1\""} {
		var view ViewID
		if err := json.Unmarshal([]byte(bad), &view); err == nil {
			t.Fatalf("accepted invalid view JSON %s", bad)
		}
	}
}

func TestViewIDDistinctMapKeysAndTotalOrder(t *testing.T) {
	small := ViewIDFromUint64(1)
	large := ViewIDFromUint64(math.MaxUint64).Succ()
	set := map[ViewID]bool{small: true, large: true}
	if len(set) != 2 || small.Cmp(large) != -1 || large.Cmp(small) != 1 || large.Cmp(large) != 0 {
		t.Fatal("view equality or total order aliases distinct values")
	}
}

func TestViewIDLegacyJSONRepresentationAndNull(t *testing.T) {
	type legacy struct {
		View     uint64 `json:"view"`
		Prepared uint64 `json:"prepared,omitempty"`
	}
	type extended struct {
		View     ViewID `json:"view"`
		Prepared ViewID `json:"prepared,omitempty,omitzero"`
	}
	for _, value := range []uint64{0, 1, 255, 65535, math.MaxUint64} {
		for _, prepared := range []uint64{0, 19} {
			oldJSON, err := json.Marshal(legacy{View: value, Prepared: prepared})
			if err != nil {
				t.Fatal(err)
			}
			newJSON, err := json.Marshal(extended{View: ViewIDFromUint64(value), Prepared: ViewIDFromUint64(prepared)})
			if err != nil || !bytes.Equal(newJSON, oldJSON) {
				t.Fatalf("legacy JSON %s changed to %s, %v", oldJSON, newJSON, err)
			}
		}
	}
	retained := ViewIDFromUint64(19)
	if err := json.Unmarshal([]byte("null"), &retained); err != nil || retained != ViewIDFromUint64(19) {
		t.Fatalf("null changed the existing value: %s, %v", retained, err)
	}
}

func TestViewIDRejectedInputCannotReplaceExistingValue(t *testing.T) {
	retained := ViewIDFromUint64(19)
	if err := retained.GobDecode([]byte{0, 19}); err == nil || retained != ViewIDFromUint64(19) {
		t.Fatal("invalid magnitude replaced the current value")
	}
	if err := json.Unmarshal([]byte("1e3"), &retained); err == nil || retained != ViewIDFromUint64(19) {
		t.Fatal("invalid JSON replaced the current value")
	}
}
