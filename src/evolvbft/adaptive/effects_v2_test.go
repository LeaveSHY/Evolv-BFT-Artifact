package adaptive

import (
	"bytes"
	"crypto/ed25519"
	"path/filepath"
	"testing"
)

func TestEffectsV2ExactLargeChargesAndVersionIsolation(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	dir := filepath.Join(t.TempDir(), "effects")
	fb := FeedbackContractV1{History: "fresh-test", Work: 1, Meters: map[string]ed25519.PublicKey{"cost": key.Public().(ed25519.PublicKey)}}
	s, err := OpenIsolatedEffectsV2(dir, fb.History, newEffectMachineV1(), "original-contract", fb, true)
	if err != nil {
		t.Fatal(err)
	}
	c := MeterChargeV1{History: fb.History, Meter: "cost", Owner: "original", Kind: "work", Ordinal: 1, Quantity: 1<<53 + 1}
	c.Signature = ed25519.Sign(key, MeterSigningBytesV1(c))
	sample, err := s.Account(FeedbackEvidenceV1{Charges: []MeterChargeV1{c}})
	if err != nil || sample == nil || sample.RewardExact != "-9007199254740993" || !sample.RewardRounded {
		t.Fatal(sample, err)
	}
	if again, err := s.Account(FeedbackEvidenceV1{Charges: []MeterChargeV1{c}}); err != nil || again != nil {
		t.Fatal(again, err)
	}
	_ = s.Close()
	if old, err := OpenIsolatedEffectsV1(dir, fb.History, newEffectMachineV1(), false); err == nil {
		_ = old.Close()
		t.Fatal("V2 reopened as V1")
	}
	s, err = OpenIsolatedEffectsV2(dir, fb.History, newEffectMachineV1(), "original-contract", fb, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if again, err := s.Account(FeedbackEvidenceV1{Charges: []MeterChargeV1{c}}); err != nil || again != nil {
		t.Fatal("restart consumed twice", again, err)
	}
	legacy := filepath.Join(t.TempDir(), "legacy")
	old, err := OpenIsolatedEffectsV1(legacy, fb.History, newEffectMachineV1(), true)
	if err != nil {
		t.Fatal(err)
	}
	_ = old.Close()
	if got, err := OpenIsolatedEffectsV2(legacy, fb.History, newEffectMachineV1(), "original-contract", fb, false); err == nil {
		_ = got.Close()
		t.Fatal("V1 upgraded in place")
	}
}
