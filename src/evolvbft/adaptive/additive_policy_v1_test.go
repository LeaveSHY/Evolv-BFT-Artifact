package adaptive

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

func exampleActorV1() AdditivePolicyV1 {
	return AdditivePolicyV1{Format: 1, Version: 1, Heads: []AdditiveHeadV1{{Name: "remove", Bias: .25, Features: []AdditiveFeatureV1{
		{Name: "timeout", Knots: [5]float64{-1, -.5, 0, .5, 1}},
		{Name: "equivocation", Missing: -.25},
		{Name: "view", Knots: [5]float64{.5, .25, 0, -.25, -.5}},
		{Name: "support", Knots: [5]float64{-.5, -.25, 0, .25, .5}},
	}}}}
}

func TestAdditiveV1PaperExampleAndExactReplay(t *testing.T) {
	p := exampleActorV1()
	x := []FeatureInputV1{{"timeout", true, .5}, {"equivocation", false, 0}, {"view", true, .25}, {"support", true, .5}}
	e, err := p.Explain("remove", x)
	if err != nil || e.Score != .25 || !reflect.DeepEqual(e.Contributions, []float64{0, -.25, .25, 0}) {
		t.Fatalf("example: %+v %v", e, err)
	}
	raw, _ := json.Marshal(p)
	var replay AdditivePolicyV1
	if err := json.Unmarshal(raw, &replay); err != nil {
		t.Fatal(err)
	}
	again, err := replay.Explain("remove", x)
	if err != nil || !reflect.DeepEqual(e, again) {
		t.Fatalf("not reproducible: %+v %v", again, err)
	}
	cap, err := MapPositiveParameterV1(64, math.Atanh(.5))
	if err != nil || cap != 80 {
		t.Fatalf("cap: %d %v", cap, err)
	}
}

func TestAdditiveV1RejectsAmbiguousInputsAndUnsafeStructure(t *testing.T) {
	for _, mutate := range []func(*AdditivePolicyV1){
		func(p *AdditivePolicyV1) { p.Format = 0 },
		func(p *AdditivePolicyV1) { p.Heads[0].Bias = math.NaN() },
		func(p *AdditivePolicyV1) { p.Heads[0].Features[1].Name = "timeout" },
		func(p *AdditivePolicyV1) { p.Heads[0].Features[0].Knots = [5]float64{-2, 2, 0, 0, 0} },
		func(p *AdditivePolicyV1) { p.Heads[0].Features[0].Knots = [5]float64{1, 1, 1, 1, 1} },
	} {
		p := exampleActorV1()
		mutate(&p)
		if p.Validate() == nil {
			t.Fatal("invalid policy accepted")
		}
	}
	p := exampleActorV1()
	if _, err := p.Explain("remove", nil); err == nil {
		t.Fatal("missing observation accepted")
	}
	if _, err := MapPositiveParameterV1(1, math.Inf(1)); err == nil {
		t.Fatal("nonfinite score accepted")
	}
}

func TestAdditiveV1ProjectionPreservesClassAndOwnership(t *testing.T) {
	old := exampleActorV1()
	candidate := exampleActorV1()
	candidate.Version = 2
	candidate.Heads[0].Bias = 9
	candidate.Heads[0].Features[0].Knots = [5]float64{17, -9, 25, 0, 3}
	candidate.Heads[0].Features[0].Missing = 7
	before, _ := json.Marshal(candidate)
	p, err := ProjectAdditiveV1(old, candidate)
	if err != nil || p.Validate() != nil {
		t.Fatalf("projection: %+v %v", p, err)
	}
	after, _ := json.Marshal(candidate)
	if string(before) != string(after) {
		t.Fatal("caller proposal mutated")
	}
	if p.Version != 2 || p.Heads[0].Bias != 4 || p.Heads[0].Features[0].Missing != 2 {
		t.Fatal("projection contract")
	}
	for _, knots := range [][5]float64{{-2, -1, 0, 1, 2}, {1, -1, 0, -1, 1}, {0, 0, 0, 0, 0}} {
		candidate = exampleActorV1()
		candidate.Version = 2
		candidate.Heads[0].Features[0].Knots = knots
		p, err = ProjectAdditiveV1(old, candidate)
		if err != nil || p.Heads[0].Features[0].Knots != knots {
			t.Fatalf("feasible point changed: %+v %v", p, err)
		}
	}
	candidate.Heads[0].Features[0].Name = "hidden"
	if _, err = ProjectAdditiveV1(old, candidate); err == nil {
		t.Fatal("support change accepted")
	}
	candidate = exampleActorV1()
	if _, err = ProjectAdditiveV1(old, candidate); err == nil {
		t.Fatal("version replay accepted")
	}
}
