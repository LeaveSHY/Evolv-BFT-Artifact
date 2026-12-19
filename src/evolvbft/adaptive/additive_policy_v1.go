package adaptive

import (
	"errors"
	"math"
)

// AdditivePolicyV1 is the explicitly versioned deployed actor described in
// III-D. It is not an alias for the legacy Python policy or its training loop.
// Scores are suggestions: this type cannot authorize or apply protocol effects.
type AdditivePolicyV1 struct {
	Format  uint64           `json:"format"`
	Version uint64           `json:"version"`
	Heads   []AdditiveHeadV1 `json:"heads"`
}

type AdditiveFeatureV1 struct {
	Name    string     `json:"name"`
	Knots   [5]float64 `json:"knots"`
	Missing float64    `json:"missing"`
}

type AdditiveHeadV1 struct {
	Name     string              `json:"name"`
	Bias     float64             `json:"bias"`
	Features []AdditiveFeatureV1 `json:"features"`
}

// FeatureInputV1 is already normalized by the versioned observation contract.
// Missing is explicit: an absent sample is never silently replaced by zero.
type FeatureInputV1 struct {
	Name      string  `json:"name"`
	Available bool    `json:"available"`
	Value     float64 `json:"value"`
}

type AdditiveExplanationV1 struct {
	Version       uint64    `json:"version"`
	Head          string    `json:"head"`
	Contributions []float64 `json:"contributions"`
	Score         float64   `json:"score"`
}

var ErrAdditiveContract = errors.New("adaptive: invalid additive policy v1 contract")

func finiteV1(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }

func (p AdditivePolicyV1) Validate() error {
	if p.Format != 1 || p.Version == 0 || len(p.Heads) == 0 {
		return ErrAdditiveContract
	}
	heads := make(map[string]bool)
	for _, h := range p.Heads {
		if h.Name == "" || heads[h.Name] || !finiteV1(h.Bias) || math.Abs(h.Bias) > 4 || len(h.Features) > 4 {
			return ErrAdditiveContract
		}
		heads[h.Name] = true
		names := make(map[string]bool)
		for _, f := range h.Features {
			if f.Name == "" || names[f.Name] || !finiteV1(f.Missing) || math.Abs(f.Missing) > 2 {
				return ErrAdditiveContract
			}
			names[f.Name] = true
			var sum float64
			for i, value := range f.Knots {
				if !finiteV1(value) || math.Abs(value) > 2 || (i > 0 && math.Abs(value-f.Knots[i-1]) > 2) {
					return ErrAdditiveContract
				}
				sum += value
			}
			// Binary64 centering leaves at most rounding error. This tolerance
			// applies only to the mean, never to an authorization/size threshold.
			if math.Abs(sum) > 32*math.Nextafter(1, 2)-32 {
				return ErrAdditiveContract
			}
		}
	}
	return nil
}

// Explain uses ordered binary64 operations without a hidden feature encoder.
// The observation's feature names/order must match the policy exactly.
func (p AdditivePolicyV1) Explain(head string, input []FeatureInputV1) (AdditiveExplanationV1, error) {
	if err := p.Validate(); err != nil {
		return AdditiveExplanationV1{}, err
	}
	for _, h := range p.Heads {
		if h.Name != head {
			continue
		}
		if len(input) != len(h.Features) {
			return AdditiveExplanationV1{}, ErrAdditiveContract
		}
		e := AdditiveExplanationV1{Version: p.Version, Head: head, Score: h.Bias, Contributions: make([]float64, len(input))}
		for i, f := range h.Features {
			x := input[i]
			if x.Name != f.Name {
				return AdditiveExplanationV1{}, ErrAdditiveContract
			}
			v := f.Missing
			if x.Available {
				if !finiteV1(x.Value) || x.Value < 0 || x.Value > 1 {
					return AdditiveExplanationV1{}, ErrAdditiveContract
				}
				if x.Value == 1 {
					v = f.Knots[4]
				} else {
					position := x.Value * 4
					k := int(position)
					fraction := position - float64(k)
					v = f.Knots[k] + fraction*(f.Knots[k+1]-f.Knots[k])
				}
			}
			e.Contributions[i] = v
			e.Score += v
		}
		return e, nil
	}
	return AdditiveExplanationV1{}, ErrAdditiveContract
}

// ProjectAdditiveV1 maps finite update proposals into the same support class.
// Centering followed by uniform contraction preserves zero mean, bounds and
// adjacent slopes together. It is a retraction, not an Euclidean projection.
// The caller must persist/authenticate the new version before using it.
func ProjectAdditiveV1(previous, proposed AdditivePolicyV1) (AdditivePolicyV1, error) {
	if previous.Validate() != nil || previous.Version == math.MaxUint64 || proposed.Format != 1 || proposed.Version != previous.Version+1 || len(proposed.Heads) != len(previous.Heads) {
		return AdditivePolicyV1{}, ErrAdditiveContract
	}
	out := AdditivePolicyV1{Format: 1, Version: proposed.Version, Heads: make([]AdditiveHeadV1, len(proposed.Heads))}
	for i, h := range proposed.Heads {
		old := previous.Heads[i]
		if h.Name != old.Name || len(h.Features) != len(old.Features) || !finiteV1(h.Bias) {
			return AdditivePolicyV1{}, ErrAdditiveContract
		}
		out.Heads[i] = AdditiveHeadV1{Name: h.Name, Bias: math.Max(-4, math.Min(4, h.Bias)), Features: make([]AdditiveFeatureV1, len(h.Features))}
		for j, f := range h.Features {
			if f.Name != old.Features[j].Name || !finiteV1(f.Missing) {
				return AdditivePolicyV1{}, ErrAdditiveContract
			}
			feasible := AdditivePolicyV1{Format: 1, Version: 1, Heads: []AdditiveHeadV1{{Name: h.Name, Features: []AdditiveFeatureV1{f}}}}
			if feasible.Validate() == nil {
				out.Heads[i].Features[j] = f
				continue
			}
			var mean float64
			for _, x := range f.Knots {
				if !finiteV1(x) {
					return AdditivePolicyV1{}, ErrAdditiveContract
				}
				mean += x / 5
			}
			if !finiteV1(mean) {
				return AdditivePolicyV1{}, ErrAdditiveContract
			}
			var scale float64 = 1
			for k, x := range f.Knots {
				f.Knots[k] = x - mean
				if !finiteV1(f.Knots[k]) {
					return AdditivePolicyV1{}, ErrAdditiveContract
				}
				scale = math.Max(scale, math.Abs(f.Knots[k])/2)
			}
			for k := 1; k < 5; k++ {
				difference := math.Abs(f.Knots[k] - f.Knots[k-1])
				if !finiteV1(difference) {
					return AdditivePolicyV1{}, ErrAdditiveContract
				}
				scale = math.Max(scale, difference/2)
			}
			if scale > 1 {
				scale = math.Nextafter(scale, math.Inf(1))
			}
			for k := range f.Knots {
				f.Knots[k] /= scale
			}
			f.Missing = math.Max(-2, math.Min(2, f.Missing))
			out.Heads[i].Features[j] = f
		}
	}
	if err := out.Validate(); err != nil {
		return AdditivePolicyV1{}, err
	}
	return out, nil
}

// MapPositiveParameterV1 applies the paper's forward mapping. Exploration is
// supplied as an already-recorded latent value; no implicit RNG is consulted.
func MapPositiveParameterV1(installed uint64, score float64) (uint64, error) {
	if installed == 0 || installed > 1<<52 || !finiteV1(score) {
		return 0, ErrAdditiveContract
	}
	return uint64(math.Round(float64(installed) * (1 + math.Tanh(score)/2))), nil
}
