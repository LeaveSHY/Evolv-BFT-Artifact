// Package trust estimates node behavior from recent events and local outcomes.
package trust

import (
	"encoding/json"
	"fmt"
	"os"
)

// classifierWeightsJSON stores five weights, a bias and optional source metadata.
type classifierWeightsJSON struct {
	W          []float64 `json:"W"`
	B          float64   `json:"B"`
	Source     string    `json:"source,omitempty"`
	FeatureDim int       `json:"feature_dim,omitempty"`
}

// LoadClassifierFromJSON reads a 5-feature trust classifier from JSON.
// Returns an error if the file is missing, malformed, or has wrong feature dim.
func LoadClassifierFromJSON(path string) (ClassifierWeights, error) {
	var zero ClassifierWeights
	data, err := os.ReadFile(path)
	if err != nil {
		return zero, fmt.Errorf("trust loader: read %q: %w", path, err)
	}
	var raw classifierWeightsJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return zero, fmt.Errorf("trust loader: parse %q: %w", path, err)
	}
	if raw.FeatureDim != 0 && raw.FeatureDim != 5 {
		return zero, fmt.Errorf(
			"trust loader: feature_dim=%d, expected 5", raw.FeatureDim)
	}
	if len(raw.W) != 5 {
		return zero, fmt.Errorf(
			"trust loader: W length=%d, expected 5", len(raw.W))
	}
	var w [5]float64
	copy(w[:], raw.W)
	return ClassifierWeights{W: w, B: raw.B}, nil
}

// LoadClassifierOrFallback returns the supplied weights and the load error
// when the classifier file is missing or invalid.
func LoadClassifierOrFallback(
	path string, fallback ClassifierWeights,
) (ClassifierWeights, error) {
	w, err := LoadClassifierFromJSON(path)
	if err != nil {
		return fallback, err
	}
	return w, nil
}
