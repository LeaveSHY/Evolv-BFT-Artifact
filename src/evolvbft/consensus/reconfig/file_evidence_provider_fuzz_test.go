package reconfig

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzFileActivationEvidenceProviderParser exercises strict JSON decoding,
// trailing-data rejection, request binding, and completeness checks through
// the same production file boundary used by the coordinator.
func FuzzFileActivationEvidenceProviderParser(f *testing.F) {
	fixture := newCoordinatorFixture(f)
	validPath := filepath.Join(f.TempDir(), "valid.json")
	writeFixtureActivationEvidence(f, filepath.Dir(validPath), fixture, fixture.evidence)
	validName, err := ActivationEvidenceFilename(fixture.request)
	if err != nil {
		f.Fatal(err)
	}
	validPayload, err := os.ReadFile(filepath.Join(filepath.Dir(validPath), validName))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(validPayload)
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))
	f.Add(append(append([]byte(nil), validPayload...), []byte(`{}`)...))

	f.Fuzz(func(t *testing.T, payload []byte) {
		directory := t.TempDir()
		name, err := ActivationEvidenceFilename(fixture.request)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, name), payload, 0o600); err != nil {
			t.Fatal(err)
		}
		provider, err := NewFileActivationEvidenceProvider(directory)
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := provider.EvidenceFor(fixture.request)
		if err != nil {
			return
		}
		if len(evidence.RequestDigest) != 32 || len(evidence.AuthorityState) == 0 || len(evidence.Lanes) == 0 {
			t.Fatal("provider accepted structurally incomplete activation evidence")
		}
	})
}
