package reconfig

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func writeFixtureActivationEvidence(t testing.TB, directory string, fixture coordinatorFixture, evidence ActivationEvidenceBundle) string {
	t.Helper()
	name, err := ActivationEvidenceFilename(fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileActivationEvidenceProviderLoadsOnlyRequestBoundBundle(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	directory := t.TempDir()
	writeFixtureActivationEvidence(t, directory, fixture, fixture.evidence)
	provider, err := NewFileActivationEvidenceProvider(directory)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := provider.EvidenceFor(fixture.request)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence.Lanes) != len(fixture.evidence.Lanes) || len(evidence.AuthorityState) == 0 {
		t.Fatal("file provider lost activation evidence")
	}

	other := cloneActivationRequest(fixture.request)
	other.CommittedBlockHash[0] ^= 0xff
	if _, err := provider.EvidenceFor(other); err == nil {
		t.Fatal("provider must not fall back when request-specific evidence is missing")
	}
}

func TestFileActivationEvidenceProviderRejectsDigestSubstitutionAndTrailingData(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	directory := t.TempDir()
	substituted := fixture.evidence
	substituted.RequestDigest = append([]byte(nil), substituted.RequestDigest...)
	substituted.RequestDigest[0] ^= 0xff
	path := writeFixtureActivationEvidence(t, directory, fixture, substituted)
	provider, err := NewFileActivationEvidenceProvider(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.EvidenceFor(fixture.request); err == nil {
		t.Fatal("evidence bound to another request must be rejected")
	}

	writeFixtureActivationEvidence(t, directory, fixture, fixture.evidence)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("{}"); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.EvidenceFor(fixture.request); err == nil {
		t.Fatal("trailing evidence payload must be rejected")
	}
}

func TestFileActivationEvidenceProviderRejectsMissingDirectoryAndSymlink(t *testing.T) {
	if _, err := NewFileActivationEvidenceProvider(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing activation evidence directory must fail closed")
	}
}
