package reconfig

import (
	"bytes"
	"testing"
)

func captureCertifiedPermitForConsumerTests(t *testing.T) (ClusterActivationRecord, CertifiedInstallPermit) {
	t.Helper()
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	var capturedRecord ClusterActivationRecord
	var capturedPermit CertifiedInstallPermit
	installer := ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
		capturedRecord = cloneClusterActivationRecord(record)
		capturedPermit = capturedPermitForTest(record, recovering)
		return activateCoordinatorContexts(record, contexts, recovering)
	})
	coordinator, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, installer))
	if err != nil {
		t.Fatalf("new certified activation coordinator: %v", err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatalf("authorize and install certified fixture: %v", err)
	}
	if capturedPermit == nil {
		t.Fatal("certified coordinator did not issue a consumer permit")
	}
	return capturedRecord, capturedPermit
}

// capturedPermitForTest mirrors the coordinator's package-private creation
// point.  Keeping this helper in the reconfig package lets the tests exercise
// the exported consumer validation boundary without exporting a production
// permit constructor.
func capturedPermitForTest(record ClusterActivationRecord, recovering bool) CertifiedInstallPermit {
	return newCertifiedInstallPermit(record, recovering)
}

func TestCertifiedConsumerPermitRejectsNilAndUnsafeTombstone(t *testing.T) {
	record, _ := captureCertifiedPermitForConsumerTests(t)
	if permit := NewUnsafeTestInstallPermit(record, false); permit != nil {
		t.Fatal("unsafe test permit constructor returned a usable capability")
	}
	if err := ValidateCertifiedInstallPermit(nil, record, false); err == nil {
		t.Fatal("nil permit passed the certified consumer boundary")
	}
}

func TestCertifiedConsumerPermitRejectsVersionDigestAndRecoverySubstitution(t *testing.T) {
	record, permit := captureCertifiedPermitForConsumerTests(t)
	if err := ValidateCertifiedInstallPermit(permit, record, false); err != nil {
		t.Fatalf("valid coordinator permit rejected: %v", err)
	}

	versionMismatch := installPermit{
		recordDigest:      append([]byte(nil), record.RecordDigest...),
		transitionVersion: record.Request.TransitionVersion + 1,
		recovery:          false,
	}
	if err := ValidateCertifiedInstallPermit(versionMismatch, record, false); err == nil {
		t.Fatal("permit with substituted transition version passed validation")
	}

	digest := append([]byte(nil), record.RecordDigest...)
	digest[0] ^= 0xff
	digestMismatch := installPermit{
		recordDigest:      digest,
		transitionVersion: record.Request.TransitionVersion,
		recovery:          false,
	}
	if err := ValidateCertifiedInstallPermit(digestMismatch, record, false); err == nil {
		t.Fatal("permit with substituted record digest passed validation")
	}

	if err := ValidateCertifiedInstallPermit(permit, record, true); err == nil {
		t.Fatal("live-install permit was accepted on the recovery consumer path")
	}

	if bytes.Equal(permit.RecordDigest(), digest) {
		t.Fatal("permit digest unexpectedly changed while testing a substituted copy")
	}
}
