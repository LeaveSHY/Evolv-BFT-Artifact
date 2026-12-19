package reconfig

import (
	"errors"
	"testing"
)

type w1FailLoadClusterActivationStore struct {
	inner ClusterActivationStore
	err   error
	fail  bool
}

func (s *w1FailLoadClusterActivationStore) Load() (*ClusterActivationRecord, error) {
	if s == nil {
		return nil, errors.New("nil W1 activation store")
	}
	if s.fail {
		s.fail = false
		return nil, s.err
	}
	return s.inner.Load()
}

func (s *w1FailLoadClusterActivationStore) CompareAndInstall(expectedInstalledVersion uint64, next ClusterActivationRecord) error {
	if s == nil || s.inner == nil {
		return errors.New("nil W1 activation store")
	}
	return s.inner.CompareAndInstall(expectedInstalledVersion, next)
}

func TestW1AuthorizeAndInstallStoreLoadFailureFencesCoordinator(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := &w1FailLoadClusterActivationStore{
		inner: NewMemoryClusterActivationStore(),
		err:   errors.New("injected cluster activation load failure"),
	}
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts))
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	// The constructor performs its own read-only store validation. Inject the
	// fault only for the AuthorizeAndInstall load so this regression exercises
	// the API boundary under test rather than constructor validation.
	store.fail = true
	installErr := coordinator.AuthorizeAndInstall(fixture.request)
	if installErr == nil || !IsRecoveryRequired(installErr) {
		t.Fatalf("cluster activation store load failure=%v, want RecoveryRequired", installErr)
	}
	if !coordinator.IsFenced() {
		t.Fatal("cluster activation store load failure did not fence the coordinator")
	}
}

func TestW1ErrorBearingUnfenceFailureRetainsCoordinatorFence(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts))
	config.UnfenceWithError = func() error {
		return errors.New("injected certified unfence failure")
	}
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	installErr := coordinator.AuthorizeAndInstall(fixture.request)
	if installErr == nil || !IsRecoveryRequired(installErr) {
		t.Fatalf("error-bearing unfence failure=%v, want RecoveryRequired", installErr)
	}
	if !coordinator.IsFenced() {
		t.Fatal("error-bearing unfence failure cleared the coordinator fence")
	}
}
