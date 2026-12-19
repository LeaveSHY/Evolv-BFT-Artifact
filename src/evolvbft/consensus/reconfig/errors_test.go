package reconfig

import (
	"errors"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func TestClassifyUnknownCoordinatorFailureDefaultsToRecovery(t *testing.T) {
	if got := Classify(errors.New("unclassified coordinator failure")); got != RecoveryRequired {
		t.Fatalf("unknown failure class = %s, want %s", got, RecoveryRequired)
	}
}

func TestProtocolErrorPreservesStableCodeAndCause(t *testing.T) {
	cause := errors.New("underlying quorum failure")
	var err error = ProtocolError{Class: TransientUnavailable, Code: "reconfig.test.quorum", Cause: cause}
	if got := Classify(err); got != TransientUnavailable {
		t.Fatalf("protocol value class = %s, want %s", got, TransientUnavailable)
	}
	if !errors.Is(err, cause) {
		t.Fatal("protocol error did not preserve its cause for errors.Is")
	}
	var protocolErr ProtocolError
	if !errors.As(err, &protocolErr) || protocolErr.StableCode() != "reconfig.test.quorum" {
		t.Fatalf("protocol error lost stable code: %+v", protocolErr)
	}
}

func TestCoordinatorTransientEvidenceFailureKeepsRequestInFlight(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		t.Fatal("installer must be skipped when evidence is unavailable")
		return nil
	}))
	config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
		return ActivationEvidenceBundle{}, errors.New("GBC evidence quorum unavailable")
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatalf("new coordinator: %v", err)
	}

	err = coordinator.AuthorizeAndInstall(fixture.request)
	if got := Classify(err); got != TransientUnavailable {
		t.Fatalf("evidence failure class = %s, want %s (err=%v)", got, TransientUnavailable, err)
	}
	if !KeepInFlight(err) || DurableNoOp(err) || RequiresFence(err) {
		t.Fatalf("evidence failure disposition is not transient keep-in-flight: keep=%v noop=%v fence=%v", KeepInFlight(err), DurableNoOp(err), RequiresFence(err))
	}
	if coordinator.IsFenced() {
		t.Fatal("transient evidence failure fenced the coordinator")
	}
	if durable, loadErr := store.Load(); loadErr != nil {
		t.Fatalf("load activation store: %v", loadErr)
	} else if durable != nil {
		t.Fatal("transient evidence failure wrote a durable activation")
	}
}

func TestCoordinatorTransientGBCFailureKeepsRequestInFlight(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	anchorCalls := 0
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		t.Fatal("installer must be skipped when GBC anchoring is unavailable")
		return nil
	}))
	config.Anchor = TransitionAnchorFunc(func([]byte, uint64) (GBCCommitCertificate, error) {
		anchorCalls++
		return GBCCommitCertificate{}, errors.New("GBC quorum temporarily unavailable")
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatalf("new coordinator: %v", err)
	}

	err = coordinator.AuthorizeAndInstall(fixture.request)
	if got := Classify(err); got != TransientUnavailable {
		t.Fatalf("GBC failure class = %s, want %s (err=%v)", got, TransientUnavailable, err)
	}
	if anchorCalls != 1 {
		t.Fatalf("GBC anchor calls = %d, want 1", anchorCalls)
	}
	if !KeepInFlight(err) || DurableNoOp(err) || RequiresFence(err) {
		t.Fatalf("GBC failure disposition is not transient keep-in-flight: keep=%v noop=%v fence=%v", KeepInFlight(err), DurableNoOp(err), RequiresFence(err))
	}
	if coordinator.IsFenced() {
		t.Fatal("transient GBC failure fenced the coordinator")
	}
	if durable, loadErr := store.Load(); loadErr != nil {
		t.Fatalf("load activation store: %v", loadErr)
	} else if durable != nil {
		t.Fatal("transient GBC failure wrote a durable activation")
	}
}

func TestCoordinatorInvalidRequestIsDeterministicDurableNoOpAcrossRetries(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		t.Fatal("installer must be skipped for an invalid request")
		return nil
	}))
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatalf("new coordinator: %v", err)
	}
	invalid := fixture.request
	invalid.TransitionVersion = 0

	for retry := 0; retry < 2; retry++ {
		err = coordinator.AuthorizeAndInstall(invalid)
		if got := Classify(err); got != DeterministicReject {
			t.Fatalf("retry %d invalid-request class = %s, want %s (err=%v)", retry, got, DeterministicReject, err)
		}
		if !DurableNoOp(err) || KeepInFlight(err) || RequiresFence(err) {
			t.Fatalf("retry %d invalid-request disposition = keep=%v noop=%v fence=%v", retry, KeepInFlight(err), DurableNoOp(err), RequiresFence(err))
		}
	}
	if durable, loadErr := store.Load(); loadErr != nil {
		t.Fatalf("load activation store: %v", loadErr)
	} else if durable != nil {
		t.Fatal("deterministic invalid request wrote a durable activation")
	}
}

func TestCoordinatorConsumerInconsistencyRequiresRecoveryFence(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		return errors.New("activation journal and consumer state disagree")
	}))
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatalf("new coordinator: %v", err)
	}

	err = coordinator.AuthorizeAndInstall(fixture.request)
	if got := Classify(err); got != RecoveryRequired {
		t.Fatalf("consumer inconsistency class = %s, want %s (err=%v)", got, RecoveryRequired, err)
	}
	if !RequiresFence(err) || !KeepInFlight(err) || DurableNoOp(err) {
		t.Fatalf("consumer inconsistency disposition = keep=%v noop=%v fence=%v", KeepInFlight(err), DurableNoOp(err), RequiresFence(err))
	}
	if !coordinator.IsFenced() {
		t.Fatal("durable activation/consumer inconsistency did not fence the coordinator")
	}
	if durable, loadErr := store.Load(); loadErr != nil {
		t.Fatalf("load activation store: %v", loadErr)
	} else if durable == nil {
		t.Fatal("consumer inconsistency did not leave the durable activation for recovery")
	}
}

func TestCoordinatorIrreversibleHandoffFailureRequiresRecovery(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(func(ClusterActivationRecord, map[uint64]LaneSecurityContext, bool) error {
		t.Fatal("installer must be skipped when handoff fencing fails")
		return nil
	}))
	config.HandoffAuthority = HandoffFenceAuthorityFunc(func(types.HandoffFenceStatement, []uint64, int, *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
		return HandoffFenceCertificate{}, &ProtocolError{
			Class: TransientUnavailable,
			Code:  "transport.timeout",
			Cause: errors.New("handoff transport temporarily unavailable after fence"),
		}
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatalf("new coordinator: %v", err)
	}

	err = coordinator.AuthorizeAndInstall(fixture.request)
	if got := Classify(err); got == TransientUnavailable {
		t.Fatalf("irreversible handoff failure was misclassified as transient: %v", err)
	}
	if got := Classify(err); got != RecoveryRequired {
		t.Fatalf("irreversible handoff failure class = %s, want %s (err=%v)", got, RecoveryRequired, err)
	}
	if !RequiresFence(err) || !KeepInFlight(err) || DurableNoOp(err) {
		t.Fatalf("handoff failure disposition = keep=%v noop=%v fence=%v", KeepInFlight(err), DurableNoOp(err), RequiresFence(err))
	}
	if !coordinator.IsFenced() {
		t.Fatal("irreversible handoff failure did not leave the coordinator fenced")
	}
}
