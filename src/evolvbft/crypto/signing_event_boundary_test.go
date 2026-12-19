package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

type signatureCleanupErrorLease struct {
	durable.JournalLease
	injected error
}

func (l *signatureCleanupErrorLease) Close() error {
	if err := l.JournalLease.Close(); err != nil {
		return err
	}
	return l.injected
}

// Observe the real Ed25519 callback without publishing a rejected result.
type primitiveSignatureObserver struct {
	*FileHandoffFenceStore
	generated types.DomainSignature
	calls     int
}

func (s *primitiveSignatureObserver) SignIfUnfenced(domain types.SigningDomain, sign func() (types.DomainSignature, error)) (types.DomainSignature, error) {
	return s.FileHandoffFenceStore.SignIfUnfenced(domain, func() (types.DomainSignature, error) {
		s.calls++
		var err error
		s.generated, err = sign()
		return s.generated, err
	})
}

func TestActualEd25519PrimitiveEventSurvivesLeaseCleanupError(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 71, ConfigID: 3, Epoch: 5, Lane: 2}
	store, err := NewFileHandoffFenceStore(filepath.Join(t.TempDir(), "signer", "fence.journal"))
	if err != nil {
		t.Fatal(err)
	}
	// Seed an unrelated domain so the signing lease opens a real journal.
	seedDomain := domain
	seedDomain.Epoch++
	if err := store.CompareAndFence(v10HandoffFenceRecord(seedDomain, "primitive-event-seed")); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("cleanup error after the actual signature callback")
	store.acquireExistingJournalLease = func(path string) (durable.JournalLease, error) {
		lease, err := durable.AcquireExistingJournalLease(path)
		if err != nil {
			return nil, err
		}
		return &signatureCleanupErrorLease{JournalLease: lease, injected: injected}, nil
	}
	observer := &primitiveSignatureObserver{FileHandoffFenceStore: store}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewEd25519ConsensusSignerWithFenceStore(1, domain, private, observer)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("actual GBC prepare digest fixture")
	released, err := signer.Sign(types.SigningPurposeGBCPrepare, payload)
	if !errors.Is(err, injected) || len(released.Signature) != 0 {
		t.Fatalf("cleanup error must reject release: released=%+v error=%v", released, err)
	}
	preimage, err := types.DomainSigningBytes(domain, types.SigningPurposeGBCPrepare, payload)
	if err != nil {
		t.Fatal(err)
	}
	if observer.calls != 1 || !ed25519.Verify(public, preimage, observer.generated.Signature) {
		t.Fatal("the failed wrapper did not retain the observed real primitive signature event")
	}
	if _, err := signer.Sign(types.SigningPurposeGBCPrepare, payload); err == nil || observer.calls != 1 {
		t.Fatal("a cleanup-failed signer handle invoked the primitive again")
	}
}
