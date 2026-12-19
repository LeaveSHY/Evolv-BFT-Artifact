package reconfig

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestAdversarialReconfigRepeatedInvalidAttemptsStress stress-tests coordinator.go
// and the transition journal by firing 100 consecutive aborted/invalid migration
// attempts, verifying:
// 1. No deadlocks or state freeze
// 2. Linear/bounded journal growth with clean frame structure
// 3. Complete ability to succeed with a valid migration after 100 failed attempts
func TestAdversarialReconfigRepeatedInvalidAttemptsStress(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "stress_transition.journal")

	journal, err := NewFileCertifiedTransitionJournal(journalPath)
	if err != nil {
		t.Fatalf("failed to create journal: %v", err)
	}

	const iterations = 100
	var gen uint64 = 1

	for i := 0; i < iterations; i++ {
		attemptName := fmt.Sprintf("invalid-attempt-%d", i)
		cert := explicitW3JournalCertificate(t, attemptName)
		cert.Generation = gen
		cert.RetryGeneration = gen

		// 1. Append pending attempt
		if err := journal.AppendPending(cert); err != nil {
			t.Fatalf("iteration %d: AppendPending failed: %v", i, err)
		}

		// Verify state is Pending
		rec, err := journal.Load()
		if err != nil || rec == nil || rec.State != TransitionJournalPending {
			t.Fatalf("iteration %d: expected Pending state, got %v (err=%v)", i, rec, err)
		}

		// 2. Abort this attempt (simulating rejection due to invalid bridge / bad signatures)
		if err := journal.Abort(cert); err != nil {
			t.Fatalf("iteration %d: Abort failed: %v", i, err)
		}

		// Verify state is Aborted
		rec, err = journal.Load()
		if err != nil || rec == nil || rec.State != TransitionJournalAborted {
			t.Fatalf("iteration %d: expected Aborted state, got %v (err=%v)", i, rec, err)
		}

		// 3. Repeated abort of the same cert must be idempotent and side-effect free
		if err := journal.Abort(cert); err != nil {
			t.Fatalf("iteration %d: duplicate Abort failed: %v", i, err)
		}

		gen++
	}

	// Verify journal file exists and has reasonable bounded size (< 500 KB for 100 iterations)
	info, err := os.Stat(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 500*1024 {
		t.Fatalf("journal size exceeded 500 KB after 100 aborts: %d bytes", info.Size())
	}

	// 4. After 100 failed attempts, execute a VALID complete migration transition
	validCert := explicitW3JournalCertificate(t, "final-valid-migration")
	validCert.Generation = gen
	validCert.RetryGeneration = gen

	if err := journal.AppendPending(validCert); err != nil {
		t.Fatalf("post-stress valid AppendPending failed: %v", err)
	}
	if err := journal.Anchor(validCert); err != nil {
		t.Fatalf("post-stress valid Anchor failed: %v", err)
	}
	if err := journal.Prepare(validCert); err != nil {
		t.Fatalf("post-stress valid Prepare failed: %v", err)
	}
	if err := journal.Install(validCert); err != nil {
		t.Fatalf("post-stress valid Install failed: %v", err)
	}

	finalRec, err := journal.Load()
	if err != nil || finalRec == nil {
		t.Fatalf("failed to load final record: %v", err)
	}
	if finalRec.State != TransitionJournalInstalled {
		t.Fatalf("final state = %s, expected %s", finalRec.State, TransitionJournalInstalled)
	}
	if finalRec.Generation != gen {
		t.Fatalf("final generation = %d, expected %d", finalRec.Generation, gen)
	}

	// 5. Verify reloading from fresh journal instance reproduces identical installed state
	reopenedJournal, err := NewFileCertifiedTransitionJournal(journalPath)
	if err != nil {
		t.Fatalf("failed to reload journal: %v", err)
	}
	reloadedRec, err := reopenedJournal.Load()
	if err != nil || reloadedRec == nil || reloadedRec.State != TransitionJournalInstalled {
		t.Fatalf("reloaded state mismatch: %v (err=%v)", reloadedRec, err)
	}
}

// TestAdversarialReconfigConflictingPayloadsStress stresses coordinator conflict detection
func TestAdversarialReconfigConflictingPayloadsStress(t *testing.T) {
	journal := mustNewCertifiedTransitionJournalForTest(t)
	cert := explicitW3JournalCertificate(t, "base-attempt")

	if err := journal.AppendPending(cert); err != nil {
		t.Fatal(err)
	}

	// Try inserting 50 distinct conflicting digests on the same generation
	for i := 0; i < 50; i++ {
		conflicting := cert
		conflicting.Evidence = nil
		h := sha256.Sum256([]byte(fmt.Sprintf("conflict-%d", i)))
		conflicting.EvidenceDigest = h[:]
		err := journal.AppendPending(conflicting)
		if err != ErrTransitionJournalConflict {
			t.Fatalf("iteration %d: expected ErrTransitionJournalConflict, got %v", i, err)
		}
	}

	// Verify original pending state was completely preserved
	rec, err := journal.Load()
	if err != nil || rec == nil || rec.State != TransitionJournalPending {
		t.Fatalf("conflict hammering corrupted journal state: %v", rec)
	}
}
