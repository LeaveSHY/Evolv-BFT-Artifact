package reconfig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

func journalTestCertificate(t *testing.T, version, generation uint64, newMembers []uint64, evidence string) TransitionJournalCertificate {
	t.Helper()
	oldDomain := types.SigningDomain{DeploymentVersion: 7, ConfigID: version, Epoch: version, Lane: 0}
	tx := Transition{
		Version:     version,
		OldConfigID: version,
		NewConfigID: version + 1,
		OldMembers:  []uint64{1, 2, 3, 4},
		NewMembers:  append([]uint64(nil), newMembers...),
	}
	return TransitionJournalCertificate{
		Transition: tx,
		Domain:     oldDomain,
		Generation: generation,
		Evidence:   []byte(evidence),
	}
}

func TestCertifiedTransitionJournalPersistsLifecycleAndIdempotentRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "evidence-v1")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatalf("append pending: %v", err)
	}
	if err := journal.AppendAnchored(certificate); err != nil {
		t.Fatalf("append anchored: %v", err)
	}
	if err := journal.AppendPrepared(certificate); err != nil {
		t.Fatalf("append prepared: %v", err)
	}
	if err := journal.AppendInstalled(certificate); err != nil {
		t.Fatalf("append installed: %v", err)
	}

	record, err := journal.Load()
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.State != TransitionJournalInstalled {
		t.Fatalf("loaded state=%v, want installed", record)
	}
	if record.Sequence != 4 || len(record.PrevDigest) != sha256.Size || len(record.Digest) != sha256.Size || len(record.Checksum) != sha256.Size {
		t.Fatalf("record chain fields are incomplete: %+v", record)
	}
	expectedTransitionDigest := CanonicalTransitionDigest(certificate.Transition)
	if !bytes.Equal(record.TransitionDigest, expectedTransitionDigest[:]) {
		t.Fatal("journal did not persist the canonical transition digest")
	}
	expectedEvidenceDigest := sha256.Sum256(certificate.Evidence)
	if !bytes.Equal(record.EvidenceDigest, expectedEvidenceDigest[:]) {
		t.Fatal("journal did not persist the canonical evidence digest")
	}

	beforeRetry, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendInstalled(certificate); err != nil {
		t.Fatalf("same-version same-digest install retry: %v", err)
	}
	afterRetry, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeRetry, afterRetry) {
		t.Fatal("same-version same-digest retry appended a duplicate terminal frame")
	}

	restarted, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := restarted.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded == nil || reloaded.State != TransitionJournalInstalled || reloaded.Domain != certificate.Domain || reloaded.Generation != certificate.Generation {
		t.Fatalf("restart lost certified journal binding: %+v", reloaded)
	}
}

func TestCertifiedTransitionJournalRejectsConflictingAndStaleCertificates(t *testing.T) {
	journal, err := NewCertifiedTransitionJournal(filepath.Join(t.TempDir(), "transition.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 3, []uint64{1, 2, 3, 4, 5}, "evidence-v1")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	conflict := journalTestCertificate(t, 1, 3, []uint64{1, 2, 3, 4, 6}, "evidence-v1")
	if err := journal.AppendPending(conflict); !errors.Is(err, ErrTransitionJournalConflict) {
		t.Fatalf("conflicting same-version transition returned %v", err)
	}
	stale := journalTestCertificate(t, 1, 2, []uint64{1, 2, 3, 4, 5}, "evidence-v1")
	if err := journal.AppendAnchored(stale); !errors.Is(err, ErrTransitionJournalStaleCertificate) {
		t.Fatalf("stale certificate returned %v", err)
	}
}

func TestCertifiedTransitionJournalAbortIsReversibleButPreparedRequiresRecovery(t *testing.T) {
	journal, err := NewCertifiedTransitionJournal(filepath.Join(t.TempDir(), "transition.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "evidence-v1")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.Abort(certificate); err != nil {
		t.Fatalf("abort pending: %v", err)
	}
	record, err := journal.Load()
	if err != nil || record == nil || record.State != TransitionJournalAborted {
		t.Fatalf("abort did not persist reversible state: record=%+v err=%v", record, err)
	}
	retryCertificate := journalTestCertificate(t, 1, 2, []uint64{1, 2, 3, 4, 5}, "evidence-v2")
	if err := journal.AppendPending(retryCertificate); err != nil {
		t.Fatalf("reopen aborted transition: %v", err)
	}
	if err := journal.AppendAnchored(retryCertificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendPrepared(retryCertificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.Abort(retryCertificate); !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
		t.Fatalf("prepared abort returned %v", err)
	}
	record, err = journal.Load()
	if err != nil || record == nil || record.State != TransitionJournalRecoveryRequired {
		t.Fatalf("prepared abort did not leave recovery fence: record=%+v err=%v", record, err)
	}
}

func TestCertifiedTransitionJournalRejectsChecksumCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "evidence-v1")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for index := len(payload) - 2; index >= 0; index-- {
		if payload[index] != '\n' && payload[index] != ' ' && payload[index] != '\t' {
			payload[index] ^= 1
			break
		}
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Load(); err == nil {
		t.Fatal("checksum-corrupted transition journal loaded successfully")
	}
}

func TestCertifiedTransitionJournalRejectsUnknownAndDuplicateFields(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{name: "unknown-field", mutate: func(payload []byte) []byte {
			lineEnd := bytes.IndexByte(payload, '\n')
			if lineEnd < 0 {
				return payload
			}
			line := append([]byte(nil), payload[:lineEnd]...)
			marker := []byte(`,"transition":`)
			index := bytes.Index(line, marker)
			if index < 0 {
				return payload
			}
			line = append(line[:index], append([]byte(`,"unexpected":0`), line[index:]...)...)
			return append(append(line, '\n'), payload[lineEnd+1:]...)
		}},
		{name: "duplicate-field", mutate: func(payload []byte) []byte {
			lineEnd := bytes.IndexByte(payload, '\n')
			if lineEnd < 0 {
				return payload
			}
			line := append([]byte(nil), payload[:lineEnd]...)
			marker := []byte(`,"transition":`)
			index := bytes.Index(line, marker)
			if index < 0 {
				return payload
			}
			line = append(line[:index], append([]byte(`,"state":1`), line[index:]...)...)
			return append(append(line, '\n'), payload[lineEnd+1:]...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "transition.jsonl")
			journal, err := NewCertifiedTransitionJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.AppendPending(journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, tc.name)); err != nil {
				t.Fatal(err)
			}
			payload, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, tc.mutate(payload), 0o600); err != nil {
				t.Fatal(err)
			}
			restarted, err := NewCertifiedTransitionJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := restarted.Load(); err == nil || !errors.Is(err, ErrTransitionJournalCorrupt) {
				t.Fatalf("journal accepted %s: %v", tc.name, err)
			}
		})
	}
}

func TestCertifiedTransitionJournalSameStateRetriesAreIdempotentAndSnapshotIsFenced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "same-state")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatalf("pending retry: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("same-state pending retry appended a duplicate frame")
	}
	if err := journal.AppendAnchored(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendAnchored(certificate); err != nil {
		t.Fatalf("anchored retry: %v", err)
	}
	if err := journal.AppendPrepared(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendPrepared(certificate); err != nil {
		t.Fatalf("prepared retry: %v", err)
	}
	if err := journal.Abort(certificate); !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
		t.Fatalf("prepared abort returned %v", err)
	}
	snapshot, err := journal.LoadTransitionJournal()
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.RecoveryFence || snapshot.State != TransitionJournalRecoveryRequired || len(snapshot.History) != 4 {
		t.Fatalf("snapshot=%+v, want recovery fence and four durable frames", snapshot)
	}
	before, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.RequireRecovery(certificate); err != nil {
		t.Fatalf("same recovery retry: %v", err)
	}
	after, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("same-state recovery retry appended a duplicate frame")
	}
}

func TestCertifiedTransitionJournalInstalledAbortCreatesRecoveryTombstone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "installed-abort")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendAnchored(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendPrepared(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendInstalled(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.Abort(certificate); !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
		t.Fatalf("installed abort returned %v", err)
	}
	record, err := journal.Load()
	if err != nil {
		t.Fatal(err)
	}
	if record == nil || record.State != TransitionJournalRecoveryRequired || !record.Irreversible {
		t.Fatalf("installed abort record=%+v, want irreversible recovery tombstone", record)
	}
	if err := journal.RequireRecovery(certificate); err != nil {
		t.Fatalf("recovery tombstone retry: %v", err)
	}
}

func TestCertifiedTransitionJournalRejectsCrossVersionAbortAfterInstall(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	first := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "installed-v1")
	first.OldDomain = first.Domain
	first.NewDomain = types.SigningDomain{DeploymentVersion: first.Domain.DeploymentVersion, ConfigID: first.Transition.NewConfigID, Epoch: first.Domain.Epoch, Lane: first.Domain.Lane}
	if err := j.AppendPending(first); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendAnchored(first); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendPrepared(first); err != nil {
		t.Fatal(err)
	}
	if err := j.AppendInstalled(first); err != nil {
		t.Fatal(err)
	}

	// Make a syntactically adjacent successor whose old domain is exactly the
	// installed successor domain.  It must still not be accepted as an abort:
	// an abort belongs to the currently installed transition, while a new
	// version may only begin at Pending.
	second := journalTestCertificate(t, 2, 2, []uint64{1, 2, 3, 4, 6}, "cross-version-abort")
	second.Domain = first.NewDomain
	second.OldDomain = first.NewDomain
	second.NewDomain = types.SigningDomain{
		DeploymentVersion: first.NewDomain.DeploymentVersion,
		ConfigID:          second.Transition.NewConfigID,
		Epoch:             first.NewDomain.Epoch,
		Lane:              first.NewDomain.Lane,
	}
	before, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Abort(second); !errors.Is(err, ErrTransitionJournalInstalled) && !errors.Is(err, ErrTransitionJournalStaleCertificate) {
		t.Fatalf("cross-version abort returned %v, want installed/stale rejection", err)
	}
	after, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("cross-version abort appended a recovery record")
	}
}

func TestCertifiedTransitionJournalDoesNotTurnCrossVersionAbortIntoRecovery(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	first := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "installed-v1")
	first.OldDomain = first.Domain
	first.NewDomain = types.SigningDomain{DeploymentVersion: first.Domain.DeploymentVersion, ConfigID: first.Transition.NewConfigID, Epoch: first.Domain.Epoch, Lane: first.Domain.Lane}
	for _, appendState := range []func(TransitionJournalCertificate) error{j.AppendPending, j.AppendAnchored, j.AppendPrepared, j.AppendInstalled} {
		if err := appendState(first); err != nil {
			t.Fatal(err)
		}
	}

	// This is a syntactically valid successor transition, but Abort belongs to
	// the currently installed version.  In particular, generation equality
	// must not turn this cross-version request into a RecoveryRequired frame.
	second := journalTestCertificate(t, 2, 1, []uint64{1, 2, 3, 4, 6}, "cross-version-abort")
	second.Domain = first.NewDomain
	second.OldDomain = first.NewDomain
	second.NewDomain = types.SigningDomain{
		DeploymentVersion: first.NewDomain.DeploymentVersion,
		ConfigID:          second.Transition.NewConfigID,
		Epoch:             first.NewDomain.Epoch,
		Lane:              first.NewDomain.Lane,
	}
	before, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Abort(second); !errors.Is(err, ErrTransitionJournalInstalled) && !errors.Is(err, ErrTransitionJournalStaleCertificate) {
		t.Fatalf("cross-version abort returned %v, want installed/stale rejection", err)
	}
	after, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("cross-version abort appended a recovery record")
	}
	record, err := j.Load()
	if err != nil || record == nil || record.State != TransitionJournalInstalled {
		t.Fatalf("cross-version abort changed installed state: record=%+v err=%v", record, err)
	}
}

func TestCertifiedTransitionJournalDoesNotTurnCrossVersionRecoveryIntoRecovery(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	first := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "installed-v1")
	first.OldDomain = first.Domain
	first.NewDomain = types.SigningDomain{DeploymentVersion: first.Domain.DeploymentVersion, ConfigID: first.Transition.NewConfigID, Epoch: first.Domain.Epoch, Lane: first.Domain.Lane}
	for _, appendState := range []func(TransitionJournalCertificate) error{j.AppendPending, j.AppendAnchored, j.AppendPrepared, j.AppendInstalled} {
		if err := appendState(first); err != nil {
			t.Fatal(err)
		}
	}
	second := journalTestCertificate(t, 2, 2, []uint64{1, 2, 3, 4, 6}, "cross-version-recovery")
	second.Domain = first.NewDomain
	second.OldDomain = first.NewDomain
	second.NewDomain = types.SigningDomain{
		DeploymentVersion: first.NewDomain.DeploymentVersion,
		ConfigID:          second.Transition.NewConfigID,
		Epoch:             first.NewDomain.Epoch,
		Lane:              first.NewDomain.Lane,
	}
	before, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := j.RequireRecovery(second); !errors.Is(err, ErrTransitionJournalInstalled) && !errors.Is(err, ErrTransitionJournalStaleCertificate) {
		t.Fatalf("cross-version recovery returned %v, want installed/stale rejection", err)
	}
	after, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("cross-version recovery appended a recovery record")
	}
	record, err := j.Load()
	if err != nil || record == nil || record.State != TransitionJournalInstalled {
		t.Fatalf("cross-version recovery changed installed state: record=%+v err=%v", record, err)
	}
}

func TestCertifiedTransitionJournalProgressionRejectsCrossVersionRecovery(t *testing.T) {
	first := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "installed-v1")
	first.OldDomain = first.Domain
	first.NewDomain = types.SigningDomain{DeploymentVersion: first.Domain.DeploymentVersion, ConfigID: first.Transition.NewConfigID, Epoch: first.Domain.Epoch, Lane: first.Domain.Lane}
	firstRecord, err := transitionJournalRecordFromCertificate(TransitionJournalInstalled, first, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	second := journalTestCertificate(t, 2, 2, []uint64{1, 2, 3, 4, 6}, "cross-version-recovery")
	second.Domain = first.NewDomain
	second.OldDomain = first.NewDomain
	second.NewDomain = types.SigningDomain{
		DeploymentVersion: first.NewDomain.DeploymentVersion,
		ConfigID:          second.Transition.NewConfigID,
		Epoch:             first.NewDomain.Epoch,
		Lane:              first.NewDomain.Lane,
	}
	secondRecord, err := transitionJournalRecordFromCertificate(TransitionJournalRecoveryRequired, second, 2, firstRecord.Digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTransitionJournalProgression(firstRecord, secondRecord); !errors.Is(err, ErrTransitionJournalInvalidState) {
		t.Fatalf("cross-version recovery progression returned %v, want invalid-state", err)
	}
}

func TestCertifiedTransitionJournalDigestBindsAuthorityMetadata(t *testing.T) {
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "metadata-binding")
	path := filepath.Join(t.TempDir(), "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	record, err := journal.Load()
	if err != nil || record == nil {
		t.Fatalf("load record: %v", err)
	}
	original := append([]byte(nil), record.Digest...)
	record.AnchorDigest = []byte("tampered-anchor")
	if digest, err := transitionJournalRecordDigest(*record); err != nil || bytes.Equal(original, digest[:]) {
		t.Fatalf("authority metadata was not included in record digest: old=%x new=%x err=%v", original, digest, err)
	}
}

func TestCertifiedTransitionJournalRejectsVersionAdvanceBeforeInstall(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	first := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "first")
	if err := j.AppendPending(first); err != nil {
		t.Fatal(err)
	}
	next := journalTestCertificate(t, 2, 2, []uint64{1, 2, 3, 4, 6}, "next")
	if err := j.AppendPending(next); !errors.Is(err, ErrTransitionJournalInvalidState) {
		t.Fatalf("version advance before install returned %v, want invalid-state", err)
	}
	record, err := j.Load()
	if err != nil || record == nil || record.Sequence != 1 || record.State != TransitionJournalPending {
		t.Fatalf("rejected version advance changed journal: record=%+v err=%v", record, err)
	}
}

func TestCertifiedTransitionJournalRequireRecoveryAlwaysFences(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "explicit-recovery")
	if err := j.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	if err := j.RequireRecovery(certificate); !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
		t.Fatalf("explicit recovery returned %v, want recovery-required", err)
	}
	record, err := j.Load()
	if err != nil || record == nil || record.State != TransitionJournalRecoveryRequired || !record.Irreversible {
		t.Fatalf("explicit recovery record=%+v err=%v, want irreversible fence", record, err)
	}
}

func TestCertifiedTransitionJournalAbortedRetryAdvancesAttemptAndAllowsFreshEvidence(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	first := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "attempt-1")
	if err := j.AppendPending(first); err != nil {
		t.Fatal(err)
	}
	if err := j.Abort(first); err != nil {
		t.Fatal(err)
	}
	retry := journalTestCertificate(t, 1, 2, []uint64{1, 2, 3, 4, 5}, "attempt-2")
	retry.RetryGeneration = 1
	if err := j.AppendPending(retry); err != nil {
		t.Fatalf("fresh-evidence retry: %v", err)
	}
	record, err := j.Load()
	if err != nil || record == nil {
		t.Fatalf("load retry: record=%+v err=%v", record, err)
	}
	if record.State != TransitionJournalPending || record.Generation != 2 || record.RetryGeneration != 1 || bytes.Equal(record.EvidenceDigest, first.EvidenceDigest) {
		t.Fatalf("retry did not publish the new attempt metadata: %+v", record)
	}
	// The same retry is idempotent, while a generation skip is stale.
	before, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := j.AppendPending(retry); err != nil {
		t.Fatalf("same retry: %v", err)
	}
	after, err := os.ReadFile(j.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("same retry appended a duplicate frame")
	}
	skipped := journalTestCertificate(t, 1, 4, []uint64{1, 2, 3, 4, 5}, "attempt-4")
	skipped.RetryGeneration = 3
	if err := j.AppendPending(skipped); !errors.Is(err, ErrTransitionJournalStaleCertificate) {
		t.Fatalf("generation-skipping retry returned %v", err)
	}
}

func TestCertifiedTransitionJournalRejectsIrreversibleNonTerminalState(t *testing.T) {
	j := mustNewCertifiedTransitionJournalForTest(t)
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "irreversible")
	certificate.Irreversible = true
	if err := j.AppendPending(certificate); !errors.Is(err, ErrTransitionJournalInvalid) {
		t.Fatalf("irreversible pending state returned %v", err)
	}
	if record, err := j.Load(); err != nil || record != nil {
		t.Fatalf("rejected irreversible pending changed journal: record=%+v err=%v", record, err)
	}
}

func TestCertifiedTransitionJournalRejectsCrossDomainAliases(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*TransitionJournalCertificate)
	}{
		{name: "old-deployment", mutate: func(c *TransitionJournalCertificate) {
			c.OldDomain.DeploymentVersion++
		}},
		{name: "new-deployment", mutate: func(c *TransitionJournalCertificate) {
			c.NewDomain.DeploymentVersion++
		}},
		{name: "new-lane", mutate: func(c *TransitionJournalCertificate) {
			c.NewDomain.Lane++
		}},
		{name: "new-epoch-regression", mutate: func(c *TransitionJournalCertificate) {
			c.NewDomain.Epoch = 0
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, tc.name)
			// Populate aliases first so the mutation cannot be mistaken for an
			// omitted optional field.
			certificate.OldDomain = certificate.Domain
			certificate.NewDomain = types.SigningDomain{DeploymentVersion: certificate.Domain.DeploymentVersion, ConfigID: certificate.Transition.NewConfigID, Epoch: certificate.Domain.Epoch, Lane: certificate.Domain.Lane}
			tc.mutate(&certificate)
			j := mustNewCertifiedTransitionJournalForTest(t)
			if err := j.AppendPending(certificate); !errors.Is(err, ErrTransitionJournalInvalid) {
				t.Fatalf("cross-domain certificate returned %v", err)
			}
		})
	}
}

func mustNewCertifiedTransitionJournalForTest(t *testing.T) *FileCertifiedTransitionJournal {
	t.Helper()
	j, err := NewCertifiedTransitionJournal(filepath.Join(t.TempDir(), "transition.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return j
}
