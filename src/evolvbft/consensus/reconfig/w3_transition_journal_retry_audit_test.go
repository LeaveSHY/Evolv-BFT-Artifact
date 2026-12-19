package reconfig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"testing"

	"evolvbft/evolvbft/types"
)

func appendW3JournalState(journal *FileCertifiedTransitionJournal, state TransitionJournalState, certificate TransitionJournalCertificate) error {
	switch state {
	case TransitionJournalPending:
		return journal.AppendPending(certificate)
	case TransitionJournalAnchored:
		return journal.AppendAnchored(certificate)
	case TransitionJournalPrepared:
		return journal.AppendPrepared(certificate)
	case TransitionJournalInstalled:
		return journal.AppendInstalled(certificate)
	default:
		return errors.New("unsupported W3 journal test state")
	}
}

func explicitW3JournalCertificate(t *testing.T, evidence string) TransitionJournalCertificate {
	t.Helper()
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, evidence)
	certificate.TransitionVersion = certificate.Transition.Version
	transitionDigest := CanonicalTransitionDigest(certificate.Transition)
	certificate.TransitionDigest = append([]byte(nil), transitionDigest[:]...)
	certificate.OldConfigID = certificate.Transition.OldConfigID
	certificate.NewConfigID = certificate.Transition.NewConfigID
	certificate.OldDomain = certificate.Domain
	certificate.NewDomain = types.SigningDomain{
		DeploymentVersion: certificate.Domain.DeploymentVersion,
		ConfigID:          certificate.Transition.NewConfigID,
		Epoch:             certificate.Domain.Epoch,
		Lane:              certificate.Domain.Lane,
	}
	evidenceDigest := sha256.Sum256(certificate.Evidence)
	certificate.EvidenceDigest = append([]byte(nil), evidenceDigest[:]...)
	certificate.OldInstalledDigest = bytes.Repeat([]byte{0x11}, sha256.Size)
	certificate.AnchorDigest = bytes.Repeat([]byte{0x22}, sha256.Size)
	certificate.GBCDigest = bytes.Repeat([]byte{0x33}, sha256.Size)
	certificate.HandoffDigest = bytes.Repeat([]byte{0x44}, sha256.Size)
	return certificate
}

func TestW3TransitionJournalSameIdentityStateRetriesAreByteIdempotent(t *testing.T) {
	for _, state := range []TransitionJournalState{
		TransitionJournalPending,
		TransitionJournalAnchored,
		TransitionJournalPrepared,
	} {
		t.Run(state.String(), func(t *testing.T) {
			journal := mustNewCertifiedTransitionJournalForTest(t)
			certificate := explicitW3JournalCertificate(t, "same-identity-"+state.String())
			for _, prefixState := range []TransitionJournalState{
				TransitionJournalPending,
				TransitionJournalAnchored,
				TransitionJournalPrepared,
			} {
				if prefixState > state {
					break
				}
				if err := appendW3JournalState(journal, prefixState, certificate); err != nil {
					t.Fatalf("initial %s append: %v", prefixState, err)
				}
			}
			before, err := os.ReadFile(journal.Path())
			if err != nil {
				t.Fatal(err)
			}
			if err := appendW3JournalState(journal, state, certificate); err != nil {
				t.Fatalf("same-identity %s retry: %v", state, err)
			}
			after, err := os.ReadFile(journal.Path())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatalf("same-identity %s retry appended a duplicate frame", state)
			}
			snapshot, err := journal.LoadTransitionJournal()
			if err != nil {
				t.Fatal(err)
			}
			if snapshot.State != state || snapshot.Sequence != uint64(state) || len(snapshot.History) != int(state) || snapshot.History[len(snapshot.History)-1].Generation != certificate.Generation {
				t.Fatalf("snapshot state=%s sequence=%d history=%d, want %s sequence/history=%d at generation %d", snapshot.State, snapshot.Sequence, len(snapshot.History), state, state, certificate.Generation)
			}
		})
	}
}

func TestW3TransitionJournalAbortedRetryRequiresFreshGenerationAndAllowsEvidenceChange(t *testing.T) {
	journal := mustNewCertifiedTransitionJournalForTest(t)
	first := explicitW3JournalCertificate(t, "attempt-one")
	if err := journal.AppendPending(first); err != nil {
		t.Fatal(err)
	}
	if err := journal.Abort(first); err != nil {
		t.Fatalf("abort first attempt: %v", err)
	}
	beforeAbortRetry, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Abort(first); err != nil {
		t.Fatalf("same-identity abort retry: %v", err)
	}
	afterAbortRetry, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeAbortRetry, afterAbortRetry) {
		t.Fatal("same-identity abort retry appended a duplicate Aborted frame")
	}

	retry := explicitW3JournalCertificate(t, "attempt-two")
	retry.Generation = first.Generation + 1
	retry.RetryGeneration = first.RetryGeneration + 1
	if err := journal.AppendPending(retry); err != nil {
		t.Fatalf("Aborted -> Pending fresh attempt: %v", err)
	}
	record, err := journal.Load()
	if err != nil || record == nil {
		t.Fatalf("load fresh attempt: record=%+v err=%v", record, err)
	}
	if record.State != TransitionJournalPending || record.Generation != retry.Generation || record.RetryGeneration != retry.RetryGeneration || bytes.Equal(record.EvidenceDigest, first.EvidenceDigest) {
		t.Fatalf("fresh retry record=%+v, want generation/evidence from attempt two", record)
	}

	beforeConflict, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	evidenceConflict := retry
	evidenceConflict.Evidence = nil
	evidenceConflict.EvidenceDigest = bytes.Repeat([]byte{0xA5}, sha256.Size)
	if err := journal.AppendPending(evidenceConflict); !errors.Is(err, ErrTransitionJournalConflict) {
		t.Fatalf("same-generation evidence conflict returned %v, want conflict", err)
	}
	domainConflict := retry
	domainConflict.Domain.Epoch++
	domainConflict.OldDomain = domainConflict.Domain
	domainConflict.NewDomain.Epoch = domainConflict.Domain.Epoch
	if err := journal.AppendPending(domainConflict); !errors.Is(err, ErrTransitionJournalConflict) {
		t.Fatalf("same-generation domain conflict returned %v, want conflict", err)
	}
	generationConflict := retry
	generationConflict.Generation++
	generationConflict.RetryGeneration++
	if err := journal.AppendPending(generationConflict); !errors.Is(err, ErrTransitionJournalStaleCertificate) {
		t.Fatalf("generation-skipping retry returned %v, want stale", err)
	}
	afterConflict, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeConflict, afterConflict) {
		t.Fatal("rejected retry conflict changed the durable journal")
	}
}

func TestW3TransitionJournalPreparedAndInstalledRecoveryAreTerminalFences(t *testing.T) {
	tests := []struct {
		name    string
		prepare func(*FileCertifiedTransitionJournal, TransitionJournalCertificate) error
		recover func(*FileCertifiedTransitionJournal, TransitionJournalCertificate) error
		wantSeq uint64
	}{
		{
			name: "prepared-abort",
			prepare: func(j *FileCertifiedTransitionJournal, c TransitionJournalCertificate) error {
				if err := j.AppendPending(c); err != nil {
					return err
				}
				if err := j.AppendAnchored(c); err != nil {
					return err
				}
				return j.AppendPrepared(c)
			},
			recover: func(j *FileCertifiedTransitionJournal, c TransitionJournalCertificate) error {
				return j.Abort(c)
			},
			wantSeq: 4,
		},
		{
			name: "installed-require-recovery",
			prepare: func(j *FileCertifiedTransitionJournal, c TransitionJournalCertificate) error {
				if err := j.AppendPending(c); err != nil {
					return err
				}
				if err := j.AppendAnchored(c); err != nil {
					return err
				}
				if err := j.AppendPrepared(c); err != nil {
					return err
				}
				return j.AppendInstalled(c)
			},
			recover: func(j *FileCertifiedTransitionJournal, c TransitionJournalCertificate) error {
				return j.RequireRecovery(c)
			},
			wantSeq: 5,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			journal := mustNewCertifiedTransitionJournalForTest(t)
			certificate := explicitW3JournalCertificate(t, tc.name)
			if err := tc.prepare(journal, certificate); err != nil {
				t.Fatal(err)
			}
			if err := tc.recover(journal, certificate); !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
				t.Fatalf("recovery transition returned %v, want recovery-required", err)
			}
			snapshot, err := journal.LoadTransitionJournal()
			if err != nil {
				t.Fatal(err)
			}
			if !snapshot.RecoveryFence || snapshot.State != TransitionJournalRecoveryRequired || snapshot.Sequence != tc.wantSeq || len(snapshot.History) != int(tc.wantSeq) || snapshot.Record == nil || !snapshot.Record.Irreversible {
				t.Fatalf("snapshot=%+v, want terminal recovery fence at sequence %d", snapshot, tc.wantSeq)
			}
			beforeRetry, err := os.ReadFile(journal.Path())
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.RequireRecovery(certificate); err != nil {
				t.Fatalf("same recovery marker retry: %v", err)
			}
			if err := journal.AppendPending(certificate); !errors.Is(err, ErrTransitionJournalRecoveryRequired) {
				t.Fatalf("post-fence pending retry returned %v, want recovery-required", err)
			}
			afterRetry, err := os.ReadFile(journal.Path())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(beforeRetry, afterRetry) {
				t.Fatal("terminal recovery retry or post-fence pending appended a frame")
			}
		})
	}
}

func TestW3TransitionJournalAliasesAndComponentDigestsAreBound(t *testing.T) {
	journal := mustNewCertifiedTransitionJournalForTest(t)
	certificate := explicitW3JournalCertificate(t, "explicit-aliases")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatalf("explicit aliases rejected: %v", err)
	}
	record, err := journal.Load()
	if err != nil || record == nil {
		t.Fatalf("load explicit aliases: record=%+v err=%v", record, err)
	}
	if record.TransitionVersion != certificate.TransitionVersion || record.OldConfigID != certificate.OldConfigID || record.NewConfigID != certificate.NewConfigID || record.OldDomain != certificate.OldDomain || record.NewDomain != certificate.NewDomain || !bytes.Equal(record.TransitionDigest, certificate.TransitionDigest) || !bytes.Equal(record.EvidenceDigest, certificate.EvidenceDigest) {
		t.Fatalf("persisted identity aliases=%+v, want certificate aliases=%+v", record, certificate)
	}
	for _, tamper := range []struct {
		name   string
		mutate func(*TransitionJournalRecord)
	}{
		{name: "transition-payload", mutate: func(r *TransitionJournalRecord) { r.Transition.NewMembers[0]++ }},
		{name: "old-domain", mutate: func(r *TransitionJournalRecord) { r.OldDomain.Epoch++ }},
		{name: "evidence-digest", mutate: func(r *TransitionJournalRecord) { r.EvidenceDigest[0] ^= 0xFF }},
		{name: "anchor-digest", mutate: func(r *TransitionJournalRecord) { r.AnchorDigest[0] ^= 0xFF }},
		{name: "record-digest", mutate: func(r *TransitionJournalRecord) { r.Digest[0] ^= 0xFF }},
	} {
		t.Run("record-"+tamper.name, func(t *testing.T) {
			candidate := cloneTransitionJournalRecord(*record)
			tamper.mutate(&candidate)
			if err := candidate.Validate(); !errors.Is(err, ErrTransitionJournalInvalid) {
				t.Fatalf("tampered %s record validation returned %v, want invalid", tamper.name, err)
			}
		})
	}
	for _, component := range []struct {
		name   string
		mutate func(*TransitionJournalCertificate)
	}{
		{name: "transition-version", mutate: func(c *TransitionJournalCertificate) { c.TransitionVersion++ }},
		{name: "transition-digest", mutate: func(c *TransitionJournalCertificate) { c.TransitionDigest[0] ^= 0xFF }},
		{name: "old-config", mutate: func(c *TransitionJournalCertificate) { c.OldConfigID++ }},
		{name: "new-config", mutate: func(c *TransitionJournalCertificate) { c.NewConfigID++ }},
		{name: "old-domain", mutate: func(c *TransitionJournalCertificate) { c.OldDomain.Lane++ }},
		{name: "new-domain-config", mutate: func(c *TransitionJournalCertificate) { c.NewDomain.ConfigID++ }},
		{name: "evidence-digest", mutate: func(c *TransitionJournalCertificate) { c.EvidenceDigest[0] ^= 0xFF }},
	} {
		t.Run(component.name, func(t *testing.T) {
			candidate := explicitW3JournalCertificate(t, "explicit-aliases")
			component.mutate(&candidate)
			before, readErr := os.ReadFile(journal.Path())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if err := journal.AppendPending(candidate); !errors.Is(err, ErrTransitionJournalInvalid) {
				t.Fatalf("alias mutation returned %v, want invalid", err)
			}
			after, readErr := os.ReadFile(journal.Path())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("rejected alias mutation changed the durable journal")
			}
		})
	}

	for _, component := range []struct {
		name   string
		mutate func(*TransitionJournalCertificate)
	}{
		{name: "old-installed-digest", mutate: func(c *TransitionJournalCertificate) { c.OldInstalledDigest[0] ^= 0xFF }},
		{name: "anchor-digest", mutate: func(c *TransitionJournalCertificate) { c.AnchorDigest[0] ^= 0xFF }},
		{name: "gbc-digest", mutate: func(c *TransitionJournalCertificate) { c.GBCDigest[0] ^= 0xFF }},
		{name: "handoff-digest", mutate: func(c *TransitionJournalCertificate) { c.HandoffDigest[0] ^= 0xFF }},
	} {
		t.Run(component.name, func(t *testing.T) {
			candidate := explicitW3JournalCertificate(t, "explicit-aliases")
			component.mutate(&candidate)
			before, readErr := os.ReadFile(journal.Path())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if err := journal.AppendPending(candidate); !errors.Is(err, ErrTransitionJournalConflict) {
				t.Fatalf("same-generation component mutation returned %v, want conflict", err)
			}
			after, readErr := os.ReadFile(journal.Path())
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("rejected component digest mutation changed the durable journal")
			}
		})
	}
}

func TestW3TransitionJournalCompareAppendRequiresCurrentTail(t *testing.T) {
	journal := mustNewCertifiedTransitionJournalForTest(t)
	certificate := explicitW3JournalCertificate(t, "compare-append")
	pending := transitionJournalRecordOf(TransitionJournalPending, certificate)
	if err := journal.AppendTransitionState(nil, pending); err != nil {
		t.Fatalf("genesis compare-and-append: %v", err)
	}
	firstSnapshot, err := journal.LoadTransitionJournal()
	if err != nil {
		t.Fatal(err)
	}
	anchored := transitionJournalRecordOf(TransitionJournalAnchored, certificate)
	if err := journal.AppendTransitionState(firstSnapshot.TailDigest, anchored); err != nil {
		t.Fatalf("anchored compare-and-append: %v", err)
	}
	beforeStale, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	prepared := transitionJournalRecordOf(TransitionJournalPrepared, certificate)
	if err := journal.AppendTransitionState(firstSnapshot.TailDigest, prepared); !errors.Is(err, ErrTransitionJournalTailMismatch) {
		t.Fatalf("stale-tail append returned %v, want tail mismatch", err)
	}
	afterStale, err := os.ReadFile(journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeStale, afterStale) {
		t.Fatal("stale-tail rejection appended a frame")
	}
	secondSnapshot, err := journal.LoadTransitionJournal()
	if err != nil {
		t.Fatal(err)
	}
	if secondSnapshot.State != TransitionJournalAnchored || secondSnapshot.Sequence != 2 || len(secondSnapshot.History) != 2 {
		t.Fatalf("snapshot after stale append=%+v, want anchored sequence 2", secondSnapshot)
	}
}
