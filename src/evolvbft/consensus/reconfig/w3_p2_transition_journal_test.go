package reconfig

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestCertifiedTransitionJournalRejectsMalformedComponentDigests(t *testing.T) {
	fields := []struct {
		name string
		set  func(*TransitionJournalCertificate, []byte)
	}{
		{name: "old-installed", set: func(c *TransitionJournalCertificate, digest []byte) {
			c.OldInstalledDigest = digest
		}},
		{name: "anchor", set: func(c *TransitionJournalCertificate, digest []byte) {
			c.AnchorDigest = digest
		}},
		{name: "gbc", set: func(c *TransitionJournalCertificate, digest []byte) {
			c.GBCDigest = digest
		}},
		{name: "handoff", set: func(c *TransitionJournalCertificate, digest []byte) {
			c.HandoffDigest = digest
		}},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			for _, length := range []int{1, sha256.Size - 1, sha256.Size + 1} {
				t.Run(strconv.Itoa(length), func(t *testing.T) {
					certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, field.name)
					field.set(&certificate, bytes.Repeat([]byte{0xA5}, length))
					journal := mustNewCertifiedTransitionJournalForTest(t)
					if err := journal.AppendPending(certificate); !errors.Is(err, ErrTransitionJournalInvalid) {
						t.Fatalf("component digest length %d returned %v, want invalid", length, err)
					}
					payload, err := os.ReadFile(journal.Path())
					if errors.Is(err, os.ErrNotExist) {
						return
					}
					if err != nil {
						t.Fatalf("read journal after malformed component digest: %v", err)
					}
					if len(payload) != 0 {
						t.Fatalf("malformed component digest wrote a durable frame: %q", payload)
					}
				})
			}
		})
	}
}

func TestCertifiedTransitionJournalPersistsSHA256ComponentDigests(t *testing.T) {
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "sha256-components")
	certificate.OldInstalledDigest = bytes.Repeat([]byte{0x01}, sha256.Size)
	certificate.AnchorDigest = bytes.Repeat([]byte{0x02}, sha256.Size)
	certificate.GBCDigest = bytes.Repeat([]byte{0x03}, sha256.Size)
	certificate.HandoffDigest = bytes.Repeat([]byte{0x04}, sha256.Size)
	journal := mustNewCertifiedTransitionJournalForTest(t)
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatalf("valid component digests rejected: %v", err)
	}
	record, err := journal.Load()
	if err != nil || record == nil {
		t.Fatalf("load valid component digests: record=%+v err=%v", record, err)
	}
	for _, component := range []struct {
		name string
		got  []byte
		want []byte
	}{
		{name: "old installed", got: record.OldInstalledDigest, want: certificate.OldInstalledDigest},
		{name: "anchor", got: record.AnchorDigest, want: certificate.AnchorDigest},
		{name: "GBC", got: record.GBCDigest, want: certificate.GBCDigest},
		{name: "handoff", got: record.HandoffDigest, want: certificate.HandoffDigest},
	} {
		if len(component.got) != sha256.Size || !bytes.Equal(component.got, component.want) {
			t.Fatalf("%s digest=%x, want %x", component.name, component.got, component.want)
		}
	}
}

func TestCertifiedTransitionJournalAppendTransitionStateForcesInstalledIrreversible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "transition.jsonl")
	journal, err := NewCertifiedTransitionJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	certificate := journalTestCertificate(t, 1, 1, []uint64{1, 2, 3, 4, 5}, "append-transition-state-installed")
	if err := journal.AppendPending(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendAnchored(certificate); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendPrepared(certificate); err != nil {
		t.Fatal(err)
	}

	evidenceDigest := sha256.Sum256(certificate.Evidence)
	next := TransitionStateRecord{
		State:          TransitionJournalInstalled,
		Transition:     certificate.Transition,
		Domain:         certificate.Domain,
		Generation:     certificate.Generation,
		EvidenceDigest: evidenceDigest[:],
		// Irreversible is deliberately omitted: the journal owns this bit for
		// terminal states and must canonicalize it before retry comparison.
	}
	snapshot, err := journal.LoadTransitionJournal()
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendTransitionState(snapshot.TailDigest, next); err != nil {
		t.Fatalf("first installed append: %v", err)
	}
	record, err := journal.Load()
	if err != nil || record == nil || record.State != TransitionJournalInstalled || !record.Irreversible {
		t.Fatalf("installed append did not force irreversible: record=%+v err=%v", record, err)
	}

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err = journal.LoadTransitionJournal()
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendTransitionState(snapshot.TailDigest, next); err != nil {
		t.Fatalf("same installed append with omitted irreversible: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("same installed append with omitted irreversible appended a duplicate frame")
	}
}
