package reconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"evolvbft/internal/durable"
)

const clusterActivationJournalBootstrapLockName = ".evolvbft-reconfig-journal-bootstrap.lock"

// reconfigJournalLease adapts the shared durable JournalLease contract to the
// reconfiguration stores.  The optional creation metadata is deliberately
// kept private to this package: only the lease that created a zero-byte file
// may treat it as a fresh journal and only that lease may consume the first
// frame directory provenance.
type reconfigJournalLease struct {
	durable.JournalLease
	created            bool
	missing            bool
	createdDirectories []string
}

func (l *reconfigJournalLease) CreatedDirectories() []string {
	if l == nil || len(l.createdDirectories) == 0 {
		return nil
	}
	return append([]string(nil), l.createdDirectories...)
}

// acquireReconfigJournalLeaseMode is the one durable lock boundary used by
// all three reconfiguration journals.  Read paths use the existing-object
// mode and never create a journal.  When the parent directory itself is
// absent, even the bootstrap sidecar is skipped so a read cannot materialize
// directory state merely by observing an empty prefix.
func acquireReconfigJournalLeaseMode(journalPath string, create bool) (*reconfigJournalLease, error) {
	clean := filepath.Clean(journalPath)
	if journalPath == "" || clean == "." {
		return nil, errors.New("reconfig: journal path is empty")
	}
	if !create {
		parent := filepath.Dir(clean)
		if _, err := os.Stat(parent); errors.Is(err, os.ErrNotExist) {
			return &reconfigJournalLease{missing: true}, nil
		} else if err != nil {
			return nil, fmt.Errorf("reconfig: stat journal directory: %w", err)
		}
		lease, err := durable.AcquireExistingJournalLease(clean)
		if err == nil {
			var createdDirectories []string
			if marker, ok := lease.(interface{ CreatedDirectories() []string }); ok {
				createdDirectories = marker.CreatedDirectories()
			}
			return &reconfigJournalLease{JournalLease: lease, createdDirectories: createdDirectories}, nil
		}
		var missing *durable.JournalNotFoundError
		if !errors.As(err, &missing) || missing.CleanupErr != nil {
			return nil, err
		}
		held := missing.TakeHeldLease()
		if held == nil {
			return &reconfigJournalLease{missing: true}, nil
		}
		var createdDirectories []string
		if marker, ok := held.(interface{ CreatedDirectories() []string }); ok {
			createdDirectories = marker.CreatedDirectories()
		}
		return &reconfigJournalLease{JournalLease: held, missing: true, createdDirectories: createdDirectories}, nil
	}
	lease, err := durable.AcquireJournalLease(clean)
	if err != nil {
		return nil, err
	}
	created := false
	if marker, ok := lease.(interface{ CreatedJournal() bool }); ok {
		created = marker.CreatedJournal()
	}
	var createdDirectories []string
	if marker, ok := lease.(interface{ CreatedDirectories() []string }); ok {
		createdDirectories = marker.CreatedDirectories()
	}
	return &reconfigJournalLease{JournalLease: lease, created: created, createdDirectories: createdDirectories}, nil
}

// acquireClusterActivationJournalLock is the cross-process linearization
// point for the cluster activation journal. The journal itself is the lock
// anchor: OS file locks attach to the underlying file identity, so hard links,
// symlinks, and platform path aliases cannot select different lock files for
// the same existing journal. A directory-scoped bootstrap anchor preserves
// the lazy-create behavior without exposing a first-writer race while the
// journal does not yet exist. Every handle remains open until release; the OS
// releases the advisory lock when its owning process exits, including an
// unclean crash.
func acquireClusterActivationJournalLock(journalPath string) (func() error, error) {
	// Keep this test/support hook on the exact same object-identity lease as
	// production stores.  The former implementation used a reconfiguration-
	// local byte range, which did not contend with durable.JournalLease and let
	// a helper process bypass the lock.  The explicit create mode preserves the
	// helper's ability to establish the missing-journal bootstrap object.
	lease, err := durable.AcquireJournalBootstrapLease(journalPath)
	if err != nil {
		return nil, err
	}
	if lease == nil {
		return nil, errors.New("reconfig: activation journal lease is unavailable")
	}
	return lease.Close, nil
}

func releaseClusterActivationJournalLock(file *os.File, label string) error {
	unlockErr := unlockClusterActivationJournalFile(file)
	closeErr := file.Close()
	if unlockErr != nil {
		return fmt.Errorf("reconfig: unlock %s: %w", label, unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("reconfig: close %s: %w", label, closeErr)
	}
	return nil
}
