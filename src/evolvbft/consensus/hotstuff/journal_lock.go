package hotstuff

import (
	"errors"
	"fmt"

	"evolvbft/internal/durable"
)

type consensusJournalLease struct {
	durable.JournalLease
	created            bool
	missing            bool
	createdDirectories []string
}

// wrapOptionalError keeps errors.Join calls readable while preserving a nil
// result when an operation completed without an error.
func wrapOptionalError(prefix string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", prefix, err)
}

// acquireConsensusJournalLock provides the one cross-process linearization
// point for a lane's safety journal. The sidecar remains on disk, but the OS
// lock itself is released automatically on process death.
func acquireConsensusJournalLock(journalPath string) (func() error, error) {
	lease, err := acquireConsensusJournalLease(journalPath)
	if err != nil {
		return nil, err
	}
	return lease.Close, nil
}

// acquireConsensusJournalLease preserves creation provenance for stores whose
// first durable operation installs a genesis record. An existing zero-byte
// journal remains invalid; only the lease that created the object may treat it
// as an uninitialized prefix and append frame one before releasing the lock.
func acquireConsensusJournalLease(journalPath string) (durable.JournalLease, error) {
	return durable.AcquireJournalLease(journalPath)
}

// acquireConsensusJournalLeaseMode distinguishes a read-only absence from a
// write-side creation.  The distinction is safety relevant: a read must not
// publish a zero-byte durable object, while only the lease that created an
// object may install frame one.  An unexplained pre-existing empty journal is
// never fresh state.
func acquireConsensusJournalLeaseMode(journalPath string, create bool) (*consensusJournalLease, error) {
	if create {
		lease, err := durable.AcquireJournalLease(journalPath)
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
		return &consensusJournalLease{JournalLease: lease, created: created, createdDirectories: createdDirectories}, nil
	}
	lease, err := durable.AcquireExistingJournalLease(journalPath)
	if err == nil {
		return &consensusJournalLease{
			JournalLease:       lease,
			createdDirectories: leaseCreatedDirectories(lease),
		}, nil
	}
	var missing *durable.JournalNotFoundError
	if !errors.As(err, &missing) || missing.CleanupErr != nil {
		return nil, err
	}
	held := missing.TakeHeldLease()
	if held == nil {
		return nil, fmt.Errorf("hotstuff: missing journal lease lost absence authority: %w", err)
	}
	return &consensusJournalLease{JournalLease: held, missing: true}, nil
}

// CreatedDirectories forwards the optional durable-lease provenance to the
// HotStuff file stores without expanding the public JournalLease interface.
func (l *consensusJournalLease) CreatedDirectories() []string {
	if l == nil || len(l.createdDirectories) == 0 {
		return nil
	}
	return append([]string(nil), l.createdDirectories...)
}

// syncCreatedJournalDirectoryChain replays the persisted first-frame
// directory provenance after a restart.  A journal frame may be file-synced
// while an ancestor directory sync is still unresolved; the provenance sidecar
// is therefore an obligation for the first non-empty recovery, not a hint that
// can be dropped once the path exists.
func syncCreatedJournalDirectoryChain(path string, createdDirectories []string, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		syncDirectory = durable.SyncDirectory
	}
	return durable.SyncCreatedDirectoryChain(path, createdDirectories, syncDirectory)
}
