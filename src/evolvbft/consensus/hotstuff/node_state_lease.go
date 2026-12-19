package hotstuff

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ErrNodeStateLeaseHeld means that another live handle/process owns the
// exclusive lease for this node-state directory.  A caller must fail closed;
// waiting for the existing owner could allow two consensus runtimes to share
// one durable state root.
var ErrNodeStateLeaseHeld = errors.New("hotstuff: node-state lease is already held")

// NodeStateLease is the process-lifetime ownership token for one node-state
// directory.  The underlying OS lock is released automatically on process
// death and explicitly by Release/Close on normal shutdown.
type NodeStateLease struct {
	file *os.File

	once       sync.Once
	releaseErr error
}

// AcquireNodeStateLease claims the exclusive state root for nodeID.  The
// nodeID is retained in the lock-file contents for operator diagnostics, while
// the lock itself is per directory: a second handle with a different nodeID
// must not be able to share the same state root accidentally.
func AcquireNodeStateLease(dataDir string, nodeID uint64) (*NodeStateLease, error) {
	if dataDir == "" {
		return nil, errors.New("hotstuff: node-state data directory is empty")
	}
	directory, err := filepath.Abs(filepath.Clean(dataDir))
	if err != nil {
		return nil, fmt.Errorf("hotstuff: resolve node-state directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, fmt.Errorf("hotstuff: create node-state directory: %w", err)
	}
	lockPath := filepath.Join(directory, ".node-state.lock")
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("hotstuff: open node-state lease: %w", err)
	}
	if err := tryLockNodeStateFile(file); err != nil {
		closeErr := file.Close()
		return nil, errors.Join(
			fmt.Errorf("%w: %s: %v", ErrNodeStateLeaseHeld, lockPath, err),
			wrapOptionalError("hotstuff: close node-state lease after lock failure", closeErr),
		)
	}
	// Best-effort diagnostics only. The OS lock, not this text, is the
	// authority and the write is not used to decide ownership.
	if _, err := file.Seek(0, 0); err == nil {
		if _, err := fmt.Fprintf(file, "node_id=%d\n", nodeID); err == nil {
			_ = file.Sync()
		}
	}
	return &NodeStateLease{file: file}, nil
}

// Release relinquishes the lease. It is idempotent so shutdown paths can
// safely defer both a component-specific close and the process cleanup.
func (lease *NodeStateLease) Release() error {
	if lease == nil {
		return nil
	}
	lease.once.Do(func() {
		if lease.file == nil {
			return
		}
		unlockErr := unlockNodeStateFile(lease.file)
		closeErr := lease.file.Close()
		lease.releaseErr = errors.Join(
			wrapOptionalError("hotstuff: unlock node-state lease", unlockErr),
			wrapOptionalError("hotstuff: close node-state lease", closeErr),
		)
		lease.file = nil
	})
	return lease.releaseErr
}

// Close is an alias for Release for callers that manage leases like files.
func (lease *NodeStateLease) Close() error { return lease.Release() }
