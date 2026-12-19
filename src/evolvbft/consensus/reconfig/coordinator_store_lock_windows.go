//go:build windows

package reconfig

import (
	"os"

	"golang.org/x/sys/windows"
)

// Keep the Windows byte-range lock outside the journal payload. LockFileEx
// rejects reads through a second handle when the requested range overlaps a
// locked byte, while this package intentionally reads/appends through fresh
// handles after acquiring the identity lock.
const clusterActivationJournalLockOffset uint64 = 1 << 62

func clusterActivationJournalLockOverlapped() windows.Overlapped {
	return windows.Overlapped{
		Offset:     uint32(clusterActivationJournalLockOffset & 0xffffffff),
		OffsetHigh: uint32((clusterActivationJournalLockOffset >> 32) & 0xffffffff),
	}
}

func lockClusterActivationJournalFile(file *os.File) error {
	overlapped := clusterActivationJournalLockOverlapped()
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped)
}

func unlockClusterActivationJournalFile(file *os.File) error {
	overlapped := clusterActivationJournalLockOverlapped()
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
}
