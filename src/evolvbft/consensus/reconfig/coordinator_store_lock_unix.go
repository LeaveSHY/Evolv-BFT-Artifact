//go:build !windows

package reconfig

import (
	"os"
	"syscall"
)

func lockClusterActivationJournalFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}

func unlockClusterActivationJournalFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
