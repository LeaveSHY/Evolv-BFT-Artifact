//go:build !windows

package hotstuff

import (
	"os"
	"syscall"
)

func lockConsensusJournalFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX)
}

func unlockConsensusJournalFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
}
