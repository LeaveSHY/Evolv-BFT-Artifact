//go:build !windows

package durable

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func journalObjectIdentityPlatform(file *os.File) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("durable: stat journal identity: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return "", errors.New("durable: journal filesystem does not expose object identity")
	}
	return fmt.Sprintf("dev:%d:ino:%d", stat.Dev, stat.Ino), nil
}
