//go:build !windows

package durable

import (
	"errors"
	"fmt"
	"os"
)

func syncDirectoryHandle(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("durable: open directory for sync: %w", err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil && closeErr != nil {
		return errors.Join(
			fmt.Errorf("durable: sync directory: %w", syncErr),
			fmt.Errorf("durable: close directory after sync: %w", closeErr),
		)
	}
	if syncErr != nil {
		return fmt.Errorf("durable: sync directory: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("durable: close directory after sync: %w", closeErr)
	}
	return nil
}
