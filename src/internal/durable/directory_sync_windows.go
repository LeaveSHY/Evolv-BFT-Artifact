//go:build windows

package durable

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
)

// syncDirectoryHandle uses the Win32 directory-handle contract explicitly.
// FILE_FLAG_BACKUP_SEMANTICS is required to open a directory with CreateFile;
// FlushFileBuffers then either establishes the filesystem's metadata
// durability boundary or returns an error that callers must propagate.
func syncDirectoryHandle(path string) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("durable: encode directory path for sync: %w", err)
	}
	handle, err := windows.CreateFile(
		name,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return fmt.Errorf("durable: open directory handle for sync: %w", err)
	}
	flushErr := windows.FlushFileBuffers(handle)
	closeErr := windows.CloseHandle(handle)
	if flushErr != nil && closeErr != nil {
		return errors.Join(
			fmt.Errorf("durable: flush directory buffers: %w", flushErr),
			fmt.Errorf("durable: close directory sync handle: %w", closeErr),
		)
	}
	if flushErr != nil {
		return fmt.Errorf("durable: flush directory buffers: %w", flushErr)
	}
	if closeErr != nil {
		return fmt.Errorf("durable: close directory sync handle: %w", closeErr)
	}
	return nil
}
