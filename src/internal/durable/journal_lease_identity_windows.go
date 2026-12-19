//go:build windows

package durable

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func journalObjectIdentityPlatform(file *os.File) (string, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info); err != nil {
		return "", fmt.Errorf("durable: stat journal identity: %w", err)
	}
	return fmt.Sprintf("volume:%08x:file:%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}
