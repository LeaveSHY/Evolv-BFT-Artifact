package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// defaultMPASafetyDir runs under the node lease. Reuse existing signing
// history on restart, even if the node predates the mpa directory name.
func defaultMPASafetyDir(root string) (string, error) {
	current := filepath.Join(root, "mpa")
	previous := filepath.Join(root, "hotstuff")
	var found string
	for _, path := range []string{current, previous} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("inspect %q: %w", path, err)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("expected a safety journal directory at %q", path)
		}
		if found != "" {
			return "", fmt.Errorf("both %q and %q exist; verify the signing history and specify -consensus-safety-state-dir", found, path)
		}
		found = path
	}
	if found == "" {
		return current, nil
	}
	return found, nil
}
