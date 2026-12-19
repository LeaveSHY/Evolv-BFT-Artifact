//go:build windows

package durable

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// LockFileEx byte-range locks can deny ordinary reads and writes through a
// second handle when the range overlaps the journal's contents. Lock a
// reserved byte beyond the practical file-size range instead: the handle is
// still the journal object (so hard-link/reparse/8.3 aliases contend on its
// identity), while the journal's own append/read handles remain usable.
const journalLeaseLockOffsetHigh = uint32(0x7fffffff)
const journalLeaseLockOffsetLow = uint32(0xffffffff)

func journalLeaseLockOverlapped() windows.Overlapped {
	return windows.Overlapped{Offset: journalLeaseLockOffsetLow, OffsetHigh: journalLeaseLockOffsetHigh}
}

func lockJournalFile(file *os.File) error {
	overlapped := journalLeaseLockOverlapped()
	return windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &overlapped)
}

func unlockJournalFile(file *os.File) error {
	overlapped := journalLeaseLockOverlapped()
	return windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
}

func canonicalizeDirectoryPath(path string) (string, error) {
	clean := filepath.Clean(path)

	// Step 1: Expand 8.3 short names safely component by component without hitting forbidden ancestors.
	clean = expandWindowsLongPathSafely(clean)

	// Step 2: Resolve symlinks safely from leaf towards root without traversing into forbidden ancestors.
	resolved := resolveSymlinksSafely(clean)

	// Step 3: Expand again in case symlink target had short names.
	resolved = expandWindowsLongPathSafely(resolved)

	return filepath.Clean(resolved), nil
}

func expandWindowsLongPathSafely(path string) string {
	clean := filepath.Clean(path)
	vol := filepath.VolumeName(clean)
	rest := clean[len(vol):]
	if rest == "" || rest == string(filepath.Separator) {
		return clean
	}

	parts := strings.Split(strings.Trim(rest, string(filepath.Separator)), string(filepath.Separator))
	if len(parts) == 0 {
		return clean
	}

	// Reconstruct path segment by segment.
	// For each segment from root to leaf, try to obtain its canonical long name via FindFirstFile.
	current := vol + string(filepath.Separator)
	var resolvedParts []string

	for _, part := range parts {
		if part == "" {
			continue
		}
		target := filepath.Join(current, part)
		pPtr, err := windows.UTF16PtrFromString(target)
		if err == nil {
			var data windows.Win32finddata
			h, findErr := windows.FindFirstFile(pPtr, &data)
			if findErr == nil {
				windows.FindClose(h)
				longName := windows.UTF16ToString(data.FileName[:])
				if longName != "" {
					part = longName
				}
			}
		}
		resolvedParts = append(resolvedParts, part)
		current = filepath.Join(current, part)
	}

	return vol + string(filepath.Separator) + filepath.Join(resolvedParts...)
}

func resolveSymlinksSafely(path string) string {
	// If path exists and is a symlink, resolve it with os.Readlink.
	// Limit recursion to prevent infinite symlink loops.
	cur := filepath.Clean(path)
	for depth := 0; depth < 32; depth++ {
		fi, err := os.Lstat(cur)
		if err != nil {
			// If cur doesn't exist, try resolving parent
			parent := filepath.Dir(cur)
			if parent == cur || isAccessDenied(err) {
				return cur
			}
			resolvedParent := resolveSymlinksSafely(parent)
			if resolvedParent != parent {
				cur = filepath.Join(resolvedParent, filepath.Base(cur))
				continue
			}
			return cur
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(cur)
			if err != nil {
				return cur
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			continue
		}
		// Cur itself is not a symlink, check if any parent components are symlinks
		parent := filepath.Dir(cur)
		if parent == cur {
			return cur
		}
		resolvedParent := resolveSymlinksSafely(parent)
		if resolvedParent != parent {
			cur = filepath.Join(resolvedParent, filepath.Base(cur))
			continue
		}
		return cur
	}
	return cur
}
