//go:build windows

package durable

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestAdversarialWindowsPathCanonicalizationStress(t *testing.T) {
	tempDir := t.TempDir()

	// -------------------------------------------------------------------------
	// 1. Trailing Slashes & Slash Normalization
	// -------------------------------------------------------------------------
	subDir := filepath.Join(tempDir, "sub_dir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	trailingTestCases := []string{
		subDir,
		subDir + `\`,
		subDir + `\\\`,
		filepath.ToSlash(subDir) + `/`,
		filepath.ToSlash(subDir) + `///`,
		filepath.VolumeName(tempDir) + `\`,
		filepath.VolumeName(tempDir),
	}

	canonicalBase, err := canonicalizeDirectoryPath(subDir)
	if err != nil {
		t.Fatalf("canonicalize base failed: %v", err)
	}

	for _, tc := range trailingTestCases[:5] {
		res, err := canonicalizeDirectoryPath(tc)
		if err != nil {
			t.Errorf("canonicalize(%q) failed: %v", tc, err)
		}
		if res != canonicalBase {
			t.Errorf("canonicalize(%q) = %q, expected %q", tc, res, canonicalBase)
		}
	}

	// -------------------------------------------------------------------------
	// 2. Missing Components & Non-Existent Paths
	// -------------------------------------------------------------------------
	missingPaths := []string{
		filepath.Join(tempDir, "non_existent_folder_xyz"),
		filepath.Join(tempDir, "non_existent_folder_xyz", "nested_1", "nested_2"),
		`C:\totally_fake_vol_root_dir_abc\def\ghi`,
		`.`,
		`..`,
		`.\nonexistent_relative_dir`,
	}

	for _, mp := range missingPaths {
		res, err := canonicalizeDirectoryPath(mp)
		if err != nil {
			t.Errorf("canonicalize missing path %q failed with error: %v", mp, err)
		}
		if res == "" {
			t.Errorf("canonicalize missing path %q returned empty string", mp)
		}
	}

	// -------------------------------------------------------------------------
	// 3. Symlink Handling: Valid, Chained, Relative, and Broken
	// -------------------------------------------------------------------------
	realTarget := filepath.Join(tempDir, "real_target_dir")
	if err := os.MkdirAll(realTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	realCanonical, err := canonicalizeDirectoryPath(realTarget)
	if err != nil {
		t.Fatal(err)
	}

	// Symlink 1 -> realTarget
	symlink1 := filepath.Join(tempDir, "symlink_1")
	err = os.Symlink(realTarget, symlink1)
	if err == nil {
		// Valid symlink resolution
		res1, err := canonicalizeDirectoryPath(symlink1)
		if err != nil {
			t.Errorf("canonicalize symlink1 failed: %v", err)
		}
		if !strings.EqualFold(res1, realCanonical) {
			t.Errorf("canonicalize symlink1 = %q, want %q", res1, realCanonical)
		}

		// Chained symlink: symlink2 -> symlink1 -> realTarget
		symlink2 := filepath.Join(tempDir, "symlink_2")
		if err := os.Symlink(symlink1, symlink2); err == nil {
			res2, err := canonicalizeDirectoryPath(symlink2)
			if err != nil {
				t.Errorf("canonicalize symlink2 failed: %v", err)
			}
			if !strings.EqualFold(res2, realCanonical) {
				t.Errorf("canonicalize symlink2 = %q, want %q", res2, realCanonical)
			}
		}

		// Broken symlink: broken -> nonexistent
		brokenSymlink := filepath.Join(tempDir, "broken_symlink")
		if err := os.Symlink(filepath.Join(tempDir, "does_not_exist"), brokenSymlink); err == nil {
			resBroken, err := canonicalizeDirectoryPath(brokenSymlink)
			if err != nil {
				t.Errorf("canonicalize broken symlink failed: %v", err)
			}
			if resBroken == "" {
				t.Errorf("canonicalize broken symlink returned empty string")
			}
		}
	} else {
		t.Logf("symlink creation not permitted (non-elevated Windows environment): %v", err)
	}

	// -------------------------------------------------------------------------
	// 4. Symlink Cycle Protection (Must not hang or crash)
	// -------------------------------------------------------------------------
	cycleA := filepath.Join(tempDir, "cycle_a")
	cycleB := filepath.Join(tempDir, "cycle_b")
	if err := os.Symlink(cycleB, cycleA); err == nil {
		if err := os.Symlink(cycleA, cycleB); err == nil {
			// This is a direct cycle: A -> B -> A
			// Must terminate within recursion depth (32) and not crash
			resCycle, err := canonicalizeDirectoryPath(cycleA)
			if err != nil {
				t.Errorf("canonicalize symlink cycle returned error: %v", err)
			}
			if resCycle == "" {
				t.Errorf("canonicalize symlink cycle returned empty")
			}
		}
	}

	// -------------------------------------------------------------------------
	// 5. Ancestor Access-Denied Handling
	// -------------------------------------------------------------------------
	// Test isAccessDenied helper
	deniedErr := &os.PathError{Op: "CreateFile", Path: `C:\Users\Administrator`, Err: syscall.Errno(5)}
	if !isAccessDenied(deniedErr) {
		t.Errorf("isAccessDenied failed to identify errno 5 access denied error")
	}

	// Test with typical Windows protected system directory if present
	sysPaths := []string{
		`C:\Users`,
		`C:\Windows\System32`,
		`C:\ProgramData`,
	}
	for _, sp := range sysPaths {
		if _, err := os.Stat(sp); err == nil {
			res, err := canonicalizeDirectoryPath(sp)
			if err != nil {
				t.Errorf("canonicalize on system path %q failed: %v", sp, err)
			}
			if res == "" {
				t.Errorf("canonicalize on system path %q returned empty", sp)
			}
		}
	}

	// -------------------------------------------------------------------------
	// 6. journalBootstrapLockPath Under Boundary Inputs
	// -------------------------------------------------------------------------
	lockPath, err := journalBootstrapLockPath(filepath.Join(subDir, "test.journal"))
	if err != nil {
		t.Fatalf("journalBootstrapLockPath failed: %v", err)
	}
	if !strings.HasSuffix(lockPath, journalBootstrapLockName) {
		t.Errorf("journalBootstrapLockPath = %q does not end with %s", lockPath, journalBootstrapLockName)
	}
}
