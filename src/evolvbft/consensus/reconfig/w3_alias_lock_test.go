package reconfig

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// TestW3JournalLockSerializesHardLinkAlias is the shortest reproduction of
// the lock-identity bug: canonical and alias are different path strings but
// name the same regular file. A path-derived sidecar gives them different
// locks, so the second acquisition returns while the first one is held.
func TestW3JournalLockSerializesHardLinkAlias(t *testing.T) {
	root := t.TempDir()
	canonical := filepath.Join(root, "canonical", "transition.journal")
	if err := os.MkdirAll(filepath.Dir(canonical), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(canonical, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias", "same-journal.journal")
	if err := os.MkdirAll(filepath.Dir(alias), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(canonical, alias); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping hard-link alias test on Windows non-privileged filesystem: %v", err)
		}
		t.Fatalf("create hard-link alias for journal: %v", err)
	}
	canonicalInfo, err := os.Stat(canonical)
	if err != nil {
		t.Fatal(err)
	}
	aliasInfo, err := os.Stat(alias)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(canonicalInfo, aliasInfo) {
		t.Fatal("hard-link paths do not resolve to the same file identity")
	}

	unlock, err := acquireClusterActivationJournalLock(canonical)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() error {
		if released {
			return nil
		}
		released = true
		return unlock()
	}
	defer func() { _ = release() }()
	probe, err := os.OpenFile(canonical, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open journal payload while identity lock is held: %v", err)
	}
	if _, err := probe.Write([]byte("probe\n")); err != nil {
		_ = probe.Close()
		t.Fatalf("append journal payload while identity lock is held: %v", err)
	}
	if err := probe.Close(); err != nil {
		t.Fatalf("close journal payload probe: %v", err)
	}
	payload, err := os.ReadFile(canonical)
	if err != nil || string(payload) != "probe\n" {
		t.Fatalf("read journal payload while identity lock is held: payload=%q err=%v", payload, err)
	}

	second := make(chan error, 1)
	go func() {
		aliasUnlock, acquireErr := acquireClusterActivationJournalLock(alias)
		if acquireErr != nil {
			second <- acquireErr
			return
		}
		second <- aliasUnlock()
	}()

	select {
	case acquireErr := <-second:
		if acquireErr != nil {
			t.Fatalf("hard-link alias acquisition failed instead of waiting: %v", acquireErr)
		}
		if err := release(); err != nil {
			t.Fatal(err)
		}
		t.Fatal("hard-link alias bypassed the held journal lock")
	case <-time.After(100 * time.Millisecond):
	}

	if err := release(); err != nil {
		t.Fatal(err)
	}
	select {
	case acquireErr := <-second:
		if acquireErr != nil {
			t.Fatalf("hard-link alias acquisition after release: %v", acquireErr)
		}
	case <-time.After(time.Second):
		t.Fatal("hard-link alias remained blocked after journal lock release")
	}
}
