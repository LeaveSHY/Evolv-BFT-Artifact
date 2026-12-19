package crypto

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

func v10HandoffFenceRecord(domain types.SigningDomain, label string) types.HandoffFenceRecord {
	digest := sha256.Sum256([]byte("v10/handoff-fence/" + label))
	return types.HandoffFenceRecord{
		OldDomain:         domain,
		TransitionVersion: 1,
		ActivationRank:    2,
		ClosingHeight:     2,
		StatementDigest:   append([]byte(nil), digest[:]...),
	}
}

func v10HandoffFenceSignature(domain types.SigningDomain, signerID uint64, label string) types.DomainSignature {
	return types.DomainSignature{
		SignerID:  signerID,
		Domain:    domain,
		Purpose:   types.SigningPurposeHandoffFence,
		Signature: []byte("signature/" + label),
	}
}

func TestFileHandoffFenceStoreDurabilityUncertaintyRequiresReopenSyncBeforeSigning(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 31, Epoch: 31, Lane: 2}
	record := v10HandoffFenceRecord(domain, "complete-visible-frame")

	for _, failureStage := range []string{"write", "sync", "close"} {
		t.Run(failureStage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
			store, err := NewFileHandoffFenceStore(path)
			if err != nil {
				t.Fatal(err)
			}

			injected := errors.New("injected " + failureStage + " uncertainty")
			var writeCalls, syncCalls, closeCalls, openCalls atomic.Int32
			store.openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
				openCalls.Add(1)
				return os.OpenFile(name, flag, perm)
			}
			store.writeFile = func(file *os.File, payload []byte) (int, error) {
				call := writeCalls.Add(1)
				n, err := file.Write(payload)
				if failureStage == "write" && call == 1 {
					return n, injected
				}
				return n, err
			}
			store.syncFile = func(file *os.File) error {
				call := syncCalls.Add(1)
				if failureStage == "sync" && call == 1 {
					// Make the frame visible first, then report that the durability
					// boundary is uncertain.
					_ = file.Sync()
					return injected
				}
				return file.Sync()
			}
			store.closeFile = func(file *os.File) error {
				call := closeCalls.Add(1)
				closeErr := file.Close()
				if failureStage == "close" && call == 1 {
					return injected
				}
				return closeErr
			}

			var signed atomic.Bool
			firstSignature, firstErr := store.FenceAndSign(record, func() (types.DomainSignature, error) {
				signed.Store(true)
				return v10HandoffFenceSignature(domain, 1, failureStage), nil
			})
			if firstErr == nil || !errors.Is(firstErr, injected) {
				t.Fatalf("first uncertain append error=%v, want injected %v", firstErr, injected)
			}
			if signed.Load() || len(firstSignature.Signature) != 0 {
				t.Fatalf("uncertain append released signature=%+v", firstSignature)
			}
			payload, readErr := os.ReadFile(path)
			if readErr != nil || len(bytes.TrimSpace(payload)) == 0 {
				t.Fatalf("uncertain append did not leave a readable complete frame: bytes=%d err=%v", len(payload), readErr)
			}
			if openCalls.Load() < 2 || syncCalls.Load() < 1 {
				t.Fatalf("recovery did not reopen and resync the visible frame: opens=%d syncs=%d", openCalls.Load(), syncCalls.Load())
			}

			signed.Store(false)
			retrySignature, retryErr := store.FenceAndSign(record, func() (types.DomainSignature, error) {
				signed.Store(true)
				return v10HandoffFenceSignature(domain, 1, "retry-"+failureStage), nil
			})
			if retryErr != nil || !signed.Load() || len(retrySignature.Signature) == 0 {
				t.Fatalf("exact retry did not release after successful reopen+sync: signature=%+v err=%v", retrySignature, retryErr)
			}
		})
	}
}

func TestFileHandoffFenceStoreRemainsTerminalAfterDurabilityRecoveryFails(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 32, Epoch: 32, Lane: 2}
	record := v10HandoffFenceRecord(domain, "terminal-fail-closed")
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("reopen sync remains uncertain")
	var writeCalls atomic.Int32
	store.writeFile = func(file *os.File, payload []byte) (int, error) {
		call := writeCalls.Add(1)
		n, err := file.Write(payload)
		if call == 1 {
			return n, errors.New("initial write uncertainty")
		}
		return n, err
	}
	store.syncFile = func(file *os.File) error {
		_ = file.Sync()
		return injected
	}
	store.closeFile = func(file *os.File) error { return file.Close() }

	var signed atomic.Bool
	if _, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
		signed.Store(true)
		return v10HandoffFenceSignature(domain, 1, "must-not-sign"), nil
	}); err == nil || signed.Load() {
		t.Fatalf("failed durability recovery released signature: signed=%v err=%v", signed.Load(), err)
	}
	if store.appendFailure == nil {
		t.Fatal("failed durability recovery did not mark the handle terminal")
	}
	if payload, readErr := os.ReadFile(path); readErr != nil || len(bytes.TrimSpace(payload)) == 0 {
		t.Fatalf("terminal test did not retain the complete visible frame: bytes=%d err=%v", len(payload), readErr)
	}

	// Even if the injected mechanism is repaired later, the uncertain handle is
	// not allowed to regain signing authority. Recovery requires an explicit
	// new trusted handle, and the new handle must itself confirm durability.
	store.syncFile = func(file *os.File) error { return file.Sync() }
	signed.Store(false)
	if _, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
		signed.Store(true)
		return v10HandoffFenceSignature(domain, 1, "terminal-retry"), nil
	}); err == nil || signed.Load() {
		t.Fatalf("terminal handle regained signing authority: signed=%v err=%v", signed.Load(), err)
	}
}

func TestFileHandoffFenceStoreReopenMustConfirmVisibleFrameDurability(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 33, Epoch: 33, Lane: 2}
	record := v10HandoffFenceRecord(domain, "reopen-confirmation")
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	writer, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.CompareAndFence(record); err != nil {
		t.Fatal(err)
	}

	reopened, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("reopened frame sync uncertainty")
	var syncCalls atomic.Int32
	reopened.syncFile = func(file *os.File) error {
		syncCalls.Add(1)
		_ = file.Sync()
		return injected
	}

	var signed atomic.Bool
	if _, err := reopened.FenceAndSign(record, func() (types.DomainSignature, error) {
		signed.Store(true)
		return v10HandoffFenceSignature(domain, 1, "must-not-sign-after-reopen-failure"), nil
	}); err == nil || !errors.Is(err, injected) || signed.Load() {
		t.Fatalf("reopened visible frame bypassed durability confirmation: syncs=%d signed=%v err=%v", syncCalls.Load(), signed.Load(), err)
	}
	if reopened.appendFailure == nil {
		t.Fatal("reopened durability failure did not become terminal")
	}
	reopened.syncFile = func(file *os.File) error { return file.Sync() }
	if _, err := reopened.FenceAndSign(record, func() (types.DomainSignature, error) {
		signed.Store(true)
		return v10HandoffFenceSignature(domain, 1, "must-remain-terminal"), nil
	}); err == nil || signed.Load() {
		t.Fatalf("reopened terminal handle regained signing authority: signed=%v err=%v", signed.Load(), err)
	}
}

func TestFileHandoffFenceStorePathAliasesLinearizeSameProcess(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 34, Epoch: 34, Lane: 2}
	dir := t.TempDir()
	canonicalDir := filepath.Join(dir, "handoff")
	if err := os.MkdirAll(canonicalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(dir, "handoff-alias")
	if err := os.Symlink(canonicalDir, aliasDir); err != nil {
		t.Skipf("OS does not permit the symlink alias required by this test: %v", err)
	}
	absPath := filepath.Join(canonicalDir, "fence.journal")
	aliasPath := filepath.Join(aliasDir, "fence.journal")
	left, err := NewFileHandoffFenceStore(absPath)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileHandoffFenceStore(aliasPath)
	if err != nil {
		t.Fatal(err)
	}
	if left.path != right.path || left.state != right.state {
		t.Fatalf("path aliases did not canonicalize to one state: left=%q right=%q states=%p/%p", left.path, right.path, left.state, right.state)
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for index, store := range []*FileHandoffFenceStore{left, right} {
		index, store := index, store
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			record := v10HandoffFenceRecord(domain, strconv.Itoa(index))
			_, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
				return v10HandoffFenceSignature(domain, uint64(index+1), strconv.Itoa(index)), nil
			})
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var successes, conflicts int
	for err := range results {
		if err == nil {
			successes++
		} else if strings.Contains(err.Error(), "conflicting handoff fence") {
			conflicts++
		} else {
			t.Fatalf("path-alias contender failed for an unexpected reason: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("path aliases produced successes=%d conflicts=%d, want one each", successes, conflicts)
	}
	v10AssertOneHandoffFenceFrame(t, absPath, recordForV10AliasWinner(t, absPath, domain))
}

func TestFileHandoffFenceStoreHardLinkAliasesLinearizeSameProcess(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 36, Epoch: 36, Lane: 2}
	seedDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 35, Epoch: 35, Lane: 2}
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "fence.journal")
	writer, err := NewFileHandoffFenceStore(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.CompareAndFence(v10HandoffFenceRecord(seedDomain, "seed")); err != nil {
		t.Fatalf("seed hard-link journal: %v", err)
	}
	aliasPath := filepath.Join(dir, "fence-alias.journal")
	if err := os.Link(journalPath, aliasPath); err != nil {
		t.Skipf("OS does not permit the hard-link alias required by this test: %v", err)
	}
	left, err := NewFileHandoffFenceStore(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	right, err := NewFileHandoffFenceStore(aliasPath)
	if err != nil {
		t.Fatal(err)
	}
	// Widen the interval after replay and before append. Distinct sidecar
	// locks let both aliases pass this point in the pre-v10 implementation;
	// the journal object lock must serialize them before either append.
	for _, store := range []*FileHandoffFenceStore{left, right} {
		store.openFile = func(name string, flag int, perm os.FileMode) (*os.File, error) {
			time.Sleep(75 * time.Millisecond)
			return os.OpenFile(name, flag, perm)
		}
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	var wg sync.WaitGroup
	for index, store := range []*FileHandoffFenceStore{left, right} {
		index, store := index, store
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := store.FenceAndSign(v10HandoffFenceRecord(domain, strconv.Itoa(index)), func() (types.DomainSignature, error) {
				return v10HandoffFenceSignature(domain, uint64(index+1), strconv.Itoa(index)), nil
			})
			results <- err
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	var successes, conflicts int
	for err := range results {
		switch {
		case err == nil:
			successes++
		case strings.Contains(err.Error(), "conflicting handoff fence"):
			conflicts++
		default:
			t.Fatalf("hard-link contender failed for an unexpected reason: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("hard-link aliases produced successes=%d conflicts=%d, want one each", successes, conflicts)
	}
	records, err := left.LoadAll()
	if err != nil {
		t.Fatalf("reload hard-link journal: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("hard-link journal records=%d, want seed plus one contender", len(records))
	}
}

type v10FailingJournalLease struct {
	err    error
	closed atomic.Int32
}

func (l *v10FailingJournalLease) Close() error {
	l.closed.Add(1)
	return l.err
}

func TestFileHandoffFenceStoreLeaseCloseFailureReturnsZeroAndFencesHandle(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 37, Epoch: 37, Lane: 2}
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	injected := errors.New("injected lease close failure")
	lease := &v10FailingJournalLease{err: injected}
	store.acquireJournalLease = func(string) (durable.JournalLease, error) {
		return lease, nil
	}
	var signed atomic.Int32
	signature, err := store.FenceAndSign(v10HandoffFenceRecord(domain, "lease-close"), func() (types.DomainSignature, error) {
		signed.Add(1)
		return v10HandoffFenceSignature(domain, 1, "lease-close"), nil
	})
	if err == nil || !errors.Is(err, injected) {
		t.Fatalf("lease close failure was not returned: signature=%+v err=%v", signature, err)
	}
	if len(signature.Signature) != 0 || signed.Load() != 1 {
		t.Fatalf("lease close failure released a signature: signature=%+v signCalls=%d", signature, signed.Load())
	}
	if lease.closed.Load() != 1 {
		t.Fatalf("lease close called %d times, want once", lease.closed.Load())
	}
	if store.appendFailure == nil {
		t.Fatal("lease close failure did not terminally fence the handle")
	}
	signed.Store(0)
	signature, err = store.FenceAndSign(v10HandoffFenceRecord(domain, "lease-close-retry"), func() (types.DomainSignature, error) {
		signed.Add(1)
		return v10HandoffFenceSignature(domain, 1, "lease-close-retry"), nil
	})
	if err == nil || len(signature.Signature) != 0 || signed.Load() != 0 {
		t.Fatalf("terminal handle regained signing authority: signature=%+v signCalls=%d err=%v", signature, signed.Load(), err)
	}
}

func TestFileHandoffFenceStoreReadOnMissingPathDoesNotPublishEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 40, Epoch: 40, Lane: 2}
	record, err := store.Load(domain)
	if err != nil || record != nil {
		t.Fatalf("load on a missing journal returned record=%+v err=%v", record, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only load published an empty journal: stat err=%v", err)
	}
	restarted, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if record, err := restarted.Load(domain); err != nil || record != nil {
		t.Fatalf("restart after read-only missing-path load failed: record=%+v err=%v", record, err)
	}
}

func TestFileHandoffFenceStoreLoadAllOnMissingPathDoesNotPublishEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.LoadAll()
	if err != nil || len(records) != 0 {
		t.Fatalf("load-all on a missing journal returned records=%+v err=%v", records, err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only load-all published an empty journal: stat err=%v", err)
	}
}

const (
	v10HandoffFenceBootstrapRaceEnv    = "EVOLVBFT_V10_HANDOFF_FENCE_BOOTSTRAP_RACE"
	v10HandoffFenceBootstrapRoleEnv    = "EVOLVBFT_V10_HANDOFF_FENCE_BOOTSTRAP_ROLE"
	v10HandoffFenceBootstrapPathEnv    = "EVOLVBFT_V10_HANDOFF_BOOTSTRAP_PATH"
	v10HandoffFenceBootstrapReadyEnv   = "EVOLVBFT_V10_HANDOFF_BOOTSTRAP_READY"
	v10HandoffFenceBootstrapReleaseEnv = "EVOLVBFT_V10_HANDOFF_BOOTSTRAP_RELEASE"
	v10HandoffFenceBootstrapStartedEnv = "EVOLVBFT_V10_HANDOFF_BOOTSTRAP_STARTED"
	v10HandoffFenceBootstrapActionEnv  = "EVOLVBFT_V10_HANDOFF_BOOTSTRAP_ACTION"
)

func TestFileHandoffFenceStoreMissingBootstrapLeaseCoversSignAction(t *testing.T) {
	if os.Getenv(v10HandoffFenceBootstrapRaceEnv) != "1" {
		goto parent
	}
	switch os.Getenv(v10HandoffFenceBootstrapRoleEnv) {
	case "sign":
		runV10HandoffFenceBootstrapSignSubprocess(t)
		return
	case "fence":
		runV10HandoffFenceBootstrapFenceSubprocess(t)
		return
	}
	t.Fatalf("invalid bootstrap-race role: %q", os.Getenv(v10HandoffFenceBootstrapRoleEnv))

parent:

	dir := t.TempDir()
	canonicalDir := filepath.Join(dir, "handoff")
	if err := os.MkdirAll(canonicalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasDir := filepath.Join(dir, "handoff-alias")
	if err := os.Symlink(canonicalDir, aliasDir); err != nil {
		t.Skipf("OS does not permit the symlink alias required by this test: %v", err)
	}
	canonicalPath := filepath.Join(canonicalDir, "fence.journal")
	aliasPath := filepath.Join(aliasDir, "fence.journal")
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	callbackReady := filepath.Join(dir, "sign-callback-ready")
	release := filepath.Join(dir, "release-sign")
	fenceStarted := filepath.Join(dir, "fence-started")
	fenceAction := filepath.Join(dir, "fence-action")

	start := func(role, path string) (*exec.Cmd, *bytes.Buffer, *bytes.Buffer) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestFileHandoffFenceStoreMissingBootstrapLeaseCoversSignAction$", "-test.v=false")
		cmd.Dir = workingDirectory
		cmd.Env = append(os.Environ(),
			v10HandoffFenceBootstrapRaceEnv+"=1",
			v10HandoffFenceBootstrapRoleEnv+"="+role,
			v10HandoffFenceBootstrapPathEnv+"="+path,
			v10HandoffFenceBootstrapReadyEnv+"="+callbackReady,
			v10HandoffFenceBootstrapReleaseEnv+"="+release,
			v10HandoffFenceBootstrapStartedEnv+"="+fenceStarted,
			v10HandoffFenceBootstrapActionEnv+"="+fenceAction,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		return cmd, &stdout, &stderr
	}
	signCmd, signStdout, signStderr := start("sign", canonicalPath)
	fenceCmd, fenceStdout, fenceStderr := start("fence", aliasPath)
	children := []*exec.Cmd{signCmd, fenceCmd}
	t.Cleanup(func() {
		for _, child := range children {
			if child.Process != nil {
				_ = child.Process.Kill()
				_ = child.Wait()
			}
		}
	})
	if err := signCmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := waitV10HandoffFencePath(callbackReady, 10*time.Second); err != nil {
		t.Fatalf("signing subprocess never entered its callback: %v", err)
	}
	if err := fenceCmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := waitV10HandoffFencePath(fenceStarted, 10*time.Second); err != nil {
		t.Fatalf("fence subprocess never started: %v", err)
	}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(fenceAction); err == nil {
			t.Fatalf("fence action ran while the missing-journal signer callback was still held: stdout=%s stderr=%s", fenceStdout.String(), fenceStderr.String())
		}
		time.Sleep(2 * time.Millisecond)
	}
	if err := os.WriteFile(release, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := signCmd.Wait(); err != nil {
		t.Fatalf("signing subprocess failed: stdout=%s stderr=%s err=%v", signStdout.String(), signStderr.String(), err)
	}
	if err := fenceCmd.Wait(); err != nil {
		t.Fatalf("fence subprocess failed: stdout=%s stderr=%s err=%v", fenceStdout.String(), fenceStderr.String(), err)
	}
	if !strings.Contains(signStdout.String(), "UNFENCED_SIGNED") || !strings.Contains(fenceStdout.String(), "FENCE_SIGNED") {
		t.Fatalf("bootstrap race subprocesses did not complete expected actions: sign=%s fence=%s", signStdout.String(), fenceStdout.String())
	}
}

func runV10HandoffFenceBootstrapSignSubprocess(t *testing.T) {
	t.Helper()
	path := os.Getenv(v10HandoffFenceBootstrapPathEnv)
	readyPath := os.Getenv(v10HandoffFenceBootstrapReadyEnv)
	releasePath := os.Getenv(v10HandoffFenceBootstrapReleaseEnv)
	if path == "" || readyPath == "" || releasePath == "" {
		t.Fatalf("invalid bootstrap-sign subprocess fixture: path=%q ready=%q release=%q", path, readyPath, releasePath)
	}
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 90, Epoch: 90, Lane: 2}
	signature, err := store.SignIfUnfenced(domain, func() (types.DomainSignature, error) {
		if err := os.WriteFile(readyPath, []byte("callback"), 0o600); err != nil {
			return types.DomainSignature{}, err
		}
		if err := waitV10HandoffFencePath(releasePath, 10*time.Second); err != nil {
			return types.DomainSignature{}, err
		}
		return v10HandoffFenceSignature(domain, 1, "bootstrap-sign"), nil
	})
	if err != nil || len(signature.Signature) == 0 {
		t.Fatalf("missing-journal signer failed: signature=%+v err=%v", signature, err)
	}
	fmt.Println("UNFENCED_SIGNED")
}

func runV10HandoffFenceBootstrapFenceSubprocess(t *testing.T) {
	t.Helper()
	path := os.Getenv(v10HandoffFenceBootstrapPathEnv)
	startedPath := os.Getenv(v10HandoffFenceBootstrapStartedEnv)
	actionPath := os.Getenv(v10HandoffFenceBootstrapActionEnv)
	if path == "" || startedPath == "" || actionPath == "" {
		t.Fatalf("invalid bootstrap-fence subprocess fixture: path=%q started=%q action=%q", path, startedPath, actionPath)
	}
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(startedPath, []byte("started"), 0o600); err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 90, Epoch: 90, Lane: 2}
	record := v10HandoffFenceRecord(domain, "bootstrap-fence")
	signature, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
		if err := os.WriteFile(actionPath, []byte("action"), 0o600); err != nil {
			return types.DomainSignature{}, err
		}
		return v10HandoffFenceSignature(domain, 2, "bootstrap-fence"), nil
	})
	if err != nil || len(signature.Signature) == 0 {
		t.Fatalf("missing-journal fence failed: signature=%+v err=%v", signature, err)
	}
	fmt.Println("FENCE_SIGNED")
}

func waitV10HandoffFencePath(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(2 * time.Millisecond)
	}
	_, err := os.Stat(path)
	return err
}

func recordForV10AliasWinner(t *testing.T, path string, domain types.SigningDomain) types.HandoffFenceRecord {
	t.Helper()
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	records, err := store.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("winner journal records=%d, want one", len(records))
	}
	if records[0].OldDomain != domain {
		t.Fatalf("winner domain=%+v, want %+v", records[0].OldDomain, domain)
	}
	return records[0]
}

func v10AssertOneHandoffFenceFrame(t *testing.T, path string, record types.HandoffFenceRecord) {
	t.Helper()
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(payload), []byte{'\n'})
	if len(lines) != 1 {
		t.Fatalf("journal frame count=%d, want one: %q", len(lines), payload)
	}
	var frame handoffFenceFrame
	if err := jsonUnmarshalV10(lines[0], &frame); err != nil {
		t.Fatal(err)
	}
	if frame.Sequence != 1 || !handoffFenceRecordsEqual(frame.Record, record) {
		t.Fatalf("journal frame=%+v, want sequence 1 and record=%+v", frame, record)
	}
}

// jsonUnmarshalV10 keeps this test's frame check independent of the store's
// replay path while avoiding a second frame format in the test.
func jsonUnmarshalV10(payload []byte, frame *handoffFenceFrame) error {
	return json.Unmarshal(payload, frame)
}

const v10HandoffFenceSubprocessEnv = "EVOLVBFT_V10_HANDOFF_FENCE_SUBPROCESS"
const v10HandoffFenceHardLinkSubprocessEnv = "EVOLVBFT_V10_HANDOFF_FENCE_HARDLINK_SUBPROCESS"
const v10HandoffFenceCrashSubprocessEnv = "EVOLVBFT_V10_HANDOFF_FENCE_CRASH_SUBPROCESS"

func TestFileHandoffFenceStoreIndependentSubprocessesLinearizeJournal(t *testing.T) {
	if os.Getenv(v10HandoffFenceSubprocessEnv) == "1" {
		runV10HandoffFenceSubprocess(t)
		return
	}

	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 35, Epoch: 35, Lane: 2}
	dir := t.TempDir()
	absPath := filepath.Join(dir, "handoff", "fence.journal")
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	startPath := filepath.Join(dir, "start")
	const contenders = 8
	type contender struct {
		cmd    *exec.Cmd
		stdout bytes.Buffer
		stderr bytes.Buffer
	}
	commands := make([]*contender, 0, contenders)
	for index := 0; index < contenders; index++ {
		readyPath := filepath.Join(dir, fmt.Sprintf("ready-%d", index))
		cmd := exec.Command(os.Args[0], "-test.run=^TestFileHandoffFenceStoreIndependentSubprocessesLinearizeJournal$", "-test.v=false")
		cmd.Dir = workingDirectory
		cmd.Env = append(os.Environ(),
			v10HandoffFenceSubprocessEnv+"=1",
			"EVOLVBFT_V10_HANDOFF_PATH="+absPath,
			"EVOLVBFT_V10_HANDOFF_DOMAIN="+fmt.Sprintf("%d", index),
			"EVOLVBFT_V10_HANDOFF_READY="+readyPath,
			"EVOLVBFT_V10_HANDOFF_START="+startPath,
		)
		child := &contender{cmd: cmd}
		cmd.Stdout = &child.stdout
		cmd.Stderr = &child.stderr
		commands = append(commands, child)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start contender %d: %v", index, err)
		}
	}
	t.Cleanup(func() {
		for _, child := range commands {
			if child.cmd.Process != nil {
				_ = child.cmd.Process.Kill()
				_ = child.cmd.Wait()
			}
		}
	})
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		ready := 0
		for index := 0; index < contenders; index++ {
			if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("ready-%d", index))); err == nil {
				ready++
			}
		}
		if ready == contenders {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	for index := 0; index < contenders; index++ {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("ready-%d", index))); err != nil {
			t.Fatalf("contender %d never reached barrier: %v", index, err)
		}
	}
	if err := os.WriteFile(startPath, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}

	var successes int
	for index, child := range commands {
		err := child.cmd.Wait()
		output := append(child.stdout.Bytes(), child.stderr.Bytes()...)
		if err != nil {
			t.Fatalf("contender %d failed: output=%s err=%v", index, output, err)
		}
		if strings.Contains(string(output), "SIGNED") {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("independent contenders signed=%d, want exactly one", successes)
	}

	winnerStore, err := NewFileHandoffFenceStore(absPath)
	if err != nil {
		t.Fatal(err)
	}
	records, err := winnerStore.LoadAll()
	if err != nil {
		t.Fatalf("replay competed journal: %v", err)
	}
	if len(records) != 1 || records[0].OldDomain != domain {
		t.Fatalf("competed journal records=%+v, want one exact old domain=%+v", records, domain)
	}
	v10AssertOneHandoffFenceFrame(t, absPath, records[0])
}

func runV10HandoffFenceSubprocess(t *testing.T) {
	t.Helper()
	path := os.Getenv("EVOLVBFT_V10_HANDOFF_PATH")
	indexText := os.Getenv("EVOLVBFT_V10_HANDOFF_DOMAIN")
	readyPath := os.Getenv("EVOLVBFT_V10_HANDOFF_READY")
	startPath := os.Getenv("EVOLVBFT_V10_HANDOFF_START")
	index, err := strconv.Atoi(indexText)
	if err != nil || path == "" || readyPath == "" || startPath == "" {
		t.Fatalf("invalid subprocess fixture: path=%q index=%q ready=%q start=%q", path, indexText, readyPath, startPath)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 35, Epoch: 35, Lane: 2}
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readyPath, []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(startPath); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := os.Stat(startPath); err != nil {
		t.Fatalf("subprocess start barrier timeout: %v", err)
	}
	record := v10HandoffFenceRecord(domain, strconv.Itoa(index))
	signature, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
		return v10HandoffFenceSignature(domain, uint64(index+1), strconv.Itoa(index)), nil
	})
	if err == nil {
		if len(signature.Signature) == 0 {
			t.Fatal("successful subprocess returned an empty signature")
		}
		fmt.Println("SIGNED")
		return
	}
	if !strings.Contains(err.Error(), "conflicting handoff fence") {
		t.Fatalf("subprocess got unexpected contender error: %v", err)
	}
	fmt.Println("CONFLICT")
}

func TestFileHandoffFenceStoreHardLinkAliasesLinearizeIndependentSubprocesses(t *testing.T) {
	if os.Getenv(v10HandoffFenceHardLinkSubprocessEnv) == "1" {
		runV10HandoffFenceHardLinkSubprocess(t)
		return
	}

	dir := t.TempDir()
	journalPath := filepath.Join(dir, "fence.journal")
	seedDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 41, Epoch: 41, Lane: 2}
	seedStore, err := NewFileHandoffFenceStore(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedStore.CompareAndFence(v10HandoffFenceRecord(seedDomain, "subprocess-seed")); err != nil {
		t.Fatalf("seed hard-link subprocess journal: %v", err)
	}
	aliasPath := filepath.Join(dir, "fence-alias.journal")
	if err := os.Link(journalPath, aliasPath); err != nil {
		t.Skipf("OS does not permit the hard-link alias required by this test: %v", err)
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	startPath := filepath.Join(dir, "start")
	const contenders = 2
	type contender struct {
		cmd    *exec.Cmd
		stdout bytes.Buffer
		stderr bytes.Buffer
	}
	commands := make([]*contender, 0, contenders)
	for index, path := range []string{journalPath, aliasPath} {
		readyPath := filepath.Join(dir, fmt.Sprintf("hardlink-ready-%d", index))
		cmd := exec.Command(os.Args[0], "-test.run=^TestFileHandoffFenceStoreHardLinkAliasesLinearizeIndependentSubprocesses$", "-test.v=false")
		cmd.Dir = workingDirectory
		cmd.Env = append(os.Environ(),
			v10HandoffFenceHardLinkSubprocessEnv+"=1",
			"EVOLVBFT_V10_HANDOFF_PATH="+path,
			"EVOLVBFT_V10_HANDOFF_DOMAIN="+strconv.Itoa(index),
			"EVOLVBFT_V10_HANDOFF_READY="+readyPath,
			"EVOLVBFT_V10_HANDOFF_START="+startPath,
		)
		child := &contender{cmd: cmd}
		cmd.Stdout = &child.stdout
		cmd.Stderr = &child.stderr
		commands = append(commands, child)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start hard-link contender %d: %v", index, err)
		}
	}
	t.Cleanup(func() {
		for _, child := range commands {
			if child.cmd.Process != nil {
				_ = child.cmd.Process.Kill()
				_ = child.cmd.Wait()
			}
		}
	})
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		ready := 0
		for index := 0; index < contenders; index++ {
			if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("hardlink-ready-%d", index))); err == nil {
				ready++
			}
		}
		if ready == contenders {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	for index := 0; index < contenders; index++ {
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("hardlink-ready-%d", index))); err != nil {
			t.Fatalf("hard-link contender %d never reached barrier: %v", index, err)
		}
	}
	if err := os.WriteFile(startPath, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	var successes int
	for index, child := range commands {
		err := child.cmd.Wait()
		output := append(child.stdout.Bytes(), child.stderr.Bytes()...)
		if err != nil {
			t.Fatalf("hard-link contender %d failed: output=%s err=%v", index, output, err)
		}
		if strings.Contains(string(output), "SIGNED") {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("hard-link subprocess contenders signed=%d, want exactly one", successes)
	}
	winnerStore, err := NewFileHandoffFenceStore(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	records, err := winnerStore.LoadAll()
	if err != nil {
		t.Fatalf("replay hard-link subprocess journal: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("hard-link subprocess journal records=%d, want seed plus one contender", len(records))
	}
	var contenderRecords int
	for _, record := range records {
		if record.OldDomain.ConfigID == 42 {
			contenderRecords++
		}
	}
	if contenderRecords != 1 {
		t.Fatalf("hard-link subprocess journal contender records=%d, want one", contenderRecords)
	}
}

func runV10HandoffFenceHardLinkSubprocess(t *testing.T) {
	t.Helper()
	path := os.Getenv("EVOLVBFT_V10_HANDOFF_PATH")
	indexText := os.Getenv("EVOLVBFT_V10_HANDOFF_DOMAIN")
	readyPath := os.Getenv("EVOLVBFT_V10_HANDOFF_READY")
	startPath := os.Getenv("EVOLVBFT_V10_HANDOFF_START")
	index, err := strconv.Atoi(indexText)
	if err != nil || path == "" || readyPath == "" || startPath == "" {
		t.Fatalf("invalid hard-link subprocess fixture: path=%q index=%q ready=%q start=%q", path, indexText, readyPath, startPath)
	}
	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(readyPath, []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(startPath); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := os.Stat(startPath); err != nil {
		t.Fatalf("hard-link subprocess start barrier timeout: %v", err)
	}
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 42, Epoch: 42, Lane: 2}
	record := v10HandoffFenceRecord(domain, strconv.Itoa(index))
	signature, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
		return v10HandoffFenceSignature(domain, uint64(index+1), strconv.Itoa(index)), nil
	})
	if err == nil {
		if len(signature.Signature) == 0 {
			t.Fatal("successful hard-link subprocess returned an empty signature")
		}
		fmt.Println("SIGNED")
		return
	}
	if !strings.Contains(err.Error(), "conflicting handoff fence") {
		t.Fatalf("hard-link subprocess got unexpected contender error: %v", err)
	}
	fmt.Println("CONFLICT")
}

func TestFileHandoffFenceStoreOwnerCrashReleasesObjectLease(t *testing.T) {
	if os.Getenv(v10HandoffFenceCrashSubprocessEnv) == "1" {
		runV10HandoffFenceCrashSubprocess(t)
		return
	}
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "fence.journal")
	seedDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 43, Epoch: 43, Lane: 2}
	seedStore, err := NewFileHandoffFenceStore(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := seedStore.CompareAndFence(v10HandoffFenceRecord(seedDomain, "crash-seed")); err != nil {
		t.Fatalf("seed owner-crash journal: %v", err)
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	readyPath := filepath.Join(dir, "crash-ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestFileHandoffFenceStoreOwnerCrashReleasesObjectLease$", "-test.v=false")
	cmd.Dir = workingDirectory
	cmd.Env = append(os.Environ(),
		v10HandoffFenceCrashSubprocessEnv+"=1",
		"EVOLVBFT_V10_HANDOFF_PATH="+journalPath,
		"EVOLVBFT_V10_HANDOFF_READY="+readyPath,
	)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := os.Stat(readyPath); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("crash owner never acquired journal lease: %v output=%s", err, output.String())
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("crashed owner unexpectedly exited cleanly")
	}
	reacquired, err := NewFileHandoffFenceStore(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	nextDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 44, Epoch: 44, Lane: 2}
	if err := reacquired.CompareAndFence(v10HandoffFenceRecord(nextDomain, "after-crash")); err != nil {
		t.Fatalf("owner crash did not release object lease: %v", err)
	}
}

func runV10HandoffFenceCrashSubprocess(t *testing.T) {
	t.Helper()
	path := os.Getenv("EVOLVBFT_V10_HANDOFF_PATH")
	readyPath := os.Getenv("EVOLVBFT_V10_HANDOFF_READY")
	if path == "" || readyPath == "" {
		t.Fatalf("invalid owner-crash subprocess fixture: path=%q ready=%q", path, readyPath)
	}
	lease, err := durable.AcquireJournalLease(path)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	if err := os.WriteFile(readyPath, []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
	for {
		time.Sleep(100 * time.Millisecond)
	}
}
