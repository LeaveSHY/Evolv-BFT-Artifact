package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func TestHistoricalPrefixPendingStateSurvivesFileStoreRestart(t *testing.T) {
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, oldCommittee.MemberIDs, oldCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	deploymentVersion := uint64(17)
	epoch := uint64(4)
	oldDomain := types.SigningDomain{DeploymentVersion: deploymentVersion, ConfigID: oldCommittee.Version, Epoch: epoch, Lane: GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: deploymentVersion, ConfigID: nextCommittee.Version, Epoch: epoch, Lane: GBCLane}
	prefixEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 1, EntryPolicyUpdate, "missing-predecessor-prefix")
	rotationRecord, err := NewCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	rotationPayload, err := rotationRecord.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	rotationEntry := legacyHistoricalEntryForTest(t, oldCommittee, oldDomain, 2, EntryCommitteeRotation, string(rotationPayload))
	prefixHeight, prefixDigest, err := CommittedPrefixDigest([]Entry{prefixEntry})
	if err != nil {
		t.Fatal(err)
	}
	persistedOld, err := persistedCommitteeFromConfig(oldCommittee)
	if err != nil {
		t.Fatal(err)
	}
	persistedNext, err := persistedCommitteeFromConfig(nextCommittee)
	if err != nil {
		t.Fatal(err)
	}
	state := NodeState{
		FormatVersion: gbcNodeStateFormatVersion, NodeID: oldCommittee.MemberIDs[0],
		DeploymentVersion: deploymentVersion, Epoch: epoch,
		CurrentCommitteeVersion: nextCommittee.Version,
		Committees:              []PersistedCommittee{persistedOld, persistedNext},
	}
	entryDigest := digestForEntry(rotationEntry)
	pending := map[string]any{
		"format_version":                uint64(1),
		"rotation_entry":                rotationEntry,
		"entry_digest_hex":              hex.EncodeToString(entryDigest[:]),
		"entry_height":                  rotationEntry.Height,
		"predecessor_height":            prefixHeight,
		"predecessor_prefix_digest_hex": hex.EncodeToString(prefixDigest[:]),
		"old_committee_version":         oldCommittee.Version,
		"new_committee_version":         nextCommittee.Version,
		"new_committee_digest_hex":      hex.EncodeToString(nextCommittee.GenesisDigest),
		"predecessor_domain":            oldDomain,
		"successor_domain":              newDomain,
	}
	path := filepath.Join(t.TempDir(), "gbc", "node.state.jsonl")
	writeRawGBCCheckpointWithPending(t, path, state, pending)
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: oldCommittee.MemberIDs[0], DeploymentVersion: deploymentVersion,
		Epoch: epoch, Committee: &oldCommittee,
	}, NewChannelTransportSet(len(oldCommittee.MemberIDs), 8)[0], store)
	if err != nil {
		t.Fatalf("pending historical state was not recoverable after restart: %v", err)
	}
	if node.committee == nil || node.committee.Version != nextCommittee.Version {
		t.Fatalf("restart did not retain installed successor committee: %+v", node.committee)
	}
	if node.log.Height() != 1 {
		t.Fatalf("restart exposed a non-prefix rotation boundary: log height=%d", node.log.Height())
	}
}

func legacyHistoricalEntryForTest(t *testing.T, committee GBCCommitteeConfig, domain types.SigningDomain, height uint64, entryType EntryType, payload string) Entry {
	t.Helper()
	entry := Entry{Height: height, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch, Type: entryType, Payload: []byte(payload), CommitteeVersion: committee.Version, Lane: GBCLane}
	digest := digestForEntry(entry)
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: pseudoSignature(signerID, digest)})
	}
	commitDigest := commitDigestForEntry(entry)
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: pseudoSignature(signerID, commitDigest)})
	}
	return entry
}

func writeRawGBCCheckpointWithPending(t *testing.T, path string, state NodeState, pending map[string]any) {
	t.Helper()
	stateJSON, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var stateMap map[string]any
	if err := json.Unmarshal(stateJSON, &stateMap); err != nil {
		t.Fatal(err)
	}
	stateMap["pending_historical_prefix"] = pending
	payload := map[string]any{"protocol": gbcStateCheckpointProtocol, "sequence": uint64(1), "state": stateMap}
	canonical, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	checksum := sha256.Sum256(canonical)
	frame := map[string]any{"sequence": uint64(1), "kind": stateFrameCheckpoint, "state": stateMap, "checksum_hex": hex.EncodeToString(checksum[:])}
	frameBytes, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frameBytes, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFileNodeStateStoreRoundTripAndTornTailRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc", "node-1.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	state := NodeState{
		NodeID:                  1,
		Epoch:                   9,
		CurrentView:             2,
		CurrentCommitteeVersion: 4,
		SignedEntries:           []SignedEntryRecord{{Height: 3, DigestHex: "00"}},
	}
	if err := store.Save(state); err != nil {
		t.Fatalf("save state: %v", err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	if loaded == nil || loaded.NodeID != 1 || loaded.CurrentView != 2 || loaded.FormatVersion != gbcNodeStateFormatVersion {
		t.Fatalf("unexpected state: %+v", loaded)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open torn tail: %v", err)
	}
	if _, err := file.WriteString(`{"sequence":2`); err != nil {
		t.Fatalf("write torn tail: %v", err)
	}
	_ = file.Close()

	reopened, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	recovered, err := reopened.Load()
	if err != nil {
		t.Fatalf("recover previous complete frame: %v", err)
	}
	if recovered.CurrentView != 2 {
		t.Fatalf("recovered view=%d, want 2", recovered.CurrentView)
	}
	// Recovery must remove the partial suffix before the journal accepts another
	// append.  Otherwise this Save is concatenated to the torn JSON and only the
	// next process restart exposes the corruption.
	recovered.CurrentView = 3
	if err := reopened.Save(*recovered); err != nil {
		t.Fatalf("append after torn-tail recovery: %v", err)
	}
	restarted, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	afterAppend, err := restarted.Load()
	if err != nil {
		t.Fatalf("load after recovered append: %v", err)
	}
	if afterAppend == nil || afterAppend.CurrentView != 3 {
		t.Fatalf("state after recovered append=%+v, want view 3", afterAppend)
	}
}

func TestFileNodeStateStoreLoadMissingDoesNotPublishEmptyJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc", "node-1.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.Load()
	if err != nil {
		t.Fatalf("load of a missing journal: %v", err)
	}
	if state != nil {
		t.Fatalf("missing journal returned state: %+v", state)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing-journal load published an empty journal: stat err=%v", err)
	}
	if err := store.Save(NodeState{FormatVersion: gbcNodeStateFormatVersion, NodeID: 1, DeploymentVersion: 1, Epoch: 1}); err != nil {
		t.Fatalf("first save after clean missing-journal load: %v", err)
	}
	recovered, err := store.Load()
	if err != nil || recovered == nil || recovered.NodeID != 1 {
		t.Fatalf("state after first save following clean load: state=%+v err=%v", recovered, err)
	}
}

func TestFileNodeStateStoreSyncsParentOnFirstCreateOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc", "node-1.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	syncCalls := 0
	var syncedPaths []string
	store.syncDirectory = func(path string) error {
		syncCalls++
		syncedPaths = append(syncedPaths, path)
		return nil
	}
	if err := store.Save(NodeState{NodeID: 1, Epoch: 1}); err != nil {
		t.Fatal(err)
	}
	if syncCalls != 2 || syncedPaths[0] != filepath.Dir(store.path) || syncedPaths[1] != filepath.Dir(filepath.Dir(store.path)) {
		t.Fatalf("first journal creation sync chain=%v, want leaf and its existing parent", syncedPaths)
	}
	if err := store.Save(NodeState{NodeID: 1, Epoch: 1, CurrentView: 1}); err != nil {
		t.Fatal(err)
	}
	if syncCalls != 2 {
		t.Fatalf("append unexpectedly repeated directory sync: calls=%d", syncCalls)
	}
}

func TestFileNodeStateStoreIncrementalWALIsLinear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store.checkpointInterval = 10_000
	store.maxWALBytes = 1 << 30
	state := NodeState{NodeID: 1, DeploymentVersion: 1, Epoch: 1}
	var sizeAt50 int64
	for index := 1; index <= 100; index++ {
		state.CurrentView = uint64(index)
		state.SignedEntries = append(state.SignedEntries, SignedEntryRecord{Height: uint64(index), View: uint64(index), Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", index)})
		if err := store.Save(state); err != nil {
			t.Fatalf("save state %d: %v", index, err)
		}
		if index == 50 {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			sizeAt50 = info.Size()
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() >= 3*sizeAt50 {
		t.Fatalf("incremental WAL grew superlinearly: size50=%d size100=%d", sizeAt50, info.Size())
	}
	reopened, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || len(recovered.SignedEntries) != 100 || recovered.CurrentView != 100 {
		t.Fatalf("incremental WAL recovery lost state: %+v", recovered)
	}
}

func TestFileNodeStateStoreCompactionCrashRecovery(t *testing.T) {
	for _, stage := range []string{"checkpoint-durable", "wal-truncated"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
			store, err := NewFileNodeStateStore(path)
			if err != nil {
				t.Fatal(err)
			}
			store.checkpointInterval = 2
			store.maxWALBytes = 1 << 30
			if err := store.Save(NodeState{NodeID: 1, DeploymentVersion: 1, Epoch: 1, CurrentView: 1}); err != nil {
				t.Fatal(err)
			}
			store.compactionHook = func(reached string) error {
				if reached == stage {
					return errors.New("injected compaction crash")
				}
				return nil
			}
			if err := store.Save(NodeState{NodeID: 1, DeploymentVersion: 1, Epoch: 1, CurrentView: 2}); err == nil {
				t.Fatal("injected compaction crash did not interrupt Save")
			}
			reopened, err := NewFileNodeStateStore(path)
			if err != nil {
				t.Fatal(err)
			}
			recovered, err := reopened.Load()
			if err != nil {
				t.Fatalf("recover after %s: %v", stage, err)
			}
			if recovered == nil || recovered.CurrentView != 2 {
				t.Fatalf("recovered after %s = %+v, want view 2", stage, recovered)
			}
		})
	}
}

func TestFileNodeStateStoreRejectsAppendOnlyHistoryRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state := NodeState{NodeID: 1, DeploymentVersion: 1, Epoch: 1, SignedEntries: []SignedEntryRecord{{Height: 1, View: 1, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", 1)}}}
	if err := store.Save(state); err != nil {
		t.Fatal(err)
	}
	state.SignedEntries = nil
	if err := store.Save(state); err == nil {
		t.Fatal("durable delta rewrote signed voting history")
	}
}

func TestBuildNodeStateDeltaTreatsEmptySignedPrefixAsExtending(t *testing.T) {
	previous := NodeState{FormatVersion: gbcNodeStateFormatVersion, NodeID: 1, DeploymentVersion: 1, Epoch: 1}
	next := previous
	next.SignedEntries = []SignedEntryRecord{{Height: 1, View: 0, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", 1)}}

	delta, err := buildNodeStateDelta(previous, next)
	if err != nil {
		t.Fatalf("first signed entry was not treated as an append-only delta: %v", err)
	}
	if len(delta.AppendSignedEntries) != 1 {
		t.Fatalf("first signed entry produced %d appended records, want 1", len(delta.AppendSignedEntries))
	}
}

func TestFileNodeStateStoreCanonicalizesNilAndEmptyCommittedEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	// NewNode persists a genesis snapshot before the first proposal.  The log
	// reports no committed entries as nil, while a decoded durable snapshot may
	// represent the same prefix as an empty slice.  These equivalent prefixes
	// must not be classified as an append-only history rewrite.
	genesis := NodeState{NodeID: 1, DeploymentVersion: 7, Epoch: 9, CommittedEntries: nil}
	if err := store.Save(genesis); err != nil {
		t.Fatalf("save genesis: %v", err)
	}
	next := genesis
	next.CurrentView = 1
	next.CommittedEntries = []Entry{}
	if err := store.Save(next); err != nil {
		t.Fatalf("nil/empty equivalent committed prefix was rejected: %v", err)
	}
	recovered, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if recovered == nil || len(recovered.CommittedEntries) != 0 || recovered.CurrentView != 1 {
		t.Fatalf("unexpected recovered canonical state: %+v", recovered)
	}
}

func TestFileNodeStateStoreRejectsCompleteCorruptFrame(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	if err := os.WriteFile(path, []byte("{\"sequence\":1,\"state\":{},\"checksum_hex\":\"00\"}\n"), 0o600); err != nil {
		t.Fatalf("write corrupt journal: %v", err)
	}
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("expected complete corrupt frame to fail closed")
	}
}

func TestFileNodeStateStoreRejectsOnlyTornFrame(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	if err := os.WriteFile(path, []byte(`{"sequence":1`), 0o600); err != nil {
		t.Fatalf("write torn journal: %v", err)
	}
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("expected journal with no complete frame to fail closed")
	}
}

func TestFileNodeStateStoreReloadsStaleHandleBeforeAppend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	first, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	state1 := NodeState{NodeID: 1, DeploymentVersion: 1, Epoch: 1, CurrentView: 1,
		SignedEntries: []SignedEntryRecord{{Height: 1, View: 1, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", 1)}}}
	if err := first.Save(state1); err != nil {
		t.Fatalf("save initial state: %v", err)
	}
	stale, err := second.Load()
	if err != nil || stale == nil {
		t.Fatalf("load stale handle: state=%+v err=%v", stale, err)
	}
	state2 := state1
	state2.CurrentView = 2
	state2.SignedEntries = append(append([]SignedEntryRecord(nil), state1.SignedEntries...), SignedEntryRecord{Height: 2, View: 2, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", 2)})
	if err := first.Save(state2); err != nil {
		t.Fatalf("save intervening append: %v", err)
	}
	// The second handle's in-memory sequence is stale.  Save must reload the
	// complete prefix while holding the OS lease, then compare-and-append at
	// sequence 3; appending its cached sequence 2 would corrupt the journal.
	stale.CurrentView = 3
	stale.SignedEntries = append(append([]SignedEntryRecord(nil), state2.SignedEntries...), SignedEntryRecord{Height: 3, View: 3, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", 3)})
	if err := second.Save(*stale); err != nil {
		t.Fatalf("save from stale handle: %v", err)
	}
	restarted, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.Load()
	if err != nil {
		t.Fatalf("reload after two-handle append: %v", err)
	}
	if recovered == nil || recovered.CurrentView != 3 || len(recovered.SignedEntries) != 3 {
		t.Fatalf("stale-handle append lost prefix: %+v", recovered)
	}
}

// TestFileNodeStateStoreRejectsConflictingIndependentProcessAppend exercises
// the OS-lock boundary rather than the in-process mutex.  Both child
// processes load the same durable prefix before either is released to append
// a different signed-entry record.  Exactly one stale snapshot may win; the
// other must fail closed, and the resulting journal must still have one
// complete append rather than an interleaved or rewritten prefix.
func TestFileNodeStateStoreRejectsConflictingIndependentProcessAppend(t *testing.T) {
	if os.Getenv("GBC_STATE_STORE_PROCESS_HELPER") == "1" {
		runGBCStateStoreConflictingAppendHelper()
		return
	}

	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	base := NodeState{
		NodeID: 1, DeploymentVersion: 1, Epoch: 1, CurrentView: 1,
		SignedEntries: []SignedEntryRecord{{
			Height: 1, View: 1, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", 1),
		}},
	}
	if err := store.Save(base); err != nil {
		t.Fatalf("save process-conflict base: %v", err)
	}
	startPath := filepath.Join(t.TempDir(), "release-append")
	readyPaths := []string{
		filepath.Join(t.TempDir(), "ready-1"),
		filepath.Join(t.TempDir(), "ready-2"),
	}
	type child struct {
		cmd    *exec.Cmd
		output *bytes.Buffer
	}
	children := make([]child, 0, len(readyPaths))
	for index, readyPath := range readyPaths {
		view := uint64(index + 2)
		cmd := exec.Command(os.Args[0], "-test.run=^TestFileNodeStateStoreRejectsConflictingIndependentProcessAppend$")
		cmd.Env = append(os.Environ(),
			"GBC_STATE_STORE_PROCESS_HELPER=1",
			"GBC_STATE_STORE_PATH="+path,
			"GBC_STATE_STORE_READY="+readyPath,
			"GBC_STATE_STORE_START="+startPath,
			"GBC_STATE_STORE_VIEW="+strconv.FormatUint(view, 10),
		)
		var output bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &output
		if err := cmd.Start(); err != nil {
			t.Fatalf("start process-conflict child %d: %v", index, err)
		}
		children = append(children, child{cmd: cmd, output: &output})
	}
	for index, readyPath := range readyPaths {
		if err := waitForGBCStateStoreProcessMarker(readyPath, 10*time.Second); err != nil {
			t.Fatalf("child %d did not load the common prefix: %v", index, err)
		}
	}
	if err := os.WriteFile(startPath, []byte("release"), 0o600); err != nil {
		t.Fatalf("release process-conflict children: %v", err)
	}

	successes := 0
	failures := 0
	for index := range children {
		err := children[index].cmd.Wait()
		if err == nil {
			successes++
			continue
		}
		failures++
		if children[index].output.Len() == 0 {
			t.Logf("child %d rejected stale append: %v", index, err)
		} else {
			t.Logf("child %d rejected stale append: %v (%s)", index, err, children[index].output.String())
		}
	}
	if successes != 1 || failures != 1 {
		t.Fatalf("independent conflicting append results: successes=%d failures=%d, want one of each", successes, failures)
	}

	restarted, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := restarted.Load()
	if err != nil {
		t.Fatalf("load journal after independent conflicting append: %v", err)
	}
	if recovered == nil || recovered.CurrentView < 2 || recovered.CurrentView > 3 || len(recovered.SignedEntries) != 2 || recovered.SignedEntries[0] != base.SignedEntries[0] {
		t.Fatalf("conflicting process append damaged durable prefix: %+v", recovered)
	}
}

func runGBCStateStoreConflictingAppendHelper() {
	path := os.Getenv("GBC_STATE_STORE_PATH")
	readyPath := os.Getenv("GBC_STATE_STORE_READY")
	startPath := os.Getenv("GBC_STATE_STORE_START")
	view, err := strconv.ParseUint(os.Getenv("GBC_STATE_STORE_VIEW"), 10, 64)
	if err != nil {
		fmt.Fprintf(os.Stderr, "parse helper view: %v", err)
		os.Exit(2)
	}
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "new helper store: %v", err)
		os.Exit(2)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		fmt.Fprintf(os.Stderr, "load helper prefix: state=%+v err=%v", state, err)
		os.Exit(2)
	}
	if err := os.WriteFile(readyPath, []byte("loaded"), 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write helper ready marker: %v", err)
		os.Exit(2)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(startPath); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "stat helper release marker: %v", err)
			os.Exit(2)
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "timed out waiting for helper release marker")
			os.Exit(2)
		}
		time.Sleep(5 * time.Millisecond)
	}
	state.CurrentView = view
	state.SignedEntries = append(state.SignedEntries, SignedEntryRecord{
		Height: 2, View: view, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", view),
	})
	if err := store.Save(*state); err != nil {
		// One child is expected to lose the compare-and-append race.  Returning
		// non-zero lets the parent distinguish the stale writer from corruption.
		fmt.Fprintf(os.Stderr, "stale helper append rejected: %v", err)
		os.Exit(3)
	}
	os.Exit(0)
}

func waitForGBCStateStoreProcessMarker(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if _, err := os.Stat(path); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timeout waiting for marker %s", path)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestFileNodeStateStoreRejectsInteriorCompleteCorruption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gbc.state.jsonl")
	store, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	store.checkpointInterval = 10_000
	store.maxWALBytes = 1 << 30
	state := NodeState{NodeID: 1, DeploymentVersion: 1, Epoch: 1, CurrentView: 1}
	for view := uint64(1); view <= 3; view++ {
		state.CurrentView = view
		state.SignedEntries = append(state.SignedEntries, SignedEntryRecord{
			Height: view, View: view, Phase: AttestationPrepare, DigestHex: fmt.Sprintf("%064x", view),
		})
		if err := store.Save(state); err != nil {
			t.Fatalf("save state view %d: %v", view, err)
		}
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(payload), []byte{'\n'})
	if len(lines) != 3 {
		t.Fatalf("expected three complete journal frames, got %d", len(lines))
	}
	var frame stateFrame
	if err := json.Unmarshal(lines[1], &frame); err != nil {
		t.Fatalf("decode interior frame: %v", err)
	}
	frame.ChecksumHex = fmt.Sprintf("%064x", 0)
	lines[1], err = json.Marshal(frame)
	if err != nil {
		t.Fatalf("encode corrupted interior frame: %v", err)
	}
	if err := os.WriteFile(path, append(bytes.Join(lines, []byte{'\n'}), '\n'), 0o600); err != nil {
		t.Fatalf("write corrupted interior frame: %v", err)
	}
	reopened, err := NewFileNodeStateStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.Load(); err == nil {
		t.Fatal("complete interior corruption was skipped in favor of a later frame")
	}
}
