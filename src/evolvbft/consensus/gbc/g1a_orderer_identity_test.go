package gbc

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestG1AOrdererRejectsOutOfRangeInstanceIdentity(t *testing.T) {
	orderer := NewOrderer(NewLogWithMembers(4), 4)
	for _, instanceID := range []uint64{0, 1, 2, 4} {
		commit := InstanceCommit{
			InstanceID:  instanceID,
			LocalHeight: 0,
			Rank:        instanceID,
			Epoch:       0,
			BlockHash:   []byte{byte(instanceID + 1)},
		}
		if err := orderer.SubmitCommit(commit); instanceID == 4 && err == nil {
			t.Fatal("out-of-range instance identity was accepted")
		}
	}
	if got := orderer.PendingCount(0); got != 3 {
		t.Fatalf("rejected out-of-range identity changed pending set: got %d, want 3", got)
	}
}

func TestG1AOrdererFourForgedInstancesCannotFillCheckpoint(t *testing.T) {
	log := NewLogWithMembers(4)
	orderer := NewOrderer(log, 4)
	called := false
	orderer.OnGlobalOrder(func(uint64, []InstanceCommit) { called = true })
	for instanceID := uint64(4); instanceID < 8; instanceID++ {
		if err := orderer.SubmitCommit(InstanceCommit{
			InstanceID:  instanceID,
			LocalHeight: 0,
			Rank:        instanceID,
			Epoch:       0,
			BlockHash:   []byte("forged"),
		}); err == nil {
			t.Fatalf("forged instance %d was accepted", instanceID)
		}
	}
	if called || orderer.PendingCount(0) != 0 || log.Height() != 1 {
		t.Fatalf("forged identities changed checkpoint state: callback=%v pending=%d log-height=%d", called, orderer.PendingCount(0), log.Height())
	}
}

func TestG1AOrdererRejectsNonBijectiveRank(t *testing.T) {
	orderer := NewOrderer(NewLogWithMembers(2), 2)
	valid := InstanceCommit{InstanceID: 1, LocalHeight: 3, Rank: 7, Epoch: 0, BlockHash: []byte("valid")}
	if err := orderer.SubmitCommit(valid); err != nil {
		t.Fatalf("valid rank rejected: %v", err)
	}
	invalid := valid
	invalid.Rank++
	if err := orderer.SubmitCommit(invalid); err == nil {
		t.Fatal("rank that does not match local height and instance identity was accepted")
	}
	if got := orderer.PendingCount(0); got != 1 {
		t.Fatalf("invalid rank changed pending set: got %d, want 1", got)
	}
}

func TestG1AOrdererRejectsStaleFutureAndRollbackEpochs(t *testing.T) {
	orderer := NewOrderer(NewLogWithMembers(2), 2)
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 1, BlockHash: []byte("future")}); err == nil {
		t.Fatal("future-gap epoch was accepted")
	}
	for instanceID := uint64(0); instanceID < 2; instanceID++ {
		if err := orderer.SubmitCommit(InstanceCommit{InstanceID: instanceID, LocalHeight: 0, Rank: instanceID, Epoch: 0, BlockHash: []byte{byte(instanceID + 1)}}); err != nil {
			t.Fatalf("epoch zero commit %d: %v", instanceID, err)
		}
	}
	if got := orderer.CurrentEpoch(); got != 1 {
		t.Fatalf("epoch did not advance after complete checkpoint: got %d, want 1", got)
	}
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: []byte("stale")}); err == nil {
		t.Fatal("stale epoch was accepted after checkpoint")
	}
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 2, Rank: 4, Epoch: 2, BlockHash: []byte("gap")}); err == nil {
		t.Fatal("future-gap epoch was accepted after checkpoint")
	}
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 1, Rank: 2, Epoch: 1, BlockHash: []byte("current")}); err != nil {
		t.Fatalf("current epoch commit rejected: %v", err)
	}
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 1, LocalHeight: 0, Rank: 1, Epoch: 0, BlockHash: []byte("rollback")}); err == nil {
		t.Fatal("epoch rollback was accepted")
	}
}

func TestG1AOrdererSlotConflictIsFailureAtomic(t *testing.T) {
	log := NewLogWithMembers(2)
	orderer := NewOrderer(log, 2)
	first := InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: []byte("first")}
	if err := orderer.SubmitCommit(first); err != nil {
		t.Fatalf("first commit: %v", err)
	}
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: []byte("first")}); err != nil {
		t.Fatalf("same-slot same-hash retry was not idempotent: %v", err)
	}
	beforePending, beforeHeight, beforeEpoch := orderer.PendingCount(0), log.Height(), orderer.CurrentEpoch()
	for name, conflicting := range map[string]InstanceCommit{
		"hash":  {InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: []byte("other")},
		"rank":  {InstanceID: 0, LocalHeight: 0, Rank: 1, Epoch: 0, BlockHash: []byte("first")},
		"epoch": {InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 1, BlockHash: []byte("first")},
	} {
		t.Run(name, func(t *testing.T) {
			if err := orderer.SubmitCommit(conflicting); err == nil {
				t.Fatal("conflicting same-slot commit was accepted")
			}
			if got := orderer.PendingCount(0); got != beforePending {
				t.Fatalf("rejected conflict changed pending state: got %d, want %d", got, beforePending)
			}
			if got := log.Height(); got != beforeHeight {
				t.Fatalf("rejected conflict changed committed prefix: got %d, want %d", got, beforeHeight)
			}
			if got := orderer.CurrentEpoch(); got != beforeEpoch {
				t.Fatalf("rejected conflict changed epoch: got %d, want %d", got, beforeEpoch)
			}
		})
	}
}

func TestG1AOrdererRejectsMultipleHeightsForOneInstanceInEpoch(t *testing.T) {
	orderer := NewOrderer(NewLogWithMembers(2), 2)
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: []byte("first")}); err != nil {
		t.Fatalf("first commit: %v", err)
	}
	if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 1, Rank: 2, Epoch: 0, BlockHash: []byte("second")}); err == nil {
		t.Fatal("multiple local heights from one instance filled the same global epoch")
	}
	if got := orderer.PendingCount(0); got != 1 {
		t.Fatalf("conflicting instance identity changed pending state: got %d, want 1", got)
	}
}

func TestG1AOrdererRejectsEmptyBlockHash(t *testing.T) {
	for _, hash := range [][]byte{nil, {}} {
		orderer := NewOrderer(NewLogWithMembers(1), 1)
		if err := orderer.SubmitCommit(InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: hash}); err == nil {
			t.Fatal("nil/empty block hash was accepted by the commit path")
		}
		if got := orderer.PendingCount(0); got != 0 {
			t.Fatalf("empty block hash changed pending state: got %d", got)
		}
	}
}

func TestG1AOrdererSubmitCommitIsNotProductionReachable(t *testing.T) {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	srcRoot := filepath.Clean(filepath.Join(filepath.Dir(currentFile), "..", "..", ".."))
	fset := token.NewFileSet()
	var productionCalls []string
	err := filepath.WalkDir(srcRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || strings.HasPrefix(entry.Name(), ".codex") || entry.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, isCall := node.(*ast.CallExpr)
			if !isCall {
				return true
			}
			name := ""
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				name = fn.Name
			case *ast.SelectorExpr:
				name = fn.Sel.Name
			}
			if name == "NewOrderer" || name == "SubmitCommit" {
				productionCalls = append(productionCalls, path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("scan production sources: %v", err)
	}
	if len(productionCalls) != 0 {
		t.Fatalf("SubmitCommit/NewOrderer is production-reachable from: %v", productionCalls)
	}
}

func TestG1AOrdererCopiesBlockHashOnAccept(t *testing.T) {
	orderer := NewOrderer(NewLogWithMembers(2), 2)
	hash := []byte("stable")
	commit := InstanceCommit{InstanceID: 0, LocalHeight: 0, Rank: 0, Epoch: 0, BlockHash: hash}
	if err := orderer.SubmitCommit(commit); err != nil {
		t.Fatalf("commit: %v", err)
	}
	hash[0] = 'X'
	if got := orderer.epochOutputs[0][0].BlockHash; bytes.Equal(got, hash) {
		t.Fatal("accepted commit retained caller-owned block hash slice")
	}
}

func TestG1AOrdererRejectsCrossEpochRankReuseFailureAtomic(t *testing.T) {
	log := NewLogWithMembers(1)
	orderer := NewOrderer(log, 1)
	if err := orderer.SubmitCommit(InstanceCommit{
		InstanceID:  0,
		LocalHeight: 0,
		Rank:        0,
		Epoch:       0,
		BlockHash:   []byte("epoch-0"),
	}); err != nil {
		t.Fatalf("epoch zero commit: %v", err)
	}
	if got := orderer.CurrentEpoch(); got != 1 {
		t.Fatalf("epoch did not advance after first checkpoint: got %d, want 1", got)
	}
	beforePending, beforeHeight, beforeEpoch := orderer.PendingCount(1), log.Height(), orderer.CurrentEpoch()

	err := orderer.SubmitCommit(InstanceCommit{
		InstanceID:  0,
		LocalHeight: 0,
		Rank:        0,
		Epoch:       1,
		BlockHash:   []byte("epoch-1-reuse"),
	})
	if err == nil {
		t.Fatal("cross-epoch rank reuse with a different hash was accepted")
	}
	if got := orderer.PendingCount(1); got != beforePending {
		t.Fatalf("rejected rank reuse changed pending state: got %d, want %d", got, beforePending)
	}
	if got := log.Height(); got != beforeHeight {
		t.Fatalf("rejected rank reuse changed committed prefix: got %d, want %d", got, beforeHeight)
	}
	if got := orderer.CurrentEpoch(); got != beforeEpoch {
		t.Fatalf("rejected rank reuse changed epoch: got %d, want %d", got, beforeEpoch)
	}
}
