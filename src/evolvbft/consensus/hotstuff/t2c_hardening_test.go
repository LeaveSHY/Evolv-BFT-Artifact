package hotstuff

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func TestT2CRankConflictAndGapFailClosed(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	store := storage.NewStorageManagerWithDomain(44, domain)
	bt := NewBlockTreeWithDomain(store, NewExecutor(types.NewValidatorSet(1, map[uint64]*types.Validator{
		0: {ID: 0, Power: 1, IsActive: true},
	})), domain)
	bt.SetRankLayout(0, 2)

	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	b1 := types.NewBlockForDomain(1, bytes.Repeat([]byte{0}, 32), []byte("b1"), 1, domain, 0, 2, genesisQC, nil)
	if err := processBlockForTest(bt, b1); err != nil {
		t.Fatal(err)
	}
	fork := types.NewBlockForDomain(1, bytes.Repeat([]byte{0}, 32), []byte("fork"), 2, domain, 0, 2, genesisQC, nil)
	if err := bt.ProcessBlock(fork); err == nil {
		t.Fatal("same-rank different-hash block was accepted")
	}
	qc := types.NewQuorumCertificateForDomain(b1.Hash, 1, domain, types.PhasePrepare)
	gap := types.NewBlockForDomain(2, b1.Hash, []byte("gap"), 3, domain, 0, 6, qc, nil)
	if err := bt.ProcessBlock(gap); err == nil {
		t.Fatal("rank/height gap was accepted")
	}
}

func TestT2CNodeStateLeaseRejectsSecondHandle(t *testing.T) {
	dataDir := t.TempDir()
	first, err := AcquireNodeStateLease(dataDir, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	second, err := AcquireNodeStateLease(dataDir, 7)
	if err == nil || second != nil {
		t.Fatalf("second node-state handle was accepted: lease=%v err=%v", second, err)
	}
}

func TestNodeStateLeaseRejectsSecondProcessAndReleasesAfterExit(t *testing.T) {
	dataDir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=TestNodeStateLeaseHelper", "-test.v=false")
	cmd.Env = append(os.Environ(), "EVOLVBFT_NODE_LEASE_HELPER=1", "EVOLVBFT_NODE_LEASE_DIR="+dataDir)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		if scanner.Scan() {
			ready <- scanner.Text()
			return
		}
		ready <- ""
	}()
	select {
	case line := <-ready:
		if line != "READY" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatalf("lease helper did not acquire the OS lock: %q", line)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("timed out waiting for lease helper")
	}
	second, err := AcquireNodeStateLease(dataDir, 7)
	if err == nil || second != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("second process acquired the node-state lease: lease=%v err=%v", second, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	third, err := AcquireNodeStateLease(dataDir, 7)
	if err != nil {
		t.Fatal(fmt.Errorf("lease was not released after owner exit: %w", err))
	}
	if err := third.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNodeStateLeaseHelper(t *testing.T) {
	if os.Getenv("EVOLVBFT_NODE_LEASE_HELPER") != "1" {
		return
	}
	lease, err := AcquireNodeStateLease(os.Getenv("EVOLVBFT_NODE_LEASE_DIR"), 7)
	if err != nil {
		fmt.Fprintln(os.Stdout, "ERROR")
		os.Exit(2)
	}
	defer lease.Close()
	fmt.Fprintln(os.Stdout, "READY")
	time.Sleep(30 * time.Second)
}
