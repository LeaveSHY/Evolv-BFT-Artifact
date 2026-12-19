package hotstuff

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

const (
	g3bReleaseWorkerEnv = "EVOLVBFT_G3B_STARTUP_RELEASE_WORKER"
	g3bReleaseStateEnv  = "EVOLVBFT_G3B_STARTUP_RELEASE_STATE"
	g3bReleaseCutEnv    = "EVOLVBFT_G3B_STARTUP_RELEASE_CUT"
)

type g3bReleaseCut struct {
	name            string
	wantPermit      bool
	wantPermitErr   error
	wantStrictErr   error
	wantFence       string
	wantInFlight    bool
	wantVotingFence bool
}

// g3bRequiredReleaseArtifacts names only journals that the selected finite
// cut is expected to have created. Constructors intentionally do not create
// empty WALs, so a startup-only cut has no orderer journal yet.
func g3bRequiredReleaseArtifacts(cut g3bReleaseCut) []string {
	artifacts := []string{"lane-0-safety.wal"}
	switch cut.name {
	case "startup-decision-after-append", "voting-enable-before", "voting-enable-after":
		artifacts = append(artifacts, "startup-decision.wal")
	case "publication-before", "publication-after":
		artifacts = append(artifacts, "startup-decision.wal", "global-orderer.wal")
	}
	return artifacts
}

// TestG3BStartupDecisionVotingPublicationCrashCuts exercises the release
// boundaries in independent child processes.  The child is killed after a
// durable checkpoint, then all journals are reopened by the parent.  This is
// deliberately a finite process-crash test: it does not claim power-loss or
// hardware fsync semantics.
func TestG3BStartupDecisionVotingPublicationCrashCuts(t *testing.T) {
	cuts := []g3bReleaseCut{
		{
			name:            "startup-decision-before-append",
			wantPermit:      false,
			wantPermitErr:   ErrStartupDecisionNotDurable,
			wantVotingFence: true,
		},
		{
			name:       "startup-decision-after-append",
			wantPermit: true,
			// The V1 compatibility record is durably reloadable, but it is not
			// an application-bound V2 capability that can release a strict
			// engine after restart.
			wantStrictErr:   ErrStartupReleasePermitRequired,
			wantVotingFence: true,
		},
		{
			name:            "voting-enable-before",
			wantPermit:      true,
			wantStrictErr:   ErrStartupReleasePermitRequired,
			wantVotingFence: true,
		},
		{
			name:            "voting-enable-after",
			wantPermit:      true,
			wantStrictErr:   ErrStartupReleasePermitRequired,
			wantVotingFence: true,
		},
		{
			name:            "publication-before",
			wantPermit:      true,
			wantStrictErr:   ErrStartupReleasePermitRequired,
			wantVotingFence: true,
		},
		{
			name:            "publication-after",
			wantPermit:      false,
			wantPermitErr:   ErrStartupDecisionVector,
			wantFence:       "orderer-in-flight",
			wantInFlight:    true,
			wantVotingFence: true,
		},
	}

	for _, cut := range cuts {
		cut := cut
		t.Run(cut.name, func(t *testing.T) {
			stateDir := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestG3BStartupDecisionVotingPublicationCrashWorker$", "-test.v=false")
			cmd.Env = append(os.Environ(),
				g3bReleaseWorkerEnv+"=1",
				g3bReleaseStateEnv+"="+stateDir,
				g3bReleaseCutEnv+"="+cut.name,
			)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waitForCut := make(chan string, 1)
			go func() {
				scanner := bufio.NewScanner(stdout)
				if scanner.Scan() {
					waitForCut <- scanner.Text()
					return
				}
				waitForCut <- ""
			}()
			select {
			case marker := <-waitForCut:
				want := "G3B-RELEASE-CUT:" + cut.name
				if marker != want {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					t.Fatalf("worker marker=%q, want %q; stderr=%s", marker, want, stderr.String())
				}
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				t.Fatalf("timed out waiting for %s worker checkpoint; stderr=%s", cut.name, stderr.String())
			}
			// The worker deliberately remains blocked after the selected cut.  A
			// process kill models the crash boundary; any non-zero Wait result is
			// therefore expected here.
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Wait(); err == nil {
				t.Fatalf("worker unexpectedly exited before the parent crash cut: stderr=%s", stderr.String())
			}
			for _, required := range g3bRequiredReleaseArtifacts(cut) {
				if _, statErr := os.Stat(filepath.Join(stateDir, required)); statErr != nil {
					t.Fatalf("red G3-B evidence gap: child did not leave %s: %v", required, statErr)
				}
			}

			vector, decisionStore, engine := g3bReloadReleaseState(t, stateDir, cut)
			if decisionStore == nil {
				t.Fatal("release state did not open a startup-decision store")
			}
			permitErr := decisionStore.VerifyReleasePermit(vector)
			gotPermit := permitErr == nil
			if gotPermit != cut.wantPermit {
				t.Fatalf("durable permit=%v (err=%v), want %v for cut %s", gotPermit, permitErr, cut.wantPermit, cut.name)
			}
			if cut.wantPermitErr != nil && !errors.Is(permitErr, cut.wantPermitErr) {
				t.Fatalf("permit error=%v, want errors.Is(..., %v) for cut %s", permitErr, cut.wantPermitErr, cut.name)
			}
			decision := ReconcileCertifiedStartup(vector)
			if cut.wantFence != "" {
				if decision.Ready || decision.FenceCode != cut.wantFence {
					t.Fatalf("restart reconciliation=%+v, want fence %q for cut %s", decision, cut.wantFence, cut.name)
				}
			} else if !decision.Ready {
				t.Fatalf("restart reconciliation unexpectedly fenced for cut %s: %+v", cut.name, decision)
			}
			if (vector.Orderer.InFlight != nil) != cut.wantInFlight {
				t.Fatalf("orderer in-flight=%v, want %v for cut %s: %+v", vector.Orderer.InFlight != nil, cut.wantInFlight, cut.name, vector.Orderer)
			}
			if gotFence := engine.VotingFenced(); gotFence != cut.wantVotingFence {
				t.Fatalf("restart voting fence=%v, want %v for cut %s", gotFence, cut.wantVotingFence, cut.name)
			}
		})
	}
}

// TestG3BStartupDecisionVotingPublicationCrashWorker is a test-only child
// process.  It never participates in production startup wiring.
func TestG3BStartupDecisionVotingPublicationCrashWorker(t *testing.T) {
	if os.Getenv(g3bReleaseWorkerEnv) != "1" {
		return
	}
	stateDir := os.Getenv(g3bReleaseStateEnv)
	cut := os.Getenv(g3bReleaseCutEnv)
	if stateDir == "" || cut == "" {
		g3bReleaseWorkerFatal("missing state directory or cut")
	}

	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	safety, err := NewFileConsensusSafetyStore(filepath.Join(stateDir, "lane-0-safety.wal"))
	if err != nil {
		g3bReleaseWorkerFatal("open safety journal: %v", err)
	}
	state, err := safety.InitializeGenesis(7, domain)
	if err != nil {
		g3bReleaseWorkerFatal("initialize safety journal: %v", err)
	}
	ordererPath := filepath.Join(stateDir, "global-orderer.wal")
	orderer, err := NewDurableGlobalOrdererV3(1, time.Millisecond, ordererPath)
	if err != nil {
		g3bReleaseWorkerFatal("open orderer journal: %v", err)
	}
	decisionPath := filepath.Join(stateDir, "startup-decision.wal")
	decisions, err := NewFileStartupDecisionStore(decisionPath)
	if err != nil {
		g3bReleaseWorkerFatal("open startup-decision journal: %v", err)
	}
	vector := g3bReleaseVectorFromState(*state, orderer.RecoverySnapshot())
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		g3bReleaseWorkerFatal("genesis startup vector unexpectedly fenced: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV1(vector, decision)
	if err != nil {
		g3bReleaseWorkerFatal("construct startup decision: %v", err)
	}

	if cut == "startup-decision-before-append" {
		g3bReleaseCheckpoint(cut)
	}
	if err := decisions.Append(record); err != nil {
		g3bReleaseWorkerFatal("append startup decision: %v", err)
	}
	loaded, err := decisions.Load()
	if err != nil || loaded == nil {
		g3bReleaseWorkerFatal("reload startup decision: %v", err)
	}
	if err := VerifyStartupReleasePermit(loaded, vector); err != nil {
		g3bReleaseWorkerFatal("verify startup permit: %v", err)
	}
	if cut == "startup-decision-after-append" {
		g3bReleaseCheckpoint(cut)
	}

	// The engine starts fenced in this test-only startup sequence.  The permit
	// is checked before the local voting capability is released.
	engine := NewEngine(7, nil, types.NewValidatorSet(1, map[uint64]*types.Validator{
		7: {ID: 7, Power: 1, IsActive: true},
	}), nil, storage.NewStorageManager(7))
	engine.FenceVoting()
	if cut == "voting-enable-before" {
		g3bReleaseCheckpoint(cut)
	}
	if err := decisions.VerifyReleasePermit(vector); err != nil {
		g3bReleaseWorkerFatal("fresh startup permit verification: %v", err)
	}
	engine.UnfenceVoting()
	if cut == "voting-enable-after" {
		g3bReleaseCheckpoint(cut)
	}

	if cut == "publication-before" || cut == "publication-after" {
		outputHash := bytes.Repeat([]byte{0xB7}, 32)
		output := InstanceOutput{InstanceID: 0, LocalHeight: 1, Rank: 1, BlockHash: outputHash}
		if err := orderer.SubmitCommitted(output); err != nil {
			g3bReleaseWorkerFatal("submit committed output: %v", err)
		}
		if cut == "publication-before" {
			g3bReleaseCheckpoint(cut)
		}
		if _, err := orderer.NextDelivery(context.Background()); err != nil {
			g3bReleaseWorkerFatal("durable publication: %v", err)
		}
		g3bReleaseCheckpoint(cut)
	}

	// Every selected matrix cut must block until the parent kills this process.
	// A timeout protects direct accidental invocation from hanging indefinitely.
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	<-timer.C
}

func g3bReleaseCheckpoint(cut string) {
	_, _ = fmt.Fprintf(os.Stdout, "G3B-RELEASE-CUT:%s\n", cut)
	_ = os.Stdout.Sync()
	select {}
}

func g3bReleaseWorkerFatal(format string, args ...interface{}) {
	_, _ = fmt.Fprintf(os.Stderr, "G3B worker error: "+format+"\n", args...)
	os.Exit(2)
}

func g3bReleaseVectorFromState(state ConsensusSafetyState, orderer GlobalOrdererRecoverySnapshot) StartupRecoveryVector {
	return StartupRecoveryVector{
		// This genesis vector is complete for the one-lane, empty-GBC finite
		// fixture. The non-empty production cross-journal authorities remain
		// outside this test's evidence boundary.
		RequireComplete: true,
		Orderer:         orderer,
		LanePrefixes: []storage.CommittedPrefix{{
			Domain: state.Domain,
			Height: state.LastCommittedHeight,
		}},
		SafetyStates: []ConsensusSafetyState{state},
	}
}

func g3bReloadReleaseState(t *testing.T, stateDir string, cut g3bReleaseCut) (StartupRecoveryVector, *FileStartupDecisionStore, *Engine) {
	t.Helper()
	safety, err := NewFileConsensusSafetyStore(filepath.Join(stateDir, "lane-0-safety.wal"))
	if err != nil {
		t.Fatalf("reopen safety journal: %v", err)
	}
	state, err := safety.Load()
	if err != nil || state == nil {
		t.Fatalf("reload safety state: state=%+v err=%v", state, err)
	}
	orderer, err := NewDurableGlobalOrdererV3(1, time.Millisecond, filepath.Join(stateDir, "global-orderer.wal"))
	if err != nil {
		t.Fatalf("reopen orderer journal: %v", err)
	}
	vector := g3bReleaseVectorFromState(*state, orderer.RecoverySnapshot())
	decisions, err := NewFileStartupDecisionStore(filepath.Join(stateDir, "startup-decision.wal"))
	if err != nil {
		t.Fatalf("reopen startup-decision journal: %v", err)
	}
	// Restart is fenced by default.  The V1 compatibility record may verify
	// against the non-application-bound vector, but a strict engine must reject
	// the no-argument compatibility release and remain fenced.
	engine := NewEngine(7, nil, types.NewValidatorSet(1, map[uint64]*types.Validator{
		7: {ID: 7, Power: 1, IsActive: true},
	}), nil, storage.NewStorageManager(7))
	engine.FenceVoting()
	if err := decisions.VerifyReleasePermit(vector); err == nil {
		releaseErr := engine.UnfenceVoting()
		if cut.wantStrictErr == nil {
			if releaseErr != nil {
				t.Fatalf("strict restart release unexpectedly failed: %v", releaseErr)
			}
		} else if !errors.Is(releaseErr, cut.wantStrictErr) {
			t.Fatalf("strict restart release error=%v, want errors.Is(..., %v) for cut %s", releaseErr, cut.wantStrictErr, cut.name)
		}
	} else if cut.wantStrictErr != nil {
		t.Fatalf("strict restart release was not attempted for cut %s; permit error=%v", cut.name, err)
	} else if vector.Orderer.InFlight == nil {
		// A missing permit is a startup fence even when the underlying vector is
		// internally consistent (the before-append crash cut).
		if !errors.Is(err, ErrStartupDecisionNotDurable) && !errors.Is(err, ErrStartupDecisionVector) {
			t.Fatalf("unexpected startup permit error: %v", err)
		}
	}
	return vector, decisions, engine
}
