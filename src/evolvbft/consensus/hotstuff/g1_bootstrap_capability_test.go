package hotstuff

import (
	"testing"

	"evolvbft/evolvbft/types"
)

func TestG1RemoteCanonicalNilJustifyBootstrapCannotMutate(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	block := types.NewBlockForDomain(
		1,
		make([]byte, 32),
		[]byte("remote-bootstrap-without-capability"),
		1,
		domain,
		engine.pacemaker.GetLeader(1),
		int64(engine.rankState.ExpectedRank(1)),
		nil,
		nil,
	)

	if err := engine.blockTree.processBootstrapBlock(block, nil); err == nil {
		t.Fatal("caller-supplied nil-Justify bootstrap reached the mutation path")
	}
	if engine.storage.HasBlock(block.Hash) {
		t.Fatal("rejected caller-supplied bootstrap polluted storage")
	}
}

func TestG1RemoteCanonicalNilJustifyProposalIsRejected(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	block := types.NewBlockForDomain(
		1,
		make([]byte, 32),
		[]byte("remote-canonical-nil-justify"),
		1,
		domain,
		engine.pacemaker.GetLeader(1),
		int64(engine.rankState.ExpectedRank(1)),
		nil,
		nil,
	)

	engine.handleProposal(block)

	if engine.storage.HasBlock(block.Hash) {
		t.Fatal("remote nil-Justify proposal polluted storage")
	}
	if got := engine.GetRejectedStats()["proposal_missing_bootstrap_capability"]; got != 1 {
		t.Fatalf("expected bootstrap capability rejection, got %v", engine.GetRejectedStats())
	}
}
