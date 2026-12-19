package hotstuff

import (
	"testing"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/consensus/viewchange"
	"evolvbft/evolvbft/types"
)

func TestG1InitialTimeoutOmitsUnsignedAnchorFromTC(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.vcm = viewchange.NewViewChangeManager(engine.nodeID, 0, func() uint64 { return 1 })
	formed := make(chan *types.TimeoutCertificate, 1)
	engine.vcm.OnTCFormed(func(tc *types.TimeoutCertificate) { formed <- tc })

	// The harness has no network. broadcastTimeoutVote should still construct
	// the local timeout/TC state before the expected publish failure; recover
	// that test-only transport panic so the local certificate can be checked.
	func() {
		defer func() { _ = recover() }()
		engine.broadcastTimeoutVote(engine.pacemaker.GetCurrentView())
	}()

	select {
	case tc := <-formed:
		if tc.HighestQC != nil {
			t.Fatalf("initial timeout TC carried unsigned trusted anchor as HighestQC: %+v", tc.HighestQC)
		}
	default:
		t.Fatal("initial timeout did not form a local TC")
	}
}

func TestG1InitialTimeoutTCWithNoHighestQCIsVerifiableAndBuildsNewView(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	engine.vcm = viewchange.NewViewChangeManager(engine.nodeID, 0, func() uint64 { return engine.valSet.QuorumSize })
	view := engine.pacemaker.GetCurrentView()
	var tc *types.TimeoutCertificate
	for _, voterID := range []uint64{1, 2, 3} {
		vote := &types.TimeoutVote{
			View:              view,
			DeploymentVersion: 1,
			Epoch:             1,
			ConfigID:          1,
			Lane:              0,
			VoterID:           voterID,
		}
		vote.Signature = crypto.Sign(types.TimeoutSigningBytes(view, 1, 1, 0), keypairs[voterID].PrivateKey)
		tc = engine.vcm.HandleTimeoutVote(vote)
	}
	if tc == nil {
		t.Fatal("expected initial no-HighestQC timeout votes to form a TC")
	}
	if tc.HighestQC != nil {
		t.Fatalf("initial no-HighestQC TC unexpectedly carried HighestQC: %+v", tc.HighestQC)
	}
	if !engine.verifyTC(tc) {
		t.Fatal("TC without an optional HighestQC failed cryptographic verification")
	}
	if msg := engine.newTCBackedNewViewMessage(tc); msg == nil || msg.TC != tc || msg.View != view+1 {
		t.Fatalf("TC without HighestQC did not produce a usable NewView: %+v", msg)
	}
}
