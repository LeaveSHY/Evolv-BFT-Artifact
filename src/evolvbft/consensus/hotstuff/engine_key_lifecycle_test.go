package hotstuff

import (
	"bytes"
	"testing"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func secureVoteForTest(t *testing.T, signer crypto.ConsensusSigner, blockHash []byte, view uint64) *types.Vote {
	t.Helper()
	var blockID types.Hash
	copy(blockID[:], blockHash)
	domain := signer.Domain()
	payload, err := types.VoteSigningBytesForDomain(blockID, view, domain)
	if err != nil {
		t.Fatal(err)
	}
	domainSignature, err := signer.Sign(types.SigningPurposeVote, payload)
	if err != nil {
		t.Fatal(err)
	}
	return &types.Vote{
		BlockID:           blockID,
		View:              view,
		DeploymentVersion: domain.DeploymentVersion,
		Epoch:             domain.Epoch,
		ConfigID:          domain.ConfigID,
		Lane:              domain.Lane,
		Author:            signer.PublicKey(),
		Signature:         domainSignature.Signature,
	}
}

func secureEngineVoteHarness(t *testing.T) (*Engine, map[uint64]*types.Keypair, *crypto.KeyRegistry, map[uint64]crypto.ConsensusSigner) {
	t.Helper()
	engine, keypairs := buildEngineVoteHarness(t)
	domain := types.SigningDomain{DeploymentVersion: 7, ConfigID: 1, Epoch: 1, Lane: 0}
	registry := crypto.NewKeyRegistry(nil)
	signers := make(map[uint64]crypto.ConsensusSigner, len(keypairs))
	for id, keypair := range keypairs {
		if err := registry.InstallGenesis(id, domain, keypair.PublicKey); err != nil {
			t.Fatalf("install key %d: %v", id, err)
		}
		signer, err := crypto.NewEd25519ConsensusSigner(id, domain, keypair.PrivateKey)
		if err != nil {
			t.Fatalf("build signer %d: %v", id, err)
		}
		signers[id] = signer
	}
	engine.deploymentVersion = domain.DeploymentVersion
	engine.consensusSigner = signers[0]
	engine.keyRegistry = registry
	safetyStore := NewMemoryConsensusSafetyStore()
	safetyState, err := safetyStore.InitializeGenesis(engine.nodeID, domain)
	if err != nil {
		t.Fatalf("initialize safety state: %v", err)
	}
	if err := engine.blockTree.AttachConsensusSafetyStore(safetyStore, engine.nodeID, *safetyState); err != nil {
		t.Fatalf("attach safety state: %v", err)
	}
	engine.consensusSafetyStore = safetyStore
	engine.allowLegacyExperimentKeys = false
	return engine, keypairs, registry, signers
}

func TestSecureEngineAcceptsDomainBoundVoteIncludingIdentityZero(t *testing.T) {
	engine, _, _, signers := secureEngineVoteHarness(t)
	vote := secureVoteForTest(t, signers[1], []byte("secure-vote"), 1)
	engine.handleVote(vote)
	if len(engine.voteCollectors) != 1 {
		t.Fatalf("domain-bound vote was not admitted to a collector: rejections=%v", engine.GetRejectedStats())
	}

	identityZeroVote := secureVoteForTest(t, signers[0], []byte("identity-zero-vote"), 1)
	engine.handleVote(identityZeroVote)
	identityZeroCollectorKey := engine.collectorKey(
		identityZeroVote.View,
		identityZeroVote.Epoch,
		identityZeroVote.ConfigID,
		identityZeroVote.Lane,
		identityZeroVote.BlockID[:],
	)
	if _, ok := engine.voteCollectors[identityZeroCollectorKey]; !ok {
		t.Fatalf("domain-bound vote from validator identity zero was not admitted: rejections=%v", engine.GetRejectedStats())
	}
}

func TestSecureEngineResolvesVoteAuthorFromDomainRegistry(t *testing.T) {
	engine, _, _, signers := secureEngineVoteHarness(t)
	profileKey, err := crypto.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	engine.valSet.Validators[1].PublicKey = append(types.PublicKey(nil), profileKey.PublicKey...)
	if bytes.Equal(engine.valSet.Validators[1].PublicKey, signers[1].PublicKey()) {
		t.Fatal("test requires distinct validator-profile and lane consensus keys")
	}
	vote := secureVoteForTest(t, signers[1], []byte("domain-registry-author"), 1)
	engine.handleVote(vote)
	if len(engine.voteCollectors) != 1 {
		t.Fatalf("domain-registry vote author was not admitted: rejections=%v", engine.GetRejectedStats())
	}
}

func TestSecureEngineRejectsRetainedCuredKeyVote(t *testing.T) {
	engine, _, registry, signers := secureEngineVoteHarness(t)
	domain := signers[1].Domain()
	if err := registry.MarkCompromised(1, domain); err != nil {
		t.Fatal(err)
	}
	if err := registry.ReleaseToCured(1, domain); err != nil {
		t.Fatal(err)
	}
	vote := secureVoteForTest(t, signers[1], []byte("retained-cured-key"), 1)
	engine.handleVote(vote)
	if engine.GetRejectedStats()["invalid_vote_signature"] != 1 {
		t.Fatalf("retained cured key was not fenced: %v", engine.GetRejectedStats())
	}
}

func TestSecureEngineRejectsCrossDeploymentVote(t *testing.T) {
	engine, keypairs, _, _ := secureEngineVoteHarness(t)
	wrongDomain := types.SigningDomain{DeploymentVersion: 8, ConfigID: 1, Epoch: 1, Lane: 0}
	wrongSigner, err := crypto.NewEd25519ConsensusSigner(1, wrongDomain, keypairs[1].PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	engine.handleVote(secureVoteForTest(t, wrongSigner, []byte("cross-deployment"), 1))
	if engine.GetRejectedStats()["vote_deployment_mismatch"] != 1 {
		t.Fatalf("cross-deployment vote was not rejected: %v", engine.GetRejectedStats())
	}
}

func TestSecureEngineFailsClosedWithoutSuccessorDomainSigner(t *testing.T) {
	engine, _, _, signers := secureEngineVoteHarness(t)
	var blockID types.Hash
	copy(blockID[:], []byte("successor-domain"))
	successor := signers[0].Domain()
	successor.ConfigID = 2
	successor.Epoch = 2
	if _, err := engine.newConsensusVote(blockID, 2, successor, nil); err == nil {
		t.Fatal("old-domain signer authorized a successor-domain vote")
	}

	engine.consensusSigner = nil
	engine.keyRegistry = nil
	engine.allowLegacyExperimentKeys = false
	if _, err := engine.newConsensusVote(blockID, 1, signers[0].Domain(), nil); err == nil {
		t.Fatal("production mode silently fell back to the embedded private key")
	}
}
