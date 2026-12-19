package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"evolvbft/evolvbft/types"
)

// This fixture tests the independent byte verifier. It is not evidence that
// the protocol generated these statements or that a node executed a prefix.
func migrationVerifierFixture(t *testing.T) (MigrationOriginV3, map[uint64]ed25519.PrivateKey) {
	t.Helper()
	keys := map[uint64]ed25519.PrivateKey{}
	origin := MigrationOriginV3{Version: 3, Faults: 1, ControlFaults: 1,
		FirstRank: 2, SourceVersion: 1, Policy: 1, Generation: 1,
		Contract: bytes.Repeat([]byte{1}, 32), Consumers: []string{"executor", "router"},
		ControlDomain: types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 10},
		ControlKeys:   map[uint64][]byte{}}
	for lane := uint64(0); lane < 2; lane++ {
		origin.LeaderOrder = append(origin.LeaderOrder, []uint64{0, 1, 2, 3})
		origin.LeaderOffsets = append(origin.LeaderOffsets, lane)
		origin.Domains = append(origin.Domains, types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: lane})
		origin.DataKeys = append(origin.DataKeys, map[uint64][]byte{})
		for id := uint64(0); id < 4; id++ {
			if keys[id] == nil {
				_, private, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keys[id] = private
			}
			origin.DataKeys[lane][id] = bytes.Clone(keys[id].Public().(ed25519.PublicKey))
		}
	}
	for id := uint64(100); id < 104; id++ {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[id], origin.ControlKeys[id] = private, public
	}
	return origin, keys
}

func migrationTestSign(t *testing.T, private ed25519.PrivateKey, node uint64, domain types.SigningDomain, purpose types.SigningPurpose, payload []byte) types.DomainSignature {
	t.Helper()
	wire, err := types.DomainSigningBytes(domain, purpose, payload)
	if err != nil {
		t.Fatal(err)
	}
	return types.DomainSignature{SignerID: node, Domain: domain, Purpose: purpose, Signature: ed25519.Sign(private, wire)}
}

func migrationTestReports(t *testing.T, origin MigrationOriginV3, keys map[uint64]ed25519.PrivateKey, mutate func(*MigrationLaneReportV3)) [][]MigrationSignedBodyV3 {
	t.Helper()
	lists := make([][]MigrationSignedBodyV3, len(origin.Domains))
	for lane, domain := range origin.Domains {
		for id := uint64(0); id < 3; id++ {
			report := MigrationLaneReportV3{Version: 3, Attempt: bytes.Repeat([]byte{2}, 32), Contract: origin.Contract,
				Domain: domain, Node: id, TargetView: types.ViewIDFromUint64(1), History: []byte("[]")}
			if mutate != nil {
				mutate(&report)
			}
			body, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			lists[lane] = append(lists[lane], MigrationSignedBodyV3{Body: body,
				Signature: migrationTestSign(t, keys[id], id, domain, types.SigningPurposeMigrationReportV3, body)})
		}
	}
	return lists
}

func TestMigrationV3ReportDoesNotAuthenticateOpaqueHistory(t *testing.T) {
	origin, keys := migrationVerifierFixture(t)
	for name, mutate := range map[string]func(*MigrationLaneReportV3){
		"unparseable":       func(r *MigrationLaneReportV3) { r.History = []byte("not original history") },
		"zero-target":       func(r *MigrationLaneReportV3) { r.TargetView = types.ViewID{} },
		"unproved-consumed": func(r *MigrationLaneReportV3) { r.ConsumedHeight = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			if VerifyMigrationReports(origin, bytes.Repeat([]byte{2}, 32), migrationTestReports(t, origin, keys, mutate)) == nil {
				t.Fatal("incomplete original report authorized migration")
			}
		})
	}
}

func TestMigrationV3CompleteInitialReportAndOriginalSchedule(t *testing.T) {
	origin, keys := migrationVerifierFixture(t)
	if err := VerifyMigrationReports(origin, bytes.Repeat([]byte{2}, 32), migrationTestReports(t, origin, keys, nil)); err != nil {
		t.Fatal(err)
	}
	proof := migrationTestDecision(t, origin, keys, false)
	if err := VerifyMigrationLaneDecision(origin, 0, proof); err != nil {
		t.Fatal(err)
	}
	origin.LeaderOrder[0] = []uint64{1, 0, 2, 3}
	if VerifyMigrationLaneDecision(origin, 0, proof) == nil {
		t.Fatal("a sorted substitute schedule authorized original proposals")
	}
}

func migrationTestDecision(t *testing.T, origin MigrationOriginV3, keys map[uint64]ed25519.PrivateKey, business bool) MigrationLaneDecisionV3 {
	t.Helper()
	domain := origin.Domains[0]
	proof := MigrationLaneDecisionV3{}
	parent := make([]byte, 32)
	var previous *types.QuorumCertificate
	for i := uint64(0); i < 4; i++ {
		var data []byte
		if business && i == 0 {
			data = []byte("business must not become a terminal empty")
		}
		block := types.NewBlockForDomain(i+1, parent, data, i+1, domain, i%4, int64(2*(i+1)), previous, nil)
		message := &types.Message{Type: types.MsgProposal, SenderID: i % 4, View: i + 1, ViewID: block.GetViewID(),
			DeploymentVersion: domain.DeploymentVersion, ConfigID: domain.ConfigID, Epoch: domain.Epoch, Lane: 0,
			Instance: 0, BarrierView: i + 1, BarrierViewID: block.GetViewID(), Block: block}
		payload, _ := message.SigningBytes()
		message.Signature = migrationTestSign(t, keys[i%4], i%4, domain, types.SigningPurposeProposal, payload).Signature
		proof.Proposals = append(proof.Proposals, message)
		if i < 3 {
			qc := types.NewQuorumCertificateForDomain(block.Hash, block.GetViewID(), domain, types.PhasePrepare)
			qc.Signatures = map[uint64][]byte{}
			payload, _ := types.QCSigningBytesForDomain(block.Hash, block.GetViewID(), domain)
			for id := uint64(0); id < 3; id++ {
				qc.Signatures[id] = migrationTestSign(t, keys[id], id, domain, types.SigningPurposeVote, payload).Signature
			}
			qc.NumSignatures = 3
			proof.QCs = append(proof.QCs, qc)
			previous = qc
		}
		parent = block.Hash
	}
	return proof
}

func TestMigrationV3TerminalMustBeEmpty(t *testing.T) {
	origin, keys := migrationVerifierFixture(t)
	if VerifyMigrationLaneDecision(origin, 0, migrationTestDecision(t, origin, keys, false)) != nil {
		t.Fatal("valid original empty decision rejected")
	}
	if VerifyMigrationLaneDecision(origin, 0, migrationTestDecision(t, origin, keys, true)) == nil {
		t.Fatal("business terminal accepted as empty")
	}
}

func migrationTestControl(t *testing.T, origin MigrationOriginV3, keys map[uint64]ed25519.PrivateKey, height uint64, body MigrationControlBodyV3) MigrationControlRecordV3 {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r := MigrationControlRecordV3{Height: height, Domain: origin.ControlDomain, Type: "migration_evidence_v3", Payload: raw}
	for id := uint64(100); id < 103; id++ {
		r.Prepare = append(r.Prepare, migrationTestSign(t, keys[id], id, r.Domain, types.SigningPurposeGBCPrepare, MigrationControlPrepareDigest(r)))
		r.Commit = append(r.Commit, migrationTestSign(t, keys[id], id, r.Domain, types.SigningPurposeGBCCommit, MigrationControlCommitDigest(r)))
	}
	return r
}

// This creates externally signed verification fixtures, not native proposal
// generation, local execution, minimum service or a completed migration.
func migrationTestCut(t *testing.T, origin MigrationOriginV3, keys map[uint64]ed25519.PrivateKey) (FullMigrationCut, []MigrationControlRecordV3) {
	t.Helper()
	body := MigrationControlBodyV3{Version: 3, Phase: "carry-intent", Attempt: bytes.Repeat([]byte{2}, 32), SourceVersion: origin.SourceVersion,
		Policy: origin.Policy, Generation: origin.Generation, Contract: origin.Contract, Successor: bytes.Repeat([]byte{4}, 32), Reports: migrationTestReports(t, origin, keys, nil)}
	carry := migrationTestControl(t, origin, keys, 1, body)
	body.Phase, body.Previous = "candidate-auth", MigrationControlIDV3(carry)
	candidate := migrationTestControl(t, origin, keys, 2, body)
	cut := FullMigrationCut{FormatVersion: 3, Attempt: body.Attempt, SourceVersion: origin.SourceVersion, PolicyVersion: origin.Policy,
		Generation: origin.Generation, SuccessorDigest: body.Successor, AnchorSlot: 4, AnchorPurpose: "full-prefix-cut", FirstRank: 2, Height: 5, SuccessorStart: 12}
	var histories [][]*types.Message
	for lane, domain := range origin.Domains {
		terminal := uint64(lane + 1)
		var messages []*types.Message
		var qcs []*types.QuorumCertificate
		var previous *types.QuorumCertificate
		parent := make([]byte, 32)
		for h := uint64(1); h <= terminal+3; h++ {
			id := origin.LeaderOrder[lane][(h-1+origin.LeaderOffsets[lane])%uint64(len(origin.LeaderOrder[lane]))]
			b := types.NewBlockForDomain(h, parent, nil, h, domain, id, int64(2*h+uint64(lane)), previous, nil)
			m := &types.Message{Type: types.MsgProposal, SenderID: id, View: h, ViewID: b.GetViewID(), DeploymentVersion: domain.DeploymentVersion,
				ConfigID: domain.ConfigID, Epoch: domain.Epoch, Lane: uint64(lane), Instance: uint64(lane), BarrierView: h, BarrierViewID: b.GetViewID(), Block: b}
			payload, _ := m.SigningBytes()
			m.Signature = migrationTestSign(t, keys[id], id, domain, types.SigningPurposeProposal, payload).Signature
			messages = append(messages, m)
			if h < terminal+3 {
				qc := types.NewQuorumCertificateForDomain(b.Hash, b.GetViewID(), domain, types.PhasePrepare)
				payload, _ := types.QCSigningBytesForDomain(b.Hash, b.GetViewID(), domain)
				for actor := uint64(0); actor < 3; actor++ {
					qc.AddSignature(actor, migrationTestSign(t, keys[actor], actor, domain, types.SigningPurposeVote, payload).Signature)
				}
				qcs, previous = append(qcs, qc), qc
			}
			parent = b.Hash
		}
		histories = append(histories, messages)
		proof := MigrationLaneDecisionV3{Proposals: messages[terminal-1:], QCs: qcs[terminal-1:]}
		proofRaw, _ := json.Marshal(proof)
		historyRaw, _ := json.Marshal(messages)
		cut.Lanes = append(cut.Lanes, FullCutLane{Domain: domain, TerminalHeight: terminal, ConsumedMapping: FullCutMappingDigest(nil), TerminalProof: proofRaw, SupportHistory: historyRaw})
	}
	for rank := cut.FirstRank; rank < cut.SuccessorStart; rank++ {
		lane, h := rank%2, rank/2
		p := FullCutPosition{Rank: rank, Height: h, Domain: origin.Domains[lane]}
		if h <= uint64(len(histories[lane])) {
			p.BlockHash = histories[lane][h-1].Block.Hash
		} else {
			p.BlockHash = types.OrderedNoOpHash(rank, lane, h)
		}
		if h > cut.Lanes[lane].TerminalHeight {
			p.EmptyAuthorization = MigrationDigest("authorized-empty/v3", struct {
				Candidate []byte
				Domain    types.SigningDomain
				Height    uint64
			}{MigrationControlIDV3(candidate), p.Domain, p.Height})
		}
		cut.Positions = append(cut.Positions, p)
	}
	cut.RankMapDigest = FullCutMappingDigest(cut.Positions)
	return cut, migrationTestCutControls(t, origin, keys, cut, []MigrationControlRecordV3{carry, candidate})
}

func migrationTestCutControls(t *testing.T, origin MigrationOriginV3, keys map[uint64]ed25519.PrivateKey, cut FullMigrationCut, prefix []MigrationControlRecordV3) []MigrationControlRecordV3 {
	t.Helper()
	var candidate MigrationControlBodyV3
	if strictMigrationJSON(prefix[1].Payload, &candidate) != nil {
		t.Fatal("candidate fixture")
	}
	body := candidate
	body.Phase, body.Previous, body.Reports, body.Cut = "cut-auth", MigrationControlIDV3(prefix[1]), nil, &cut
	selected := migrationTestControl(t, origin, keys, 3, body)
	body.Phase, body.Previous, body.Cut, body.Task = "anchor", MigrationControlIDV3(selected), nil, MigrationDigest("full-cut-task/v3", cut)
	anchor := migrationTestControl(t, origin, keys, 4, body)
	return []MigrationControlRecordV3{prefix[0], prefix[1], selected, anchor}
}

func TestMigrationV3CutOriginalMappingAndBinding(t *testing.T) {
	origin, keys := migrationVerifierFixture(t)
	cut, controls := migrationTestCut(t, origin, keys)
	verified, err := VerifyAuthenticatedFullCutV3(origin, cut, controls)
	if err != nil {
		t.Fatal("independent original evidence verification", err)
	}
	returned, err := verified.Cut()
	if err != nil {
		t.Fatal(err)
	}
	returned.Positions[0].BlockHash[0] ^= 1
	again, _ := verified.Cut()
	if bytes.Equal(again.Positions[0].BlockHash, returned.Positions[0].BlockHash) {
		t.Fatal("caller mutated verified cut")
	}
	for name, mutate := range map[string]func(*FullMigrationCut){
		"invented-empty-identity": func(c *FullMigrationCut) {
			p := &c.Positions[len(c.Positions)-2]
			p.BlockHash = MigrationDigest("authorized-empty-position/v3", p.EmptyAuthorization)
		},
		"unknown-empty":     func(c *FullMigrationCut) { c.Positions[len(c.Positions)-2].EmptyAuthorization = nil },
		"replaced-original": func(c *FullMigrationCut) { c.Positions[0].BlockHash[0] ^= 1 },
		"replaced-consumed": func(c *FullMigrationCut) { c.Lanes[0].ConsumedMapping[0] ^= 1 },
		"wrong-trigger":     func(c *FullMigrationCut) { c.Lanes[1].TerminalHeight++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := copyFullCut(cut)
			mutate(&changed)
			changed.RankMapDigest = FullCutMappingDigest(changed.Positions)
			reissued := migrationTestCutControls(t, origin, keys, changed, controls[:2])
			if _, err := VerifyAuthenticatedFullCutV3(origin, changed, reissued); err == nil {
				t.Fatal("originally signed but semantically invalid cut accepted")
			}
		})
	}
}
