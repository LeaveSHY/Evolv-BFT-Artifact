package gbc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// This fixture tests control evidence storage. It is not a signed execution
// genesis, a generated migration authorization or an end-to-end migration.
func originalControlConfig(t *testing.T, id uint64) (NodeConfig, reconfig.MigrationOriginV3, *observedCertifiedSigner, map[uint64]ebcrypto.ConsensusSigner) {
	t.Helper()
	committee, domain, registry, signers := secureGBCFixture(t)
	origin := reconfig.MigrationOriginV3{Version: 3, Faults: 1, ControlDomain: domain, ControlKeys: committee.PublicKeys,
		ControlFaults: 1, Contract: bytes.Repeat([]byte{5}, 32), FirstRank: 2, Policy: 1, Generation: 1, SourceVersion: 1,
		Consumers: []string{"executor", "configuration"}, LeaderOrder: [][]uint64{{0, 1, 2, 3}, {0, 1, 2, 3}}, LeaderOffsets: []uint64{0, 1}}
	for lane := uint64(0); lane < 2; lane++ {
		d := domain
		d.Lane = lane
		origin.Domains = append(origin.Domains, d)
		keys := map[uint64][]byte{}
		for actor := uint64(0); actor < 4; actor++ {
			private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(30 + lane*4 + actor)}, ed25519.SeedSize))
			keys[actor] = private.Public().(ed25519.PublicKey)
		}
		origin.DataKeys = append(origin.DataKeys, keys)
	}
	rules, err := NewOriginalMigrationControlRulesV3(origin)
	if err != nil {
		t.Fatal(err)
	}
	observed := &observedCertifiedSigner{ConsensusSigner: signers[id]}
	cfg := NodeConfig{NodeID: id, Committee: &committee, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		ConsensusSigner: observed, KeyRegistry: registry, RequireCertifiedKeyLifecycle: true,
		OriginalEvidenceRoot: filepath.Join(t.TempDir(), "original-control"), MigrationRules: rules,
		StateSyncAuthorityProvider: CommitteeRotationStateSyncAuthorityProviderFunc(func(CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
			return types.StateSyncAuthorityContextV2{}, errors.New("no rotation authority in control storage fixture")
		})}
	return cfg, origin, observed, signers
}

func TestMigrationV3OriginalControlOriginCannotChangeOrDetach(t *testing.T) {
	cfg, origin, _, _ := originalControlConfig(t, 1)
	store, err := NewFileNodeStateStore(filepath.Join(t.TempDir(), "control.wal"))
	if err != nil {
		t.Fatal(err)
	}
	transports := NewChannelTransportSet(4, 64)
	node, err := NewNodeWithStateStore(cfg, transports[1], store)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := node.propose(EntryCheckpoint, []byte("retained native proposal")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewNodeWithStateStore(cfg, transports[1], store); err != nil {
		t.Fatal("same-context restart", err)
	}
	for _, change := range []string{"contract", "data-keys", "consumers", "detach", "no-rules"} {
		t.Run(change, func(t *testing.T) {
			candidate := cfg
			raw, _ := json.Marshal(origin)
			var altered reconfig.MigrationOriginV3
			_ = json.Unmarshal(raw, &altered)
			switch change {
			case "contract":
				altered.Contract[0] ^= 1
			case "data-keys":
				altered.DataKeys[0][0][0] ^= 1
			case "consumers":
				altered.Consumers[0] = "replacement"
			case "detach":
				candidate.OriginalEvidenceRoot = ""
			case "no-rules":
				candidate.MigrationRules = nil
			}
			if change != "detach" && change != "no-rules" {
				candidate.MigrationRules, err = NewOriginalMigrationControlRulesV3(altered)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := NewNodeWithStateStore(candidate, transports[1], store); err == nil {
				t.Fatal("changed original context accepted")
			}
		})
	}
	legacy := cfg
	legacy.OriginalEvidenceRoot = ""
	legacyStore := NewMemoryNodeStateStore()
	if _, err := NewNodeWithStateStore(legacy, transports[1], legacyStore); err != nil {
		t.Fatal(err)
	}
	if _, err := NewNodeWithStateStore(cfg, transports[1], legacyStore); err == nil {
		t.Fatal("legacy state upgraded in place")
	}
}

func TestMigrationV3OriginalControlReturnsOriginalNativeSignature(t *testing.T) {
	cfg, _, observed, _ := originalControlConfig(t, 1)
	store, err := NewFileNodeStateStore(filepath.Join(t.TempDir(), "control.wal"))
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], store)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := node.propose(EntryCheckpoint, []byte("native original signing path")); err != nil {
		t.Fatal(err)
	}
	entry := node.pending[1].entry
	digest := digestForEntry(entry)
	original := bytes.Clone(node.pending[1].attestations[1].Signature)
	before := observed.calls
	restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], store)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := restarted.signAttestation(AttestationPrepare, digest)
	if err != nil || !bytes.Equal(retry, original) || observed.calls != before {
		t.Fatalf("native exact signature retry: %d/%d %v", observed.calls, before, err)
	}
	items, err := restarted.OriginalControlEvidence()
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]bool{}
	for _, item := range items {
		labels[item.Label] = true
	}
	if !labels["proposal"] || !labels["original-signature"] || !labels["signature"] {
		t.Fatalf("incomplete control evidence: %v", labels)
	}
}

func originalControlNodes(t *testing.T) ([]*Node, []NodeConfig, []*FileNodeStateStore) {
	t.Helper()
	cfg, _, _, signers := originalControlConfig(t, 0)
	transports := NewChannelTransportSet(4, 256)
	var nodes []*Node
	var configs []NodeConfig
	var stores []*FileNodeStateStore
	for actor := uint64(0); actor < 4; actor++ {
		local := cfg
		local.NodeID, local.ConsensusSigner = actor, signers[actor]
		local.OriginalEvidenceRoot = filepath.Join(t.TempDir(), "control-original")
		store, err := NewFileNodeStateStore(filepath.Join(t.TempDir(), "control.wal"))
		if err != nil {
			t.Fatal(err)
		}
		node, err := NewNodeWithStateStore(local, transports[actor], store)
		if err != nil {
			t.Fatal(err)
		}
		nodes, configs, stores = append(nodes, node), append(configs, local), append(stores, store)
	}
	return nodes, configs, stores
}

// Copy actual durable timeout bytes from native local timeout handlers.
func originalControlTimeouts(t *testing.T, nodes []*Node, actors ...uint64) *types.TimeoutCertificate {
	t.Helper()
	first := nodes[actors[0]]
	d := gbcSigningDomain(first.config)
	tc := &types.TimeoutCertificate{MetadataHeight: first.Height(), View: first.CurrentView(), DeploymentVersion: d.DeploymentVersion,
		ConfigID: d.ConfigID, Epoch: d.Epoch, Lane: d.Lane, NumVoters: len(actors), Signatures: map[uint64][]byte{}, TimeoutVotes: map[uint64]types.TimeoutVote{}}
	for _, actor := range actors {
		node := nodes[actor]
		node.emitTimeoutVote()
		state, err := node.stateStore.Load()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, record := range state.TimeoutVotes {
			if record.Height != tc.MetadataHeight || record.View != tc.View {
				continue
			}
			if record.SignatureHex == "" {
				t.Fatal("native timeout signature missing")
			}
			signature, _ := hex.DecodeString(record.SignatureHex)
			prepared, _ := hex.DecodeString(record.PreparedDigestHex)
			vote := types.TimeoutVote{MetadataHeight: record.Height, View: record.View, DeploymentVersion: record.DeploymentVersion,
				ConfigID: record.ConfigID, Epoch: record.Epoch, Lane: record.Lane, VoterID: actor, PreparedHeight: record.PreparedHeight,
				PreparedView: record.PreparedView, PreparedDigest: prepared, Signature: signature}
			tc.TimeoutVotes[actor], tc.Signatures[actor], found = vote, signature, true
		}
		if !found {
			t.Fatal("native timeout handler did not persist expected report")
		}
	}
	return tc
}

func originalNativePrepared(t *testing.T, nodes []*Node, proposer uint64, payload []byte, recipients ...uint64) Entry {
	return originalNativePreparedType(t, nodes, proposer, EntryCheckpoint, payload, recipients...)
}

func originalNativePreparedType(t *testing.T, nodes []*Node, proposer uint64, kind EntryType, payload []byte, recipients ...uint64) Entry {
	t.Helper()
	node := nodes[proposer]
	if _, _, err := node.propose(kind, payload); err != nil {
		t.Fatal(err)
	}
	proposal := cloneEntry(node.pending[node.Height()].entry)
	for _, actor := range recipients {
		nodes[actor].handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: proposer, Entry: proposal}))
		pe := nodes[actor].pending[proposal.Height]
		if pe == nil {
			t.Fatalf("actor %d did not admit native proposal", actor)
		}
		vote := pe.attestations[actor]
		node.handleAttest(authenticatedGBCMessage(Message{Type: MsgAttest, SenderID: actor, Entry: proposal, Attestation: vote}))
	}
	if node.highestPrepared == nil || node.log.VerifyPreparedEntry(*node.highestPrepared) != nil {
		t.Fatal("native quorum did not prepare")
	}
	return cloneEntry(*node.highestPrepared)
}

func originalNativeCommitted(t *testing.T, nodes []*Node, proposer uint64, kind EntryType, payload []byte) Entry {
	t.Helper()
	var others []uint64
	for id := uint64(0); id < 3; id++ {
		if id != proposer {
			others = append(others, id)
		}
	}
	prepared := originalNativePreparedType(t, nodes, proposer, kind, payload, others...)
	for _, id := range others {
		nodes[id].handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: proposer, Prepared: &prepared}))
		pe := nodes[id].pending[prepared.Height]
		if pe == nil || len(pe.commitAttestations[id].Signature) == 0 {
			t.Fatalf("node %d has no native commit share", id)
		}
		nodes[proposer].handleCommitVote(authenticatedGBCMessage(Message{Type: MsgCommitVote, SenderID: id, Entry: prepared, Attestation: pe.commitAttestations[id]}))
	}
	committed, ok := nodes[proposer].log.Retrieve(prepared.Height)
	if !ok || nodes[proposer].log.VerifyEntry(committed, true) != nil {
		t.Fatal("native phases did not produce a committed certificate")
	}
	for _, id := range others {
		nodes[id].handleCommitted(authenticatedGBCMessage(Message{Type: MsgCommitted, SenderID: proposer, Entry: committed}))
		if nodes[id].Height() != prepared.Height+1 {
			t.Fatalf("native committed publication failed at %d", id)
		}
	}
	return committed
}

func TestMigrationV3OriginalSyncKeepsEvidenceOrigin(t *testing.T) {
	nodes, configs, stores := originalControlNodes(t)
	first := originalNativeCommitted(t, nodes, 1, EntryCheckpoint, []byte("first original value"))
	second := originalNativeCommitted(t, nodes, 2, EntryCheckpoint, []byte("second original value"))
	lagging := nodes[3]
	lagging.mu.Lock()
	err := lagging.applySyncBatchLocked([]Entry{first, second})
	lagging.mu.Unlock()
	if err != nil {
		t.Fatal("original-history transactional sync", err)
	}
	state, err := stores[3].Load()
	if err != nil || state == nil || state.FormatVersion != gbcOriginalEvidenceStateVersion || !bytes.Equal(state.OriginalEvidenceBinding, lagging.originalEvidenceBinding) {
		t.Fatalf("sync discarded original history binding: %+v %v", state, err)
	}
	restarted, err := NewNodeWithStateStore(configs[3], NewChannelTransportSet(4, 64)[3], stores[3])
	if err != nil || restarted.Height() != 3 {
		t.Fatalf("original-history sync could not restart: %v", err)
	}
}

// The reports here are independently signed verifier inputs. Only the
// control prepare/commit and synchronization paths are under integration
// test; this does not claim that a data engine generated a migration census.
func originalEmptyCarry(t *testing.T, origin reconfig.MigrationOriginV3) reconfig.MigrationControlBodyV3 {
	t.Helper()
	body := reconfig.MigrationControlBodyV3{Version: 3, Phase: "carry-intent", Attempt: bytes.Repeat([]byte{7}, 32),
		SourceVersion: origin.SourceVersion, Policy: origin.Policy, Generation: origin.Generation, Contract: origin.Contract,
		Successor: bytes.Repeat([]byte{8}, 32), Reports: make([][]reconfig.MigrationSignedBodyV3, len(origin.Domains))}
	for lane, domain := range origin.Domains {
		for actor := uint64(0); actor < 3; actor++ {
			report := reconfig.MigrationLaneReportV3{Version: 3, Attempt: body.Attempt, Contract: origin.Contract, Domain: domain,
				Node: actor, TargetView: types.ViewIDFromUint64(1), History: []byte("[]")}
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(30 + uint64(lane)*4 + actor)}, ed25519.SeedSize))
			wire, err := types.DomainSigningBytes(domain, types.SigningPurposeMigrationReportV3, raw)
			if err != nil {
				t.Fatal(err)
			}
			body.Reports[lane] = append(body.Reports[lane], reconfig.MigrationSignedBodyV3{Body: raw,
				Signature: types.DomainSignature{SignerID: actor, Domain: domain, Purpose: types.SigningPurposeMigrationReportV3, Signature: ed25519.Sign(key, wire)}})
		}
	}
	return body
}

func TestMigrationV3OriginalAdjacentControlSyncAndCertificateSubset(t *testing.T) {
	nodes, configs, stores := originalControlNodes(t)
	origin := configs[0].MigrationRules.(*OriginalMigrationControlRulesV3).origin
	carry := originalEmptyCarry(t, origin)
	raw, err := json.Marshal(carry)
	if err != nil {
		t.Fatal(err)
	}
	first := originalNativeCommitted(t, nodes, 1, EntryMigrationV3, raw)
	original := MigrationControlRecordFromEntryV3(first)
	// Obtain node 3's shares from the same actual native handlers, rather
	// than signing a replacement certificate directly in this test.
	proposal := cloneEntry(first)
	proposal.Attestations, proposal.CommitAttestations = nil, nil
	for _, att := range first.Attestations {
		if att.SignerID == 1 {
			proposal.Attestations = append(proposal.Attestations, att)
		}
	}
	nodes[3].handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	prepared := cloneEntry(first)
	prepared.CommitAttestations = nil
	nodes[3].handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 1, Prepared: &prepared}))
	local := nodes[3].pending[first.Height]
	if local == nil || len(local.attestations[3].Signature) == 0 || len(local.commitAttestations[3].Signature) == 0 {
		t.Fatal("fourth original node did not produce native shares")
	}
	alternative := cloneEntry(first)
	alternative.Attestations = []Attestation{first.Attestations[0], first.Attestations[1], local.attestations[3]}
	alternative.CommitAttestations = []Attestation{first.CommitAttestations[0], first.CommitAttestations[1], local.commitAttestations[3]}
	other := MigrationControlRecordFromEntryV3(alternative)
	if reconfig.VerifyMigrationControl(origin, original) != nil || reconfig.VerifyMigrationControl(origin, other) != nil ||
		!bytes.Equal(reconfig.MigrationControlIDV3(original), reconfig.MigrationControlIDV3(other)) {
		t.Fatal("valid signer subsets changed the original decided identity")
	}
	next := carry
	next.Phase, next.Previous = "candidate-auth", reconfig.MigrationControlIDV3(other)
	raw, err = json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	second := originalNativeCommitted(t, nodes, 2, EntryMigrationV3, raw)
	lagging, err := NewNodeWithStateStore(configs[3], NewChannelTransportSet(4, 64)[3], stores[3])
	if err != nil {
		t.Fatal(err)
	}
	lagging.mu.Lock()
	err = lagging.applySyncBatchLocked([]Entry{alternative, second})
	lagging.mu.Unlock()
	if err != nil {
		t.Fatal("adjacent phases must validate against the staged prefix", err)
	}
	restarted, err := NewNodeWithStateStore(configs[3], NewChannelTransportSet(4, 64)[3], stores[3])
	if err != nil || restarted.Height() != second.Height+1 {
		t.Fatalf("adjacent phase recovery: %v", err)
	}
	changed := MigrationControlRecordFromEntryV3(second)
	if reconfig.ValidateMigrationControlProposalV3(origin, changed, []reconfig.MigrationControlRecordV3{other}) != nil {
		t.Fatal("independent receiver rejected another valid original certificate subset")
	}
	changed.Height++
	if reconfig.ValidateMigrationControlProposalV3(origin, changed, []reconfig.MigrationControlRecordV3{other}) == nil {
		t.Fatal("non-adjacent authorization accepted")
	}
}

func TestMigrationV3OriginalControlPreparedNonzeroViewRecovers(t *testing.T) {
	nodes, configs, stores := originalControlNodes(t)
	tc := originalControlTimeouts(t, nodes, 0, 1, 2)
	for _, node := range nodes {
		node.installNewView(tc, nil, false)
		if node.CurrentView() != 1 {
			t.Fatal("native timeout quorum failed to enter view one")
		}
	}
	prepared := originalNativePrepared(t, nodes, 2, []byte("prepared in entered view"), 0, 1)
	restarted, err := NewNodeWithStateStore(configs[2], NewChannelTransportSet(4, 256)[2], stores[2])
	if err != nil {
		t.Fatalf("current prepared value confused with entry-time selection: %v", err)
	}
	if restarted.highestPrepared == nil || digestForEntry(*restarted.highestPrepared) != digestForEntry(prepared) {
		t.Fatal("restart lost current prepared value")
	}
}

func TestMigrationV3OriginalControlAdoptsIndependentHigherPrepared(t *testing.T) {
	nodes, configs, stores := originalControlNodes(t)
	if _, _, err := nodes[1].propose(EntryCheckpoint, []byte("first value")); err != nil {
		t.Fatal(err)
	}
	proposal := cloneEntry(nodes[1].pending[1].entry)
	for _, actor := range []uint64{0, 3} {
		nodes[actor].handlePropose(authenticatedGBCMessage(Message{Type: MsgPropose, SenderID: 1, Entry: proposal}))
	}
	nodes[3].handleAttest(authenticatedGBCMessage(Message{Type: MsgAttest, SenderID: 0, Entry: proposal, Attestation: nodes[0].pending[1].attestations[0]}))
	if nodes[3].highestPrepared == nil || nodes[3].log.VerifyPreparedEntry(*nodes[3].highestPrepared) != nil {
		t.Fatal("lagging actor never obtained first certificate")
	}
	first := cloneEntry(*nodes[3].highestPrepared)
	// Nodes 0, 1 and 2 have not received the complete first certificate.
	// Their native reports legitimately select bottom; only node 3 holds it.
	tc0 := originalControlTimeouts(t, nodes, 0, 1, 2)
	for _, actor := range []uint64{0, 1, 2} {
		nodes[actor].installNewView(tc0, nil, false)
	}
	second := originalNativePrepared(t, nodes, 2, []byte("independently prepared higher value"), 0, 1)
	nodes[0].handlePrepareCertificate(authenticatedGBCMessage(Message{Type: MsgPrepareCert, SenderID: 2, Prepared: &second}))
	tc1 := originalControlTimeouts(t, nodes, 0, 1, 2)
	nodes[3].installNewView(tc1, &second, false)
	if nodes[3].CurrentView() != 2 || nodes[3].highestPrepared == nil || !samePreparedValue(nodes[3].highestPrepared, &second) {
		t.Fatal("complete independent higher certificate could not replace obsolete local lock")
	}
	if _, retained := nodes[3].preparedEvidence[digestForEntry(first)]; !retained {
		t.Fatal("higher entry erased original lower certificate")
	}
	restarted, err := NewNodeWithStateStore(configs[3], NewChannelTransportSet(4, 256)[3], stores[3])
	if err != nil {
		t.Fatal("higher prepared recovery", err)
	}
	if _, retained := restarted.preparedEvidence[digestForEntry(first)]; !retained {
		t.Fatal("restart dropped original lower evidence")
	}
}

type originalFailAfterReservationStore struct {
	NodeStateStore
	fail bool
}

func (s *originalFailAfterReservationStore) Save(state NodeState) error {
	if s.fail {
		return errors.New("crash after original reservation, before state checkpoint")
	}
	return s.NodeStateStore.Save(state)
}

func TestMigrationV3OriginalReservationSurvivesCheckpointFailure(t *testing.T) {
	cfg, _, _, _ := originalControlConfig(t, 1)
	file, err := NewFileNodeStateStore(filepath.Join(t.TempDir(), "state.wal"))
	if err != nil {
		t.Fatal(err)
	}
	store := &originalFailAfterReservationStore{NodeStateStore: file}
	node, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], store)
	if err != nil {
		t.Fatal(err)
	}
	store.fail = true
	key := voteRecordKey{Height: 1, View: 0, Phase: AttestationPrepare}
	first, changed := [32]byte{1}, [32]byte{2}
	if node.recordSignedDigestLocked(key, first) == nil {
		t.Fatal("checkpoint failure did not cut the operation")
	}
	store.fail = false
	restarted, err := NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.recordSignedDigestLocked(key, changed); !errors.Is(err, durable.ErrImmutableConflict) {
		t.Fatalf("checkpoint failure erased original signature position: %v", err)
	}
	restarted, err = NewNodeWithStateStore(cfg, NewChannelTransportSet(4, 64)[1], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.recordSignedDigestLocked(key, first); err != nil {
		t.Fatalf("exact original reservation could not recover: %v", err)
	}
}
