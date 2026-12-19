package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// TestG3CGlobalRankFiniteBijectionAndOverflow exercises the rank authority at
// the GBC boundary.  The finite grid is deliberately independent of the
// orderer's compatibility helpers: every (local height, instance) coordinate
// must map to exactly one rank, and every rank in that grid must be invertible
// by the same formula.
func TestG3CGlobalRankFiniteBijectionAndOverflow(t *testing.T) {
	for numInstances := uint64(1); numInstances <= 8; numInstances++ {
		seen := make(map[uint64][2]uint64, 8*numInstances)
		for localHeight := uint64(0); localHeight < 8; localHeight++ {
			for instanceID := uint64(0); instanceID < numInstances; instanceID++ {
				rank, err := types.ExpectedGlobalRank(localHeight, instanceID, numInstances)
				if err != nil {
					t.Fatalf("n=%d h=%d instance=%d: expected rank: %v", numInstances, localHeight, instanceID, err)
				}
				if previous, exists := seen[rank]; exists {
					t.Fatalf("rank mapping is not injective: rank=%d maps to (%d,%d) and (%d,%d)", rank, previous[0], previous[1], localHeight, instanceID)
				}
				seen[rank] = [2]uint64{localHeight, instanceID}
				if err := types.ValidateGlobalRank(rank, localHeight, instanceID, numInstances); err != nil {
					t.Fatalf("n=%d h=%d instance=%d rank=%d: valid rank rejected: %v", numInstances, localHeight, instanceID, rank, err)
				}
			}
		}
		for rank, coordinate := range seen {
			if err := types.ValidateGlobalRank(rank, coordinate[0], coordinate[1], numInstances); err != nil {
				t.Fatalf("n=%d rank=%d coordinate=%v failed inverse check: %v", numInstances, rank, coordinate, err)
			}
		}
	}

	maxUint64 := ^uint64(0)
	if rank, err := types.ExpectedGlobalRank(maxUint64, 0, 1); err != nil || rank != maxUint64 {
		t.Fatalf("single-instance maximum rank boundary failed: rank=%d err=%v", rank, err)
	}
	if _, err := types.ExpectedGlobalRank(maxUint64, 1, 2); !errors.Is(err, types.ErrRankOverflow) {
		t.Fatalf("multiplication overflow was accepted or misclassified: %v", err)
	}
	if _, err := types.ExpectedGlobalRank(0, 1, 1); !errors.Is(err, types.ErrInstanceIDOutOfRange) {
		t.Fatalf("out-of-range instance was accepted or misclassified: %v", err)
	}
	if _, err := types.ExpectedGlobalRank(0, 0, 0); !errors.Is(err, types.ErrInvalidRankParameters) {
		t.Fatalf("zero-instance domain was accepted or misclassified: %v", err)
	}
}

// TestG3CCommitteeQuorumRejectsDuplicateAndOutsiderAttestations checks the
// explicit committee rule q=n-f and the identity boundary around both phases
// of a committed GBC entry.  A duplicate signer and an outsider must not be
// allowed to inflate either quorum.
func TestG3CCommitteeQuorumRejectsDuplicateAndOutsiderAttestations(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	if committee.Quorum != len(committee.MemberIDs)-committee.Faults {
		t.Fatalf("committee quorum=%d, want n-f=%d", committee.Quorum, len(committee.MemberIDs)-committee.Faults)
	}

	valid := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1, 2}, "q3-valid")
	validLog := NewLogWithCommitteeConfig(committee)
	validLog.SetVerifier(certifiedAttestationVerifier(registry, domain))
	if err := validLog.VerifyEntry(valid, true); err != nil {
		t.Fatalf("n-f prepare/commit quorum was rejected: %v", err)
	}

	below := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1}, "q2-below")
	if err := validLog.VerifyEntry(below, true); err == nil {
		t.Fatal("n-f quorum was weakened to two signers")
	}

	duplicate := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1, 2}, "duplicate")
	duplicate.Attestations = append(duplicate.Attestations, duplicate.Attestations[0])
	if err := validLog.VerifyEntry(duplicate, true); err == nil {
		t.Fatal("duplicate prepare signer was accepted")
	}

	outsider := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1, 2}, "outsider")
	outsider.Attestations[2].SignerID = 99
	if err := validLog.VerifyEntry(outsider, true); err == nil {
		t.Fatal("outsider attestation was accepted as a committee vote")
	}

	// Enlarged committees retain n-f rather than silently reverting to 2f+1.
	enlarged, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3, 4, 5, 6, 7}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if enlarged.Quorum != 6 {
		t.Fatalf("enlarged n=8,f=2 committee quorum=%d, want 6", enlarged.Quorum)
	}
}

// TestG3CStrictBridgeIntersectionFiniteEnumeration records the exact strict
// bridge relation used by the reconfiguration boundary.  For a six-member
// old/new pair with three common identities, every possible bridge is checked
// against |H_bridge| > f_old+f_new.  The second loop demonstrates why equality
// is insufficient: at the boundary, two exposures can cover the whole bridge.
func TestG3CStrictBridgeIntersectionFiniteEnumeration(t *testing.T) {
	oldMembers := []uint64{0, 1, 2, 3, 4, 5}
	newMembers := []uint64{2, 3, 4, 5, 6, 7}
	const fOld = 1
	const fNew = 1
	bridgeMembers := []uint64{2, 3, 4, 5}
	for mask := uint64(0); mask < 1<<len(bridgeMembers); mask++ {
		bridge := make([]uint64, 0, len(bridgeMembers))
		for index, identityID := range bridgeMembers {
			if mask&(1<<index) != 0 {
				bridge = append(bridge, identityID)
			}
		}
		want := len(bridge) > fOld+fNew
		if got := g3StrictBridgeIntersection(oldMembers, newMembers, bridge, fOld, fNew); got != want {
			t.Fatalf("bridge=%v: strict intersection=%v, want %v", bridge, got, want)
		}
	}

	if g3StrictBridgeIntersection(oldMembers, newMembers, []uint64{2, 2, 3, 4}, fOld, fNew) {
		t.Fatal("duplicate carry-over identity inflated the bridge")
	}
	if g3StrictBridgeIntersection(oldMembers, newMembers, []uint64{1, 2, 3}, fOld, fNew) {
		t.Fatal("identity outside the old/new intersection entered the bridge")
	}

	// For every bridge larger than f_old+f_new, no pair of exposure sets of
	// the allowed sizes can cover all bridge identities.
	for bridgeMask := uint64(0); bridgeMask < 1<<len(bridgeMembers); bridgeMask++ {
		bridgeCount := bitCountG3(bridgeMask)
		if bridgeCount <= fOld+fNew {
			continue
		}
		for oldExposure := uint64(0); oldExposure < 1<<len(bridgeMembers); oldExposure++ {
			if bitCountG3(oldExposure) > fOld {
				continue
			}
			for newExposure := uint64(0); newExposure < 1<<len(bridgeMembers); newExposure++ {
				if bitCountG3(newExposure) > fNew {
					continue
				}
				if bridgeMask&^(oldExposure|newExposure) == 0 {
					t.Fatalf("bridge mask=%04b was covered by old=%04b/new=%04b exposures", bridgeMask, oldExposure, newExposure)
				}
			}
		}
	}
}

func g3StrictBridgeIntersection(oldMembers, newMembers, bridge []uint64, fOld, fNew int) bool {
	oldSet := make(map[uint64]struct{}, len(oldMembers))
	for _, identityID := range oldMembers {
		oldSet[identityID] = struct{}{}
	}
	newSet := make(map[uint64]struct{}, len(newMembers))
	for _, identityID := range newMembers {
		newSet[identityID] = struct{}{}
	}
	seen := make(map[uint64]struct{}, len(bridge))
	for _, identityID := range bridge {
		if _, duplicate := seen[identityID]; duplicate {
			return false
		}
		if _, ok := oldSet[identityID]; !ok {
			return false
		}
		if _, ok := newSet[identityID]; !ok {
			return false
		}
		seen[identityID] = struct{}{}
	}
	return len(seen) > fOld+fNew
}

func bitCountG3(value uint64) int {
	count := 0
	for value != 0 {
		value &= value - 1
		count++
	}
	return count
}

// TestG3CExposureAndStateSyncAuthorityTupleBinding covers two independent
// identity boundaries: an exposed old-domain key remains historically
// verifiable but cannot vote, while the durable StateSync provider returns
// exactly the authority-owned tuple and rejects selector substitutions.
func TestG3CExposureAndStateSyncAuthorityTupleBinding(t *testing.T) {
	committee, domain, registry, signers := secureGBCFixture(t)
	payloadDigest := digestBytes("g3c-exposure-probe")
	signature, err := signers[0].Sign(types.SigningPurposeGBCPrepare, payloadDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !registry.VerifyVoting(domain, types.SigningPurposeGBCPrepare, payloadDigest, signature) {
		t.Fatal("fresh installed key did not verify before exposure")
	}
	if err := registry.RecordExposure(0, domain); err != nil {
		t.Fatal(err)
	}
	if !registry.IsExposed(0, domain) || registry.CanVote(0, domain) == false {
		// RecordExposure deliberately records cumulative exposure without
		// changing the lifecycle state; VerifyVoting is the voting boundary.
		if !registry.IsExposed(0, domain) {
			t.Fatal("exposure was not recorded")
		}
	}
	if registry.VerifyVoting(domain, types.SigningPurposeGBCPrepare, payloadDigest, signature) {
		t.Fatal("exposed identity remained eligible for a new vote")
	}
	if !registry.VerifyHistorical(domain, types.SigningPurposeGBCPrepare, payloadDigest, signature) {
		t.Fatal("historical verification lost a valid exposed-domain signature")
	}
	if exposed := registry.ExposedIdentities(domain); len(exposed) != 1 || exposed[0] != 0 {
		t.Fatalf("unexpected cumulative exposure set: %v", exposed)
	}

	fixture := newG1ARotationFixture(t)
	target := fixture.nextCommittee.MemberIDs[0]
	query := rotationAuthoritySeedQueryForTest(fixture, target)
	certificate, err := fixture.record.StateSyncCertificates[0].V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	record, err := newRotationAuthorityRecordV1(fixture.entry, fixture.contexts[target], fixture.nextCommittee.GenesisDigest, certificate)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryNodeStateStore()
	if err := store.Save(NodeState{RotationAuthorityRecords: []RotationAuthorityRecordV1{record}}); err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	resolved, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil {
		t.Fatalf("resolve durable authority tuple: %v", err)
	}
	wantStatement, err := fixture.contexts[target].CanonicalStatement()
	if err != nil {
		t.Fatal(err)
	}
	gotStatement, err := resolved.CanonicalStatement()
	if err != nil || !types.EqualStateSyncStatementV2(gotStatement, wantStatement) {
		t.Fatalf("provider returned a different authority tuple: err=%v got=%+v want=%+v", err, gotStatement, wantStatement)
	}

	mutations := map[string]func(*CommitteeRotationAuthorityQuery){
		"entry-digest":       func(candidate *CommitteeRotationAuthorityQuery) { candidate.EntryDigest[0] ^= 0xff },
		"predecessor-prefix": func(candidate *CommitteeRotationAuthorityQuery) { candidate.PredecessorPrefixDigest[0] ^= 0xff },
		"old-committee":      func(candidate *CommitteeRotationAuthorityQuery) { candidate.OldCommitteeVersion++ },
		"new-committee":      func(candidate *CommitteeRotationAuthorityQuery) { candidate.NewCommitteeVersion++ },
		"new-digest":         func(candidate *CommitteeRotationAuthorityQuery) { candidate.NewCommitteeDigest[0] ^= 0xff },
		"target":             func(candidate *CommitteeRotationAuthorityQuery) { candidate.TargetIdentity += 100 },
		"height":             func(candidate *CommitteeRotationAuthorityQuery) { candidate.EntryHeight++ },
		"predecessor-height": func(candidate *CommitteeRotationAuthorityQuery) {
			candidate.PredecessorHeight++
		},
	}
	for name, mutate := range mutations {
		candidate := cloneCommitteeRotationAuthorityQuery(query)
		mutate(&candidate)
		if _, err := provider.ResolveStateSyncAuthorityContext(candidate); err == nil {
			t.Fatalf("authority selector substitution %q was accepted", name)
		}
	}

	resolved.TransitionDigest[0] ^= 0xff
	resolved.RequestID[0] ^= 0xff
	again, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.TransitionDigest, fixture.contexts[target].TransitionDigest) || !bytes.Equal(again.RequestID, fixture.contexts[target].RequestID) {
		t.Fatal("durable authority provider returned mutable context storage")
	}
	_ = committee // keep the committee binding visible in this regression's setup.
}

// TestG3AHandoffFenceBindsStatementAndStopsOldVoting verifies that the exact
// handoff tuple, not merely the old domain, is fenced before a close share is
// released.  A changed statement cannot validate the original share, and the
// old signer cannot issue another active-consensus share afterward.
func TestG3AHandoffFenceBindsStatementAndStopsOldVoting(t *testing.T) {
	oldDomain := types.SigningDomain{DeploymentVersion: 91, ConfigID: 4, Epoch: 2, Lane: GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 91, ConfigID: 5, Epoch: 2, Lane: GBCLane}
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ebcrypto.NewEd25519ConsensusSigner(3, oldDomain, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	statement := types.HandoffFenceStatement{
		TransitionVersion: 5, ActivationRank: 9, ActivationHeight: 3, ClosingHeight: 2,
		OldConfigID: oldDomain.ConfigID, NewConfigID: newDomain.ConfigID,
		OldDomain: oldDomain, NewDomain: newDomain,
		TransitionDigest: digestBytes("g3a-transition"), ClosingQCDigest: digestBytes("g3a-closing-qc"),
		GBCPayloadDigest: digestBytes("g3a-gbc-payload"), GBCCertificateDigest: digestBytes("g3a-gbc-certificate"),
		StateRoot: digestBytes("g3a-state-root"), SnapshotSetDigest: digestBytes("g3a-snapshot-set"),
		AuthorityStateDigest: digestBytes("g3a-authority-state"), TargetValidatorSetDigest: digestBytes("g3a-target-set"),
	}
	signature, err := signer.FenceAndSign(statement)
	if err != nil {
		t.Fatalf("fence-and-sign: %v", err)
	}
	if signature.SignerID != signer.IdentityID() || signature.Domain != oldDomain || signature.Purpose != types.SigningPurposeHandoffFence {
		t.Fatalf("fence signature metadata is not bound to the old domain: %+v", signature)
	}
	payload, err := types.HandoffFenceStatementSigningBytes(statement)
	if err != nil {
		t.Fatal(err)
	}
	domainPayload, err := types.DomainSigningBytes(oldDomain, types.SigningPurposeHandoffFence, payload)
	if err != nil || !ed25519.Verify(signer.PublicKey(), domainPayload, signature.Signature) {
		t.Fatalf("valid handoff signature did not verify: %v", err)
	}
	record, err := signer.HandoffFenceRecord()
	if err != nil || record == nil {
		t.Fatalf("handoff fence record was not durable at signer boundary: record=%+v err=%v", record, err)
	}
	statementDigest := types.HandoffFenceStatementDigest(statement)
	if !bytes.Equal(record.StatementDigest, statementDigest[:]) || record.ClosingHeight != statement.ClosingHeight {
		t.Fatalf("fence record lost statement binding: record=%+v digest=%x", record, statementDigest)
	}

	mutated := statement
	mutated.GBCPayloadDigest = digestBytes("g3a-substituted-payload")
	mutatedPayload, err := types.HandoffFenceStatementSigningBytes(mutated)
	if err != nil {
		t.Fatal(err)
	}
	mutatedDomainPayload, err := types.DomainSigningBytes(oldDomain, types.SigningPurposeHandoffFence, mutatedPayload)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(payload, mutatedPayload) || ed25519.Verify(signer.PublicKey(), mutatedDomainPayload, signature.Signature) {
		t.Fatal("handoff signature was not bound to the complete statement tuple")
	}
	if _, err := signer.Sign(types.SigningPurposeGBCPrepare, digestBytes("post-fence-vote")); err == nil {
		t.Fatal("old-domain active consensus signing remained available after the fence")
	}
}

func g3CertifiedEntryForTest(t *testing.T, committee GBCCommitteeConfig, domain types.SigningDomain, signers map[uint64]ebcrypto.ConsensusSigner, signerIDs []uint64, payload string) Entry {
	t.Helper()
	entry := Entry{
		Height: 1, View: 0, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		Type: EntryCheckpoint, Payload: []byte(payload), CommitteeVersion: committee.Version, Lane: GBCLane,
	}
	prepareDigest := digestForEntry(entry)
	for _, signerID := range signerIDs {
		signature, err := signers[signerID].Sign(types.SigningPurposeGBCPrepare, prepareDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	commitDigest := commitDigestForEntry(entry)
	for _, signerID := range signerIDs {
		signature, err := signers[signerID].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: signature.Signature})
	}
	return entry
}

const g3CertifiedWorkerEnv = "EVOLVBFT_G3_CERTIFIED_WORKER"

const g3HistoryNegativeEnv = "EVOLVBFT_G3_HISTORY_NEGATIVE"

const g3HistoryCanonicalNegativeEnv = "EVOLVBFT_G3_HISTORY_CANONICAL_NEGATIVE"

// TestG3CertifiedLocalhostSubprocessFaultHarness repeats the existing
// localhost relay evidence with the production-shaped key lifecycle enabled.
// Every worker installs all deterministic Ed25519 committee keys, uses an
// explicit committee public-key map and a durable StateSync authority provider,
// and reopens the same FileNodeStateStore path after a hard process kill.
func TestG3CertifiedLocalhostSubprocessFaultHarness(t *testing.T) {
	if os.Getenv(g3CertifiedWorkerEnv) == "1" {
		t.Skip("certified worker mode is exercised by the parent process")
	}
	memberIDs := []uint64{0, 1, 2, 3}
	broker := newG3Broker(t, memberIDs)
	defer broker.close()
	storeRoot := t.TempDir()
	workers := make(map[uint64]*g3Worker, len(memberIDs))
	defer stopG3Workers(broker, workers)
	for _, nodeID := range memberIDs {
		workers[nodeID] = startG3CertifiedWorker(t, broker, nodeID, filepath.Join(storeRoot, fmt.Sprintf("node-%d.wal", nodeID)))
	}

	if _, err := g3Command(broker, 1, "propose", []byte("certified-baseline"), 0); err != nil {
		t.Fatalf("certified baseline proposal: %v", err)
	}
	if err := g3WaitHeight(broker, workers, 2, 5*time.Second); err != nil {
		t.Fatal(err)
	}

	broker.setDrop(MsgAttest, 1)
	broker.setReorder(MsgPropose)
	if _, err := g3Command(broker, 2, "propose", []byte("certified-drop-reorder"), 0); err != nil {
		t.Fatalf("certified drop/reorder proposal: %v", err)
	}
	broker.flushReorder()
	if err := g3WaitHeight(broker, workers, 3, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	broker.setDrop(0, 0)
	broker.setReorder(0)
	broker.mu.Lock()
	dropped, reordered := broker.dropped, broker.reordered
	broker.mu.Unlock()
	if dropped == 0 || reordered == 0 {
		t.Fatalf("certified fault relay did not exercise drop/reorder: dropped=%d reordered=%d", dropped, reordered)
	}

	if !broker.replayLast(MsgCommitted, 2) {
		t.Fatal("certified relay did not retain a committed frame for replay")
	}
	if _, err := g3Command(broker, 2, "status", nil, 0); err != nil {
		t.Fatalf("status after certified replay: %v", err)
	}

	workers[2].kill()
	workers[2] = startG3CertifiedWorker(t, broker, 2, filepath.Join(storeRoot, "node-2.wal"))
	status, err := g3Command(broker, 2, "status", nil, 0)
	if err != nil || status.Height != 3 {
		t.Fatalf("same-WAL certified restart lost committed prefix: height=%d err=%v", status.Height, err)
	}
	store, err := NewFileNodeStateStore(filepath.Join(storeRoot, "node-2.wal"))
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.Load()
	if err != nil || state == nil || len(state.CommittedEntries) != 2 {
		t.Fatalf("same-WAL durable prefix is not two committed entries: state=%+v err=%v", state, err)
	}
	if got := string(state.CommittedEntries[1].Payload); got != "certified-drop-reorder" {
		t.Fatalf("restart recovered wrong committed suffix: %q", got)
	}

	if _, err := g3Command(broker, 3, "propose", []byte("certified-after-restart"), 0); err != nil {
		t.Fatalf("proposal after certified restart: %v", err)
	}
	if err := g3WaitHeight(broker, workers, 4, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	committee, domain, publicKeys := g3CertifiedKeyset(t)
	g3AssertCertifiedHistory(t, broker, committee, domain, publicKeys)
}

// TestG3CertifiedLocalhostSubprocessRejectsEquivocationAndSpoof keeps the
// Byzantine relay case separate from the commit/restart case.  Raw proposals
// intentionally carry no attestation: equivocation and an authenticated-peer
// mismatch must remain non-committing even when the relay delivers them.
func TestG3CertifiedLocalhostSubprocessRejectsEquivocationAndSpoof(t *testing.T) {
	if os.Getenv(g3CertifiedWorkerEnv) == "1" {
		t.Skip("certified worker mode is exercised by the parent process")
	}
	memberIDs := []uint64{0, 1, 2, 3}
	broker := newG3Broker(t, memberIDs)
	defer broker.close()
	workers := make(map[uint64]*g3Worker, len(memberIDs))
	defer stopG3Workers(broker, workers)
	for _, nodeID := range memberIDs {
		workers[nodeID] = startG3CertifiedWorker(t, broker, nodeID, filepath.Join(t.TempDir(), fmt.Sprintf("node-%d.wal", nodeID)))
	}

	broker.setEquivocation(1, []byte("certified-equivocation-b"))
	if _, err := g3Command(broker, 1, "raw-propose", []byte("certified-equivocation-a"), 1); err != nil {
		t.Fatalf("certified raw equivocation proposal: %v", err)
	}
	broker.injectSpoof(1, 2, 0)
	time.Sleep(250 * time.Millisecond)
	broker.mu.Lock()
	equivocations, spoofs := broker.equivocations, broker.spoofs
	history := append([]g3Frame(nil), broker.history...)
	broker.mu.Unlock()
	if equivocations == 0 || spoofs == 0 || !g3HistoryHasDistinctProposalPayloads(history) {
		t.Fatalf("certified equivocation/spoof relay path was not exercised: equivocations=%d spoofs=%d", equivocations, spoofs)
	}
	for nodeID := range workers {
		status, err := g3Command(broker, nodeID, "status", nil, 0)
		if err != nil {
			t.Fatalf("equivocation status worker %d: %v", nodeID, err)
		}
		if status.Height != 1 {
			t.Fatalf("unauthenticated/equivocating raw proposal committed at worker %d: next height=%d", nodeID, status.Height)
		}
	}
}

func TestG3CertifiedHistoryRejectsOutsiderRelay(t *testing.T) {
	caseName := os.Getenv(g3HistoryNegativeEnv)
	if caseName != "" {
		g3RunCertifiedHistoryOutsiderRelayCase(t, caseName)
		return
	}

	for _, caseName := range []string{"prepare-cert", "committed"} {
		t.Run(caseName, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestG3CertifiedHistoryRejectsOutsiderRelay$", "-test.v=false")
			cmd.Env = append(os.Environ(), g3HistoryNegativeEnv+"="+caseName)
			output, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("history verifier accepted outsider %s relay: output=%s", caseName, output)
			}
			if !bytes.Contains(output, []byte("non-committee sender")) {
				t.Fatalf("outsider %s relay failed for an unexpected reason: output=%s", caseName, output)
			}
		})
	}
}

func g3RunCertifiedHistoryOutsiderRelayCase(t *testing.T, caseName string) {
	t.Helper()
	committee, domain, publicKeys := g3CertifiedKeyset(t)
	signers := make(map[uint64]ebcrypto.ConsensusSigner, len(committee.MemberIDs))
	for _, nodeID := range committee.MemberIDs {
		signer, err := ebcrypto.NewEd25519ConsensusSigner(nodeID, domain, g3CertifiedPrivateKey(nodeID, domain))
		if err != nil {
			t.Fatal(err)
		}
		signers[nodeID] = signer
	}
	entry := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1, 2}, "outsider-relay")
	const outsiderID uint64 = 99
	wire := WireMessage{Type: MsgCommitted, SenderID: outsiderID, Entry: entryToWire(entry)}
	if caseName == "prepare-cert" {
		wire = WireMessage{Type: MsgPrepareCert, SenderID: outsiderID, Prepared: entryToWire(entry)}
	} else if caseName != "committed" {
		t.Fatalf("unknown outsider relay case %q", caseName)
	}
	data, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	broker := &g3Broker{memberIDs: committee.MemberIDs, peers: make(map[uint64]*g3BrokerPeer)}
	broker.admit(g3Frame{from: outsiderID, to: 0, typ: wire.Type, data: data})
	g3AssertCertifiedHistory(t, broker, committee, domain, publicKeys)
}

func TestG3CertifiedHistoryRejectsCanonicalSubstitution(t *testing.T) {
	caseName := os.Getenv(g3HistoryCanonicalNegativeEnv)
	if caseName != "" {
		g3RunCertifiedHistoryCanonicalSubstitutionCase(t, caseName)
		return
	}

	for _, caseName := range []string{"payload-substitution", "commit-signature-substitution", "prepare-cert-substitution"} {
		t.Run(caseName, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestG3CertifiedHistoryRejectsCanonicalSubstitution$", "-test.v=false")
			cmd.Env = append(os.Environ(), g3HistoryCanonicalNegativeEnv+"="+caseName)
			output, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("history verifier accepted metadata-only commit after %s: output=%s", caseName, output)
			}
			if !bytes.Contains(output, []byte("failed certified verification")) {
				t.Fatalf("canonical substitution %s failed for an unexpected reason: output=%s", caseName, output)
			}
		})
	}
}

func g3RunCertifiedHistoryCanonicalSubstitutionCase(t *testing.T, caseName string) {
	t.Helper()
	committee, domain, publicKeys := g3CertifiedKeyset(t)
	signers := make(map[uint64]ebcrypto.ConsensusSigner, len(committee.MemberIDs))
	for _, nodeID := range committee.MemberIDs {
		signer, err := ebcrypto.NewEd25519ConsensusSigner(nodeID, domain, g3CertifiedPrivateKey(nodeID, domain))
		if err != nil {
			t.Fatal(err)
		}
		signers[nodeID] = signer
	}
	original := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1, 2}, "canonical-original")
	substituted := g3CertifiedEntryForTest(t, committee, domain, signers, []uint64{0, 1, 2}, "canonical-substituted")
	proposal := original
	proposal.Attestations = []Attestation{original.Attestations[0]}
	proposal.CommitAttestations = nil
	canonical := original
	commitAttestation := original.CommitAttestations[0]
	switch caseName {
	case "payload-substitution":
		canonical = substituted
	case "commit-signature-substitution":
		commitAttestation = substituted.CommitAttestations[0]
	case "prepare-cert-substitution":
		canonical = substituted
		commitAttestation = substituted.CommitAttestations[0]
	default:
		t.Fatalf("unknown canonical substitution case %q", caseName)
	}
	prepareCert := WireMessage{Type: MsgPrepareCert, SenderID: 0, Prepared: entryToWire(canonical)}
	metadataOnlyCommit := WireMessage{
		Type: MsgCommitVote, SenderID: 0, Attestation: &commitAttestation,
		Entry: &WireEntry{
			Height:            original.Height,
			View:              original.View,
			DeploymentVersion: original.DeploymentVersion,
			Epoch:             original.Epoch,
			CommitteeVersion:  original.CommitteeVersion,
			Lane:              original.Lane,
		},
	}
	prepareData, err := json.Marshal(prepareCert)
	if err != nil {
		t.Fatal(err)
	}
	commitData, err := json.Marshal(metadataOnlyCommit)
	if err != nil {
		t.Fatal(err)
	}
	broker := &g3Broker{history: []g3Frame{
		{sequence: 1, from: 0, to: 0, typ: MsgPropose, data: mustMarshalG3Wire(t, WireMessage{Type: MsgPropose, SenderID: 0, Entry: entryToWire(proposal)})},
		{sequence: 2, from: prepareCert.SenderID, to: 0, typ: prepareCert.Type, data: prepareData},
		{sequence: 3, from: metadataOnlyCommit.SenderID, to: 0, typ: metadataOnlyCommit.Type, data: commitData},
	}}
	g3AssertCertifiedHistory(t, broker, committee, domain, publicKeys)
}

func mustMarshalG3Wire(t *testing.T, wire WireMessage) []byte {
	t.Helper()
	data, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func g3CertifiedKeyset(t *testing.T) (GBCCommitteeConfig, types.SigningDomain, map[uint64]ed25519.PublicKey) {
	t.Helper()
	memberIDs := []uint64{0, 1, 2, 3}
	committee, err := NewGenesisCommitteeConfig(memberIDs, 1)
	if err != nil {
		t.Fatal(err)
	}
	domain := types.SigningDomain{DeploymentVersion: 7, ConfigID: committee.Version, Epoch: 9, Lane: GBCLane}
	publicKeys := make(map[uint64]ed25519.PublicKey, len(memberIDs))
	publicKeyBytes := make(map[uint64][]byte, len(memberIDs))
	for _, nodeID := range memberIDs {
		privateKey := g3CertifiedPrivateKey(nodeID, domain)
		publicKey := privateKey.Public().(ed25519.PublicKey)
		publicKeys[nodeID] = append(ed25519.PublicKey(nil), publicKey...)
		publicKeyBytes[nodeID] = append([]byte(nil), publicKey...)
	}
	if err := committee.SetPublicKeys(publicKeyBytes); err != nil {
		t.Fatal(err)
	}
	return committee, domain, publicKeys
}

func g3CertifiedPrivateKey(nodeID uint64, domain types.SigningDomain) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(fmt.Sprintf("evolvbft-g3-certified-key/%d/%d/%d/%d/%d", nodeID, domain.DeploymentVersion, domain.ConfigID, domain.Epoch, domain.Lane)))
	return ed25519.NewKeyFromSeed(seed[:])
}

func startG3CertifiedWorker(t *testing.T, broker *g3Broker, nodeID uint64, storePath string) *g3Worker {
	t.Helper()
	cmd := execCommandForG3CertifiedWorker(nodeID)
	cmd.Env = append(os.Environ(),
		g3CertifiedWorkerEnv+"=1",
		g3WorkerNodeEnv+"="+fmt.Sprintf("%d", nodeID),
		g3WorkerAddrEnv+"="+broker.addr,
		g3WorkerStoreEnv+"="+storePath,
	)
	worker := &g3Worker{id: nodeID, cmd: cmd}
	cmd.Stderr = &worker.stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start certified G3 worker %d: %v", nodeID, err)
	}
	if _, err := broker.waitEvent(nodeID, "ready", 5*time.Second); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("certified G3 worker %d did not become ready: %v; stderr=%s", nodeID, err, worker.stderr.String())
	}
	return worker
}

func execCommandForG3CertifiedWorker(_ uint64) *exec.Cmd {
	return exec.Command(os.Args[0], "-test.run=^TestG3CertifiedSubprocessWorker$", "-test.v=false")
}

func TestG3CertifiedSubprocessWorker(t *testing.T) {
	if os.Getenv(g3CertifiedWorkerEnv) != "1" {
		t.Skip("certified subprocess worker entry point")
	}
	nodeIDText := os.Getenv(g3WorkerNodeEnv)
	nodeID, err := parseG3WorkerNodeID(nodeIDText)
	if err != nil {
		t.Fatal(err)
	}
	storePath := os.Getenv(g3WorkerStoreEnv)
	if storePath == "" {
		t.Fatal("certified G3 worker store path is empty")
	}
	network, err := newG3TCPNetwork(nodeID, os.Getenv(g3WorkerAddrEnv))
	if err != nil {
		t.Fatal(err)
	}
	defer network.Close()
	committee, domain, publicKeys := g3CertifiedKeyset(t)
	registry := ebcrypto.NewKeyRegistry(nil)
	for identityID, publicKey := range publicKeys {
		if err := registry.InstallGenesis(identityID, domain, publicKey); err != nil {
			t.Fatalf("install certified genesis key %d: %v", identityID, err)
		}
	}
	privateKey := g3CertifiedPrivateKey(nodeID, domain)
	signer, err := ebcrypto.NewEd25519ConsensusSigner(nodeID, domain, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileNodeStateStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	provider := NewDurableStateSyncAuthorityProvider(store)
	transport, err := NewP2PTransport(P2PTransportConfig{
		NodeID: nodeID, PeerIDs: committee.MemberIDs, Network: network, InboxBuffer: 256,
	})
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: nodeID, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		Committee: &committee, ConsensusSigner: signer, KeyRegistry: registry,
		RequireCertifiedKeyLifecycle: true, StateSyncAuthorityProvider: provider,
		PublicKeys: publicKeys, SyncMaxEntries: 8, SyncMaxBytes: 1 << 20,
		SyncRequestsPerSecond: 8, SyncRequestTimeout: time.Second,
	}, transport, store)
	if err != nil {
		t.Fatal(err)
	}
	node.Start()
	defer node.Stop()
	if err := network.send(g3Envelope{Kind: "event", NodeID: nodeID, Op: "ready"}); err != nil {
		t.Fatal(err)
	}
	for command := range network.controls {
		switch command.Op {
		case "propose":
			height, commandErr := node.Propose(EntryCheckpoint, command.Data)
			network.sendResult(nodeID, "propose-result", height, commandErr)
		case "raw-propose":
			entry := Entry{Height: command.Height, View: 0, DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch, Type: EntryCheckpoint, Payload: append([]byte(nil), command.Data...), CommitteeVersion: committee.Version, Lane: GBCLane}
			commandErr := transport.Broadcast(Message{Type: MsgPropose, SenderID: nodeID, Entry: entry})
			network.sendResult(nodeID, "raw-propose-result", command.Height, commandErr)
		case "status":
			network.sendResult(nodeID, "status-result", node.Log().Height(), nil)
		case "shutdown":
			network.sendResult(nodeID, "shutdown-result", node.Log().Height(), nil)
			return
		}
	}
}

func parseG3WorkerNodeID(value string) (uint64, error) {
	var nodeID uint64
	if value == "" {
		return 0, errors.New("certified G3 worker node ID is empty")
	}
	if _, err := fmt.Sscanf(value, "%d", &nodeID); err != nil {
		return 0, fmt.Errorf("parse certified G3 worker node ID %q: %w", value, err)
	}
	return nodeID, nil
}

type g3CertifiedProposalKey struct {
	height uint64
	view   uint64
}

func g3AssertCertifiedHistory(t *testing.T, broker *g3Broker, committee GBCCommitteeConfig, domain types.SigningDomain, publicKeys map[uint64]ed25519.PublicKey) {
	t.Helper()
	broker.mu.Lock()
	history := append([]g3Frame(nil), broker.history...)
	broker.mu.Unlock()
	proposals := make(map[g3CertifiedProposalKey]Entry)
	preparedCertificates := make(map[g3CertifiedProposalKey]Entry)
	type decodedFrame struct {
		frame g3Frame
		wire  WireMessage
	}
	decoded := make([]decodedFrame, 0, len(history))
	for _, frame := range history {
		var wire WireMessage
		if err := json.Unmarshal(frame.data, &wire); err != nil {
			t.Fatalf("decode certified history frame %d: %v", frame.sequence, err)
		}
		if wire.SenderID != frame.from {
			t.Fatalf("history frame %d changed authenticated sender: wire=%d transport=%d", frame.sequence, wire.SenderID, frame.from)
		}
		decoded = append(decoded, decodedFrame{frame: frame, wire: wire})
		if wire.Type == MsgPropose && wire.Entry != nil {
			entry := wireToEntry(wire.Entry)
			key := g3CertifiedProposalKey{height: entry.Height, view: entry.View}
			if previous, exists := proposals[key]; exists && digestForEntry(previous) != digestForEntry(entry) {
				t.Fatalf("certified history contains conflicting proposals at height=%d view=%d", entry.Height, entry.View)
			}
			proposals[key] = entry
		}
		if wire.Type == MsgPrepareCert && wire.Prepared != nil {
			prepared := wireToEntry(wire.Prepared)
			key := g3CertifiedProposalKey{height: prepared.Height, view: prepared.View}
			if previous, exists := preparedCertificates[key]; exists && digestForEntry(previous) != digestForEntry(prepared) {
				t.Fatalf("certified history contains conflicting prepare certificates at height=%d view=%d", prepared.Height, prepared.View)
			}
			preparedCertificates[key] = prepared
		}
	}

	for _, item := range decoded {
		wire := item.wire
		switch wire.Type {
		case MsgPropose:
			if wire.Entry == nil {
				t.Fatalf("proposal frame %d has no entry", item.frame.sequence)
			}
			entry := wireToEntry(wire.Entry)
			if len(entry.Attestations) == 0 || len(entry.Attestations) > len(committee.MemberIDs) {
				t.Fatalf("proposal frame %d has an invalid certified prepare-share set: %d shares", item.frame.sequence, len(entry.Attestations))
			}
			seen := make(map[uint64]struct{}, len(entry.Attestations))
			for _, attestation := range entry.Attestations {
				if _, duplicate := seen[attestation.SignerID]; duplicate || !containsG3Identity(committee.MemberIDs, attestation.SignerID) || !g3VerifyCertifiedAttestation(entry, attestation, AttestationPrepare, domain, publicKeys) {
					t.Fatalf("proposal frame %d has an invalid certified prepare share: sender=%d signer=%d phase=%d", item.frame.sequence, wire.SenderID, attestation.SignerID, attestation.Phase)
				}
				seen[attestation.SignerID] = struct{}{}
			}
			if len(entry.Attestations) != 1 || entry.Attestations[0].SignerID != wire.SenderID {
				t.Fatalf("proposal frame %d is not bound to its sender self-share: sender=%d attestations=%+v", item.frame.sequence, wire.SenderID, entry.Attestations)
			}
		case MsgAttest:
			if wire.Entry == nil || wire.Attestation == nil {
				t.Fatalf("attestation frame %d is incomplete", item.frame.sequence)
			}
			minimal := wireToEntry(wire.Entry)
			proposal, ok := proposals[g3CertifiedProposalKey{height: minimal.Height, view: minimal.View}]
			if !ok || minimal.DeploymentVersion != proposal.DeploymentVersion || minimal.Epoch != proposal.Epoch || minimal.CommitteeVersion != proposal.CommitteeVersion || minimal.Lane != proposal.Lane || wire.Attestation.SignerID != wire.SenderID || !g3VerifyCertifiedAttestation(proposal, *wire.Attestation, AttestationPrepare, domain, publicKeys) {
				t.Fatalf("attestation frame %d failed certified verification", item.frame.sequence)
			}
		case MsgPrepareCert:
			if wire.Prepared == nil {
				t.Fatalf("prepare certificate frame %d has no prepared entry", item.frame.sequence)
			}
			if !containsG3Identity(committee.MemberIDs, wire.SenderID) {
				t.Fatalf("prepare certificate frame %d was relayed by non-committee sender %d", item.frame.sequence, wire.SenderID)
			}
			prepared := wireToEntry(wire.Prepared)
			if proposal, exists := proposals[g3CertifiedProposalKey{height: prepared.Height, view: prepared.View}]; exists && !g3CertifiedEntryCoreEqual(proposal, prepared) {
				t.Fatalf("prepare certificate frame %d failed certified verification: canonical entry substitutes the observed proposal", item.frame.sequence)
			}
			if !g3VerifyCertifiedAttestationSet(prepared, prepared.Attestations, AttestationPrepare, committee, domain, publicKeys) {
				t.Fatalf("prepare certificate frame %d has an invalid prepare quorum", item.frame.sequence)
			}
		case MsgCommitVote:
			if wire.Entry == nil || wire.Attestation == nil {
				t.Fatalf("commit vote frame %d is incomplete", item.frame.sequence)
			}
			minimal := wireToEntry(wire.Entry)
			prepared, ok := preparedCertificates[g3CertifiedProposalKey{height: minimal.Height, view: minimal.View}]
			metadataOK := ok && minimal.DeploymentVersion == prepared.DeploymentVersion && minimal.Epoch == prepared.Epoch && minimal.CommitteeVersion == prepared.CommitteeVersion && minimal.Lane == prepared.Lane
			prepareOK := ok && g3VerifyCertifiedAttestationSet(prepared, prepared.Attestations, AttestationPrepare, committee, domain, publicKeys)
			commitOK := ok && g3VerifyCertifiedAttestation(prepared, *wire.Attestation, AttestationCommit, domain, publicKeys)
			if !metadataOK || !prepareOK || wire.Attestation.SignerID != wire.SenderID || !commitOK {
				t.Fatalf("commit vote frame %d failed certified verification: prepared=%v prepare_shares=%d quorum=%d sender=%d signer=%d metadata_ok=%v prepare_ok=%v commit_ok=%v", item.frame.sequence, ok, len(prepared.Attestations), committee.Quorum, wire.SenderID, wire.Attestation.SignerID, metadataOK, prepareOK, commitOK)
			}
		case MsgCommitted:
			if wire.Entry == nil {
				t.Fatalf("committed frame %d has no entry", item.frame.sequence)
			}
			if !containsG3Identity(committee.MemberIDs, wire.SenderID) {
				t.Fatalf("committed frame %d was relayed by non-committee sender %d", item.frame.sequence, wire.SenderID)
			}
			entry := wireToEntry(wire.Entry)
			if !g3VerifyCertifiedAttestationSet(entry, entry.Attestations, AttestationPrepare, committee, domain, publicKeys) || !g3VerifyCertifiedAttestationSet(entry, entry.CommitAttestations, AttestationCommit, committee, domain, publicKeys) {
				t.Fatalf("committed frame %d has an invalid certified two-phase quorum", item.frame.sequence)
			}
		}
	}
}

func g3CertifiedEntryCoreEqual(left, right Entry) bool {
	return left.Height == right.Height && left.View == right.View &&
		left.DeploymentVersion == right.DeploymentVersion && left.Epoch == right.Epoch &&
		left.Type == right.Type && bytes.Equal(left.Payload, right.Payload) &&
		left.CommitteeVersion == right.CommitteeVersion && left.Lane == right.Lane
}

func g3VerifyCertifiedAttestationSet(entry Entry, attestations []Attestation, phase AttestationPhase, committee GBCCommitteeConfig, domain types.SigningDomain, publicKeys map[uint64]ed25519.PublicKey) bool {
	// The fixture oracle must bind the record to the expected deployment,
	// epoch, committee, and lane before consulting any public key or signature.
	// Otherwise a metadata-substituted record could be treated as a valid
	// certificate merely because its shares verify under a caller-supplied
	// domain.
	if entry.DeploymentVersion != domain.DeploymentVersion || entry.Epoch != domain.Epoch ||
		entry.CommitteeVersion != committee.Version || entry.CommitteeVersion != domain.ConfigID ||
		entry.Lane != GBCLane || entry.Lane != domain.Lane {
		return false
	}
	if len(attestations) < committee.Quorum {
		return false
	}
	seen := make(map[uint64]struct{}, len(attestations))
	for _, attestation := range attestations {
		if _, duplicate := seen[attestation.SignerID]; duplicate {
			return false
		}
		if !containsG3Identity(committee.MemberIDs, attestation.SignerID) || !g3VerifyCertifiedAttestation(entry, attestation, phase, domain, publicKeys) {
			return false
		}
		seen[attestation.SignerID] = struct{}{}
	}
	return len(seen) >= committee.Quorum
}

func g3VerifyCertifiedAttestation(entry Entry, attestation Attestation, phase AttestationPhase, domain types.SigningDomain, publicKeys map[uint64]ed25519.PublicKey) bool {
	// Check the complete fixture/domain metadata before signature verification.
	if entry.DeploymentVersion != domain.DeploymentVersion || entry.Epoch != domain.Epoch ||
		entry.CommitteeVersion != domain.ConfigID || entry.Lane != domain.Lane {
		return false
	}
	if attestation.Phase != phase || len(attestation.Signature) != ed25519.SignatureSize {
		return false
	}
	publicKey, ok := publicKeys[attestation.SignerID]
	if !ok {
		return false
	}
	digest := digestForEntry(entry)
	purpose := types.SigningPurposeGBCPrepare
	if phase == AttestationCommit {
		digest = commitDigestForEntry(entry)
		purpose = types.SigningPurposeGBCCommit
	}
	payload, err := types.DomainSigningBytes(domain, purpose, digest[:])
	return err == nil && ed25519.Verify(publicKey, payload, attestation.Signature)
}

func containsG3Identity(memberIDs []uint64, identityID uint64) bool {
	for _, memberID := range memberIDs {
		if memberID == identityID {
			return true
		}
	}
	return false
}
