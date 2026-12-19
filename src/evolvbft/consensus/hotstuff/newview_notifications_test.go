package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"evolvbft/evolvbft/types"
)

func notificationTestMessage(t *testing.T, engine *Engine, kind NewViewNotificationKind, target types.ViewID) *types.Message {
	t.Helper()
	domain := engine.signingDomain(engine.currentEpoch, engine.valSet.Epoch, engine.instanceID)
	legacy, _ := target.Uint64()
	message := &types.Message{Type: types.MsgNewView, SenderID: engine.nodeID,
		View: legacy, ViewID: target, BarrierView: legacy, BarrierViewID: target,
		DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
		ConfigID: domain.ConfigID, Lane: domain.Lane, Instance: domain.Lane,
		LeaderSetHash: engine.leaderSetHashSnapshot()}
	if kind == NewViewQCNotification {
		message.QC = types.NewQuorumCertificateForDomain(bytes.Repeat([]byte{0x51}, 32), 1, domain, types.PhasePrepare)
		message.QC.AddSignature(engine.nodeID, []byte("test-inner-certificate"))
	} else {
		message.TC = &types.TimeoutCertificate{View: 1, ViewID: types.ViewIDFromUint64(1),
			DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch,
			ConfigID: domain.ConfigID, Lane: domain.Lane}
	}
	return message
}

func TestNewViewNotificationsSeparateKindsAndKeepExactProductAfterRestart(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	engine := engines[0]
	path := filepath.Join(t.TempDir(), "notice-safety.wal")
	store, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.InitializeGenesis(engine.nodeID, domain); err != nil {
		t.Fatal(err)
	}
	engine.consensusSafetyStore = store
	first := notificationTestMessage(t, engine, NewViewTCNotification, types.ViewIDFromUint64(2))
	firstWire, err := engine.retainedNewViewWire(first)
	if err != nil {
		t.Fatal(err)
	}
	second := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(2))
	secondWire, err := engine.retainedNewViewWire(second)
	if err != nil || !engine.ConsensusSafetyReady() {
		t.Fatalf("separate kinds conflicted: %v", err)
	}
	if bytes.Equal(firstWire, secondWire) {
		t.Fatal("different notification kinds lost their actual message identity")
	}
	higher := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(8))
	if _, err := engine.retainedNewViewWire(higher); err != nil {
		t.Fatal(err)
	}
	// Changed aggregation does not replace the first intent at the same key.
	retry := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(2))
	retry.QC.Signatures = map[uint64][]byte{2: []byte("changed-set")}
	retryWire, err := engine.retainedNewViewWire(retry)
	if err != nil || !bytes.Equal(retryWire, secondWire) {
		t.Fatalf("later record erased old exact product: %v", err)
	}
	restarted, err := NewFileConsensusSafetyStore(path)
	if err != nil {
		t.Fatal(err)
	}
	engine.consensusSafetyStore = restarted
	recovered, err := restarted.NewViewNotifications(domain)
	if err != nil || len(recovered) != 3 || !bytes.Equal(recovered[0].SignedWire, firstWire) ||
		!bytes.Equal(recovered[1].SignedWire, secondWire) {
		t.Fatalf("restart lost pending products: %v", err)
	}
	stale := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(3))
	if _, err := engine.retainedNewViewWire(stale); !errors.Is(err, ErrStaleNewViewNotification) || !engine.ConsensusSafetyReady() {
		t.Fatalf("stale notification became a permanent fault: %v", err)
	}
	input, _ := second.SigningBytes()
	digest := sha256.Sum256(input)
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, 2, digest[:]); err != nil {
		t.Fatal(err)
	}
	different := sha256.Sum256([]byte("different-vote"))
	if err := restarted.ReserveStatement(domain, types.SigningPurposeVote, 2, different[:]); err == nil {
		t.Fatal("notification split changed the unique data-vote reservation")
	}
}

func TestNewViewNotificationsPreparedBeforeHigherProductStillCompletes(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	engine := engines[0]
	store := engine.consensusSafetyStore.(ConsensusNotificationStore)
	lower := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(2))
	prepared, err := store.PrepareNewViewNotification(lower)
	if err != nil || len(prepared.SignedWire) != 0 {
		t.Fatal(err)
	}
	higher := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(4))
	if _, err := engine.retainedNewViewWire(higher); err != nil {
		t.Fatal(err)
	}
	wire, err := engine.retainedNewViewWire(lower)
	if err != nil {
		t.Fatal(err)
	}
	ready, err := store.NewViewNotifications(domain)
	if err != nil || len(ready) != 2 || !bytes.Equal(ready[0].SignedWire, wire) {
		t.Fatalf("higher completion prevented lower obligation completion: %v", err)
	}
}

func TestNewViewNotificationIntentDoesNotAuthorizeSignatureAfterFence(t *testing.T) {
	engines, _ := nativeCandidateVotingEngines(t)
	engine := engines[0]
	message := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(2))
	store := engine.consensusSafetyStore.(ConsensusNotificationStore)
	if _, err := store.PrepareNewViewNotification(message); err != nil {
		t.Fatal(err)
	}
	engine.activationFenced.Store(true)
	if _, err := engine.retainedNewViewWire(message); err == nil {
		t.Fatal("unsigned intent bypassed the actual signing fence")
	}
	engine.activationFenced.Store(false)
	if _, err := engine.retainedNewViewWire(message); err != nil {
		t.Fatal(err)
	}
	engine.activationFenced.Store(true)
	if _, err := engine.retainedNewViewWire(message); err != nil {
		t.Fatalf("existing exact product required a new signature: %v", err)
	}
}

func TestNewViewNotificationExtendedTargetAndRecoveryDoesNotAddOne(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	engine := engines[0]
	target := types.ViewIDFromUint64(math.MaxUint64).Succ()
	message := notificationTestMessage(t, engine, NewViewQCNotification, target)
	if _, err := engine.retainedNewViewWire(message); err != nil {
		t.Fatal(err)
	}
	state, err := engine.consensusSafetyStore.LoadDomain(domain)
	if err != nil || !notificationRecoveryView(state, types.ViewIDFromUint64(1)).Equal(target) {
		t.Fatal("notice recovery truncated or incremented the target view")
	}
	engine.resetPacemaker(engine.valSet)
	if !engine.pacemaker.GetCurrentViewID().Equal(target) {
		t.Fatal("actual restored pacemaker re-used or skipped the full target view")
	}
}

func TestNewViewNotificationsConcurrentWritersRetainFirstInputAndProduct(t *testing.T) {
	engines, domain := nativeCandidateVotingEngines(t)
	engine := engines[0]
	path := filepath.Join(t.TempDir(), "notice-concurrent.wal")
	left, _ := NewFileConsensusSafetyStore(path)
	if _, err := left.InitializeGenesis(engine.nodeID, domain); err != nil {
		t.Fatal(err)
	}
	right, _ := NewFileConsensusSafetyStore(path)
	message := notificationTestMessage(t, engine, NewViewQCNotification, types.ViewIDFromUint64(2))
	var wait sync.WaitGroup
	errorsFound := make(chan error, 2)
	for _, store := range []*FileConsensusSafetyStore{left, right} {
		wait.Add(1)
		go func(store *FileConsensusSafetyStore) {
			defer wait.Done()
			_, err := store.PrepareNewViewNotification(message)
			errorsFound <- err
		}(store)
	}
	wait.Wait()
	close(errorsFound)
	for err := range errorsFound {
		if err != nil {
			t.Fatal(err)
		}
	}
	engine.consensusSafetyStore = left
	wire, err := engine.retainedNewViewWire(message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := right.CompleteNewViewNotification(wire, nil); !errors.Is(err, ErrInvalidNewViewNotification) {
		t.Fatal("completion accepted an unverified caller product")
	}
	state, err := right.Load()
	if err != nil || len(state.NewViewNotifications) != 1 || !bytes.Equal(state.NewViewNotifications[0].SignedWire, wire) {
		t.Fatalf("independent writer cache lost first product: %v", err)
	}
}

func TestNewViewNotificationsLegacyChecksumVerifiedBeforeMigration(t *testing.T) {
	domain := safetyTestDomain(1, 0)
	state := newGenesisConsensusSafetyState(0, domain)
	state.FormatVersion = legacyConsensusSafetyFormatVersion
	digest := sha256.Sum256([]byte("legacy-unclassified-message"))
	state.HighestSignedNewView = &DurableSignedStatement{Purpose: types.SigningPurposeNewView,
		View: 2, ViewID: types.ViewIDFromUint64(2), PayloadDigest: digest[:]}
	canonical, _ := json.Marshal(consensusSafetyFramePayload{Sequence: 1, State: state})
	sum := sha256.Sum256(canonical)
	frame, _ := json.Marshal(consensusSafetyFrame{Sequence: 1, State: state, ChecksumHex: hex.EncodeToString(sum[:])})
	path := filepath.Join(t.TempDir(), "legacy-notice.wal")
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	store, _ := NewFileConsensusSafetyStore(path)
	loaded, err := store.Load()
	if err != nil || loaded.FormatVersion != legacyConsensusSafetyFormatVersion || loaded.HighestSignedNewView == nil ||
		!bytes.Equal(loaded.HighestSignedNewView.PayloadDigest, digest[:]) || len(loaded.NewViewNotifications) != 0 {
		t.Fatalf("legacy constraint was cleared or guessed: %v", err)
	}
	wrong := &types.Message{Type: types.MsgNewView, SenderID: 0, View: 2, ViewID: types.ViewIDFromUint64(2),
		DeploymentVersion: domain.DeploymentVersion, Epoch: domain.Epoch, ConfigID: domain.ConfigID,
		Lane: domain.Lane, QC: types.NewQuorumCertificateForDomain(nil, 1, domain, types.PhasePrepare)}
	if _, err := store.PrepareNewViewNotification(wrong); !errors.Is(err, ErrConflictingNewViewNotification) {
		t.Fatalf("unknown legacy reservation was not retained: %v", err)
	}
	// Checksum failure is preserved, rather than accepted after state conversion.
	var record consensusSafetyFrame
	if err := json.Unmarshal(frame, &record); err != nil {
		t.Fatal(err)
	}
	record.State.HighestSignedNewView.PayloadDigest[0] ^= 1
	broken, _ := json.Marshal(record)
	if err := os.WriteFile(path, append(broken, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("migration accepted a modified legacy frame checksum")
	}
}

type notificationFaultStore struct {
	ConsensusSafetyStore
	ConsensusNotificationStore
	phase string
	after bool
}

func (s *notificationFaultStore) AdvanceQCsWithNotification(domain types.SigningDomain, high, locked, committed *types.QuorumCertificate, height uint64, message *types.Message) error {
	if s.phase == "atomic" && !s.after {
		return errors.New("injected pre-durable atomic notification error")
	}
	err := s.ConsensusNotificationStore.AdvanceQCsWithNotification(domain, high, locked, committed, height, message)
	if err == nil && s.phase == "atomic" {
		return errors.New("injected post-durable atomic notification error")
	}
	return err
}

func (s *notificationFaultStore) CompleteNewViewNotification(wire []byte, proof *verifiedNewViewProduct) (*DurableNewViewNotification, error) {
	if s.phase == "finish" && !s.after {
		return nil, errors.New("injected pre-durable notification product error")
	}
	record, err := s.ConsensusNotificationStore.CompleteNewViewNotification(wire, proof)
	if err == nil && s.phase == "finish" {
		return nil, errors.New("injected post-durable notification product error")
	}
	return record, err
}

func TestNewViewNotificationAtomicAndProductCrashBoundaries(t *testing.T) {
	for _, phase := range []string{"atomic", "finish"} {
		for _, after := range []bool{false, true} {
			t.Run(phase+map[bool]string{false: "/before", true: "/after"}[after], func(t *testing.T) {
				var recordings []*nativeRecordedConsensusSigner
				engines, domain := nativeCandidateVotingEngines(t, &recordings)
				leader := engines[0]
				fileStore := leader.consensusSafetyStore.(*FileConsensusSafetyStore)
				fault := &notificationFaultStore{ConsensusSafetyStore: fileStore,
					ConsensusNotificationStore: fileStore, phase: phase, after: after}
				leader.consensusSafetyStore = fault
				leader.blockTree.safetyStore = fault
				leader.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, leader, 1, nil)})
				proposal := recordings[0].message(t, types.MsgProposal, 1)
				for _, actor := range []uint64{1, 2} {
					engines[actor].handleMessage(proposal)
					leader.handleMessage(recordings[actor].message(t, types.MsgVote, 1))
				}
				if leader.ConsensusSafetyReady() {
					t.Fatal("real durable error did not fence the original process")
				}
				reopened, _ := NewFileConsensusSafetyStore(fileStore.path)
				state, err := reopened.LoadDomain(domain)
				if err != nil {
					t.Fatal(err)
				}
				if phase == "atomic" && !after {
					if !state.HighQC.GetViewID().IsZero() || len(state.NewViewNotifications) != 0 {
						t.Fatal("pre-durable error exposed only half of the atomic update")
					}
					return
				}
				if !state.HighQC.GetViewID().Equal(types.ViewIDFromUint64(1)) || len(state.NewViewNotifications) != 1 {
					t.Fatal("durable certificate did not retain its notification intent")
				}
				ready := len(state.NewViewNotifications[0].SignedWire) != 0
				if ready != (phase == "finish" && after) {
					t.Fatal("recovery invented or lost a signed notification product")
				}
			})
		}
	}
}

func TestNewViewNotificationTransportFailureRetainsExactWireWithoutFence(t *testing.T) {
	var recordings []*nativeRecordedConsensusSigner
	engines, domain := nativeCandidateVotingEngines(t, &recordings)
	leader := engines[0]
	leader.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, leader, 1, nil)})
	proposal := recordings[0].message(t, types.MsgProposal, 1)
	for _, actor := range []uint64{1, 2} {
		engines[actor].handleMessage(proposal)
		leader.handleMessage(recordings[actor].message(t, types.MsgVote, 1))
	}
	message := recordings[0].message(t, types.MsgNewView, 2)
	store := leader.consensusSafetyStore.(ConsensusNotificationStore)
	before, _ := store.NewViewNotifications(domain)
	wire := append([]byte(nil), before[0].SignedWire...)
	network := leader.network
	leader.network = nil
	if err := leader.publishNewViewNotification(message); err == nil || !leader.ConsensusSafetyReady() {
		t.Fatal("unavailable transport erased the product or permanently fenced the signer")
	}
	leader.network = network
	if err := leader.publishNewViewNotification(message); err != nil {
		t.Fatal(err)
	}
	after, _ := store.NewViewNotifications(domain)
	if len(after) != len(before) || !bytes.Equal(after[0].SignedWire, wire) {
		t.Fatal("successful publication deleted an obligation or changed its exact bytes")
	}
}

func TestNewViewNotificationLegacyReadKeepsStartupInputAndVersionUpgrade(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	path := filepath.Join(t.TempDir(), "legacy-startup-safety.wal")
	store, _ := NewFileConsensusSafetyStore(path)
	state, err := store.InitializeGenesis(0, domain)
	if err != nil {
		t.Fatal(err)
	}
	vector := applicationBoundStartupVector(t)
	vector.SafetyStates = []ConsensusSafetyState{*state}
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		t.Fatalf("legacy startup fixture is not ready: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV2(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	decisions, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "legacy-startup-decision.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := decisions.AppendV2(record); err != nil {
		t.Fatal(err)
	}
	permitRecord, err := decisions.LoadV2()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(state)
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(loaded)
	if !bytes.Equal(before, after) {
		t.Fatal("pure legacy read changed the startup-bound safety input")
	}
	vector.SafetyStates = []ConsensusSafetyState{*loaded}
	if err := VerifyStartupReleasePermitV2(permitRecord, vector); err != nil {
		t.Fatalf("legacy read invalidated a real startup permit: %v", err)
	}
	message := &types.Message{Type: types.MsgNewView, SenderID: 0,
		View: 2, ViewID: types.ViewIDFromUint64(2), DeploymentVersion: domain.DeploymentVersion,
		Epoch: domain.Epoch, ConfigID: domain.ConfigID, Lane: domain.Lane,
		QC: types.NewQuorumCertificateForDomain(nil, 1, domain, types.PhasePrepare)}
	if _, err := store.PrepareNewViewNotification(message); err != nil {
		t.Fatal(err)
	}
	upgraded, _ := store.Load()
	if upgraded.FormatVersion != consensusSafetyFormatVersion {
		t.Fatal("successful first intent did not upgrade the durable format")
	}
	vector.SafetyStates = []ConsensusSafetyState{*upgraded}
	if err := VerifyStartupReleasePermitV2(permitRecord, vector); err == nil {
		t.Fatal("real safety change was hidden from the old startup permit")
	}
	successor := domain
	successor.ConfigID++
	successor.Epoch++
	if _, err := store.InstallCertifiedDomain(0, successor, bytes.Repeat([]byte{0x71}, 32), 1); err != nil {
		t.Fatal(err)
	}
	installed, err := store.Load()
	if err != nil || installed.FormatVersion != consensusSafetyFormatVersion || len(installed.NewViewNotifications) != 0 {
		t.Fatal("successor lowered the durable format or re-used predecessor obligations")
	}
	old, _ := store.LoadDomain(domain)
	if len(old.NewViewNotifications) != 1 {
		t.Fatal("successor installation erased predecessor authentication history")
	}
}

func TestNewViewNotificationReceivedCertificateDoesNotCreateLocalIntent(t *testing.T) {
	var recordings []*nativeRecordedConsensusSigner
	engines, domain := nativeCandidateVotingEngines(t, &recordings)
	leader := engines[0]
	leader.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, leader, 1, nil)})
	proposal := recordings[0].message(t, types.MsgProposal, 1)
	for _, actor := range []uint64{1, 2} {
		engines[actor].handleMessage(proposal)
		leader.handleMessage(recordings[actor].message(t, types.MsgVote, 1))
	}
	entry := recordings[0].message(t, types.MsgNewView, 2)
	engines[3].handleMessage(entry)
	state, err := engines[3].consensusSafetyStore.LoadDomain(domain)
	if err != nil || len(state.NewViewNotifications) != 0 || !state.HighQC.GetViewID().Equal(entry.QC.GetViewID()) {
		t.Fatal("certificate reception was labeled as local collector production")
	}
}

func TestNewViewNotificationGrowingTailDoesNotStarveOldRetry(t *testing.T) {
	engine := &Engine{}
	if got := engine.nextNotificationRetryIndex(2); got != 0 {
		t.Fatal(got)
	}
	if got := engine.nextNotificationRetryIndex(3); got != 1 {
		t.Fatal(got)
	}
	if got := engine.nextNotificationRetryIndex(4); got != 0 {
		t.Fatal("new tail prevented a finite sweep from revisiting its first obligation")
	}
	for expected := 1; expected < 4; expected++ {
		if got := engine.nextNotificationRetryIndex(4 + expected); got != expected {
			t.Fatalf("growing tail changed the frozen sweep endpoint: %d", got)
		}
	}
	if got := engine.nextNotificationRetryIndex(8); got != 0 {
		t.Fatal("continuing arrivals starved an old obligation")
	}
}

func TestNewViewNotificationWaitsForParentMaterialBeforeReservingProposal(t *testing.T) {
	var recordings []*nativeRecordedConsensusSigner
	engines, _ := nativeCandidateVotingEngines(t, &recordings)
	engines[0].handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, engines[0], 1, nil)})
	proposal := recordings[0].message(t, types.MsgProposal, 1)
	next := engines[1]
	next.handleMessage(proposal)
	next.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, next, 1, nil)})
	if next.lastProposedViewID.Equal(types.ViewIDFromUint64(2)) || len(next.pendingCerts) != 1 {
		t.Fatal("unready leader consumed its signed position or discarded pending input")
	}
	engines[0].handleMessage(recordings[1].message(t, types.MsgVote, 1))
	engines[2].handleMessage(proposal)
	engines[0].handleMessage(recordings[2].message(t, types.MsgVote, 1))
	next.handleMessage(recordings[0].message(t, types.MsgNewView, 2))
	if !next.lastProposedViewID.Equal(types.ViewIDFromUint64(2)) || len(next.pendingCerts) != 0 {
		t.Fatal("valid current-target material did not wake the pending proposer")
	}
	actual := recordings[1].message(t, types.MsgProposal, 2)
	if !bytes.Equal(actual.Block.Parent, proposal.Block.Hash) {
		t.Fatal("woken proposer did not use the actual certified parent")
	}
}

func TestNewViewNotificationRestoredTimeoutProductRecoversTargetReadiness(t *testing.T) {
	var recordings []*nativeRecordedConsensusSigner
	engines, _ := nativeCandidateVotingEngines(t, &recordings)
	collector := engines[1]
	for _, actor := range []uint64{1, 0, 2} {
		engines[actor].broadcastTimeoutVote(1)
		if actor != 1 {
			collector.handleMessage(recordings[actor].message(t, types.MsgTimeout, 1))
		}
	}
	entry := recordings[1].message(t, types.MsgNewView, 2)
	if entry.TC == nil {
		t.Fatal("real timeout collector did not retain its notification")
	}
	collector.proposalEntryTC = nil // Volatile evidence lost at the crash cut.
	collector.resetPacemaker(collector.valSet)
	if !collector.pacemaker.GetCurrentViewID().Equal(entry.GetViewID()) {
		t.Fatal("recovered notification advanced beyond its target")
	}
	if collector.proposalEntryReady(collector.snapshotProposalState()) {
		t.Fatal("intent alone granted timeout proposal readiness")
	}
	collector.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, collector, 1, nil)})
	if len(collector.pendingCerts) != 1 || collector.lastProposedViewID.Equal(entry.GetViewID()) {
		t.Fatal("unready recovered proposer consumed its pending input")
	}
	collector.retryNextNewViewNotification()
	if !collector.proposalEntryReady(collector.snapshotProposalState()) {
		t.Fatal("exact verified saved timeout product did not restore entry readiness")
	}
	if !collector.lastProposedViewID.Equal(entry.GetViewID()) || len(collector.pendingCerts) != 0 {
		t.Fatal("restored timeout readiness did not wake already pending input")
	}
	before, err := collector.consensusSafetyStore.Load()
	if err != nil || before.HighestSignedProposal == nil {
		t.Fatal("woken proposal has no durable signed position")
	}
	journalPath := collector.consensusSafetyStore.(*FileConsensusSafetyStore).path
	beforeJournal, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	collector.retryNextNewViewNotification()
	after, err := collector.consensusSafetyStore.Load()
	if err != nil || after.HighestSignedProposal == nil ||
		!bytes.Equal(after.HighestSignedProposal.PayloadDigest, before.HighestSignedProposal.PayloadDigest) {
		t.Fatal("duplicate notification retry repeated or replaced the durable proposal")
	}
	afterJournal, err := os.ReadFile(journalPath)
	if err != nil || !bytes.Equal(beforeJournal, afterJournal) {
		t.Fatal("duplicate notification retry changed the retained durable journal")
	}
}

func nativeRetainedTimeoutEntry(t *testing.T) (*Engine, *types.Message) {
	t.Helper()
	var recordings []*nativeRecordedConsensusSigner
	engines, _ := nativeCandidateVotingEngines(t, &recordings)
	collector := engines[1]
	for _, actor := range []uint64{1, 0, 2} {
		engines[actor].broadcastTimeoutVote(1)
		if actor != 1 {
			collector.handleMessage(recordings[actor].message(t, types.MsgTimeout, 1))
		}
	}
	entry := recordings[1].message(t, types.MsgNewView, 2)
	collector.mu.Lock()
	collector.proposalEntryTC = nil
	collector.mu.Unlock()
	return collector, entry
}

func TestNewViewNotificationEntryInstallationRejectsContextDrift(t *testing.T) {
	for _, change := range []string{"domain", "membership", "key-registry", "view"} {
		t.Run(change, func(t *testing.T) {
			collector, entry := nativeRetainedTimeoutEntry(t)
			proof := collector.verifyProposalEntryTC(entry.TC, entry.LeaderSetHash)
			if proof == nil {
				t.Fatal("real timeout certificate failed entry verification")
			}
			collector.mu.Lock()
			switch change {
			case "domain":
				collector.currentEpoch++
			case "membership":
				collector.valSet = collector.valSet.Copy()
				validator := collector.valSet.Validators[0]
				validator.PublicKey = append([]byte(nil), validator.PublicKey...)
				validator.PublicKey[0] ^= 1
			case "view":
				collector.pacemaker.AdvanceViewID(entry.GetViewID())
			case "key-registry":
				collector.keyRegistry = nil
			}
			collector.mu.Unlock()
			if collector.installVerifiedProposalEntryTC(proof) || collector.snapshotProposalState().entryTC != nil {
				t.Fatal("entry installation used a context different from actual verification")
			}
		})
	}
}

func TestNewViewNotificationEntryRejectsInvalidInnerEvidence(t *testing.T) {
	for _, change := range []string{"timeout-signature", "highest-qc", "highest-qc-future", "leader-hash"} {
		t.Run(change, func(t *testing.T) {
			collector, entry := nativeRetainedTimeoutEntry(t)
			switch change {
			case "timeout-signature":
				entry.TC.Signatures[0][0] ^= 1
			case "highest-qc", "highest-qc-future":
				domain := collector.signingDomain(entry.Epoch, entry.ConfigID, entry.Lane)
				view := uint64(1)
				if change == "highest-qc-future" {
					view = 3
				}
				entry.TC.HighestQC = types.NewQuorumCertificateForDomain(bytes.Repeat([]byte{0x71}, 32), view, domain, types.PhasePrepare)
			case "leader-hash":
				entry.LeaderSetHash[0] ^= 1
			}
			if collector.restoreProposalEntryTC(entry.TC, entry.LeaderSetHash) || collector.snapshotProposalState().entryTC != nil {
				t.Fatal("invalid inner entry evidence restored proposal readiness")
			}
		})
	}
}

func TestNewViewNotificationEntrySnapshotDetectsLossAndReplacement(t *testing.T) {
	collector, entry := nativeRetainedTimeoutEntry(t)
	if !collector.restoreProposalEntryTC(entry.TC, entry.LeaderSetHash) {
		t.Fatal("real saved timeout product did not restore entry")
	}
	ready := collector.snapshotProposalState()
	if !collector.proposalEntryReady(ready) || !sameProposalEntrySnapshot(ready, collector.snapshotProposalState()) {
		t.Fatal("identical ready snapshots did not preserve entry identity")
	}
	collector.mu.Lock()
	collector.proposalEntryTC = nil
	collector.mu.Unlock()
	if sameProposalEntrySnapshot(ready, collector.snapshotProposalState()) {
		t.Fatal("lost timeout entry passed the final proposal snapshot check")
	}
	if !collector.restoreProposalEntryTC(entry.TC, entry.LeaderSetHash) {
		t.Fatal("entry could not be restored after the volatile cut")
	}
	ready.entryTC.Signatures[0][0] ^= 1
	if sameProposalEntrySnapshot(ready, collector.snapshotProposalState()) || !collector.proposalEntryReady(collector.snapshotProposalState()) {
		t.Fatal("snapshot mutation aliased the installed entry or concealed replacement")
	}
}

func TestNewViewNotificationPublicationFailureStillRestoresValidEntry(t *testing.T) {
	collector, entry := nativeRetainedTimeoutEntry(t)
	network := collector.network
	collector.network = nil
	if err := collector.publishNewViewNotification(entry); err == nil || !collector.ConsensusSafetyReady() ||
		!collector.proposalEntryReady(collector.snapshotProposalState()) {
		t.Fatal("transport failure prevented restoration of durable verified entry evidence")
	}
	collector.network = network
	collector.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, collector, 1, nil)})
	if !collector.lastProposedViewID.Equal(entry.GetViewID()) {
		t.Fatal("restored entry remained unusable after transport recovery")
	}
}

func TestNewViewNotificationAlreadyReservedProposalKeepsPendingInput(t *testing.T) {
	engines, _ := nativeCandidateVotingEngines(t)
	leader := engines[0]
	leader.mu.Lock()
	leader.lastProposedViewID = leader.pacemaker.GetCurrentViewID()
	leader.mu.Unlock()
	leader.handleMempoolProposal([]*types.VertexCertificate{nativeCandidateAuthorCertificate(t, leader, 1, nil)})
	if len(leader.pendingCerts) != 1 {
		t.Fatal("occupied proposal position consumed later pending input")
	}
}

func TestNewViewNotificationVerificationUsesCapturedConcurrentContext(t *testing.T) {
	collector, entry := nativeRetainedTimeoutEntry(t)
	original := collector.keyRegistry
	var writers sync.WaitGroup
	writers.Add(1)
	go func() {
		defer writers.Done()
		for i := 0; i < 100; i++ {
			collector.mu.Lock()
			collector.keyRegistry = nil
			collector.mu.Unlock()
			collector.mu.Lock()
			collector.keyRegistry = original
			collector.mu.Unlock()
		}
	}()
	for i := 0; i < 100; i++ {
		proof := collector.verifyProposalEntryTC(entry.TC, entry.LeaderSetHash)
		collector.installVerifiedProposalEntryTC(proof)
		collector.snapshotProposalState()
	}
	writers.Wait()
}
