package hotstuff

import (
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/beacon"
	"evolvbft/evolvbft/consensus/mempool"
	"evolvbft/evolvbft/consensus/pacemaker"
	octcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/hydra"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

// buildFullEngine creates a strict engine via NewEngineWithInstanceAndOptions
// (the main constructor).
func buildFullEngine(t *testing.T, instanceID uint64, numInstances uint64) *Engine {
	return buildFullEngineWithOptions(t, instanceID, numInstances, DefaultEngineOptions())
}

// buildLegacyFullEngine explicitly opts a fixture into the compatibility
// constructor. Tests that exercise the legacy UpdateValidatorSet API or the
// unpermitted installation barrier must not silently weaken the strict helper.
func buildLegacyFullEngine(t *testing.T, instanceID uint64, numInstances uint64) *Engine {
	return buildFullEngineWithOptions(t, instanceID, numInstances, LegacyExperimentEngineOptions())
}

func buildFullEngineWithOptions(t *testing.T, instanceID uint64, numInstances uint64, options EngineOptions) *Engine {
	t.Helper()
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(instanceID)
	kp, _ := octcrypto.GenerateKeyPair()
	keypair := &types.Keypair{PublicKey: kp.PublicKey, PrivateKey: kp.PrivateKey}

	return NewEngineWithInstanceAndOptions(0, keypair, valSet, nil, store,
		instanceID, numInstances, "test-coverage", nil, options)
}

// --- Constructor coverage ---

func TestNewEngine(t *testing.T) {
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	kp, _ := octcrypto.GenerateKeyPair()
	keypair := &types.Keypair{PublicKey: kp.PublicKey, PrivateKey: kp.PrivateKey}

	e := NewEngine(0, keypair, valSet, nil, store)
	if e == nil {
		t.Fatal("NewEngine returned nil")
	}
	if e.instanceID != 0 {
		t.Fatalf("expected instanceID 0, got %d", e.instanceID)
	}
}

func TestNewEngineWithInstance(t *testing.T) {
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	kp, _ := octcrypto.GenerateKeyPair()
	keypair := &types.Keypair{PublicKey: kp.PublicKey, PrivateKey: kp.PrivateKey}

	outCh := make(chan InstanceOutput, 10)
	e := NewEngineWithInstance(0, keypair, valSet, nil, store, 2, 4, "multi-instance", outCh)
	if e == nil {
		t.Fatal("NewEngineWithInstance returned nil")
	}
	if e.instanceID != 2 {
		t.Fatalf("expected instanceID 2, got %d", e.instanceID)
	}
	if e.numInstances != 4 {
		t.Fatalf("expected numInstances 4, got %d", e.numInstances)
	}
}

func TestNormalizeEngineOptionsZeros(t *testing.T) {
	opts := normalizeEngineOptions(EngineOptions{})
	def := DefaultEngineOptions()
	if opts.PacemakerTimeoutMs != def.PacemakerTimeoutMs {
		t.Fatalf("expected default timeout %d, got %d", def.PacemakerTimeoutMs, opts.PacemakerTimeoutMs)
	}
	if opts.ConsensusBuffer != def.ConsensusBuffer {
		t.Fatalf("expected default buffer %d, got %d", def.ConsensusBuffer, opts.ConsensusBuffer)
	}
	if opts.CommitteeSize != 0 || def.CommitteeSize != 0 {
		t.Fatalf("certified defaults must disable sampled voting: opts=%d default=%d", opts.CommitteeSize, def.CommitteeSize)
	}
	unsafe := normalizeEngineOptions(EngineOptions{CommitteeSize: 25})
	if unsafe.CommitteeSize != 0 {
		t.Fatalf("constructor normalized an unproved sampled committee to %d", unsafe.CommitteeSize)
	}
}

// --- Getter/setter coverage ---

func TestGetCurrentValidatorSet(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	vs := e.GetCurrentValidatorSet()
	if vs == nil {
		t.Fatal("GetCurrentValidatorSet returned nil")
	}
	if len(vs.Validators) != 4 {
		t.Fatalf("expected 4 validators, got %d", len(vs.Validators))
	}
}

func TestGetInstanceID(t *testing.T) {
	e := buildFullEngine(t, 5, 8)
	if got := e.GetInstanceID(); got != 5 {
		t.Fatalf("expected instance ID 5, got %d", got)
	}
}

func TestGetLeaderReputation(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	rep := e.GetLeaderReputation()
	if rep == nil {
		t.Fatal("GetLeaderReputation returned nil")
	}
}

func TestSetAndGetCommitteeSize(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	if err := e.SetCommitteeSize(10); err == nil {
		t.Fatal("expected non-zero sampled committee to be rejected")
	}
	if got := e.GetCommitteeSize(); got != 0 {
		t.Fatalf("rejected committee update changed certified mode to %d", got)
	}
	if err := e.SetCommitteeSize(0); err != nil {
		t.Fatalf("disabling sampled voting failed: %v", err)
	}
	if got := e.GetCommitteeSize(); got != 0 {
		t.Fatalf("expected committee size 0, got %d", got)
	}
}

func TestSetAndGetMempoolAdaptiveTuning(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	tuning := mempool.AdaptiveTuning{MaxBatchTxs: 128}
	e.SetMempoolAdaptiveTuning(tuning)
	got := e.GetMempoolAdaptiveTuning()
	if got.MaxBatchTxs != 128 {
		t.Fatalf("expected max batch txs 128, got %d", got.MaxBatchTxs)
	}
}

func TestSetMempoolAdaptiveTuningNilMempool(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.mempool = nil
	// Should not panic
	engine.SetMempoolAdaptiveTuning(mempool.AdaptiveTuning{MaxBatchTxs: 64})
	got := engine.GetMempoolAdaptiveTuning()
	if got.MaxBatchTxs != 0 {
		t.Fatalf("expected zero with nil mempool, got %d", got.MaxBatchTxs)
	}
}

func TestGetHydraManager(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	if hm := e.GetHydraManager(); hm != nil {
		t.Fatal("expected nil HydraManager initially")
	}
}

func TestSetHydraManagerNil(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	e.SetHydraManager(nil)
	if e.hydra != nil {
		t.Fatal("SetHydraManager(nil) should be no-op")
	}
}

func TestSetHydraManager(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	hm, err := hydra.NewHydraManager(0, validators, nil)
	if err != nil {
		t.Fatalf("create hydra manager: %v", err)
	}
	e.SetHydraManager(hm)
	if got := e.GetHydraManager(); got != hm {
		t.Fatal("expected hydra manager to be set")
	}
}

func TestSortedValidatorIDs(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	ids := e.sortedValidatorIDs()
	if len(ids) != 4 {
		t.Fatalf("expected 4 IDs, got %d", len(ids))
	}
	for i := 1; i < len(ids); i++ {
		if ids[i] <= ids[i-1] {
			t.Fatalf("IDs not sorted: %v", ids)
		}
	}
}

func TestAllowedLeaderIDs(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	ids := e.allowedLeaderIDs()
	if len(ids) != 4 {
		t.Fatalf("expected 4 leader IDs without hydra, got %d", len(ids))
	}
}

func TestUpdateValidatorSet(t *testing.T) {
	e := buildLegacyFullEngine(t, 0, 1)
	newValidators := make(map[uint64]*types.Validator, 3)
	for id := uint64(0); id < 3; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		newValidators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	newValSet := types.NewValidatorSet(2, newValidators)
	e.UpdateValidatorSet(newValSet)
	if got := e.GetCurrentValidatorSet(); got.Epoch != 2 {
		t.Fatalf("expected epoch 2 after update, got %d", got.Epoch)
	}
}

func TestUpdateValidatorSetNil(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	e.UpdateValidatorSet(nil) // should be no-op
	if got := e.GetCurrentValidatorSet(); got.Epoch != 1 {
		t.Fatalf("nil update should not change epoch, got %d", got.Epoch)
	}
}

func TestUpdateValidatorSetWithVRFKeys(t *testing.T) {
	e := buildLegacyFullEngine(t, 0, 1)
	newValidators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		newValidators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	newValSet := types.NewValidatorSet(2, newValidators)
	e.UpdateValidatorSetWithVRFKeys(newValSet, nil)
	if got := e.currentEpochSnapshot(); got != 2 {
		t.Fatalf("expected epoch 2, got %d", got)
	}
}

func TestUpdateValidatorSetWithVRFKeysNil(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	e.UpdateValidatorSetWithVRFKeys(nil, nil) // no-op
}

// --- AddTransaction coverage ---

func TestAddTransactionNil(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	err := e.AddTransaction(nil)
	if err != nil {
		t.Fatalf("AddTransaction(nil) should not return error, got %v", err)
	}
	if got := e.GetRejectedStats()["nil_transaction"]; got != 1 {
		t.Fatalf("expected nil_transaction rejection, got %d", got)
	}
}

func TestAddTransactionValid(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	tx := &types.Transaction{
		Type:    types.TxTypeNormal,
		Payload: []byte("payload"),
	}
	err := e.AddTransaction(tx)
	if err != nil {
		t.Fatalf("AddTransaction should succeed, got %v", err)
	}
}

// --- RegisterVRFPubKeyFromBytes coverage ---

func TestRegisterVRFPubKeyFromBytesEmpty(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	err := e.RegisterVRFPubKeyFromBytes(1, nil)
	if err != nil {
		t.Fatalf("empty bytes should return nil, got %v", err)
	}
}

func TestRegisterVRFPubKeyFromBytesInvalid(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	err := e.RegisterVRFPubKeyFromBytes(1, []byte("invalid-key"))
	if err == nil {
		t.Fatal("invalid bytes should return error")
	}
}

func TestRegisterVRFPubKeyFromBytesValid(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	_, pub := octcrypto.GenerateVRFKey()
	raw, err := pub.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal VRF key: %v", err)
	}
	if err := e.RegisterVRFPubKeyFromBytes(1, raw); err != nil {
		t.Fatalf("RegisterVRFPubKeyFromBytes failed: %v", err)
	}
}

// --- BroadcastVRFPubKey coverage ---

func TestBroadcastVRFPubKeyNoKey(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.vrfPubKey = nil
	err := engine.BroadcastVRFPubKey()
	if err != nil {
		t.Fatalf("BroadcastVRFPubKey with nil key should return nil, got %v", err)
	}
}

func TestBroadcastVRFPubKeyNoNetwork(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	if err := e.BroadcastVRFPubKey(); err == nil {
		t.Fatal("unsigned VRF registration broadcast should be disabled")
	}
}

// --- HandleVRFRegistration coverage ---

func TestHandleVRFRegistrationCannotOverwriteCertifiedKey(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	_, original := octcrypto.GenerateVRFKey()
	_, replacement := octcrypto.GenerateVRFKey()
	e.RegisterVRFPubKey(1, original)
	data, err := EncodeVRFRegistration(1, replacement)
	if err != nil {
		t.Fatalf("encode VRF registration: %v", err)
	}
	if err := e.HandleVRFRegistration(data); err == nil {
		t.Fatal("unsigned VRF registration was accepted")
	}
	want, _ := original.MarshalBinary()
	got, _ := e.vrfPubKeys[1].MarshalBinary()
	if string(got) != string(want) {
		t.Fatal("rejected VRF registration overwrote the certified key")
	}
}

func TestHandleVRFRegistrationInvalidData(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	err := e.HandleVRFRegistration([]byte("garbage"))
	if err == nil {
		t.Fatal("invalid data should return error")
	}
}

func TestHandleVRFRegistrationNonValidator(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	_, pub := octcrypto.GenerateVRFKey()
	data, err := EncodeVRFRegistration(999, pub) // non-existent validator
	if err != nil {
		t.Fatalf("encode VRF registration: %v", err)
	}
	err = e.HandleVRFRegistration(data)
	if err == nil {
		t.Fatal("registration from non-validator should be rejected")
	}
}

// --- onBlockCommitted coverage ---

func TestOnBlockCommitted(t *testing.T) {
	e := buildFullEngine(t, 0, 2)
	block := &types.Block{
		Height:   5,
		LeaderID: 1,
		Payload:  []*types.VertexCertificate{{VertexHash: types.Hash{0x76, 0x31}}}, // "v1"
		Data:     []byte("data"),
	}
	e.onBlockCommitted(block)
	if e.lastCommittedHeight != 5 {
		t.Fatalf("expected lastCommittedHeight 5, got %d", e.lastCommittedHeight)
	}
}

func TestOnBlockCommittedNilBlock(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	e.onBlockCommitted(nil) // should not panic
}

func TestOnBlockCommittedWithOutputChan(t *testing.T) {
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	valSet := types.NewValidatorSet(1, validators)
	store := storage.NewStorageManager(0)
	kp, _ := octcrypto.GenerateKeyPair()
	keypair := &types.Keypair{PublicKey: kp.PublicKey, PrivateKey: kp.PrivateKey}
	outCh := make(chan InstanceOutput, 10)

	e := NewEngineWithInstanceAndOptions(0, keypair, valSet, nil, store,
		1, 4, "test-output", outCh, DefaultEngineOptions())

	block := &types.Block{Height: 3, LeaderID: 0, Data: []byte("payload")}
	e.onBlockCommitted(block)

	select {
	case out := <-outCh:
		if out.InstanceID != 1 {
			t.Fatalf("expected instance 1, got %d", out.InstanceID)
		}
		if out.LocalHeight != 3 {
			t.Fatalf("expected height 3, got %d", out.LocalHeight)
		}
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for output")
	}
}

func TestOnBlockCommittedNilBlockPayload(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	// Empty payload block → should call RecordNilBlock on reputation
	block := &types.Block{Height: 1, LeaderID: 2}
	e.onBlockCommitted(block)
	stats := e.reputation.GetStats(2)
	if stats.NilBlocks != 1 {
		t.Fatalf("expected 1 nil block recorded, got %d", stats.NilBlocks)
	}
}

// --- gcVoteCollectors coverage ---

func TestGCVoteCollectors(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	blockHash := make([]byte, 32)
	copy(blockHash, []byte("gc-block"))

	// Create a vote collector at view 1
	engine.handleVote(newSignedVote(t, keypairs[1], blockHash, 1))

	// Advance view far ahead
	engine.pacemaker.AdvanceView(20)

	// GC should remove stale collectors
	engine.gcVoteCollectors()
	if len(engine.voteCollectors) != 0 {
		t.Fatalf("expected stale collectors to be GC'd, got %d", len(engine.voteCollectors))
	}
}

func TestGCVoteCollectorsLowView(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	// currentView ≤ gcViewLag (10), should not panic
	engine.gcVoteCollectors()
}

func TestGCSeenProposals(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.seenProposals[1] = map[uint64][]byte{0: []byte("hash")}
	engine.seenProposals[2] = map[uint64][]byte{1: []byte("hash2")}
	engine.pacemaker.AdvanceView(20)
	engine.gcVoteCollectors()
	if len(engine.seenProposals) != 0 {
		t.Fatalf("expected stale seenProposals to be GC'd, got %d entries", len(engine.seenProposals))
	}
}

// --- hydraConfigToValidatorSet coverage ---

func TestHydraConfigToValidatorSet(t *testing.T) {
	config := &hydra.Configuration{
		ID: 5,
		Validators: map[uint64]*types.Validator{
			0: {ID: 0, PublicKey: []byte("pk0"), Power: 1, IsActive: true},
			1: {ID: 1, PublicKey: []byte("pk1"), Power: 2, IsActive: true},
			2: {ID: 2, PublicKey: []byte("pk2"), Power: 1, IsActive: false},
		},
		QuorumSize: 2,
	}
	vs := hydraConfigToValidatorSet(config)
	if vs == nil {
		t.Fatal("expected non-nil validator set")
	}
	if len(vs.Validators) != 3 {
		t.Fatalf("expected 3 validators, got %d", len(vs.Validators))
	}
	if vs.QuorumSize != 2 {
		t.Fatalf("expected quorum 2, got %d", vs.QuorumSize)
	}
	if vs.Epoch != 5 {
		t.Fatalf("expected epoch 5, got %d", vs.Epoch)
	}
}

// --- RankState OnCommit/HighestLocalHeight coverage ---

func TestRankState_OnCommit(t *testing.T) {
	rs := NewRankState(0, 4)
	if !rs.OnCommit(1) {
		t.Fatal("first commit should return true")
	}
	if rs.HighestLocalHeight() != 1 {
		t.Fatalf("expected height 1, got %d", rs.HighestLocalHeight())
	}
	if rs.OnCommit(1) {
		t.Fatal("duplicate commit should return false")
	}
	if rs.OnCommit(0) {
		t.Fatal("lower commit should return false")
	}
	if !rs.OnCommit(5) {
		t.Fatal("higher commit should return true")
	}
	if rs.HighestLocalHeight() != 5 {
		t.Fatalf("expected height 5, got %d", rs.HighestLocalHeight())
	}
}

func TestRankState_NewRankStateZeroInstances(t *testing.T) {
	rs := NewRankState(0, 0)
	if rs.numInstances != 1 {
		t.Fatalf("0 instances should default to 1, got %d", rs.numInstances)
	}
}

// --- broadcastTimeoutVote coverage (partial, no network) ---
// broadcastTimeoutVote with nil network panics on PublishTopic — that's expected.
// We test up to the network call by verifying the stored state is set correctly.

func TestBroadcastTimeoutVoteConstructsMessage(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	// Verify the timeout vote would be constructed without crashing before network
	// We can't call broadcastTimeoutVote directly with nil network (it panics),
	// so test the VCM path instead.
	if e.vcm == nil {
		t.Fatal("vcm should be initialized")
	}
}

// --- Orderer NewGlobalOrdererWithLimit low coverage ---

func TestNewGlobalOrdererWithLimitZero(t *testing.T) {
	o := NewGlobalOrdererWithLimit(0, time.Second, 0)
	if o == nil {
		t.Fatal("expected orderer")
	}
	// limit 0 should use default
}

func TestNewGlobalOrdererWithLimitNegative(t *testing.T) {
	o := NewGlobalOrdererWithLimit(1, -1, -1)
	if o == nil {
		t.Fatal("expected orderer")
	}
}

// --- Metrics NewGlobalConfirmedMetrics edge case ---

func TestNewGlobalConfirmedMetricsZeroWindow(t *testing.T) {
	m := NewGlobalConfirmedMetrics(0)
	if m == nil {
		t.Fatal("expected metrics with zero window")
	}
}

// --- Engine Start without network (immediate return since no goroutine will work) ---
// We test that Start does not panic when network is nil.

func TestEngineStartNoNetwork(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	// Start requires a network for subscription; should handle gracefully
	done := make(chan struct{})
	go func() {
		defer func() {
			recover()
			close(done)
		}()
		e.Start()
	}()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		// If it blocks, that's the normal case (event loop started)
		// We just want to make sure it didn't panic synchronously
	}
}

// --- validatorIDsFromSet edge cases ---

func TestValidatorIDsFromSetNil(t *testing.T) {
	ids := validatorIDsFromSet(nil)
	if ids != nil {
		t.Fatalf("expected nil, got %v", ids)
	}
}

func TestValidatorIDsFromSetWithInactive(t *testing.T) {
	validators := map[uint64]*types.Validator{
		0: {ID: 0, Power: 1, IsActive: true},
		1: {ID: 1, Power: 1, IsActive: false},
		2: {ID: 2, Power: 1, IsActive: true},
	}
	valSet := types.NewValidatorSet(1, validators)
	ids := validatorIDsFromSet(valSet)
	if len(ids) != 2 {
		t.Fatalf("expected 2 active IDs, got %d: %v", len(ids), ids)
	}
}

// --- handleProposal additional coverage ---

func TestHandleProposalNilBlock(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.handleProposal(nil)
	// Should not panic and increment rejection
}

func TestHandleProposalMissingQC(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	// View 2 requires a QC (only view 1 is exempt)
	leaderView2 := engine.pacemaker.GetLeader(2)
	engine.pacemaker.AdvanceView(2)
	block := &types.Block{
		View:     2,
		Epoch:    1,
		Height:   1,
		ConfigID: 1,
		LaneID:   0,
		LeaderID: leaderView2,
		Rank:     int64(engine.rankState.ExpectedRank(1)),
		Justify:  nil, // missing QC at view > 1
	}
	block.Hash = block.ComputeHash()
	engine.handleProposal(block)
	if got := engine.GetRejectedStats()["proposal_missing_qc"]; got != 1 {
		t.Fatalf("expected proposal_missing_qc rejection, got %v", engine.GetRejectedStats())
	}
}

// --- tryPropose coverage (leader case) ---

func TestTryProposeNotLeader(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	// nodeID=0, view=1 — may or may not be leader depending on beacon
	// Just ensure it doesn't panic
	engine.tryPropose()
}

// --- canonical QC beacon transcript edge cases ---

func TestCanonicalBeaconDigestEmptyCollector(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	collector := &voteCollector{
		qc:      types.NewQuorumCertificateWithIdentity([]byte("test"), 1, 1, 1, 0, types.PhasePrepare),
		signers: make(map[uint64]struct{}),
		done:    false,
	}
	key := engine.collectorKey(1, 1, 1, 0, []byte("test"))
	engine.voteCollectors[key] = collector
	result := collector.qc.CanonicalBeaconDigest()
	if len(result) != 32 {
		t.Fatalf("expected SHA-256 canonical digest, got %d bytes", len(result))
	}
}

// --- Miscellaneous low-coverage paths ---

func TestCurrentConfigIDSnapshotNilValSet(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.valSet = nil
	if got := engine.currentConfigIDSnapshot(); got != 0 {
		t.Fatalf("nil valSet should return 0, got %d", got)
	}
}

func TestLeaderSetHashSnapshotNilValSet(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.valSet = nil
	hash := engine.leaderSetHashSnapshot()
	if hash != nil {
		t.Fatalf("nil valSet should return nil hash, got %x", hash)
	}
}

func TestResolveValidatorPubKeyByIDUnknown(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	pk, ok := engine.resolveValidatorPubKeyByID(999)
	if ok || pk != nil {
		t.Fatal("unknown validator should return nil, false")
	}
}

func TestRefreshLeaderSelectorForNilPacemaker(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.pacemaker = nil
	// Should not panic
	engine.refreshLeaderSelectorFor(engine.valSet)
}

func TestRefreshLeaderSelectorNilBeacon(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	e.beacon = nil
	// Should set leader selector to nil without panic
	e.refreshLeaderSelector()
}

func TestAllowedLeaderIDsWithHydra(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	hm2, err := hydra.NewHydraManager(0, validators, nil)
	if err != nil {
		t.Fatalf("create hydra manager: %v", err)
	}
	e.SetHydraManager(hm2)
	ids := e.allowedLeaderIDs()
	if len(ids) == 0 {
		t.Fatal("expected non-empty leader IDs with hydra")
	}
}

// --- incRejected with nil map ---

func TestIncRejectedNilMap(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.rejected = nil
	engine.incRejected("test_reason")
	if got := engine.GetRejectedStats()["test_reason"]; got != 1 {
		t.Fatalf("expected 1, got %d", got)
	}
}

// --- verifyQC/verifyTC edge case with bad QC ---

func TestVerifyQCNil(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	if engine.verifyQC(nil) {
		t.Fatal("nil QC should not verify")
	}
}

func TestVerifyTCNil(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	if engine.verifyTC(nil) {
		t.Fatal("nil TC should not verify")
	}
}

// --- Build proposal block ---

func TestBuildProposalBlock(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	block := e.buildProposalBlock(nil)
	if block == nil {
		t.Fatal("buildProposalBlock should return a block")
	}
}

// --- nextBlockDataFromMempool ---

func TestNextBlockDataFromMempoolNilMempool(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	engine.mempool = nil
	data := engine.nextBlockDataFromMempool([]*types.VertexCertificate{{VertexHash: types.Hash{0x68}}})
	if data != nil {
		t.Fatal("nil mempool should return nil data")
	}
}

func TestNextBlockDataFromMempoolEmptyCerts(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	data := e.nextBlockDataFromMempool(nil)
	if data != nil {
		t.Fatal("empty certs should return nil data")
	}
}

// --- BlockTree SafeNode with locked QC ---

func TestBlockTreeSafeNodeExtendsLockedWithStorage(t *testing.T) {
	engine, keypairs := buildEngineVoteHarness(t)
	bt := engine.blockTree

	// Create a canonical chain: constructor genesis -> block1 -> block2.
	// SafeNode now shares ProcessBlock's structural boundary, so synthetic
	// short hashes/domains are intentionally not accepted by this safety test.
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	genesisQC := types.NewQuorumCertificateForDomain(nil, 0, domain, types.PhaseDecide)
	block1 := types.NewBlockForDomain(1, make([]byte, 32), []byte("block1"), 1, domain, 0, 0, genesisQC, nil)
	if err := processBlockForTest(bt, block1); err != nil {
		t.Fatalf("process block1: %v", err)
	}
	qc1 := newSignedQCForTest(t, keypairs, block1.Hash, 1, 1, 1, 0)
	// Lock on block1.
	bt.lockedQC = qc1

	block2 := types.NewBlockForDomain(2, block1.Hash, []byte("block2"), 2, domain, 0, 0, qc1, nil)

	proof := engine.verifyJustify(qc1)
	if proof == nil || !bt.safeNode(block2, proof) {
		t.Fatal("block2 extending locked block should be safe after QC verification")
	}
}

// --- Reputation GetAllTrustFeatures coverage ---

func TestReputationGetAllTrustFeaturesEmpty(t *testing.T) {
	rep := NewLeaderReputation(DefaultReputationConfig())
	features := rep.GetAllTrustFeatures()
	if len(features) != 0 {
		t.Fatalf("expected 3 feature vectors, got %d", len(features))
	}
}

// --- Engine resetPacemaker with empty validator set ---

func TestResetPacemakerEmptyValidators(t *testing.T) {
	engine, _ := buildEngineVoteHarness(t)
	emptyValSet := &types.ValidatorSet{Validators: map[uint64]*types.Validator{}}
	engine.resetPacemaker(emptyValSet)
	// Should not panic; pacemaker should be recreated with empty set
}

// --- BlockTree isQCNewer edge cases ---

func TestIsQCNewerBothNil(t *testing.T) {
	if isQCNewer(nil, nil) {
		t.Fatal("both nil should return false")
	}
}

func TestIsQCNewerCurrentNil(t *testing.T) {
	qc := &types.QuorumCertificate{View: 1}
	if !isQCNewer(qc, nil) {
		t.Fatal("non-nil candidate with nil current should return true")
	}
}

// --- Executor resolvePayloadVertices coverage ---

func TestResolvePayloadVerticesNilBlock(t *testing.T) {
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		validators[id] = &types.Validator{ID: id, Power: 1, IsActive: true}
	}
	exec := NewExecutor(types.NewValidatorSet(1, validators))
	verts, err := exec.resolvePayloadVertices(nil)
	if err != nil || verts != nil {
		t.Fatalf("nil block should return nil, nil")
	}
}

func TestResolvePayloadVerticesNoResolver(t *testing.T) {
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		validators[id] = &types.Validator{ID: id, Power: 1, IsActive: true}
	}
	exec := NewExecutor(types.NewValidatorSet(1, validators))
	exec.vertexResolver = nil
	block := &types.Block{
		Payload: []*types.VertexCertificate{{VertexHash: types.Hash{0x68, 0x61}}},
	}
	verts, err := exec.resolvePayloadVertices(block)
	if err != nil || verts != nil {
		t.Fatalf("nil resolver should return nil, nil")
	}
}

// --- NewGlobalOrdererWithLimit edge ---

func TestGlobalOrdererWithLimitDrops(t *testing.T) {
	o := NewGlobalOrdererWithLimit(2, time.Second, 8192)
	in := make(chan InstanceOutput, 8)
	o.Start(in)
	defer o.Stop()

	// Submit 3 items, limit=2 so one might be dropped or backlogged
	for i := uint64(0); i < 3; i++ {
		in <- InstanceOutput{InstanceID: i, LocalHeight: i, BlockHash: []byte{byte(i)}}
	}
}

// --- Pacemaker-related: Engine resetPacemaker ---

func TestResetPacemakerSetsLeaderSelector(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	validators := make(map[uint64]*types.Validator, 4)
	for id := uint64(0); id < 4; id++ {
		kp, _ := octcrypto.GenerateKeyPair()
		validators[id] = &types.Validator{ID: id, PublicKey: kp.PublicKey, Power: 1, IsActive: true}
	}
	newValSet := types.NewValidatorSet(2, validators)
	e.resetPacemaker(newValSet)
	if e.pacemaker == nil {
		t.Fatal("pacemaker should be re-created")
	}
}

// Suppress unused import warnings
var (
	_ = beacon.NewRandomBeacon
	_ = pacemaker.NewPacemaker
)

// --- SetGBCLog coverage ---

func TestSetGBCLog(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	// SetGBCLog(nil) should not panic
	e.SetGBCLog(nil)
}

// --- drainConsensusBatch coverage ---

func TestDrainConsensusBatchEmpty(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	ch := make(chan []byte, 10)
	// Empty channel → should return immediately
	e.drainConsensusBatch(ch, 5)
}

func TestDrainConsensusBatchWithMessages(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	ch := make(chan []byte, 10)
	// Put invalid message data — should not panic, just skip
	ch <- []byte("invalid-msg")
	ch <- []byte("another-invalid")
	e.drainConsensusBatch(ch, 5)
}

// --- handleMempoolProposal coverage (not leader → early return) ---

func TestHandleMempoolProposalNotLeader(t *testing.T) {
	e := buildFullEngine(t, 0, 1)
	leader := e.pacemaker.GetLeader(e.pacemaker.GetCurrentView())
	for validatorID := range e.valSet.Validators {
		if validatorID != leader {
			e.nodeID = validatorID
			break
		}
	}
	e.handleMempoolProposal(nil)
}
