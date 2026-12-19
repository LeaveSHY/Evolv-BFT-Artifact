package hotstuff

import (
	"bytes"
	"testing"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

func startupReceipt(rank uint64, hash []byte) ExecutorReceipt {
	return (ExecutorReceipt{FormatVersion: ExecutorReceiptFormatVersion, Rank: rank, BlockHash: append([]byte(nil), hash...), Status: ReceiptCommitted, Disposition: ReceiptDispositionCommitted, PreStateRoot: []byte("pre"), PostStateRoot: []byte("post")}).WithDigest()
}

func TestReconcileCertifiedStartupRejectsOrdererLeadingAck(t *testing.T) {
	hash := bytes.Repeat([]byte{0x11}, 32)
	ack := OrderedAckReceipt{Rank: 1, Hash: hash, ExecutorReceiptDigest: bytes.Repeat([]byte{0x22}, 32), Disposition: string(ReceiptDispositionCommitted)}
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{Orderer: GlobalOrdererRecoverySnapshot{NextRank: 2, AckedPrefix: []OrderedAckReceipt{ack}}})
	if decision.Ready || decision.FenceCode != "orderer.ack-prefix" {
		t.Fatalf("expected orderer-leading fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupRecoversExactExecutorLeadingInFlight(t *testing.T) {
	hash := bytes.Repeat([]byte{0x33}, 32)
	receipt := startupReceipt(1, hash)
	delivery := newOrderedDelivery(1, hash, InstanceOutput{Rank: 1, BlockHash: hash})
	delivery.Receipt.ExecutorReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	delivery.Receipt.Disposition = string(receipt.Disposition)
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ExecutorReceipts: []ExecutorReceipt{receipt},
		Orderer:          GlobalOrdererRecoverySnapshot{NextRank: 1, InFlight: &delivery},
	})
	if !decision.Ready || decision.RecoveredAck == nil {
		t.Fatalf("expected exact in-flight recovery, got %+v", decision)
	}
	if decision.RecoveredAck.Rank != 1 || !bytes.Equal(decision.RecoveredAck.Hash, hash) || !bytes.Equal(decision.RecoveredAck.ExecutorReceiptDigest, receipt.ReceiptDigest) {
		t.Fatalf("recovered ACK is not bound to receipt: %+v", decision.RecoveredAck)
	}
}

func TestReconcileCertifiedStartupRejectsAckDispositionMismatch(t *testing.T) {
	hash := bytes.Repeat([]byte{0x46}, 32)
	receipt := startupReceipt(1, hash)
	ack := OrderedAckReceipt{
		Rank:                  receipt.Rank,
		Hash:                  append([]byte(nil), hash...),
		ExecutorReceiptDigest: append([]byte(nil), receipt.ReceiptDigest...),
		Disposition:           string(ReceiptDispositionRejected),
	}
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ExecutorReceipts: []ExecutorReceipt{receipt},
		Orderer: GlobalOrdererRecoverySnapshot{
			NextRank: 2, AckedPrefix: []OrderedAckReceipt{ack},
		},
	})
	if decision.Ready || decision.FenceCode != "orderer.ack-prefix" {
		t.Fatalf("expected ACK disposition mismatch fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupRejectsOrdererLeadingWithoutDurableEvidence(t *testing.T) {
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		Orderer: GlobalOrdererRecoverySnapshot{NextRank: 2},
	})
	if decision.Ready || decision.FenceCode != "orderer-ahead" {
		t.Fatalf("expected orderer-leading fence without durable evidence, got %+v", decision)
	}
}

func TestValidateActivationEvidenceRequiresTerminalReceipt(t *testing.T) {
	hash := bytes.Repeat([]byte{0x48}, 32)
	history := []reconfig.ClusterActivationRecord{{
		Request: reconfig.ActivationRequest{ActivationRank: 7, CommittedBlockHash: hash},
	}}
	if err := validateActivationEvidenceAgainstTerminalReceipts(history, nil, nil); err == nil {
		t.Fatal("expected activation-leading evidence without terminal receipt to fence")
	}
}

func TestValidateOrdererAckPrefixRejectsActivationHashSubstitutionWithoutMetadata(t *testing.T) {
	activationHash := bytes.Repeat([]byte{0x49}, 32)
	receiptHash := bytes.Repeat([]byte{0x4a}, 32)
	receipt := startupReceipt(7, receiptHash)
	ack := OrderedAckReceipt{
		Rank:                  receipt.Rank,
		Hash:                  append([]byte(nil), receiptHash...),
		ExecutorReceiptDigest: append([]byte(nil), receipt.ReceiptDigest...),
		Disposition:           string(receipt.Disposition),
	}
	history := []reconfig.ClusterActivationRecord{{
		Request: reconfig.ActivationRequest{ActivationRank: receipt.Rank, CommittedBlockHash: activationHash},
	}}
	if err := validateOrdererAckPrefixForStartup([]OrderedAckReceipt{ack}, map[uint64]ExecutorReceipt{receipt.Rank: receipt}, history, false); err == nil {
		t.Fatal("expected ACK/executor activation-hash substitution to fence even without activation metadata")
	}
}

func TestReconcileCertifiedStartupRejectsExecutorLeadingReceiptDigestMismatch(t *testing.T) {
	hash := bytes.Repeat([]byte{0x47}, 32)
	receipt := startupReceipt(1, hash)
	delivery := newOrderedDelivery(1, hash, InstanceOutput{Rank: 1, BlockHash: hash})
	delivery.Receipt.ExecutorReceiptDigest = bytes.Repeat([]byte{0x99}, 32)
	delivery.Receipt.Disposition = string(receipt.Disposition)
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ExecutorReceipts: []ExecutorReceipt{receipt},
		Orderer:          GlobalOrdererRecoverySnapshot{NextRank: 1, InFlight: &delivery},
	})
	if decision.Ready || decision.FenceCode != "executor-ahead" {
		t.Fatalf("expected executor-leading receipt digest fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupRejectsExecutorLeadingWithoutExactInFlight(t *testing.T) {
	hash := bytes.Repeat([]byte{0x44}, 32)
	receipt := startupReceipt(1, hash)
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{ExecutorReceipts: []ExecutorReceipt{receipt}, Orderer: GlobalOrdererRecoverySnapshot{NextRank: 1}})
	if decision.Ready || decision.FenceCode != "executor-ahead" {
		t.Fatalf("expected executor-leading fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupFencesPreparedExecutorWithoutOrdererDelivery(t *testing.T) {
	hash := bytes.Repeat([]byte{0x45}, 32)
	receipt := startupReceipt(1, hash)
	receipt.Status = ReceiptPrepared
	receipt.Disposition = ReceiptDispositionPrepared
	receipt.PostStateRoot = nil
	receipt.ReceiptDigest = ComputeExecutorReceiptDigest(receipt)
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ExecutorReceipts: []ExecutorReceipt{receipt},
		Orderer:          GlobalOrdererRecoverySnapshot{NextRank: 1},
	})
	if decision.Ready || decision.FenceCode != "executor-ambiguous" {
		t.Fatalf("expected ambiguous prepared executor fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupFencesDuplicateLanePrefixDuringMultiLaneRecovery(t *testing.T) {
	vector := strictStartupVector(t)
	vector.Orderer.NumInstances = 2
	vector.Orderer.InitialRank = 2
	vector.Orderer.NextRank = 2
	secondDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}
	store := NewMemoryConsensusSafetyStore()
	secondState, err := store.InitializeGenesis(7, secondDomain)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the vector length complete while omitting lane 1 from the durable
	// prefix list. A count-only check would incorrectly release startup.
	vector.LanePrefixes = append(vector.LanePrefixes, vector.LanePrefixes[0])
	vector.SafetyStates = append(vector.SafetyStates, *secondState)
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "lane.prefix" {
		t.Fatalf("expected duplicate/missing lane prefix fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupFencesConflictingDuplicateLanePrefix(t *testing.T) {
	vector := strictStartupVector(t)
	vector.Orderer.NumInstances = 2
	vector.Orderer.InitialRank = 2
	vector.Orderer.NextRank = 2
	secondDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}
	store := NewMemoryConsensusSafetyStore()
	secondState, err := store.InitializeGenesis(7, secondDomain)
	if err != nil {
		t.Fatal(err)
	}
	conflicting := storage.CommittedPrefix{
		Domain: vector.LanePrefixes[0].Domain,
		Height: 1,
		Hash:   bytes.Repeat([]byte{0x9d}, 32),
	}
	vector.LanePrefixes = append(vector.LanePrefixes, conflicting)
	vector.SafetyStates = append(vector.SafetyStates, *secondState)
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "lane.prefix" {
		t.Fatalf("expected conflicting duplicate lane prefix fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupValidatesSafetyDomainPrefix(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	store := NewMemoryConsensusSafetyStore()
	state, err := store.InitializeGenesis(7, domain)
	if err != nil {
		t.Fatal(err)
	}
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{SafetyStates: []ConsensusSafetyState{*state}})
	if !decision.Ready {
		t.Fatalf("genesis safety state should reconcile: %+v", decision)
	}
}

func strictStartupVector(t *testing.T) StartupRecoveryVector {
	t.Helper()
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	store := NewMemoryConsensusSafetyStore()
	state, err := store.InitializeGenesis(7, domain)
	if err != nil {
		t.Fatal(err)
	}
	return StartupRecoveryVector{
		RequireComplete: true,
		Orderer: GlobalOrdererRecoverySnapshot{
			NumInstances: 1, InitialRank: 1, NextRank: 1,
			ContractVersion: globalOrdererDurableV3ContractVersion,
			AckContractMode: AckContractDurableV3,
		},
		LanePrefixes: []storage.CommittedPrefix{{Domain: domain}},
		SafetyStates: []ConsensusSafetyState{*state},
	}
}

func TestReconcileCertifiedStartupStrictRejectsMissingLanePrefix(t *testing.T) {
	vector := strictStartupVector(t)
	vector.LanePrefixes = nil
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "startup.completeness" {
		t.Fatalf("expected strict completeness fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsDurableV2Contract(t *testing.T) {
	vector := strictStartupVector(t)
	vector.Orderer.ContractVersion = globalOrdererDurableV2ContractVersion
	vector.Orderer.AckContractMode = AckContractDurableV2
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "startup.completeness" {
		t.Fatalf("expected durable V2 startup fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsNextRankZeroWithAck(t *testing.T) {
	vector := strictStartupVector(t)
	hash := bytes.Repeat([]byte{0x5a}, 32)
	receipt := startupReceipt(1, hash)
	vector.ExecutorReceipts = []ExecutorReceipt{receipt}
	vector.Orderer.NextRank = 0
	vector.Orderer.AckedPrefix = []OrderedAckReceipt{{
		Rank: 1, Hash: hash, BlockHash: hash, OutputHash: hash,
		ExecutorReceiptDigest: receipt.ReceiptDigest,
		Disposition:           string(receipt.Disposition),
	}}
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "startup.completeness" {
		t.Fatalf("expected next-rank completeness fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsNextRankZeroWithEmptyAckPrefix(t *testing.T) {
	vector := strictStartupVector(t)
	vector.Orderer.NextRank = 0
	vector.Orderer.AckedPrefix = nil
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "startup.completeness" {
		t.Fatalf("expected empty-prefix next-rank fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsEmptySafetyVector(t *testing.T) {
	vector := strictStartupVector(t)
	vector.SafetyStates = nil
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "startup.completeness" {
		t.Fatalf("expected empty safety-vector fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsUnboundGBCPrefix(t *testing.T) {
	vector := strictStartupVector(t)
	vector.GBCPrefix = gbc.DurablePrefix{Height: 1, CommitteeVersion: 1, Digest: bytes.Repeat([]byte{0x9c}, 32)}
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "gbc.binding" {
		t.Fatalf("expected GBC binding fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsLaneSafetyDomainMismatch(t *testing.T) {
	vector := strictStartupVector(t)
	vector.LanePrefixes[0].Domain = types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "lane.prefix" {
		t.Fatalf("expected lane/safety fence, got %+v", decision)
	}
}

func TestReconcileCertifiedStartupStrictRejectsLaneOutsideConfiguredRange(t *testing.T) {
	vector := strictStartupVector(t)
	outsideDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}
	store := NewMemoryConsensusSafetyStore()
	state, err := store.InitializeGenesis(7, outsideDomain)
	if err != nil {
		t.Fatal(err)
	}
	vector.LanePrefixes[0] = storage.CommittedPrefix{Domain: outsideDomain}
	vector.SafetyStates[0] = *state

	decision := ReconcileCertifiedStartup(vector)
	if decision.Ready || decision.FenceCode != "lane.prefix" {
		t.Fatalf("expected out-of-range lane fence, got %+v", decision)
	}
}

func TestValidateLanePrefixesRejectsDuplicateLaneAcrossDomains(t *testing.T) {
	firstDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	secondDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	prefixes := []storage.CommittedPrefix{{Domain: firstDomain}, {Domain: secondDomain}}
	states := []ConsensusSafetyState{{Domain: firstDomain}, {Domain: secondDomain}}

	if err := validateLanePrefixesForStartup(prefixes, states, nil, true, 2); err == nil {
		t.Fatal("expected duplicate lane with different domain coordinates to be rejected")
	}
}

func TestValidateLanePrefixesRejectsCurrentLaneSetMissingFromActivationHistory(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	store := NewMemoryConsensusSafetyStore()
	state, err := store.InitializeGenesis(7, domain)
	if err != nil {
		t.Fatal(err)
	}
	history := []reconfig.ClusterActivationRecord{{
		Lanes: []reconfig.LaneActivationRecord{
			{Lane: 0, Installed: reconfig.InstalledConfiguration{Domain: domain}},
			{Lane: 1},
		},
	}}
	prefixes := []storage.CommittedPrefix{{Domain: domain}}
	if err := validateLanePrefixesForStartup(prefixes, []ConsensusSafetyState{*state}, history, true, 1); err == nil {
		t.Fatal("current one-lane vector was accepted despite a two-lane activation history")
	}
}
