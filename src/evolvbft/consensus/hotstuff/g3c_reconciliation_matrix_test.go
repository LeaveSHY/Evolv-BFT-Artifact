package hotstuff

import (
	"bytes"
	"fmt"
	"testing"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

// TestG3CStartupReconciliationMutationMatrix is a bounded mutation matrix for
// the complete startup vector.  It exercises the cross-journal gate with one,
// two, and three lanes; every case changes exactly one durable field family
// from a valid baseline and must fence before any caller can enable voting.
func TestG3CStartupReconciliationMutationMatrix(t *testing.T) {
	type mutation struct {
		name  string
		apply func(*StartupRecoveryVector)
		fence string
	}

	mutations := []mutation{
		{
			name:  "orderer-contract-version",
			apply: func(v *StartupRecoveryVector) { v.Orderer.ContractVersion = 0 },
			fence: "startup.completeness",
		},
		{
			name:  "orderer-legacy-ack-contract",
			apply: func(v *StartupRecoveryVector) { v.Orderer.AckContractMode = AckContractLegacy },
			fence: "startup.completeness",
		},
		{
			name:  "orderer-next-rank-zero",
			apply: func(v *StartupRecoveryVector) { v.Orderer.NextRank = 0 },
			fence: "startup.completeness",
		},
		{
			name: "orderer-initial-rank-mismatch",
			apply: func(v *StartupRecoveryVector) {
				v.Orderer.InitialRank++
			},
			fence: "startup.completeness",
		},
		{
			name: "orderer-instance-count-mismatch",
			apply: func(v *StartupRecoveryVector) {
				v.Orderer.NumInstances++
			},
			fence: "startup.completeness",
		},
		{
			name: "missing-lane-prefix",
			apply: func(v *StartupRecoveryVector) {
				v.LanePrefixes = v.LanePrefixes[:len(v.LanePrefixes)-1]
			},
			fence: "startup.completeness",
		},
		{
			name: "missing-safety-state",
			apply: func(v *StartupRecoveryVector) {
				v.SafetyStates = v.SafetyStates[:len(v.SafetyStates)-1]
			},
			fence: "startup.completeness",
		},
		{
			name: "lane-prefix-unbound-domain",
			apply: func(v *StartupRecoveryVector) {
				v.LanePrefixes[0].Domain = types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 99}
			},
			fence: "lane.prefix",
		},
		{
			name: "lane-prefix-hash-at-genesis",
			apply: func(v *StartupRecoveryVector) {
				v.LanePrefixes[0].Hash = bytes.Repeat([]byte{0x91}, 32)
			},
			fence: "lane.prefix",
		},
		{
			name: "lane-prefix-ahead-of-safety",
			apply: func(v *StartupRecoveryVector) {
				v.LanePrefixes[0].Height = 1
				v.LanePrefixes[0].Hash = bytes.Repeat([]byte{0x92}, 32)
			},
			fence: "lane.prefix",
		},
		{
			name:  "safety-state-format",
			apply: func(v *StartupRecoveryVector) { v.SafetyStates[0].FormatVersion = 0 },
			fence: "hotstuff.safety",
		},
		{
			name: "gbc-prefix-without-entry-bytes",
			apply: func(v *StartupRecoveryVector) {
				v.GBCPrefix = gbc.DurablePrefix{Height: 1, CommitteeVersion: 1, Digest: bytes.Repeat([]byte{0x93}, 32)}
			},
			fence: "gbc.binding",
		},
		{
			name: "malformed-gbc-prefix-digest",
			apply: func(v *StartupRecoveryVector) {
				v.GBCPrefix = gbc.DurablePrefix{Height: 1, CommitteeVersion: 1, Digest: []byte{0x94}}
			},
			fence: "gbc.prefix",
		},
		{
			name:  "terminal-executor-ahead-without-inflight",
			apply: func(v *StartupRecoveryVector) { g3cSetTerminalReceipt(v, false) },
			fence: "executor-ahead",
		},
		{
			name:  "prepared-executor-receipt",
			apply: func(v *StartupRecoveryVector) { g3cSetPreparedReceipt(v) },
			fence: "executor-ambiguous",
		},
		{
			name:  "inflight-without-terminal-receipt",
			apply: func(v *StartupRecoveryVector) { g3cSetInflightWithoutReceipt(v) },
			fence: "orderer-in-flight",
		},
		{
			name:  "ack-without-executor-receipt",
			apply: func(v *StartupRecoveryVector) { g3cSetAck(v, false) },
			fence: "orderer.ack-prefix",
		},
		{
			name: "ack-disposition-mismatch",
			apply: func(v *StartupRecoveryVector) {
				g3cSetAck(v, true)
				v.Orderer.AckedPrefix[0].Disposition = string(ReceiptDispositionRejected)
			},
			fence: "orderer.ack-prefix",
		},
		{
			name:  "ack-hash-mismatch",
			apply: func(v *StartupRecoveryVector) { g3cSetAck(v, true); v.Orderer.AckedPrefix[0].Hash[0] ^= 0x01 },
			fence: "orderer.ack-prefix",
		},
		{
			name:  "duplicate-conflicting-executor-receipt",
			apply: func(v *StartupRecoveryVector) { g3cSetConflictingReceipts(v) },
			fence: "executor.receipts",
		},
		{
			name:  "inflight-receipt-digest-mismatch",
			apply: func(v *StartupRecoveryVector) { g3cSetInflight(v, true) },
			fence: "executor-ahead",
		},
		{
			name:  "ack-rank-gap",
			apply: func(v *StartupRecoveryVector) { g3cSetAckRankGap(v) },
			fence: "orderer.ack-prefix",
		},
		{
			name:  "next-rank-does-not-follow-ack-tail",
			apply: func(v *StartupRecoveryVector) { g3cSetAck(v, true); v.Orderer.NextRank += 2 },
			fence: "orderer.rank",
		},
		{
			name:  "empty-ack-prefix-with-advanced-cursor",
			apply: func(v *StartupRecoveryVector) { v.Orderer.NextRank++ },
			fence: "orderer.prefix",
		},
		{
			name: "executor-receipt-digest-corruption",
			apply: func(v *StartupRecoveryVector) {
				g3cSetTerminalReceipt(v, false)
				v.ExecutorReceipts[0].ReceiptDigest[0] ^= 0x01
			},
			fence: "executor.receipts",
		},
	}

	instances := 0
	for _, lanes := range []uint64{1, 2, 3} {
		t.Run(fmt.Sprintf("lanes-%d/baseline", lanes), func(t *testing.T) {
			vector := g3cStartupVectorWithLanes(t, lanes)
			if decision := ReconcileCertifiedStartup(vector); !decision.Ready {
				t.Fatalf("valid complete vector was fenced: %+v", decision)
			}
		})
		instances++
		for _, tc := range mutations {
			t.Run(fmt.Sprintf("lanes-%d/%s", lanes, tc.name), func(t *testing.T) {
				vector := g3cStartupVectorWithLanes(t, lanes)
				tc.apply(&vector)
				decision := ReconcileCertifiedStartup(vector)
				if decision.Ready || decision.FenceCode != tc.fence {
					t.Fatalf("mutation %s: got %+v, want fence %q", tc.name, decision, tc.fence)
				}
			})
			instances++
		}
	}
	t.Logf("G3-C bounded startup mutation matrix: %d deterministic vectors (%d lanes x %d mutations plus baselines)", instances, 3, len(mutations))
}

func g3cStartupVectorWithLanes(t *testing.T, lanes uint64) StartupRecoveryVector {
	t.Helper()
	vector := StartupRecoveryVector{
		RequireComplete: true,
		Orderer: GlobalOrdererRecoverySnapshot{
			NumInstances: lanes, InitialRank: lanes, NextRank: lanes,
			ContractVersion: globalOrdererDurableV3ContractVersion,
			AckContractMode: AckContractDurableV3,
		},
	}
	for lane := uint64(0); lane < lanes; lane++ {
		domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: lane}
		store := NewMemoryConsensusSafetyStore()
		state, err := store.InitializeGenesis(7, domain)
		if err != nil {
			t.Fatalf("initialize lane %d safety state: %v", lane, err)
		}
		vector.LanePrefixes = append(vector.LanePrefixes, storage.CommittedPrefix{Domain: domain})
		vector.SafetyStates = append(vector.SafetyStates, *state)
	}
	return vector
}

func g3cCloneStartupVector(vector StartupRecoveryVector) StartupRecoveryVector {
	clone := vector
	clone.ActivationHistory = append([]reconfig.ClusterActivationRecord(nil), vector.ActivationHistory...)
	clone.ExecutorReceipts = append([]ExecutorReceipt(nil), vector.ExecutorReceipts...)
	clone.LanePrefixes = append([]storage.CommittedPrefix(nil), vector.LanePrefixes...)
	clone.SafetyStates = make([]ConsensusSafetyState, len(vector.SafetyStates))
	for i, state := range vector.SafetyStates {
		clone.SafetyStates[i] = cloneConsensusSafetyState(state)
	}
	clone.Orderer.AckedPrefix = make([]OrderedAckReceipt, len(vector.Orderer.AckedPrefix))
	for i, ack := range vector.Orderer.AckedPrefix {
		clone.Orderer.AckedPrefix[i] = cloneOrderedAckReceipt(ack)
	}
	clone.Orderer.InFlight = nil
	if vector.Orderer.InFlight != nil {
		delivery := *vector.Orderer.InFlight
		delivery.Hash = append([]byte(nil), vector.Orderer.InFlight.Hash...)
		delivery.OutputHash = append([]byte(nil), vector.Orderer.InFlight.OutputHash...)
		delivery.Digest = append([]byte(nil), vector.Orderer.InFlight.Digest...)
		delivery.BlockHash = append([]byte(nil), vector.Orderer.InFlight.BlockHash...)
		delivery.InstanceOutput = cloneInstanceOutput(vector.Orderer.InFlight.InstanceOutput)
		delivery.Output = cloneInstanceOutput(vector.Orderer.InFlight.Output)
		delivery.Entry = cloneInstanceOutput(vector.Orderer.InFlight.Entry)
		delivery.Receipt = cloneOrderedAckReceipt(vector.Orderer.InFlight.Receipt)
		clone.Orderer.InFlight = &delivery
	}
	clone.GBCPrefix.Digest = append([]byte(nil), vector.GBCPrefix.Digest...)
	clone.GBCEntries = append([]gbc.Entry(nil), vector.GBCEntries...)
	return clone
}

func g3cHash(rank uint64, salt byte) []byte {
	hash := bytes.Repeat([]byte{salt}, 32)
	hash[0] ^= byte(rank)
	return hash
}

func g3cReceipt(rank uint64, hash []byte, status ReceiptStatus, disposition ReceiptDisposition) ExecutorReceipt {
	receipt := ExecutorReceipt{
		FormatVersion: ExecutorReceiptFormatVersion,
		Rank:          rank, BlockHash: append([]byte(nil), hash...),
		Status: status, Disposition: disposition,
		PreStateRoot: []byte("pre"), PostStateRoot: []byte("post"),
	}
	if status == ReceiptPrepared {
		receipt.PostStateRoot = nil
	}
	return receipt.WithDigest()
}

func g3cSetTerminalReceipt(vector *StartupRecoveryVector, withInflight bool) {
	rank := vector.Orderer.InitialRank
	hash := g3cHash(rank, 0xa1)
	receipt := g3cReceipt(rank, hash, ReceiptCommitted, ReceiptDispositionCommitted)
	vector.ExecutorReceipts = []ExecutorReceipt{receipt}
	if withInflight {
		g3cSetInflight(vector, false)
	}
}

func g3cSetPreparedReceipt(vector *StartupRecoveryVector) {
	rank := vector.Orderer.InitialRank
	hash := g3cHash(rank, 0xa2)
	vector.ExecutorReceipts = []ExecutorReceipt{g3cReceipt(rank, hash, ReceiptPrepared, ReceiptDispositionPrepared)}
}

func g3cSetInflight(vector *StartupRecoveryVector, digestMismatch bool) {
	rank := vector.Orderer.InitialRank
	hash := g3cHash(rank, 0xa3)
	receipt := g3cReceipt(rank, hash, ReceiptCommitted, ReceiptDispositionCommitted)
	vector.ExecutorReceipts = []ExecutorReceipt{receipt}
	delivery := newOrderedDelivery(rank, hash, InstanceOutput{Rank: rank, BlockHash: hash})
	delivery.Receipt.ExecutorReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	delivery.Receipt.Disposition = string(receipt.Disposition)
	delivery.Receipt.ReceiptDisposition = string(receipt.Disposition)
	if digestMismatch {
		delivery.Receipt.ExecutorReceiptDigest = bytes.Repeat([]byte{0xaf}, 32)
	}
	vector.Orderer.InFlight = &delivery
}

func g3cSetInflightWithoutReceipt(vector *StartupRecoveryVector) {
	rank := vector.Orderer.InitialRank
	hash := g3cHash(rank, 0xa9)
	delivery := newOrderedDelivery(rank, hash, InstanceOutput{Rank: rank, BlockHash: hash})
	vector.Orderer.InFlight = &delivery
}

func g3cAckForReceipt(receipt ExecutorReceipt) OrderedAckReceipt {
	disposition := string(receipt.Disposition)
	return OrderedAckReceipt{
		Rank:                       receipt.Rank,
		Hash:                       append([]byte(nil), receipt.BlockHash...),
		OutputHash:                 append([]byte(nil), receipt.BlockHash...),
		Digest:                     append([]byte(nil), receipt.BlockHash...),
		BlockHash:                  append([]byte(nil), receipt.BlockHash...),
		ExecutorReceiptDigest:      append([]byte(nil), receipt.ReceiptDigest...),
		Disposition:                disposition,
		ReceiptDisposition:         disposition,
		ExecutorReceiptDisposition: disposition,
	}
}

func g3cSetAck(vector *StartupRecoveryVector, includeReceipt bool) {
	rank := vector.Orderer.InitialRank
	hash := g3cHash(rank, 0xa4)
	if includeReceipt {
		receipt := g3cReceipt(rank, hash, ReceiptCommitted, ReceiptDispositionCommitted)
		vector.ExecutorReceipts = []ExecutorReceipt{receipt}
		vector.Orderer.AckedPrefix = []OrderedAckReceipt{g3cAckForReceipt(receipt)}
	} else {
		vector.Orderer.AckedPrefix = []OrderedAckReceipt{{Rank: rank, Hash: hash, BlockHash: hash, Disposition: string(ReceiptDispositionCommitted)}}
	}
	vector.Orderer.NextRank = rank + 1
}

func g3cSetConflictingReceipts(vector *StartupRecoveryVector) {
	rank := vector.Orderer.InitialRank
	first := g3cReceipt(rank, g3cHash(rank, 0xa5), ReceiptCommitted, ReceiptDispositionCommitted)
	second := g3cReceipt(rank, g3cHash(rank, 0xa6), ReceiptCommitted, ReceiptDispositionCommitted)
	vector.ExecutorReceipts = []ExecutorReceipt{first, second}
}

func g3cSetAckRankGap(vector *StartupRecoveryVector) {
	firstRank := vector.Orderer.InitialRank
	first := g3cReceipt(firstRank, g3cHash(firstRank, 0xa7), ReceiptCommitted, ReceiptDispositionCommitted)
	secondRank := firstRank + 2
	second := g3cReceipt(secondRank, g3cHash(secondRank, 0xa8), ReceiptCommitted, ReceiptDispositionCommitted)
	vector.ExecutorReceipts = []ExecutorReceipt{first, second}
	vector.Orderer.AckedPrefix = []OrderedAckReceipt{g3cAckForReceipt(first), g3cAckForReceipt(second)}
	vector.Orderer.NextRank = secondRank + 1
}
