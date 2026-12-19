package hotstuff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"testing"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func g3bDeliveryForReceipt(receipt ExecutorReceipt) OrderedDelivery {
	delivery := newOrderedDelivery(receipt.Rank, receipt.BlockHash, InstanceOutput{
		Rank:      receipt.Rank,
		BlockHash: append([]byte(nil), receipt.BlockHash...),
	})
	delivery.Receipt.ExecutorReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	delivery.Receipt.Disposition = string(receipt.Disposition)
	delivery.Receipt.ReceiptDisposition = string(receipt.Disposition)
	delivery.Receipt.ExecutorReceiptDisposition = string(receipt.Disposition)
	return delivery
}

func g3bAckForReceipt(receipt ExecutorReceipt) OrderedAckReceipt {
	hash := append([]byte(nil), receipt.BlockHash...)
	return OrderedAckReceipt{
		Rank:                       receipt.Rank,
		Hash:                       hash,
		OutputHash:                 append([]byte(nil), hash...),
		BlockHash:                  append([]byte(nil), hash...),
		ExecutorReceiptDigest:      append([]byte(nil), receipt.ReceiptDigest...),
		Disposition:                string(receipt.Disposition),
		ReceiptDisposition:         string(receipt.Disposition),
		ExecutorReceiptDisposition: string(receipt.Disposition),
	}
}

func TestG3BCrossJournalCrashCutMatrix(t *testing.T) {
	hash := bytes.Repeat([]byte{0x71}, 32)
	receipt := startupReceipt(1, hash)
	exactDelivery := g3bDeliveryForReceipt(receipt)
	exactAck := g3bAckForReceipt(receipt)

	prepared := receipt
	prepared.Status = ReceiptPrepared
	prepared.Disposition = ReceiptDispositionPrepared
	prepared.PostStateRoot = nil
	prepared.ExecutionApplied = false
	prepared.ReceiptDigest = ComputeExecutorReceiptDigest(prepared)
	preparedDelivery := g3bDeliveryForReceipt(prepared)

	cases := []struct {
		name            string
		vector          StartupRecoveryVector
		wantReady       bool
		wantFence       string
		wantRecovered   bool
		wantRecoveredID uint64
	}{
		{
			name:      "empty-prefix-is-ready",
			vector:    StartupRecoveryVector{Orderer: GlobalOrdererRecoverySnapshot{InitialRank: 1, NextRank: 1}},
			wantReady: true,
		},
		{
			name: "orderer-in-flight-without-executor-receipt-fences",
			vector: StartupRecoveryVector{Orderer: GlobalOrdererRecoverySnapshot{
				InitialRank: 1, NextRank: 1, InFlight: &OrderedDelivery{
					Rank: 1, Hash: bytes.Repeat([]byte{0x72}, 32),
				},
			}},
			wantFence: "orderer-in-flight",
		},
		{
			name: "terminal-executor-receipt-without-exact-delivery-fences",
			vector: StartupRecoveryVector{
				ExecutorReceipts: []ExecutorReceipt{receipt},
				Orderer:          GlobalOrdererRecoverySnapshot{InitialRank: 1, NextRank: 1},
			},
			wantFence: "executor-ahead",
		},
		{
			name: "exact-executor-receipt-and-in-flight-delivery-recover-ack",
			vector: StartupRecoveryVector{
				ExecutorReceipts: []ExecutorReceipt{receipt},
				Orderer: GlobalOrdererRecoverySnapshot{
					InitialRank: 1, NextRank: 1, InFlight: &exactDelivery,
				},
			},
			wantReady:       true,
			wantRecovered:   true,
			wantRecoveredID: 1,
		},
		{
			name: "exact-terminal-receipt-and-durable-ack-is-ready",
			vector: StartupRecoveryVector{
				ExecutorReceipts: []ExecutorReceipt{receipt},
				Orderer: GlobalOrdererRecoverySnapshot{
					InitialRank: 1, NextRank: 2, AckedPrefix: []OrderedAckReceipt{exactAck},
				},
			},
			wantReady: true,
		},
		{
			name: "durable-ack-without-executor-receipt-fences",
			vector: StartupRecoveryVector{Orderer: GlobalOrdererRecoverySnapshot{
				InitialRank: 1, NextRank: 2, AckedPrefix: []OrderedAckReceipt{exactAck},
			}},
			wantFence: "orderer.ack-prefix",
		},
		{
			name: "prepared-executor-receipt-with-exact-delivery-is-ambiguous",
			vector: StartupRecoveryVector{
				ExecutorReceipts: []ExecutorReceipt{prepared},
				Orderer: GlobalOrdererRecoverySnapshot{
					InitialRank: 1, NextRank: 1, InFlight: &preparedDelivery,
				},
			},
			wantFence: "executor-ambiguous",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decision := ReconcileCertifiedStartup(tc.vector)
			if decision.Ready != tc.wantReady {
				t.Fatalf("ready=%v, want %v: %+v", decision.Ready, tc.wantReady, decision)
			}
			if decision.FenceCode != tc.wantFence {
				t.Fatalf("fence=%q, want %q: %+v", decision.FenceCode, tc.wantFence, decision)
			}
			if tc.wantRecovered {
				if decision.RecoveredAck == nil {
					t.Fatal("exact in-flight cut did not produce a recovered ACK")
				}
				if decision.RecoveredAck.Rank != tc.wantRecoveredID || !bytes.Equal(decision.RecoveredAck.Hash, hash) {
					t.Fatalf("recovered ACK identity=%+v, want rank/hash=%d/%x", decision.RecoveredAck, tc.wantRecoveredID, hash)
				}
				if !bytes.Equal(decision.RecoveredAck.ExecutorReceiptDigest, receipt.ReceiptDigest) || decision.RecoveredAck.Disposition != string(receipt.Disposition) {
					t.Fatalf("recovered ACK lost receipt metadata: %+v", decision.RecoveredAck)
				}
			}
		})
	}
}

func TestG3BCrossJournalInFlightReceiptIdentityMismatchFences(t *testing.T) {
	hash := bytes.Repeat([]byte{0x73}, 32)
	receipt := startupReceipt(1, hash)

	tests := []struct {
		name   string
		mutate func(*OrderedDelivery)
	}{
		{
			name: "receipt-digest",
			mutate: func(delivery *OrderedDelivery) {
				delivery.Receipt.ExecutorReceiptDigest = bytes.Repeat([]byte{0x74}, 32)
			},
		},
		{
			name: "receipt-disposition",
			mutate: func(delivery *OrderedDelivery) {
				delivery.Receipt.Disposition = string(ReceiptDispositionRejected)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			delivery := g3bDeliveryForReceipt(receipt)
			tc.mutate(&delivery)
			decision := ReconcileCertifiedStartup(StartupRecoveryVector{
				ExecutorReceipts: []ExecutorReceipt{receipt},
				Orderer: GlobalOrdererRecoverySnapshot{
					InitialRank: 1, NextRank: 1, InFlight: &delivery,
				},
			})
			if decision.Ready || decision.FenceCode != "executor-ahead" {
				t.Fatalf("mismatched in-flight metadata was accepted: %+v", decision)
			}
		})
	}
}

func TestG3BCrossJournalPartialActivationAckMetadataFences(t *testing.T) {
	hash := bytes.Repeat([]byte{0x75}, 32)
	receipt := startupReceipt(1, hash)
	ack := g3bAckForReceipt(receipt)
	ack.ActivationRecordDigest = bytes.Repeat([]byte{0x76}, 32)

	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ExecutorReceipts: []ExecutorReceipt{receipt},
		Orderer: GlobalOrdererRecoverySnapshot{
			InitialRank: 1, NextRank: 2, AckedPrefix: []OrderedAckReceipt{ack},
		},
	})
	if decision.Ready || decision.FenceCode != "orderer.ack-prefix" {
		t.Fatalf("partial activation ACK metadata was accepted: %+v", decision)
	}
}

func TestG3BCrossJournalRecoveredActivationAckCarriesGBCAndTransitionDigests(t *testing.T) {
	hash := bytes.Repeat([]byte{0x77}, 32)
	receipt := startupReceipt(1, hash)
	delivery := g3bDeliveryForReceipt(receipt)
	record := g3bActivationRecordForReceipt(t, hash)

	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ActivationHistory: []reconfig.ClusterActivationRecord{record},
		ExecutorReceipts:  []ExecutorReceipt{receipt},
		GBCPrefix: gbc.DurablePrefix{
			Height: 1, CommitteeVersion: 1, Digest: append([]byte(nil), record.GBC.Digest...),
		},
		Orderer: GlobalOrdererRecoverySnapshot{
			InitialRank: 1, NextRank: 1, AckContractMode: AckContractDurableV3, InFlight: &delivery,
		},
	})
	if !decision.Ready || decision.RecoveredAck == nil {
		t.Fatalf("complete activation evidence did not recover an ACK: %+v", decision)
	}
	ack := decision.RecoveredAck
	if !bytes.Equal(ack.ActivationRecordDigest, record.RecordDigest) {
		t.Fatalf("recovered ACK activation record digest=%x, want %x", ack.ActivationRecordDigest, record.RecordDigest)
	}
	wantLaneCut, err := activationCutDigest(record)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ack.LaneCutDigest, wantLaneCut) {
		t.Fatalf("recovered ACK lane-cut digest=%x, want %x", ack.LaneCutDigest, wantLaneCut)
	}
	if !bytes.Equal(ack.GBCCommitDigest, record.GBC.Digest) || !bytes.Equal(ack.TransitionDigest, record.GBC.PayloadDigest) {
		t.Fatalf("recovered activation ACK lost GBC/transition metadata: %+v", ack)
	}
	if err := validateOrdererAckPrefixForStartup([]OrderedAckReceipt{*ack}, map[uint64]ExecutorReceipt{receipt.Rank: receipt}, []reconfig.ClusterActivationRecord{record}, true); err != nil {
		t.Fatalf("strict V3 rejected the recovered activation ACK: %v", err)
	}
}

func g3bActivationRecordForReceipt(t *testing.T, blockHash []byte) reconfig.ClusterActivationRecord {
	t.Helper()
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	transition := reconfig.Transition{
		Version: 1, OldConfigID: 1, NewConfigID: 2, OldMembers: []uint64{1}, NewMembers: []uint64{1},
	}
	transitionDigest := reconfig.CanonicalTransitionDigest(transition)
	stateRoot := sha256.Sum256([]byte("g3b-state-root"))
	snapshotDigest := sha256.Sum256([]byte("g3b-snapshot"))
	predecessorPrefixDigest := sha256.Sum256([]byte("g3b-prefix"))
	requestID := sha256.Sum256([]byte("g3b-request"))

	validators := map[uint64]*types.Validator{
		1: {ID: 1, PublicKey: bytes.Repeat([]byte{0x81}, ed25519.PublicKeySize), Power: 1, IsActive: true},
	}
	target := types.NewValidatorSet(2, validators)
	request := reconfig.ActivationRequest{
		CommittedBlockHash: append([]byte(nil), blockHash...), ActivationRank: 1, ActivationHeight: 1,
		TransitionVersion: 1, OldConfigID: 1, NewConfigID: 2, Lanes: []uint64{0},
		OldMembers: []uint64{1}, NewMembers: []uint64{1}, TargetValidatorSet: target,
		EpochTransitions: []*types.EpochTransition{{
			OldEpoch: 1, NewEpoch: 2, ActivationHeight: 1, ActivationRank: 1,
			QuorumSize: target.QuorumSize, ConfigHash: target.Hash(),
		}},
	}

	oldQC := reconfig.DecisionCertificate{
		ConfigID: 1, Height: 1, Digest: append([]byte(nil), transitionDigest[:]...), Signers: []uint64{1}, Quorum: 1,
		Domain: oldDomain, Purpose: types.SigningPurposeQC,
		Signatures: []types.DomainSignature{{SignerID: 1, Domain: oldDomain, Purpose: types.SigningPurposeQC, Signature: []byte{1}}},
	}
	newQC := reconfig.DecisionCertificate{
		ConfigID: 2, Height: 1, Digest: append([]byte(nil), transitionDigest[:]...), Signers: []uint64{1}, Quorum: 1,
		Domain: newDomain, Purpose: types.SigningPurposeBridge,
		Signatures: []types.DomainSignature{{SignerID: 1, Domain: newDomain, Purpose: types.SigningPurposeBridge, Signature: []byte{1}}},
	}
	oldQCDigest := g3bJSONDigest(oldQC)
	stateSyncStatement := types.StateSyncStatementV2{
		Version: 2, TransitionVersion: 1, OldDomain: oldDomain, NewDomain: newDomain,
		TransitionDigest: append([]byte(nil), transitionDigest[:]...), CommittedHeight: 1,
		CommittedBlockHash: append([]byte(nil), blockHash...), StateRoot: append([]byte(nil), stateRoot[:]...),
		SnapshotDigest: append([]byte(nil), snapshotDigest[:]...), SnapshotStart: 0, SnapshotEnd: 1,
		PredecessorPrefixDigest: append([]byte(nil), predecessorPrefixDigest[:]...), TargetIdentity: 1,
		RequestID: append([]byte(nil), requestID[:]...),
	}
	targetAcknowledgement := types.DomainSignature{SignerID: 1, Domain: newDomain, Purpose: types.SigningPurposeStateSyncAck, Signature: []byte{1}}
	stateSyncReceipt, err := types.NewStateSyncReceiptV2(stateSyncStatement, targetAcknowledgement, stateRoot[:], snapshotDigest[:], true)
	if err != nil {
		t.Fatalf("build V2 state-sync receipt: %v", err)
	}
	stateSync := types.StateSyncCertificate{
		Signatures: []types.DomainSignature{},
		V2: &types.StateSyncCertificateV2{
			Statement: stateSyncStatement, Quorum: 1, TargetAcknowledgement: targetAcknowledgement,
			Signatures: []types.DomainSignature{{SignerID: 1, Domain: oldDomain, Purpose: types.SigningPurposeStateSync, Signature: []byte{1}}},
			Receipt:    stateSyncReceipt,
		},
	}
	stateSyncDigest := types.StateSyncCertificateV2Digest(*stateSync.V2)
	cut := reconfig.CertifiedLaneCut{
		Lane: 0, CommittedHeight: 1, CommittedBlockHash: append([]byte(nil), blockHash...), OldDomain: oldDomain, NewDomain: newDomain,
		ClosingCertificateDigest: append([]byte(nil), oldQCDigest[:]...), StateRoot: append([]byte(nil), stateRoot[:]...),
		SnapshotDigest: append([]byte(nil), snapshotDigest[:]...), SnapshotStart: 0, SnapshotEnd: 1,
		PredecessorPrefixDigest: append([]byte(nil), predecessorPrefixDigest[:]...), RequestID: append([]byte(nil), requestID[:]...),
	}
	authorityState := []byte(`{"g3b":"activation"}`)
	authorityStateDigest := sha256.Sum256(authorityState)
	membershipPayload, err := reconfig.CanonicalMembershipTransitionBytes(request, authorityState, []reconfig.CertifiedLaneCut{cut})
	if err != nil {
		t.Fatalf("build membership payload: %v", err)
	}
	membershipDigest := sha256.Sum256(membershipPayload)
	gbcCertificate := reconfig.GBCCommitCertificate{
		DeploymentVersion: 1, Epoch: 1, CommitteeVersion: 1, MetadataHeight: 1, EntryType: reconfig.GBCEntryTypeMembership,
		Payload: append([]byte(nil), membershipPayload...), ConfigID: 2, Lane: reconfig.GBCLane,
		Digest: bytes.Repeat([]byte{0x7a}, sha256.Size), PayloadDigest: append([]byte(nil), membershipDigest[:]...),
		Signers: []uint64{101}, Quorum: 1,
	}
	gbcCertificateDigest := g3bGBCCertificateDigest(gbcCertificate)
	targetDigest := target.Hash()
	handoff := reconfig.HandoffFenceCertificate{
		Statement: types.HandoffFenceStatement{
			TransitionVersion: 1, ActivationRank: 1, ActivationHeight: 1, ClosingHeight: 1,
			OldConfigID: 1, NewConfigID: 2, OldDomain: oldDomain, NewDomain: newDomain,
			TransitionDigest: append([]byte(nil), transitionDigest[:]...), ClosingQCDigest: append([]byte(nil), oldQCDigest[:]...),
			GBCPayloadDigest: append([]byte(nil), membershipDigest[:]...), GBCCertificateDigest: append([]byte(nil), gbcCertificateDigest[:]...),
			StateRoot: append([]byte(nil), stateRoot[:]...), SnapshotSetDigest: append([]byte(nil), stateSyncDigest[:]...),
			AuthorityStateDigest: append([]byte(nil), authorityStateDigest[:]...), TargetValidatorSetDigest: append([]byte(nil), targetDigest...),
		},
		Signatures: []types.DomainSignature{{SignerID: 1, Domain: oldDomain, Purpose: types.SigningPurposeHandoffFence, Signature: []byte{1}}}, Quorum: 1,
	}
	activationCertificate := reconfig.ActivationCertificate{
		TransitionVersion: 1, OldConfigID: 1, NewConfigID: 2, OldDecisionQC: oldQC, GBC: gbcCertificate, HandoffFence: handoff,
		StateSyncCertificates: []types.StateSyncCertificate{stateSync},
		Bridge: reconfig.BridgeCertificate{
			TransitionVersion: 1, OldConfigID: 1, NewConfigID: 2, TransitionDigest: append([]byte(nil), transitionDigest[:]...),
			LockDigest: append([]byte(nil), oldQC.Digest...), OldDecisionQC: oldQC, NewPrepareQC: newQC,
			CarryOverSigners: []uint64{1}, OldQuorum: 1, NewQuorum: 1,
		},
		Budget: reconfig.CertifiedFaultBudget{Value: 0, Version: 1},
	}
	activationDigest := g3bJSONDigest(activationCertificate)
	epochKey := types.EpochKeyCertificate{
		IdentityID: 1, PublicKey: bytes.Repeat([]byte{0x82}, ed25519.PublicKeySize), OldDomain: oldDomain, NewDomain: newDomain,
		RecoveryNonce: bytes.Repeat([]byte{0x83}, 16), StateSyncDigest: append([]byte(nil), stateSyncDigest[:]...),
		AuthorizationQCDigest: append([]byte(nil), transitionDigest[:]...), GBCDigest: append([]byte(nil), gbcCertificate.Digest...),
		IssuerKeyID: "g3b-authority", Signature: []byte{1},
	}
	record := reconfig.ClusterActivationRecord{
		FormatVersion: 3, Request: request, GBC: gbcCertificate,
		Lanes: []reconfig.LaneActivationRecord{{
			Lane: 0, Cut: cut, Certificate: activationCertificate,
			PreviousInstalled:    reconfig.InstalledConfiguration{Version: 0, ID: 1, Domain: oldDomain, Members: []uint64{1}},
			Installed:            reconfig.InstalledConfiguration{Version: 1, ID: 2, Domain: newDomain, Members: []uint64{1}},
			EpochKeyCertificates: []types.EpochKeyCertificate{epochKey},
			RegistrySnapshot: ebcrypto.KeyRegistrySnapshot{Version: 1, Entries: []ebcrypto.KeyRegistrySnapshotEntry{{
				IdentityID: 1, Domain: newDomain, PublicKey: bytes.Repeat([]byte{0x84}, ed25519.PublicKeySize), State: types.KeyStateInstalledVoting,
			}}},
			ActivationDigest: append([]byte(nil), activationDigest[:]...),
		}},
		AuthorityState: append([]byte(nil), authorityState...),
	}
	requestDigest := g3bActivationRequestDigest(request)
	record.RequestDigest = append([]byte(nil), requestDigest[:]...)
	record.AuthorityStateDigest = append([]byte(nil), authorityStateDigest[:]...)
	recordDigest := g3bJSONDigest(struct {
		FormatVersion        uint64                          `json:"format_version"`
		Request              reconfig.ActivationRequest      `json:"request"`
		RequestDigest        []byte                          `json:"request_digest"`
		GBC                  reconfig.GBCCommitCertificate   `json:"gbc"`
		Lanes                []reconfig.LaneActivationRecord `json:"lanes"`
		AuthorityState       []byte                          `json:"authority_state"`
		AuthorityStateDigest []byte                          `json:"authority_state_digest"`
		RecordDigest         []byte                          `json:"record_digest"`
	}{
		FormatVersion: record.FormatVersion, Request: record.Request, RequestDigest: record.RequestDigest, GBC: record.GBC,
		Lanes: record.Lanes, AuthorityState: record.AuthorityState, AuthorityStateDigest: record.AuthorityStateDigest,
		RecordDigest: nil,
	})
	record.RecordDigest = append([]byte(nil), recordDigest[:]...)
	if err := record.Validate(); err != nil {
		t.Fatalf("build valid activation record: %v", err)
	}
	return record
}

type g3bRequestDigestPayload struct {
	BlockHash        []byte                   `json:"block_hash"`
	Rank             uint64                   `json:"rank"`
	Height           uint64                   `json:"height"`
	Version          uint64                   `json:"version"`
	OldConfig        uint64                   `json:"old_config"`
	NewConfig        uint64                   `json:"new_config"`
	Lanes            []uint64                 `json:"lanes"`
	OldMembers       []uint64                 `json:"old_members"`
	NewMembers       []uint64                 `json:"new_members"`
	ValidatorSetHash []byte                   `json:"validator_set_hash"`
	Transitions      []*types.EpochTransition `json:"transitions"`
}

func g3bActivationRequestDigest(request reconfig.ActivationRequest) [32]byte {
	return g3bJSONDigest(g3bRequestDigestPayload{
		BlockHash: request.CommittedBlockHash, Rank: request.ActivationRank, Height: request.ActivationHeight,
		Version: request.TransitionVersion, OldConfig: request.OldConfigID, NewConfig: request.NewConfigID,
		Lanes: request.Lanes, OldMembers: request.OldMembers, NewMembers: request.NewMembers,
		ValidatorSetHash: request.TargetValidatorSet.Hash(), Transitions: request.EpochTransitions,
	})
}

func g3bGBCCertificateDigest(certificate reconfig.GBCCommitCertificate) [32]byte {
	canonical := certificate
	canonical.Signers = append([]uint64(nil), certificate.Signers...)
	sort.Slice(canonical.Signers, func(i, j int) bool { return canonical.Signers[i] < canonical.Signers[j] })
	type signatureEntry struct {
		IdentityID uint64 `json:"identity_id"`
		Signature  []byte `json:"signature"`
	}
	signatures := make([]signatureEntry, 0, len(certificate.Signatures))
	for identityID, signature := range certificate.Signatures {
		signatures = append(signatures, signatureEntry{IdentityID: identityID, Signature: append([]byte(nil), signature...)})
	}
	sort.Slice(signatures, func(i, j int) bool { return signatures[i].IdentityID < signatures[j].IdentityID })
	canonical.Signatures = nil
	return g3bJSONDigest(struct {
		Certificate reconfig.GBCCommitCertificate `json:"certificate"`
		Signatures  []signatureEntry              `json:"canonical_signatures"`
	}{Certificate: canonical, Signatures: signatures})
}

func g3bJSONDigest(value any) [32]byte {
	payload, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return sha256.Sum256(payload)
}
