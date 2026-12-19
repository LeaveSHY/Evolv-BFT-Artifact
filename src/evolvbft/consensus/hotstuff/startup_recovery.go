package hotstuff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

// StartupRecoveryVector is the cross-journal evidence vector used before any
// signer, orderer delivery, application, or network publication is released.
// Each component is a durable prefix; in-memory consumers are intentionally
// not represented as authority.
type StartupRecoveryVector struct {
	// RequireComplete is set only by the production startup gate.  Unit-test
	// vectors may exercise one reconciliation rule in isolation with a partial
	// vector, but production startup must provide every durable authority.
	RequireComplete   bool
	ActivationHistory []reconfig.ClusterActivationRecord
	ExecutorReceipts  []ExecutorReceipt
	Orderer           GlobalOrdererRecoverySnapshot
	LanePrefixes      []storage.CommittedPrefix
	SafetyStates      []ConsensusSafetyState
	GBCPrefix         gbc.DurablePrefix
	// GBCEntries is the committed metadata prefix used to bind each durable
	// activation record to the same entry, rather than merely checking that a
	// local GBC prefix has a well-formed digest.
	GBCEntries []gbc.Entry
	// Application is the independent application-owned receipt prefix. It is
	// required by the certified command path and included in the startup
	// vector digest; legacy unit vectors may leave RequireApplication false.
	Application        ApplicationRecoverySnapshotV1
	RequireApplication bool
}

type StartupRecoveryDecision struct {
	Ready        bool
	RecoveredAck *OrderedAckReceipt
	FenceCode    string
	Cause        error
}

func startupFence(code string, cause error) StartupRecoveryDecision {
	if cause == nil {
		cause = errors.New(code)
	}
	return StartupRecoveryDecision{FenceCode: code, Cause: cause}
}

// ReconcileCertifiedStartup checks the durable prefixes in dependency order.
// It never mutates any store.  A caller may append RecoveredAck only after the
// returned receipt is persisted through the normal orderer ACK path.
func ReconcileCertifiedStartup(vector StartupRecoveryVector) StartupRecoveryDecision {
	if vector.Orderer.RecoveryFence {
		return startupFence("orderer.recovery-fence", errors.New("hotstuff: global orderer is recovery-fenced"))
	}
	if vector.RequireComplete {
		if err := validateCompleteStartupVector(vector); err != nil {
			return startupFence("startup.completeness", err)
		}
	}
	if vector.RequireApplication {
		if err := vector.Application.Validate(); err != nil {
			return startupFence("application.prefix", err)
		}
		if vector.Application.RecoveryFence {
			return startupFence("application.recovery-fence", errors.New("hotstuff: application receipt journal is recovery-fenced"))
		}
	}
	if err := validateActivationHistoryForStartup(vector.ActivationHistory); err != nil {
		return startupFence("activation.history", err)
	}
	if err := vector.GBCPrefix.Validate(); err != nil {
		return startupFence("gbc.prefix", err)
	}
	if err := validateGBCPrefixAgainstHistory(vector.GBCPrefix, vector.GBCEntries, vector.ActivationHistory, vector.RequireComplete); err != nil {
		return startupFence("gbc.binding", err)
	}
	if err := validateLanePrefixesForStartup(vector.LanePrefixes, vector.SafetyStates, vector.ActivationHistory, vector.RequireComplete, vector.Orderer.NumInstances); err != nil {
		return startupFence("lane.prefix", err)
	}
	if err := validateSafetyStatesForStartup(vector.SafetyStates); err != nil {
		return startupFence("hotstuff.safety", err)
	}
	receipts, err := indexExecutorReceiptsForStartup(vector.ExecutorReceipts)
	if err != nil {
		return startupFence("executor.receipts", err)
	}
	if vector.RequireApplication {
		if err := validateApplicationAgainstExecutor(vector.Application, receipts); err != nil {
			return startupFence("application.binding", err)
		}
	}
	acks := append([]OrderedAckReceipt(nil), vector.Orderer.AckedPrefix...)
	sort.Slice(acks, func(i, j int) bool { return acks[i].Rank < acks[j].Rank })
	strictV3 := vector.RequireComplete && vector.Orderer.AckContractMode == AckContractDurableV3
	if err := validateOrdererAckPrefixForStartup(acks, receipts, vector.ActivationHistory, strictV3); err != nil {
		return startupFence("orderer.ack-prefix", err)
	}
	if vector.Orderer.NextRank != 0 && len(acks) != 0 && vector.Orderer.NextRank != acks[len(acks)-1].Rank+1 {
		return startupFence("orderer.rank", fmt.Errorf("hotstuff: orderer next rank %d does not follow ACK prefix tail %d", vector.Orderer.NextRank, acks[len(acks)-1].Rank))
	}
	if vector.RequireComplete {
		if err := validateOrdererPrefixShape(vector.Orderer, acks); err != nil {
			return startupFence("orderer.prefix", err)
		}
	}
	// Every durable activation rank is a three-journal binding boundary.  Do
	// this before the executor-leading early return below: otherwise a receipt
	// with a substituted block hash could be promoted to an ACK when activation
	// metadata was simply omitted from the orderer record.
	if err := validateActivationEvidenceAgainstTerminalReceipts(vector.ActivationHistory, receipts, acks); err != nil {
		return startupFence("activation-ahead", err)
	}
	// A durable orderer cursor that has advanced beyond its initial rank is
	// orderer-leading unless another durable journal explains that transition.
	// In particular, do not treat an empty ACK prefix as an initial state when
	// the cursor already crossed the initial boundary: an ACK, an in-flight
	// delivery, or an executor receipt must account for that advance.
	if vector.Orderer.NextRank > 1 &&
		(vector.Orderer.InitialRank == 0 || vector.Orderer.NextRank > vector.Orderer.InitialRank) &&
		len(acks) == 0 && vector.Orderer.InFlight == nil && len(receipts) == 0 {
		return startupFence("orderer-ahead", fmt.Errorf("hotstuff: orderer next rank %d advanced beyond initial rank %d without durable delivery evidence", vector.Orderer.NextRank, vector.Orderer.InitialRank))
	}
	// A prepared executor receipt is an unresolved application boundary.  It
	// may represent an intent written before execution or a crash before the
	// applied marker became durable; neither case is a terminal prefix that can
	// release startup or be converted into an ACK.  Executor restart
	// reconciliation applies the same fail-closed rule, so the cross-journal
	// gate must not silently discard this state when indexing receipts.
	for _, receipt := range receipts {
		if receipt.Status == ReceiptPrepared {
			return startupFence("executor-ambiguous", fmt.Errorf("hotstuff: prepared executor receipt rank %d has no terminal application boundary", receipt.Rank))
		}
	}

	// Executor-leading recovery is safe only when the orderer already has the
	// exact same delivery in flight.  No in-memory receipt can be promoted.
	if len(receipts) != 0 {
		acked := make(map[uint64]struct{}, len(acks))
		for _, ack := range acks {
			acked[ack.Rank] = struct{}{}
		}
		unacked := make([]ExecutorReceipt, 0)
		for _, receipt := range receipts {
			if _, ok := acked[receipt.Rank]; !ok && receipt.Status != ReceiptPrepared {
				unacked = append(unacked, receipt)
			}
		}
		if len(unacked) != 0 {
			sort.Slice(unacked, func(i, j int) bool { return unacked[i].Rank < unacked[j].Rank })
			candidate := unacked[0]
			if vector.Orderer.InFlight == nil || vector.Orderer.InFlight.Rank != candidate.Rank || !bytes.Equal(vector.Orderer.InFlight.Hash, candidate.BlockHash) {
				return startupFence("executor-ahead", fmt.Errorf("hotstuff: executor receipt rank %d is not the orderer's exact in-flight delivery", candidate.Rank))
			}
			if err := validateExecutorReceiptAgainstInFlightForStartup(candidate, *vector.Orderer.InFlight, vector.RequireComplete); err != nil {
				return startupFence("executor-ahead", err)
			}
			if len(unacked) > 1 {
				return startupFence("executor-ahead", errors.New("hotstuff: more than one terminal executor receipt is ahead of orderer ACK prefix"))
			}
			ack := vector.Orderer.InFlight.AckReceipt()
			ack.ExecutorReceiptDigest = append([]byte(nil), candidate.ReceiptDigest...)
			ack.Disposition = string(candidate.Disposition)
			if record, ok := activationRecordForReceipt(candidate, vector.ActivationHistory); ok {
				cutDigest, digestErr := activationCutDigest(record)
				if digestErr != nil {
					return startupFence("executor-ahead.activation", digestErr)
				}
				ack.ActivationRecordDigest = append([]byte(nil), record.RecordDigest...)
				ack.LaneCutDigest = cutDigest
				ack.GBCCommitDigest = append([]byte(nil), record.GBC.Digest...)
				ack.TransitionDigest = append([]byte(nil), record.GBC.PayloadDigest...)
			}
			return StartupRecoveryDecision{Ready: true, RecoveredAck: &ack}
		}
	}
	if vector.Orderer.InFlight != nil {
		// An in-flight delivery with neither a terminal executor receipt nor a
		// prepared intent is retryable, but startup must keep voting fenced until
		// the normal application path resolves it.
		return startupFence("orderer-in-flight", fmt.Errorf("hotstuff: rank %d remains in flight without a terminal executor receipt", vector.Orderer.InFlight.Rank))
	}
	return StartupRecoveryDecision{Ready: true}
}

// A complete restart vector may contain the original durable delivery before
// its executor outcome was attached. Bind the reconstructed ACK to the exact
// original carrier retained by both journals, rather than requiring outcome
// metadata to have been written before the crash being repaired.
func validateExecutorReceiptAgainstInFlightForStartup(receipt ExecutorReceipt, delivery OrderedDelivery, complete bool) error {
	if !complete || receipt.RecoveryMaterial == nil || len(delivery.Receipt.ExecutorReceiptDigest) != 0 {
		return validateExecutorReceiptAgainstInFlight(receipt, delivery)
	}
	if receipt.Rank != delivery.Rank || receipt.Rank != delivery.Receipt.Rank ||
		!bytes.Equal(receipt.BlockHash, delivery.Hash) || !bytes.Equal(receipt.BlockHash, delivery.Receipt.Hash) {
		return ErrReceiptRankConflict
	}
	block, err := executorRecoveryBlock(receipt)
	if err != nil {
		return err
	}
	for _, output := range []InstanceOutput{delivery.InstanceOutput, delivery.Output, delivery.Entry} {
		if output.IsNil || output.Block == nil || output.Rank != receipt.Rank || output.LocalHeight != block.Height || output.InstanceID != block.LaneID || !bytes.Equal(output.BlockHash, receipt.BlockHash) {
			return ErrApplicationReceiptConflict
		}
		encoded, err := json.Marshal(output.Block)
		if err != nil || !bytes.Equal(encoded, receipt.RecoveryMaterial.BlockJSON) {
			return ErrApplicationReceiptConflict
		}
	}
	for _, hash := range [][]byte{delivery.OutputHash, delivery.Digest, delivery.BlockHash} {
		if len(hash) != 0 && !bytes.Equal(hash, receipt.BlockHash) {
			return ErrReceiptRankConflict
		}
	}
	return nil
}

func validateActivationHistoryForStartup(history []reconfig.ClusterActivationRecord) error {
	// Use the coordinator's stronger recurrence check.  In particular this
	// verifies every lane's PreviousInstalled value, not only the transition
	// version and configuration IDs.
	return reconfig.ValidateClusterActivationHistory(history)
}

func validateSafetyStatesForStartup(states []ConsensusSafetyState) error {
	seenLanes := make(map[uint64]struct{}, len(states))
	var base types.SigningDomain
	for index, state := range states {
		if err := validateConsensusSafetyState(state); err != nil {
			return fmt.Errorf("state %d: %w", index, err)
		}
		if _, duplicate := seenLanes[state.Domain.Lane]; duplicate {
			return fmt.Errorf("state %d duplicates lane %d", index, state.Domain.Lane)
		}
		seenLanes[state.Domain.Lane] = struct{}{}
		if index == 0 {
			base = state.Domain
		} else if state.Domain.DeploymentVersion != base.DeploymentVersion || state.Domain.ConfigID != base.ConfigID || state.Domain.Epoch != base.Epoch {
			return fmt.Errorf("state %d has a cross-configuration or cross-deployment domain", index)
		}
	}
	return nil
}

func validateLanePrefixesForStartup(prefixes []storage.CommittedPrefix, states []ConsensusSafetyState, history []reconfig.ClusterActivationRecord, requireComplete bool, expectedLanes uint64) error {
	if requireComplete {
		if expectedLanes == 0 || uint64(len(prefixes)) != expectedLanes || uint64(len(states)) != expectedLanes {
			return fmt.Errorf("lane prefix/safety vector is incomplete: lanes=%d prefixes=%d safety=%d", expectedLanes, len(prefixes), len(states))
		}
	}
	stateByDomain := make(map[types.SigningDomain]ConsensusSafetyState, len(states))
	stateByLane := make(map[uint64]types.SigningDomain, len(states))
	var baselineDomain types.SigningDomain
	haveBaselineDomain := false
	checkDomainCoordinates := func(domain types.SigningDomain) error {
		if err := domain.Validate(); err != nil {
			return err
		}
		if !haveBaselineDomain {
			baselineDomain = domain
			haveBaselineDomain = true
			return nil
		}
		if domain.DeploymentVersion != baselineDomain.DeploymentVersion || domain.ConfigID != baselineDomain.ConfigID || domain.Epoch != baselineDomain.Epoch {
			return fmt.Errorf("lane domain coordinates disagree: got deployment=%d config=%d epoch=%d, want deployment=%d config=%d epoch=%d", domain.DeploymentVersion, domain.ConfigID, domain.Epoch, baselineDomain.DeploymentVersion, baselineDomain.ConfigID, baselineDomain.Epoch)
		}
		return nil
	}
	for _, state := range states {
		if expectedLanes != 0 && state.Domain.Lane >= expectedLanes {
			return fmt.Errorf("safety state lane %d is outside configured range [0,%d)", state.Domain.Lane, expectedLanes)
		}
		if err := checkDomainCoordinates(state.Domain); err != nil {
			return fmt.Errorf("safety state lane %d has invalid domain: %w", state.Domain.Lane, err)
		}
		if previous, duplicate := stateByLane[state.Domain.Lane]; duplicate {
			return fmt.Errorf("duplicate safety state lane %d: domains %+v and %+v", state.Domain.Lane, previous, state.Domain)
		}
		stateByLane[state.Domain.Lane] = state.Domain
		stateByDomain[state.Domain] = state
	}
	seenPrefixLanes := make(map[uint64]types.SigningDomain, len(prefixes))
	for _, prefix := range prefixes {
		if err := prefix.Validate(); err != nil {
			return err
		}
		if expectedLanes != 0 && prefix.Domain.Lane >= expectedLanes {
			return fmt.Errorf("durable prefix lane %d is outside configured range [0,%d)", prefix.Domain.Lane, expectedLanes)
		}
		if err := checkDomainCoordinates(prefix.Domain); err != nil {
			return fmt.Errorf("durable prefix lane %d has invalid domain: %w", prefix.Domain.Lane, err)
		}
		if previous, duplicate := seenPrefixLanes[prefix.Domain.Lane]; duplicate {
			return fmt.Errorf("duplicate durable prefix lane %d: domains %+v and %+v", prefix.Domain.Lane, previous, prefix.Domain)
		}
		seenPrefixLanes[prefix.Domain.Lane] = prefix.Domain
		state, matched := stateByDomain[prefix.Domain]
		if matched {
			if prefix.Height > state.LastCommittedHeight {
				return fmt.Errorf("lane %+v is ahead of safety journal", prefix.Domain)
			}
			if prefix.Height < state.LastCommittedHeight {
				return fmt.Errorf("lane %+v is behind safety journal", prefix.Domain)
			}
			if prefix.Height == state.LastCommittedHeight && prefix.Height != 0 && state.CommitQC != nil && !bytes.Equal(state.CommitQC.BlockHash, prefix.Hash) && len(state.CertifiedAnchorDigest) == 0 {
				return fmt.Errorf("lane %+v tail conflicts with safety commit QC", prefix.Domain)
			}
		}
		if len(states) != 0 && !matched {
			return fmt.Errorf("lane %+v has no matching safety state", prefix.Domain)
		}
		if len(history) != 0 && !domainAppearsInActivationHistory(prefix.Domain, history) {
			return fmt.Errorf("lane %+v is absent from activation history", prefix.Domain)
		}
	}
	if requireComplete {
		for lane := uint64(0); lane < expectedLanes; lane++ {
			if _, matched := seenPrefixLanes[lane]; !matched {
				return fmt.Errorf("durable prefix vector lacks lane %d", lane)
			}
			if _, matched := stateByLane[lane]; !matched {
				return fmt.Errorf("safety state vector lacks lane %d", lane)
			}
		}
		for _, state := range states {
			if _, matched := seenPrefixLanes[state.Domain.Lane]; !matched {
				return fmt.Errorf("safety state for lane %+v has no matching durable prefix", state.Domain)
			}
			if prefixDomain := seenPrefixLanes[state.Domain.Lane]; !prefixDomain.Equal(state.Domain) {
				return fmt.Errorf("safety state for lane %d has domain %+v but durable prefix has %+v", state.Domain.Lane, state.Domain, prefixDomain)
			}
		}
	}
	if requireComplete && len(history) != 0 {
		// Validate the current vector against the latest durable activation
		// record, not just against the orderer's mutable instance count.  The
		// history recurrence keeps the lane count fixed, so a forged count plus
		// a correspondingly truncated prefix/state vector must not become a
		// ready startup permit.
		latest := history[len(history)-1]
		historyLanes := make(map[uint64]struct{}, len(latest.Lanes))
		if uint64(len(latest.Lanes)) != expectedLanes {
			return fmt.Errorf("current lane count %d disagrees with activation history lane count %d", expectedLanes, len(latest.Lanes))
		}
		for _, lane := range latest.Lanes {
			if lane.Lane >= expectedLanes {
				return fmt.Errorf("activation history lane %d is outside configured range [0,%d)", lane.Lane, expectedLanes)
			}
			if _, duplicate := historyLanes[lane.Lane]; duplicate {
				return fmt.Errorf("activation history duplicates lane %d", lane.Lane)
			}
			historyLanes[lane.Lane] = struct{}{}
		}
		for lane := uint64(0); lane < expectedLanes; lane++ {
			if _, present := historyLanes[lane]; !present {
				return fmt.Errorf("activation history lacks canonical lane %d", lane)
			}
		}
		for lane := range seenPrefixLanes {
			if _, present := historyLanes[lane]; !present {
				return fmt.Errorf("durable prefix lane %d is absent from activation history", lane)
			}
		}
		for lane := range stateByLane {
			if _, present := historyLanes[lane]; !present {
				return fmt.Errorf("safety state lane %d is absent from activation history", lane)
			}
		}
	}
	return nil
}

func validateCompleteStartupVector(vector StartupRecoveryVector) error {
	orderer := vector.Orderer
	if orderer.NumInstances == 0 || orderer.InitialRank == 0 || orderer.InitialRank != orderer.NumInstances {
		return errors.New("orderer snapshot has no valid initial rank/instance contract")
	}
	if orderer.AckContractMode != AckContractDurableV3 || orderer.ContractVersion != globalOrdererDurableV3ContractVersion {
		return errors.New("orderer snapshot is not bound to durable ACK V3")
	}
	if orderer.NextRank == 0 || orderer.NextRank < orderer.InitialRank {
		return errors.New("orderer snapshot has an invalid next rank")
	}
	if len(vector.LanePrefixes) != int(orderer.NumInstances) || len(vector.SafetyStates) != int(orderer.NumInstances) {
		return errors.New("startup vector lacks one lane prefix and safety state per instance")
	}
	if len(vector.ActivationHistory) != 0 && len(vector.GBCEntries) == 0 {
		return errors.New("startup vector lacks the committed GBC entries referenced by activation history")
	}
	if vector.RequireApplication {
		if err := vector.Application.Validate(); err != nil {
			return fmt.Errorf("startup vector application prefix: %w", err)
		}
	}
	return nil
}

func validateApplicationAgainstExecutor(snapshot ApplicationRecoverySnapshotV1, receipts map[uint64]ExecutorReceipt) error {
	if !snapshot.Present {
		if len(receipts) != 0 {
			return errors.New("application prefix is absent while executor receipts are durable")
		}
		return nil
	}
	applications := make(map[uint64]ApplicationReceipt, len(snapshot.Receipts))
	for _, application := range snapshot.Receipts {
		applications[application.Rank] = application
		executor, ok := receipts[application.Rank]
		if !ok {
			return fmt.Errorf("application receipt rank %d leads executor prefix", application.Rank)
		}
		if len(executor.ApplicationReceiptDigest) == 0 || !bytes.Equal(executor.ApplicationReceiptDigest, application.ReceiptDigest) {
			return fmt.Errorf("application receipt rank %d is not bound to the executor receipt digest", application.Rank)
		}
		if !bytes.Equal(executor.BlockHash, application.BlockHash) || executor.BlockHeight != application.BlockHeight || !bytes.Equal(executor.PreStateRoot, application.PreStateRoot) || !bytes.Equal(executor.PostStateRoot, application.PostStateRoot) {
			return fmt.Errorf("application receipt rank %d conflicts with executor rank/hash/state roots", application.Rank)
		}
	}
	for rank, executor := range receipts {
		if !executor.ExecutionApplied && !terminalReceipt(executor.Status) {
			continue
		}
		application, ok := applications[rank]
		if !ok {
			return fmt.Errorf("executor receipt rank %d leads application prefix", rank)
		}
		if len(executor.ApplicationReceiptDigest) == 0 || !bytes.Equal(executor.ApplicationReceiptDigest, application.ReceiptDigest) {
			return fmt.Errorf("executor receipt rank %d has a substituted application digest", rank)
		}
	}
	return nil
}

func validateOrdererPrefixShape(snapshot GlobalOrdererRecoverySnapshot, acks []OrderedAckReceipt) error {
	if len(acks) != 0 {
		if acks[0].Rank != snapshot.InitialRank {
			return fmt.Errorf("orderer ACK prefix starts at rank %d, want %d", acks[0].Rank, snapshot.InitialRank)
		}
		if snapshot.NextRank != acks[len(acks)-1].Rank+1 {
			return errors.New("orderer ACK prefix does not reach next rank")
		}
	} else if snapshot.NextRank != snapshot.InitialRank && snapshot.InFlight == nil {
		return errors.New("orderer advanced without a durable ACK prefix or in-flight delivery")
	}
	if snapshot.InFlight != nil {
		if snapshot.InFlight.Rank < snapshot.InitialRank || (len(acks) != 0 && snapshot.InFlight.Rank != acks[len(acks)-1].Rank+1) {
			return fmt.Errorf("orderer in-flight rank %d is not the next rank after the ACK prefix", snapshot.InFlight.Rank)
		}
	}
	return nil
}

func validateGBCPrefixAgainstHistory(prefix gbc.DurablePrefix, entries []gbc.Entry, history []reconfig.ClusterActivationRecord, requireComplete bool) error {
	if len(entries) != 0 {
		height, digest, err := gbc.CommittedPrefixDigest(entries)
		if err != nil {
			return err
		}
		if height != prefix.Height || (height != 0 && !bytes.Equal(prefix.Digest, digest[:])) {
			return errors.New("gbc durable prefix does not match its committed entry bytes")
		}
	}
	for _, record := range history {
		if record.GBC.MetadataHeight > prefix.Height {
			return fmt.Errorf("activation metadata height %d is ahead of GBC prefix %d", record.GBC.MetadataHeight, prefix.Height)
		}
		if len(entries) == 0 {
			continue
		}
		if record.GBC.MetadataHeight == 0 || int(record.GBC.MetadataHeight) > len(entries) {
			return errors.New("activation record references a missing GBC entry")
		}
		entry := entries[record.GBC.MetadataHeight-1]
		if entry.Height != record.GBC.MetadataHeight || string(entry.Type) != record.GBC.EntryType || entry.View != record.GBC.MetadataView || entry.CommitteeVersion != record.GBC.CommitteeVersion || entry.Lane != record.GBC.Lane || !bytes.Equal(entry.Payload, record.GBC.Payload) {
			return errors.New("activation record GBC certificate does not match the durable metadata entry")
		}
	}
	if requireComplete && prefix.Height != 0 && len(entries) == 0 {
		return errors.New("non-empty GBC prefix has no committed entry bytes for replay")
	}
	return nil
}

func domainAppearsInActivationHistory(domain types.SigningDomain, history []reconfig.ClusterActivationRecord) bool {
	for _, record := range history {
		for _, lane := range record.Lanes {
			if lane.Installed.Domain.Equal(domain) || lane.PreviousInstalled.Domain.Equal(domain) {
				return true
			}
		}
	}
	return false
}

func indexExecutorReceiptsForStartup(input []ExecutorReceipt) (map[uint64]ExecutorReceipt, error) {
	out := make(map[uint64]ExecutorReceipt, len(input))
	for _, receipt := range input {
		if receipt.FormatVersion != ExecutorReceiptFormatVersion {
			return nil, fmt.Errorf("rank %d uses non-production executor receipt format %d", receipt.Rank, receipt.FormatVersion)
		}
		if err := receipt.Validate(); err != nil {
			return nil, fmt.Errorf("rank %d: %w", receipt.Rank, err)
		}
		if previous, ok := out[receipt.Rank]; ok && !bytes.Equal(previous.ReceiptDigest, receipt.ReceiptDigest) {
			return nil, fmt.Errorf("rank %d has conflicting executor receipts", receipt.Rank)
		}
		out[receipt.Rank] = receipt
	}
	return out, nil
}

func validateOrdererAckPrefixForStartup(acks []OrderedAckReceipt, receipts map[uint64]ExecutorReceipt, history []reconfig.ClusterActivationRecord, strictV3 bool) error {
	for index, ack := range acks {
		if ack.Rank == 0 || len(ack.Hash) == 0 {
			return errors.New("orderer ACK has incomplete rank/hash")
		}
		if index != 0 && ack.Rank != acks[index-1].Rank+1 {
			return errors.New("orderer ACK prefix has a rank gap")
		}
		receipt, ok := receipts[ack.Rank]
		if !ok {
			return fmt.Errorf("orderer ACK rank %d has no executor receipt", ack.Rank)
		}
		// Activation records are keyed by rank, not by whichever hash a
		// caller chooses to place in the ACK.  Bind all three durable views
		// before considering optional activation metadata; otherwise an ACK
		// can substitute a different hash while omitting its record digest.
		for _, record := range history {
			if record.Request.ActivationRank != ack.Rank {
				continue
			}
			if !bytes.Equal(record.Request.CommittedBlockHash, receipt.BlockHash) || !bytes.Equal(record.Request.CommittedBlockHash, ack.Hash) {
				return fmt.Errorf("orderer activation ACK rank %d does not match the activation, executor, and ACK block hashes", ack.Rank)
			}
		}
		hashMatches := bytes.Equal(ack.Hash, receipt.BlockHash)
		if receipt.Disposition == ReceiptDispositionDeterministicNoOp && ack.NoOpReceipt != nil {
			noOpIdentity := ack.NoOpReceipt.normalized()
			if len(noOpIdentity.DeliveredBlockHash) != 0 {
				hashMatches = bytes.Equal(ack.Hash, noOpIdentity.DeliveredBlockHash) && bytes.Equal(receipt.BlockHash, noOpIdentity.NoOpHash)
			}
		}
		if !hashMatches || len(ack.ExecutorReceiptDigest) == 0 || !bytes.Equal(ack.ExecutorReceiptDigest, receipt.ReceiptDigest) || ack.Disposition == "" || ack.Disposition != string(receipt.Disposition) || receipt.Status == ReceiptPrepared {
			return fmt.Errorf("orderer ACK rank %d does not match terminal executor receipt", ack.Rank)
		}
		if strictV3 {
			expectedDisposition := string(receipt.Disposition)
			if ack.ReceiptDisposition == "" || ack.ExecutorReceiptDisposition == "" {
				return fmt.Errorf("orderer ACK rank %d is missing V3 receipt disposition metadata", ack.Rank)
			}
			if ack.ReceiptDisposition != expectedDisposition || ack.ExecutorReceiptDisposition != expectedDisposition {
				return fmt.Errorf("orderer ACK rank %d receipt disposition metadata does not match terminal executor receipt", ack.Rank)
			}
			if receipt.Disposition == ReceiptDispositionDeterministicNoOp {
				if ack.NoOpReceipt == nil {
					return fmt.Errorf("orderer ACK rank %d is missing the V3 typed no-op receipt", ack.Rank)
				}
				noOpReceipt, err := ack.NoOpReceipt.validate()
				deliveredHash := noOpReceipt.NoOpHash
				if len(noOpReceipt.DeliveredBlockHash) != 0 {
					deliveredHash = noOpReceipt.DeliveredBlockHash
				}
				if err != nil || noOpReceipt.Rank != ack.Rank || !bytes.Equal(deliveredHash, ack.Hash) || !bytes.Equal(noOpReceipt.NoOpHash, receipt.BlockHash) || !bytes.Equal(noOpReceipt.ExecutorReceipt.ReceiptDigest, receipt.ReceiptDigest) || noOpReceipt.ExecutorReceipt.Disposition != receipt.Disposition {
					return fmt.Errorf("orderer ACK rank %d typed no-op receipt does not match terminal executor receipt", ack.Rank)
				}
			} else if ack.NoOpReceipt != nil {
				return fmt.Errorf("orderer ACK rank %d carries a typed no-op receipt for a non-no-op executor receipt", ack.Rank)
			}
		}
		hasRecordDigest := len(ack.ActivationRecordDigest) != 0
		hasCutDigest := len(ack.LaneCutDigest) != 0
		if hasRecordDigest != hasCutDigest {
			return fmt.Errorf("orderer ACK rank %d has partial activation metadata", ack.Rank)
		}
		if hasRecordDigest {
			record, ok := activationRecordForAck(ack, history)
			if !ok {
				return fmt.Errorf("orderer activation ACK rank %d references an unknown record", ack.Rank)
			}
			if record.Request.ActivationRank != ack.Rank || !bytes.Equal(record.Request.CommittedBlockHash, ack.Hash) {
				return fmt.Errorf("orderer activation ACK rank %d does not match the referenced activation record", ack.Rank)
			}
			cutDigest, err := activationCutDigest(record)
			if err != nil || !bytes.Equal(ack.LaneCutDigest, cutDigest) {
				return fmt.Errorf("orderer activation ACK rank %d has a mismatched lane cut", ack.Rank)
			}
			if strictV3 {
				if len(ack.GBCCommitDigest) == 0 || len(ack.TransitionDigest) == 0 {
					return fmt.Errorf("orderer activation ACK rank %d is missing V3 GBC/transition metadata", ack.Rank)
				}
				if !bytes.Equal(ack.GBCCommitDigest, record.GBC.Digest) || !bytes.Equal(ack.TransitionDigest, record.GBC.PayloadDigest) {
					return fmt.Errorf("orderer activation ACK rank %d GBC/transition metadata does not match the activation record", ack.Rank)
				}
			}
		} else if len(history) != 0 {
			for _, record := range history {
				if record.Request.ActivationRank == ack.Rank && bytes.Equal(record.Request.CommittedBlockHash, ack.Hash) {
					return fmt.Errorf("orderer activation ACK rank %d is missing activation metadata", ack.Rank)
				}
			}
			if strictV3 && (len(ack.GBCCommitDigest) != 0 || len(ack.TransitionDigest) != 0) {
				return fmt.Errorf("orderer ordinary ACK rank %d carries activation-only V3 GBC/transition metadata", ack.Rank)
			}
		} else if strictV3 && (len(ack.GBCCommitDigest) != 0 || len(ack.TransitionDigest) != 0) {
			return fmt.Errorf("orderer ordinary ACK rank %d carries activation-only V3 GBC/transition metadata", ack.Rank)
		}
	}
	return nil
}

// validateExecutorReceiptAgainstInFlight prevents a terminal executor
// receipt from being promoted to an ACK merely because its rank and block
// hash happen to match the orderer's cursor.  The durable delivery metadata
// must carry the same receipt digest and terminal disposition as the executor
// journal; absent metadata is not an exact match.
func validateExecutorReceiptAgainstInFlight(receipt ExecutorReceipt, delivery OrderedDelivery) error {
	if delivery.Rank != receipt.Rank || len(delivery.Hash) == 0 || !bytes.Equal(delivery.Hash, receipt.BlockHash) {
		return fmt.Errorf("hotstuff: executor receipt rank %d does not match the complete in-flight delivery identity", receipt.Rank)
	}
	for name, value := range map[string][]byte{
		"output hash": delivery.OutputHash,
		"digest":      delivery.Digest,
		"block hash":  delivery.BlockHash,
	} {
		if len(value) != 0 && !bytes.Equal(value, receipt.BlockHash) {
			return fmt.Errorf("hotstuff: executor receipt rank %d conflicts with in-flight %s", receipt.Rank, name)
		}
	}
	inFlightReceipt := delivery.Receipt
	if inFlightReceipt.Rank != receipt.Rank || len(inFlightReceipt.Hash) == 0 || !bytes.Equal(inFlightReceipt.Hash, receipt.BlockHash) {
		return fmt.Errorf("hotstuff: executor receipt rank %d conflicts with nested in-flight receipt identity", receipt.Rank)
	}
	if len(inFlightReceipt.ExecutorReceiptDigest) == 0 || !bytes.Equal(inFlightReceipt.ExecutorReceiptDigest, receipt.ReceiptDigest) {
		return fmt.Errorf("hotstuff: executor receipt rank %d conflicts with in-flight receipt digest", receipt.Rank)
	}
	if inFlightReceipt.Disposition == "" || inFlightReceipt.Disposition != string(receipt.Disposition) {
		return fmt.Errorf("hotstuff: executor receipt rank %d conflicts with in-flight disposition", receipt.Rank)
	}
	return nil
}

func validateActivationEvidenceAgainstTerminalReceipts(history []reconfig.ClusterActivationRecord, receipts map[uint64]ExecutorReceipt, acks []OrderedAckReceipt) error {
	if len(history) == 0 {
		return nil
	}
	ackByRank := make(map[uint64]OrderedAckReceipt, len(acks))
	for _, ack := range acks {
		ackByRank[ack.Rank] = ack
	}
	for _, record := range history {
		rank := record.Request.ActivationRank
		receipt, ok := receipts[rank]
		if !ok {
			return fmt.Errorf("hotstuff: activation rank %d has durable activation evidence but no terminal executor receipt", rank)
		}
		if !bytes.Equal(receipt.BlockHash, record.Request.CommittedBlockHash) {
			return fmt.Errorf("hotstuff: activation rank %d receipt does not match durable activation block", rank)
		}
		if ack, ok := ackByRank[rank]; ok && !bytes.Equal(ack.Hash, record.Request.CommittedBlockHash) {
			return fmt.Errorf("hotstuff: activation rank %d orderer ACK does not match durable activation block", rank)
		}
	}
	return nil
}

func activationRecordForAck(ack OrderedAckReceipt, history []reconfig.ClusterActivationRecord) (reconfig.ClusterActivationRecord, bool) {
	for _, record := range history {
		if bytes.Equal(record.RecordDigest, ack.ActivationRecordDigest) {
			return record, true
		}
	}
	return reconfig.ClusterActivationRecord{}, false
}

func activationRecordForReceipt(receipt ExecutorReceipt, history []reconfig.ClusterActivationRecord) (reconfig.ClusterActivationRecord, bool) {
	for _, record := range history {
		if record.Request.ActivationRank == receipt.Rank && bytes.Equal(record.Request.CommittedBlockHash, receipt.BlockHash) {
			return record, true
		}
	}
	return reconfig.ClusterActivationRecord{}, false
}

func activationCutDigest(record reconfig.ClusterActivationRecord) ([]byte, error) {
	cuts := make([]reconfig.CertifiedLaneCut, 0, len(record.Lanes))
	for _, lane := range record.Lanes {
		cuts = append(cuts, lane.Cut)
	}
	digest, err := reconfig.LaneCutsDigest(cuts)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), digest[:]...), nil
}
