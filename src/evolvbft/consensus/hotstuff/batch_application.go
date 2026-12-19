package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// FreshBatchApplication executes the local reference handler from an original
// versioned contract. It has no legacy-journal import or state-snapshot-to-own-
// execution conversion. Business effects are private deterministic state, not
// external calls. Each segment stores its original tree and state in the
// first barrier and a matching commit in the second, before any receipt.
type FreshBatchApplication struct {
	mu       sync.Mutex
	path     string
	contract BatchExecutionContract
	machine  *referenceMachine
	// Per-handle crash seams never change the shared production defaults.
	afterFrame    func() error
	syncDirectory func(string) error
}

type originalBatchIntent struct {
	Version      uint64              `json:"version"`
	Contract     []byte              `json:"contract"`
	Rank         uint64              `json:"rank"`
	Block        types.Block         `json:"block"`
	PreStateRoot []byte              `json:"pre_state_root"`
	NoOp         *OrderedNoOpRequest `json:"no_op,omitempty"`
}

type OriginalBatchRecord struct {
	Descriptor BatchDescriptor       `json:"descriptor"`
	Results    []OriginalBatchResult `json:"results"`
	State      ReferenceState        `json:"state"`
}

type originalRankCompletion struct {
	Receipt        ApplicationReceipt `json:"receipt"`
	LastDescriptor []byte             `json:"last_descriptor"`
	BatchCount     uint64             `json:"batch_count"`
}

type batchApplicationState struct {
	business ReferenceState
	previous []byte
	intents  []originalBatchIntent
	receipts []ApplicationReceipt
	complete map[uint64]originalRankCompletion
}

func strictBatchJSON(raw []byte, object any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(object) != nil {
		return ErrBatchMaterial
	}
	encoded, err := json.Marshal(object)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrBatchMaterial
	}
	return nil
}

// NewFreshBatchApplication accepts a new directory, or an exact restart of
// this same contract. A legacy file/directory without the original contract
// cannot be opened, even if it contains matching state roots.
func NewFreshBatchApplication(path string, contract BatchExecutionContract, config ReferenceConfig, policy ReferencePolicy) (*FreshBatchApplication, error) {
	if path == "" || filepath.Clean(path) == "." || contract.Validate() != nil {
		return nil, ErrBatchContract
	}
	machine, err := newReferenceMachine(config, policy)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(contract.ReferenceConfiguration, machine.digest) {
		return nil, ErrBatchContract
	}
	app := &FreshBatchApplication{path: filepath.Clean(path), contract: referenceClone(contract), machine: machine}
	if info, err := os.Stat(app.path); err == nil {
		if !info.IsDir() {
			return nil, ErrBatchContract
		}
		if _, err := os.Stat(filepath.Join(app.path, "contract")); err != nil {
			return nil, ErrBatchContract
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	encoded, err := json.Marshal(contract)
	if err != nil {
		return nil, err
	}
	if err := app.cell("contract", "evolvbft.original-execution-contract.v3").Save(encoded); err != nil {
		return nil, err
	}
	if _, err := app.RecoverySnapshot(); err != nil {
		return nil, err
	}
	return app, nil
}

func (app *FreshBatchApplication) cell(name, format string) durable.ImmutableRecord {
	return durable.ImmutableRecord{Path: filepath.Join(app.path, name), Format: format, SyncDirectory: app.syncDirectory, AfterFrame: app.afterFrame}
}

func (app *FreshBatchApplication) rankName(rank uint64, suffix string) string {
	return fmt.Sprintf("rank-%020d.%s", rank, suffix)
}
func (app *FreshBatchApplication) segmentName(rank, position uint64) string {
	return fmt.Sprintf("rank-%020d.batch-%020d", rank, position)
}

func (app *FreshBatchApplication) withState(action func(*batchApplicationState) error) (err error) {
	if app == nil {
		return ErrBatchMaterial
	}
	app.mu.Lock()
	defer app.mu.Unlock()
	lease, err := durable.AcquireJournalLease(filepath.Join(app.path, ".execution-lease"))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	state, err := app.readState()
	if err != nil {
		return err
	}
	return action(&state)
}

func (app *FreshBatchApplication) readState() (batchApplicationState, error) {
	state := batchApplicationState{business: app.machine.initial(), previous: app.contract.Digest(), complete: make(map[uint64]originalRankCompletion)}
	raw, err := app.cell("contract", "evolvbft.original-execution-contract.v3").Load()
	if err != nil {
		return state, err
	}
	expected, _ := json.Marshal(app.contract)
	if !bytes.Equal(raw, expected) {
		return state, ErrBatchContract
	}
	files, err := os.ReadDir(app.path)
	if err != nil {
		return state, err
	}
	var ranks []uint64
	for _, file := range files {
		name := file.Name()
		if strings.HasPrefix(name, "rank-") && strings.HasSuffix(name, ".intent") {
			number := strings.TrimSuffix(strings.TrimPrefix(name, "rank-"), ".intent")
			rank, err := strconv.ParseUint(number, 10, 64)
			if err != nil || app.rankName(rank, "intent") != name {
				return state, ErrBatchMaterial
			}
			ranks = append(ranks, rank)
		}
	}
	sort.Slice(ranks, func(i, j int) bool { return ranks[i] < ranks[j] })
	for i, rank := range ranks {
		if rank < app.contract.FirstRank || uint64(i) > ^uint64(0)-app.contract.FirstRank || rank != app.contract.FirstRank+uint64(i) {
			return state, ErrReceiptRankGap
		}
		intentCell := app.cell(app.rankName(rank, "intent"), "evolvbft.original-batch-intent.v3")
		raw, committedIntent, err := intentCell.InspectFrame()
		if err != nil {
			return state, err
		}
		var intent originalBatchIntent
		if strictBatchJSON(raw, &intent) != nil || intent.Version != BatchExecutionVersion || intent.Rank != rank ||
			!bytes.Equal(intent.Contract, app.contract.Digest()) || !bytes.Equal(intent.PreStateRoot, state.business.Root) || app.validateIntent(intent) != nil {
			return state, ErrBatchMaterial
		}
		if !committedIntent {
			if err := intentCell.Save(raw); err != nil {
				return state, err
			}
		}
		state.intents = append(state.intents, intent)
		completionCell := app.cell(app.rankName(rank, "complete"), "evolvbft.original-rank-completion.v3")
		raw, committedCompletion, err := completionCell.InspectFrame()
		if errors.Is(err, os.ErrNotExist) {
			if i != len(ranks)-1 {
				return state, ErrReceiptRankGap
			}
			state.receipts = append(state.receipts, app.prepared(intent))
			return state, nil
		}
		if err != nil {
			return state, err
		}
		var completion originalRankCompletion
		if strictBatchJSON(raw, &completion) != nil {
			return state, ErrBatchMaterial
		}
		after, previous, records, err := app.fold(intent, state.business, state.previous)
		if err != nil {
			return state, err
		}
		for _, record := range records {
			saved, err := app.loadBatch(rank, record.Descriptor.Begin.Position)
			if err != nil || !bytes.Equal(batchDigest("record", saved), batchDigest("record", record)) {
				return state, ErrBatchMaterial
			}
		}
		expected := app.completion(intent, after, previous, uint64(len(records)))
		if !bytes.Equal(batchDigest("completion", completion), batchDigest("completion", expected)) {
			return state, ErrBatchMaterial
		}
		if !committedCompletion {
			if err := completionCell.Save(raw); err != nil {
				return state, err
			}
		}
		state.business, state.previous = after, previous
		state.receipts = append(state.receipts, completion.Receipt)
		state.complete[rank] = completion
	}
	return state, nil
}

func (app *FreshBatchApplication) validateBlock(rank uint64, block *types.Block) error {
	if block == nil || !block.HasCanonicalHash() {
		return ErrBatchContract
	}
	return app.validatePosition(rank, block)
}

func (app *FreshBatchApplication) validatePosition(rank uint64, block *types.Block) error {
	if block == nil || rank < app.contract.FirstRank || block.Height == 0 || len(block.Hash) != sha256.Size {
		return ErrBatchContract
	}
	lane := block.LaneID
	if lane >= uint64(len(app.contract.Domains)) || rank%uint64(len(app.contract.Domains)) != lane || rank/uint64(len(app.contract.Domains)) != block.Height {
		return ErrBatchContract
	}
	domain := types.SigningDomain{DeploymentVersion: block.DeploymentVersion, ConfigID: block.ConfigID, Epoch: block.Epoch, Lane: lane}
	if domain != app.contract.Domains[lane] {
		return ErrBatchContract
	}
	if _, err := originalApplicationRecords(block); err != nil {
		return ErrBatchContract
	}
	return nil
}

func (app *FreshBatchApplication) validateIntent(intent originalBatchIntent) error {
	if intent.NoOp == nil {
		return app.validateBlock(intent.Rank, &intent.Block)
	}
	// An orderer empty position has its own exact synthetic identity, not a
	// proposal hash. This branch requires the persisted original empty request.
	if err := app.validatePosition(intent.Rank, &intent.Block); err != nil {
		return err
	}
	return app.validateNoOp(intent)
}

func (app *FreshBatchApplication) prepared(intent originalBatchIntent) ApplicationReceipt {
	return (ApplicationReceipt{FormatVersion: ApplicationReceiptFormatVersion, Rank: intent.Rank, BlockHeight: intent.Block.Height, BlockHash: bytes.Clone(intent.Block.Hash), Status: ApplicationReceiptPrepared, PreStateRoot: bytes.Clone(intent.PreStateRoot)}).WithDigest()
}

func (app *FreshBatchApplication) completion(intent originalBatchIntent, state ReferenceState, previous []byte, count uint64) originalRankCompletion {
	receipt := app.prepared(intent)
	receipt.Status, receipt.PostStateRoot = ApplicationReceiptCommitted, bytes.Clone(state.Root)
	if intent.NoOp != nil {
		receipt.Status = ApplicationReceiptRejected
		receipt.FailureClass, receipt.FailureCode = reconfig.DeterministicReject, intent.NoOp.ReasonCode
	}
	return originalRankCompletion{Receipt: receipt.WithDigest(), LastDescriptor: bytes.Clone(previous), BatchCount: count}
}

func (app *FreshBatchApplication) validateNoOp(intent originalBatchIntent) error {
	if intent.NoOp == nil {
		return nil
	}
	request := intent.NoOp
	if request.Rank != intent.Rank || request.InstanceID != intent.Block.LaneID || request.LocalHeight != intent.Block.Height || request.ReasonCode == "" ||
		!bytes.Equal(request.PreStateRoot, intent.PreStateRoot) || !bytes.Equal(request.NoOpHash, ComputeOrderedNoOpHash(request.Rank, request.InstanceID, request.LocalHeight)) ||
		!bytes.Equal(request.NoOpHash, intent.Block.Hash) {
		return ErrBatchContract
	}
	var input ReferenceBatchInput
	if strictBatchJSON(intent.Block.Data, &input) != nil || len(input.Records) != 0 {
		return ErrBatchContract
	}
	return nil
}

// ApplyOrderedNoOp records the exact orderer's authorized empty identity. It
// consumes the rank, not a reference-handler business event. Authorization of
// that empty position remains the caller's protocol responsibility.
func (app *FreshBatchApplication) ApplyOrderedNoOp(request OrderedNoOpRequest) (ApplicationReceipt, error) {
	var receipt ApplicationReceipt
	err := app.withState(func(state *batchApplicationState) error {
		if request.InstanceID >= uint64(len(app.contract.Domains)) {
			return ErrBatchContract
		}
		domain := app.contract.Domains[request.InstanceID]
		data, _ := EncodeReferenceBatchInput(nil)
		block := types.Block{DeploymentVersion: domain.DeploymentVersion, ConfigID: domain.ConfigID, Epoch: domain.Epoch, LaneID: domain.Lane, Height: request.LocalHeight, Hash: bytes.Clone(request.NoOpHash), Data: data}
		intent := originalBatchIntent{Version: BatchExecutionVersion, Contract: app.contract.Digest(), Rank: request.Rank, Block: block, PreStateRoot: bytes.Clone(request.PreStateRoot), NoOp: &request}
		if app.validateIntent(intent) != nil {
			return ErrBatchContract
		}
		encoded, _ := json.Marshal(intent)
		if request.Rank < app.contract.FirstRank {
			return ErrBatchContract
		}
		index := request.Rank - app.contract.FirstRank
		if index < uint64(len(state.intents)) {
			old, _ := json.Marshal(state.intents[index])
			if !bytes.Equal(old, encoded) {
				return ErrBatchContract
			}
			if completion, exists := state.complete[request.Rank]; exists {
				receipt = cloneApplicationReceipt(completion.Receipt)
				return nil
			}
		} else if index != uint64(len(state.intents)) || (index > 0 && !applicationReceiptTerminal(state.receipts[index-1].Status)) || !bytes.Equal(state.business.Root, request.PreStateRoot) {
			return ErrReceiptRankGap
		}
		if err := app.cell(app.rankName(request.Rank, "intent"), "evolvbft.original-batch-intent.v3").Save(encoded); err != nil {
			return err
		}
		after, previous, records, err := app.fold(intent, state.business, state.previous)
		if err != nil {
			return err
		}
		for _, record := range records {
			encoded, _ := json.Marshal(record)
			if err := app.cell(app.segmentName(request.Rank, record.Descriptor.Begin.Position), "evolvbft.original-batch-record.v3").Save(encoded); err != nil {
				return err
			}
		}
		completion := app.completion(intent, after, previous, uint64(len(records)))
		encoded, _ = json.Marshal(completion)
		if err := app.cell(app.rankName(request.Rank, "complete"), "evolvbft.original-rank-completion.v3").Save(encoded); err != nil {
			return err
		}
		receipt = completion.Receipt
		return nil
	})
	return receipt, err
}

// fold is a pure replay of the original list under the original contract. It
// cannot issue signatures or acknowledge external effects. A result includes
// the exact authenticated entry and the actual handler outcome/effect.
func (app *FreshBatchApplication) fold(intent originalBatchIntent, state ReferenceState, previous []byte) (ReferenceState, []byte, []OriginalBatchRecord, error) {
	inputs, err := originalApplicationRecords(&intent.Block)
	if err != nil {
		return state, nil, nil, ErrBatchContract
	}
	// fold owns this working copy; the caller's input and each saved segment
	// remain immutable. No application state or original encoding changes.
	state = referenceClone(state)
	var records []OriginalBatchRecord
	for start := 0; start < len(inputs) || (start == 0 && len(inputs) == 0); {
		remaining := uint64(len(inputs) - start)
		count := app.contract.Cap
		if remaining < count {
			count = remaining
		}
		end := start + int(count)
		before := bytes.Clone(state.Root)
		results := make([]OriginalBatchResult, 0, count)
		for _, raw := range inputs[start:end] {
			after, err := app.machine.applyOwned(state, intent.Block.Hash, raw)
			if err != nil {
				return state, nil, nil, err
			}
			applied := after.Applied[len(after.Applied)-1]
			output, err := json.Marshal(applied.Result)
			if err != nil {
				return state, nil, nil, err
			}
			effect, err := json.Marshal(struct {
				Effect *ReferenceEffect
				Stales []ReferenceStale
			}{applied.Result.Effect, applied.Stales})
			if err != nil {
				return state, nil, nil, err
			}
			charge, err := applicationCharge(app.contract, raw, output)
			if err != nil {
				return state, nil, nil, err
			}
			results = append(results, OriginalBatchResult{Identity: batchDigest("evolvbft.batch.identity.v3", raw), Input: bytes.Clone(raw), Authority: bytes.Clone(raw), Outcome: applied.Result.Kind, Output: output, Effect: effect, Charge: charge})
			state = after
		}
		descriptor := BatchDescriptor{Version: BatchExecutionVersion, Domain: app.contract.Domains[intent.Block.LaneID], Generation: app.contract.Generation,
			ContractDigest: app.contract.Digest(), Handler: app.contract.Handler, Cap: app.contract.Cap, BlockHeight: intent.Block.Height, BlockHash: bytes.Clone(intent.Block.Hash),
			Begin: BatchCursor{intent.Rank, uint64(start)}, End: BatchCursor{intent.Rank, uint64(end)}, BlockEnd: end == len(inputs), Predecessor: bytes.Clone(previous),
			PreStateRoot: before, PostStateRoot: bytes.Clone(state.Root), ResultCount: count, ResultRoot: BatchResultRoot(results)}
		if err := descriptor.Validate(); err != nil {
			return state, nil, nil, err
		}
		records = append(records, OriginalBatchRecord{Descriptor: descriptor, Results: results, State: referenceClone(state)})
		previous = descriptor.Digest()
		if end == len(inputs) {
			break
		}
		start = end
	}
	return state, previous, records, nil
}

func (app *FreshBatchApplication) loadBatch(rank, position uint64) (OriginalBatchRecord, error) {
	var record OriginalBatchRecord
	raw, err := app.cell(app.segmentName(rank, position), "evolvbft.original-batch-record.v3").Load()
	if err != nil {
		return record, err
	}
	if strictBatchJSON(raw, &record) != nil || record.Descriptor.Validate() != nil || record.State.Validate() != nil ||
		!bytes.Equal(record.State.Root, record.Descriptor.PostStateRoot) || !bytes.Equal(record.Descriptor.ResultRoot, BatchResultRoot(record.Results)) ||
		record.Descriptor.ResultCount != uint64(len(record.Results)) {
		return record, ErrBatchMaterial
	}
	return record, nil
}

func (app *FreshBatchApplication) PrepareOrdered(rank uint64, block *types.Block, preRoot []byte) (ApplicationReceipt, error) {
	var receipt ApplicationReceipt
	err := app.withState(func(state *batchApplicationState) error {
		if err := app.validateBlock(rank, block); err != nil {
			return err
		}
		intent := originalBatchIntent{Version: BatchExecutionVersion, Contract: app.contract.Digest(), Rank: rank, Block: referenceClone(*block), PreStateRoot: bytes.Clone(preRoot)}
		encoded, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		index := rank - app.contract.FirstRank
		if index < uint64(len(state.intents)) {
			existing, _ := json.Marshal(state.intents[index])
			if !bytes.Equal(encoded, existing) {
				return ErrBatchContract
			}
			receipt = cloneApplicationReceipt(state.receipts[index])
			return nil
		}
		if index != uint64(len(state.intents)) || (len(state.intents) > 0 && !applicationReceiptTerminal(state.receipts[len(state.receipts)-1].Status)) || !bytes.Equal(preRoot, state.business.Root) {
			return ErrReceiptRankGap
		}
		if err := app.cell(app.rankName(rank, "intent"), "evolvbft.original-batch-intent.v3").Save(encoded); err != nil {
			return err
		}
		receipt = app.prepared(intent)
		return nil
	})
	return receipt, err
}

func (app *FreshBatchApplication) CompareAndApply(rank uint64, block *types.Block, prepared ApplicationReceipt) (ApplicationReceipt, error) {
	var receipt ApplicationReceipt
	err := app.withState(func(state *batchApplicationState) error {
		_, validateErr := prepared.validate()
		if app.validateBlock(rank, block) != nil || validateErr != nil {
			return ErrBatchContract
		}
		index := rank - app.contract.FirstRank
		if index >= uint64(len(state.intents)) {
			return ErrBatchMaterial
		}
		intent := state.intents[index]
		if !bytes.Equal(batchDigest("carrier", *block), batchDigest("carrier", intent.Block)) || !applicationReceiptIdentityEqual(prepared, app.prepared(intent)) {
			return ErrBatchContract
		}
		if completion, exists := state.complete[rank]; exists {
			receipt = cloneApplicationReceipt(completion.Receipt)
			return nil
		}
		after, previous, records, err := app.fold(intent, state.business, state.previous)
		if err != nil {
			return err
		}
		for _, record := range records {
			encoded, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if err := app.cell(app.segmentName(rank, record.Descriptor.Begin.Position), "evolvbft.original-batch-record.v3").Save(encoded); err != nil {
				return err
			}
		}
		completion := app.completion(intent, after, previous, uint64(len(records)))
		encoded, err := json.Marshal(completion)
		if err != nil {
			return err
		}
		if err := app.cell(app.rankName(rank, "complete"), "evolvbft.original-rank-completion.v3").Save(encoded); err != nil {
			return err
		}
		receipt = cloneApplicationReceipt(completion.Receipt)
		return nil
	})
	return receipt, err
}

func (app *FreshBatchApplication) Recover(expected ApplicationReceipt) (ApplicationReceipt, error) {
	var receipt ApplicationReceipt
	err := app.withState(func(state *batchApplicationState) error {
		if _, err := expected.validate(); err != nil {
			return ErrBatchMaterial
		}
		for _, original := range state.receipts {
			if original.Rank == expected.Rank {
				if !applicationReceiptIdentityEqual(original, expected) || (applicationReceiptTerminal(expected.Status) && !bytes.Equal(original.ReceiptDigest, expected.ReceiptDigest)) {
					return ErrBatchMaterial
				}
				receipt = cloneApplicationReceipt(original)
				return nil
			}
		}
		return ErrBatchMaterial
	})
	return receipt, err
}

// OriginalBatches exposes only fully committed ranks. A public snapshot is
// neither an input nor a substitute for any of these original records.
func (app *FreshBatchApplication) OriginalBatches(rank uint64) ([]OriginalBatchRecord, error) {
	var records []OriginalBatchRecord
	err := app.withState(func(state *batchApplicationState) error {
		completion, exists := state.complete[rank]
		if !exists {
			return ErrBatchMaterial
		}
		position := uint64(0)
		for i := uint64(0); i < completion.BatchCount; i++ {
			record, err := app.loadBatch(rank, position)
			if err != nil {
				return err
			}
			records = append(records, record)
			position = record.Descriptor.End.Position
		}
		return nil
	})
	return records, err
}

func (app *FreshBatchApplication) OriginalPositionsThrough(rank uint64) ([]OwnPrefixPosition, error) {
	var positions []OwnPrefixPosition
	err := app.withState(func(state *batchApplicationState) error {
		if rank < app.contract.FirstRank || rank-app.contract.FirstRank >= uint64(len(state.intents)) {
			return ErrBatchMaterial
		}
		for _, intent := range state.intents {
			if intent.Rank > rank {
				break
			}
			if _, complete := state.complete[intent.Rank]; !complete {
				return ErrBatchMaterial
			}
			positions = append(positions, OwnPrefixPosition{Rank: intent.Rank, Height: intent.Block.Height, Domain: app.contract.Domains[intent.Block.LaneID], BlockHash: bytes.Clone(intent.Block.Hash)})
		}
		return nil
	})
	return positions, err
}

func (app *FreshBatchApplication) InitialApplicationStateRoot() []byte {
	return bytes.Clone(app.machine.initial().Root)
}
func (app *FreshBatchApplication) ExecutionContract() BatchExecutionContract {
	return referenceClone(app.contract)
}
func (app *FreshBatchApplication) Close() error { return nil }

func (app *FreshBatchApplication) RecoverySnapshot() (ApplicationRecoverySnapshot, error) {
	var snapshot ApplicationRecoverySnapshot
	err := app.withState(func(state *batchApplicationState) error {
		snapshot = ApplicationRecoverySnapshot{FormatVersion: applicationRecoverySnapshotFormatVersion, Receipts: referenceClone(state.receipts)}
		for _, receipt := range snapshot.Receipts {
			snapshot.Sequence++
			if applicationReceiptTerminal(receipt.Status) {
				snapshot.Sequence++
			}
		}
		snapshot.PrefixDigest = ComputeApplicationRecoveryPrefixDigest(snapshot)
		return snapshot.Validate()
	})
	return snapshot, err
}

func (app *FreshBatchApplication) RecoverySnapshotV1() (ApplicationRecoverySnapshotV1, error) {
	snapshot, err := app.RecoverySnapshot()
	if err != nil {
		return ApplicationRecoverySnapshotV1{}, err
	}
	return ApplicationRecoverySnapshotV1FromSnapshot(snapshot)
}
