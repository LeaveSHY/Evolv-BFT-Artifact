package hotstuff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"time"

	"evolvbft/evolvbft/types"
)

var (
	ErrGlobalOrdererConflict            = errors.New("hotstuff: global orderer rank/content conflict")
	ErrGlobalOrdererFailClosed          = errors.New("hotstuff: global orderer is fail-closed")
	ErrGlobalOrdererStopped             = errors.New("hotstuff: global orderer is stopped")
	ErrGlobalOrdererNoInFlight          = errors.New("hotstuff: global orderer has no matching in-flight delivery")
	ErrGlobalOrdererDeliveryBusy        = errors.New("hotstuff: global orderer already has an in-flight delivery")
	ErrGlobalOrdererFenced              = errors.New("hotstuff: global orderer rank is behind an activation fence")
	ErrGlobalOrdererPendingLimit        = errors.New("hotstuff: global orderer pending limit reached")
	ErrGlobalOrdererInvalidRank         = errors.New("hotstuff: global orderer rank mapping is invalid")
	ErrGlobalOrdererInvalidCut          = errors.New("hotstuff: global orderer activation cut is invalid")
	ErrGlobalOrdererMissingReceipt      = errors.New("hotstuff: durable ACK metadata is incomplete")
	ErrGlobalOrdererReceipt             = errors.New("hotstuff: global orderer receipt does not match delivery")
	ErrGlobalOrdererDispositionMismatch = errors.New("hotstuff: ACK disposition does not match executor receipt disposition")
	ErrGlobalOrdererNoOpReceipt         = ErrGlobalOrdererMissingReceipt
	ErrOrdererConflict                  = ErrGlobalOrdererConflict
	ErrOrdererFailClosed                = ErrGlobalOrdererFailClosed
	ErrOrdererStopped                   = ErrGlobalOrdererStopped
	ErrOrdererNoInFlight                = ErrGlobalOrdererNoInFlight
	ErrOrdererDeliveryBusy              = ErrGlobalOrdererDeliveryBusy
	ErrOrdererFenced                    = ErrGlobalOrdererFenced
)

// AckContractMode selects the acknowledgement contract that is fixed before
// the orderer's WAL is loaded.  Legacy is retained only for the historical
// in-memory/channel adapters; production callers must open DurableV2.
type AckContractMode uint8

const (
	AckContractLegacy AckContractMode = iota
	AckContractDurableV2
	AckContractDurableV3

	// Compatibility aliases make the mode name explicit at call sites that
	// distinguish the enum from the field in GlobalOrdererOptions.
	AckContractModeLegacy    = AckContractLegacy
	AckContractModeDurableV2 = AckContractDurableV2
	AckContractModeDurableV3 = AckContractDurableV3
)

const (
	globalOrdererLegacyContractVersion    uint64 = 1
	globalOrdererDurableV2ContractVersion uint64 = 2
	globalOrdererDurableV3ContractVersion uint64 = 3
)

var (
	ErrGlobalOrdererContractMismatch  = errors.New("hotstuff: global orderer WAL contract does not match constructor")
	ErrGlobalOrdererContractImmutable = errors.New("hotstuff: global orderer ACK contract is immutable after open")
)

// GlobalOrdererOptions is the constructor-time contract for a GlobalOrderer.
// AckContractMode is resolved before Store.Load, so strict replay cannot first
// accept legacy ACKs and only later learn that durable metadata was required.
type GlobalOrdererOptions struct {
	NumInstances uint64
	BarTimeout   time.Duration
	MaxPending   int
	Store        GlobalOrdererStore

	// AckContractMode is the preferred field. AckContract is retained as a
	// source-compatible spelling for callers that used the shorter name.
	AckContractMode AckContractMode
	AckContract     AckContractMode
	ContractVersion uint64
	FormatVersion   uint64
}

// OpenGlobalOrderer opens an orderer with its ACK contract fixed before WAL
// replay. The zero mode is legacy; production code must pass
// AckContractDurableV3 explicitly. DurableV2 remains readable for the
// compatibility tests that predate the GBC/transition digest fields.
func OpenGlobalOrderer(options GlobalOrdererOptions) (*GlobalOrderer, error) {
	mode := options.AckContractMode
	if mode == AckContractLegacy {
		mode = options.AckContract
	}
	if mode != AckContractLegacy && mode != AckContractDurableV2 && mode != AckContractDurableV3 {
		return nil, fmt.Errorf("%w: unsupported ACK contract mode %d", ErrGlobalOrdererContractMismatch, mode)
	}
	contractVersion := options.ContractVersion
	if contractVersion == 0 {
		if mode == AckContractDurableV2 {
			contractVersion = globalOrdererDurableV2ContractVersion
		} else if mode == AckContractDurableV3 {
			contractVersion = globalOrdererDurableV3ContractVersion
		} else {
			contractVersion = globalOrdererLegacyContractVersion
		}
	}
	if mode == AckContractDurableV2 && contractVersion != globalOrdererDurableV2ContractVersion {
		return nil, fmt.Errorf("%w: durable V2 requires contract version %d, got %d", ErrGlobalOrdererContractMismatch, globalOrdererDurableV2ContractVersion, contractVersion)
	}
	if mode == AckContractDurableV3 && contractVersion != globalOrdererDurableV3ContractVersion {
		return nil, fmt.Errorf("%w: durable V3 requires contract version %d, got %d", ErrGlobalOrdererContractMismatch, globalOrdererDurableV3ContractVersion, contractVersion)
	}
	if mode == AckContractLegacy && contractVersion != globalOrdererLegacyContractVersion {
		return nil, fmt.Errorf("%w: legacy requires contract version %d, got %d", ErrGlobalOrdererContractMismatch, globalOrdererLegacyContractVersion, contractVersion)
	}
	formatVersion := options.FormatVersion
	if formatVersion == 0 {
		formatVersion = globalOrdererStoreFormatVersion
	}
	if formatVersion != globalOrdererStoreFormatVersion {
		return nil, fmt.Errorf("%w: unsupported WAL format version %d", ErrGlobalOrdererContractMismatch, formatVersion)
	}
	store := options.Store
	if store == nil {
		store = NewMemoryGlobalOrdererStore()
	}
	o := newGlobalOrdererWithContract(options.NumInstances, options.BarTimeout, options.MaxPending, store, mode, contractVersion, formatVersion)
	if o.storeErr != nil {
		return nil, o.storeErr
	}
	return o, nil
}

// OrderedAckReceipt is the application acknowledgement for one durable
// delivery. Rank and Hash form the stable identity; BlockHash, Output, and
// InstanceOutput are compatibility aliases accepted by Ack.
type OrderedAckReceipt struct {
	Rank       uint64 `json:"rank"`
	Hash       []byte `json:"hash,omitempty"`
	OutputHash []byte `json:"output_hash,omitempty"`
	Digest     []byte `json:"digest,omitempty"`
	BlockHash  []byte `json:"block_hash,omitempty"`
	DeliveryID string `json:"delivery_id,omitempty"`
	ReceiptID  string `json:"receipt_id,omitempty"`
	// Production ACKs bind the orderer transition to the executor and
	// activation journals. Legacy in-memory callers may leave these empty.
	ExecutorReceiptDigest  []byte `json:"executor_receipt_digest,omitempty"`
	ActivationRecordDigest []byte `json:"activation_record_digest,omitempty"`
	LaneCutDigest          []byte `json:"lane_cut_digest,omitempty"`
	GBCCommitDigest        []byte `json:"gbc_commit_digest,omitempty"`
	TransitionDigest       []byte `json:"transition_digest,omitempty"`
	Disposition            string `json:"disposition,omitempty"`
	// ReceiptDisposition is the executor receipt's side-effect classification.
	// It is separate from the orderer ACK disposition so a caller cannot
	// acknowledge a terminal receipt under a different classification.
	ReceiptDisposition         string              `json:"receipt_disposition,omitempty"`
	ExecutorReceiptDisposition string              `json:"executor_receipt_disposition,omitempty"`
	NoOpReceipt                *OrderedNoOpReceipt `json:"no_op_receipt,omitempty"`
	InstanceOutput             InstanceOutput      `json:"instance_output,omitempty"`
	Output                     InstanceOutput      `json:"output,omitempty"`
	Delivery                   *OrderedDelivery    `json:"-"`
}

// OrderedDelivery is the only item handed to the application at one time.
// The delivered WAL record is durable before NextDelivery returns. Callers
// must Ack only after the application has durably succeeded.
type OrderedDelivery struct {
	InstanceOutput InstanceOutput    `json:"instance_output"`
	Output         InstanceOutput    `json:"output"`
	Entry          InstanceOutput    `json:"entry"`
	Rank           uint64            `json:"rank"`
	Hash           []byte            `json:"hash,omitempty"`
	OutputHash     []byte            `json:"output_hash,omitempty"`
	Digest         []byte            `json:"digest,omitempty"`
	BlockHash      []byte            `json:"block_hash,omitempty"`
	Receipt        OrderedAckReceipt `json:"receipt"`
	DeliveryID     string            `json:"delivery_id"`
	ReceiptID      string            `json:"receipt_id"`
	ActivationRank uint64            `json:"activation_rank,omitempty"`
	CutRank        uint64            `json:"cut_rank,omitempty"`
}

func (d OrderedDelivery) AckReceipt() OrderedAckReceipt {
	return cloneOrderedAckReceipt(d.Receipt)
}

type orderedInFlight struct {
	rank       uint64
	hash       []byte
	output     InstanceOutput
	deliveryID string
	cutRank    uint64
}

type orderedAckMetadata struct {
	executorReceiptDigest      []byte
	activationRecordDigest     []byte
	laneCutDigest              []byte
	gbcCommitDigest            []byte
	transitionDigest           []byte
	disposition                string
	receiptDisposition         string
	executorReceiptDisposition string
	noOpReceipt                *OrderedNoOpReceipt
	activationFence            bool
}

func newOrderedAckMetadata(executor, activation, laneCut, gbcCommit, transition []byte, disposition, receiptDisposition, executorReceiptDisposition string, noOpReceipt *OrderedNoOpReceipt, activationFence bool) orderedAckMetadata {
	return orderedAckMetadata{
		executorReceiptDigest:      append([]byte(nil), executor...),
		activationRecordDigest:     append([]byte(nil), activation...),
		laneCutDigest:              append([]byte(nil), laneCut...),
		gbcCommitDigest:            append([]byte(nil), gbcCommit...),
		transitionDigest:           append([]byte(nil), transition...),
		disposition:                disposition,
		receiptDisposition:         receiptDisposition,
		executorReceiptDisposition: executorReceiptDisposition,
		noOpReceipt:                cloneOrderedNoOpReceipt(noOpReceipt),
		activationFence:            activationFence,
	}
}

func (m orderedAckMetadata) equal(other orderedAckMetadata) bool {
	return bytes.Equal(m.executorReceiptDigest, other.executorReceiptDigest) &&
		bytes.Equal(m.activationRecordDigest, other.activationRecordDigest) &&
		bytes.Equal(m.laneCutDigest, other.laneCutDigest) &&
		bytes.Equal(m.gbcCommitDigest, other.gbcCommitDigest) &&
		bytes.Equal(m.transitionDigest, other.transitionDigest) &&
		m.disposition == other.disposition &&
		m.receiptDisposition == other.receiptDisposition &&
		m.executorReceiptDisposition == other.executorReceiptDisposition &&
		orderedNoOpReceiptEqual(m.noOpReceipt, other.noOpReceipt) &&
		m.activationFence == other.activationFence
}

// GlobalOrderer serializes committed outputs by rank. The strict API retains
// pending until Ack. Start is a compatibility adapter for callers with no
// acknowledgement channel and auto-acks after placing an item on outChan.
type GlobalOrderer struct {
	mu sync.Mutex

	numInstances uint64
	nextRank     uint64
	barTimeout   time.Duration
	maxPending   int

	pending      map[uint64]InstanceOutput
	pendingHash  map[uint64][]byte
	missingSince map[uint64]time.Time
	log          []InstanceOutput

	knownHash map[uint64][]byte
	ackedHash map[uint64][]byte
	acked     map[uint64]bool
	ackedMeta map[uint64]orderedAckMetadata

	inFlight *orderedInFlight
	// A delivered WAL record from before restart must be handed back once;
	// subsequent callers still observe the single-in-flight barrier.
	inFlightRecovered bool
	fenceRank         uint64
	fenceHash         []byte
	cutRank           uint64
	activationFences  map[uint64][]byte
	activationCuts    map[uint64]uint64
	recoveryFence     bool
	recoveryRank      uint64
	recoveryHash      []byte
	recoveryFenceErr  error

	emitted uint64
	nilled  uint64
	late    uint64
	dropped uint64

	store         GlobalOrdererStore
	storeSequence uint64
	// durableRecords is the exact prefix already reflected in the in-memory
	// orderer state.  A second orderer handle may append to the same journal;
	// keeping this prefix lets the next operation replay only the new durable
	// lifecycle records before checking rank/ACK state.
	durableRecords   []GlobalOrdererWALRecord
	storeErr         error
	walFormatVersion uint64
	contractVersion  uint64
	ackContractMode  AckContractMode
	failClosed       bool
	failClosedErr    error
	// requireDurableAck is enabled by the production durable constructor's
	// wiring.  Memory/legacy orderers retain their test adapter semantics, but
	// a production orderer cannot acknowledge a non-nil output without the
	// executor receipt and cannot acknowledge an activation without the
	// coordinator record and lane-cut digests.
	requireDurableAck bool

	signal   chan struct{}
	outChan  chan InstanceOutput
	stopCh   chan struct{}
	stopOnce sync.Once
	outOnce  sync.Once
	stopped  bool
	started  bool
}

func NewGlobalOrderer(numInstances uint64, barTimeout time.Duration) *GlobalOrderer {
	return newGlobalOrderer(numInstances, barTimeout, 8192, NewMemoryGlobalOrdererStore())
}

func NewGlobalOrdererWithLimit(numInstances uint64, barTimeout time.Duration, maxPending int) *GlobalOrderer {
	return newGlobalOrderer(numInstances, barTimeout, maxPending, NewMemoryGlobalOrdererStore())
}

// NewGlobalOrdererWithStore accepts either (numInstances, timeout, store) or
// (store, numInstances, timeout). The variadic adapter preserves source
// compatibility across the existing integration branches.
func NewGlobalOrdererWithStore(args ...interface{}) *GlobalOrderer {
	n, timeout, limit, store := parseOrdererConstructorArgs(args...)
	return newGlobalOrderer(n, timeout, limit, store)
}

func NewGlobalOrdererWithStoreAndLimit(args ...interface{}) *GlobalOrderer {
	n, timeout, limit, store := parseOrdererConstructorArgs(args...)
	return newGlobalOrderer(n, timeout, limit, store)
}

func NewGlobalOrdererFromStore(store GlobalOrdererStore, numInstances uint64, barTimeout time.Duration) *GlobalOrderer {
	return newGlobalOrderer(numInstances, barTimeout, 8192, store)
}

func NewDurableGlobalOrderer(numInstances uint64, barTimeout time.Duration, path string) (*GlobalOrderer, error) {
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		return nil, err
	}
	o := newGlobalOrderer(numInstances, barTimeout, 8192, store)
	if o.storeErr != nil {
		return nil, o.storeErr
	}
	return o, nil
}

func NewDurableGlobalOrdererWithLimit(numInstances uint64, barTimeout time.Duration, maxPending int, path string) (*GlobalOrderer, error) {
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		return nil, err
	}
	o := newGlobalOrderer(numInstances, barTimeout, maxPending, store)
	if o.storeErr != nil {
		return nil, o.storeErr
	}
	return o, nil
}

// NewDurableGlobalOrdererV3 is the explicit production constructor. It fixes
// the strict V3 ACK contract before loading the durable WAL; a V1/V2 WAL is
// rejected rather than being upgraded implicitly.
func NewDurableGlobalOrdererV3(numInstances uint64, barTimeout time.Duration, path string) (*GlobalOrderer, error) {
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		return nil, err
	}
	return OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    numInstances,
		BarTimeout:      barTimeout,
		Store:           store,
		AckContractMode: AckContractDurableV3,
		ContractVersion: globalOrdererDurableV3ContractVersion,
		FormatVersion:   globalOrdererStoreFormatVersion,
	})
}

func NewDurableGlobalOrdererV3WithLimit(numInstances uint64, barTimeout time.Duration, maxPending int, path string) (*GlobalOrderer, error) {
	store, err := NewFileGlobalOrdererStore(path)
	if err != nil {
		return nil, err
	}
	return OpenGlobalOrderer(GlobalOrdererOptions{
		NumInstances:    numInstances,
		BarTimeout:      barTimeout,
		MaxPending:      maxPending,
		Store:           store,
		AckContractMode: AckContractDurableV3,
		ContractVersion: globalOrdererDurableV3ContractVersion,
		FormatVersion:   globalOrdererStoreFormatVersion,
	})
}

// SetRequireDurableAck is retained for legacy compatibility tests. A
// constructor opened with AckContractDurableV2 cannot be changed after WAL
// replay; production callers must select that contract in OpenGlobalOrderer.
func (o *GlobalOrderer) SetRequireDurableAck(required bool) error {
	if o == nil {
		return ErrGlobalOrdererContractImmutable
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ackContractMode == AckContractDurableV2 || o.ackContractMode == AckContractDurableV3 {
		return ErrGlobalOrdererContractImmutable
	}
	o.requireDurableAck = required
	return nil
}

func parseOrdererConstructorArgs(args ...interface{}) (uint64, time.Duration, int, GlobalOrdererStore) {
	n := uint64(1)
	timeout := 2 * time.Second
	limit := 8192
	seenN := false
	var store GlobalOrdererStore
	for _, arg := range args {
		switch value := arg.(type) {
		case uint64:
			if !seenN {
				n, seenN = value, true
			}
		case uint:
			if !seenN {
				n, seenN = uint64(value), true
			}
		case uint32:
			if !seenN {
				n, seenN = uint64(value), true
			}
		case int:
			if !seenN {
				n, seenN = uint64(value), true
			} else {
				limit = value
			}
		case time.Duration:
			timeout = value
		case int64:
			if !seenN {
				n, seenN = uint64(value), true
			} else {
				timeout = time.Duration(value)
			}
		case GlobalOrdererStore:
			store = value
		}
	}
	if store == nil {
		store = NewMemoryGlobalOrdererStore()
	}
	return n, timeout, limit, store
}

func newGlobalOrderer(numInstances uint64, barTimeout time.Duration, maxPending int, store GlobalOrdererStore) *GlobalOrderer {
	return newGlobalOrdererWithContract(numInstances, barTimeout, maxPending, store, AckContractLegacy, globalOrdererLegacyContractVersion, globalOrdererStoreFormatVersion)
}

func newGlobalOrdererWithContract(numInstances uint64, barTimeout time.Duration, maxPending int, store GlobalOrdererStore, contractMode AckContractMode, contractVersion, formatVersion uint64) *GlobalOrderer {
	if numInstances == 0 {
		numInstances = 1
	}
	if barTimeout <= 0 {
		barTimeout = 2 * time.Second
	}
	if maxPending <= 0 {
		maxPending = 8192
	}
	if store == nil {
		store = NewMemoryGlobalOrdererStore()
	}
	o := &GlobalOrderer{
		numInstances:      numInstances,
		nextRank:          numInstances,
		barTimeout:        barTimeout,
		maxPending:        maxPending,
		pending:           make(map[uint64]InstanceOutput),
		pendingHash:       make(map[uint64][]byte),
		missingSince:      make(map[uint64]time.Time),
		log:               make([]InstanceOutput, 0, 1024),
		knownHash:         make(map[uint64][]byte),
		ackedHash:         make(map[uint64][]byte),
		acked:             make(map[uint64]bool),
		ackedMeta:         make(map[uint64]orderedAckMetadata),
		activationFences:  make(map[uint64][]byte),
		activationCuts:    make(map[uint64]uint64),
		store:             store,
		walFormatVersion:  formatVersion,
		contractVersion:   contractVersion,
		ackContractMode:   contractMode,
		requireDurableAck: contractMode == AckContractDurableV2 || contractMode == AckContractDurableV3,
		signal:            make(chan struct{}),
		outChan:           make(chan InstanceOutput, 4096),
		stopCh:            make(chan struct{}),
	}
	records, err := store.Load()
	if err != nil {
		o.storeErr = err
		return o
	}
	o.durableRecords = cloneGlobalOrdererRecords(records)
	if len(records) != 0 {
		o.storeSequence = records[len(records)-1].Sequence
		if err := o.validateWALContractBeforeReplay(records); err != nil {
			o.storeErr = err
			return o
		}
		if err := o.replay(records); err != nil {
			o.storeErr = err
		}
	}
	return o
}

// Start preserves the original channel API. Strict callers should use
// SubmitCommitted and NextDelivery.
func (o *GlobalOrderer) Start(in <-chan InstanceOutput) <-chan InstanceOutput {
	o.mu.Lock()
	if o.started {
		out := o.outChan
		o.mu.Unlock()
		return out
	}
	o.started = true
	o.mu.Unlock()
	go o.run(in)
	return o.outChan
}

func (o *GlobalOrderer) Stop() {
	o.stopOnce.Do(func() {
		o.mu.Lock()
		o.stopped = true
		o.signalLocked()
		o.mu.Unlock()
		close(o.stopCh)
	})
}

func (o *GlobalOrderer) Stats() (emitted uint64, nilled uint64, late uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.emitted, o.nilled, o.late
}

func (o *GlobalOrderer) Dropped() uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dropped
}

func (o *GlobalOrderer) BacklogStats() (pending uint64, missing uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return uint64(len(o.pending)), uint64(len(o.missingSince))
}

func (o *GlobalOrderer) Log() []InstanceOutput {
	o.mu.Lock()
	defer o.mu.Unlock()
	log := make([]InstanceOutput, len(o.log))
	for i := range o.log {
		log[i] = cloneInstanceOutput(o.log[i])
	}
	return log
}

func (o *GlobalOrderer) SubmitCommitted(out InstanceOutput) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return err
	}
	return o.submitCommittedLocked(out, true)
}

func (o *GlobalOrderer) submitCommittedLocked(out InstanceOutput, strict bool) error {
	if out.IsNil && len(out.BlockHash) == 0 {
		out.BlockHash = ComputeOrderedNoOpHash(out.Rank, out.InstanceID, out.LocalHeight)
	}
	if !o.validRankMapping(out) {
		if strict {
			return ErrGlobalOrdererInvalidRank
		}
		return nil
	}
	rank := out.Rank
	hash := orderedOutputHash(out)
	if previous, exists := o.knownHash[rank]; exists {
		if !bytes.Equal(previous, hash) {
			if strict {
				return o.enterFailClosedLocked(rank, hash, "same rank was committed with a different digest")
			}
			if rank < o.nextRank {
				o.late++
			}
			return nil
		}
		if rank < o.nextRank || o.acked[rank] || (o.inFlight != nil && o.inFlight.rank == rank) || o.pendingHash[rank] != nil {
			if rank < o.nextRank && !strict {
				o.late++
			}
			return nil
		}
	}
	if rank < o.nextRank {
		if !strict {
			o.late++
		}
		return nil
	}
	if o.fenceRank != 0 && rank < o.fenceRank {
		if previous, exists := o.knownHash[rank]; exists && bytes.Equal(previous, hash) {
			return nil
		}
		return ErrGlobalOrdererFenced
	}
	if strict && len(o.pending) >= o.maxPending {
		o.dropped++
		return ErrGlobalOrdererPendingLimit
	}
	if !strict && len(o.pending) >= o.maxPending {
		maxRank, found := maxPendingRank(o.pending)
		if !found || rank >= maxRank {
			o.dropped++
			return nil
		}
		delete(o.pending, maxRank)
		delete(o.pendingHash, maxRank)
		o.dropped++
	}
	if err := o.ensureInitializedLocked(); err != nil {
		return err
	}
	output := cloneInstanceOutput(out)
	if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "submitted", Rank: rank, Hash: append([]byte(nil), hash...), Output: &output}); err != nil {
		return err
	}
	o.knownHash[rank] = append([]byte(nil), hash...)
	o.pending[rank] = output
	o.pendingHash[rank] = append([]byte(nil), hash...)
	delete(o.missingSince, rank)
	o.signalLocked()
	return nil
}

func (o *GlobalOrderer) NextDelivery(ctx context.Context) (OrderedDelivery, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if err := ctx.Err(); err != nil {
			return OrderedDelivery{}, err
		}
		o.mu.Lock()
		if err := o.refreshBeforeOperationLocked(); err != nil {
			o.mu.Unlock()
			return OrderedDelivery{}, err
		}
		if o.inFlight != nil {
			if o.inFlightRecovered {
				delivery := newOrderedDeliveryWithCutRank(o.inFlight.rank, o.inFlight.hash, o.inFlight.output, o.inFlight.cutRank)
				o.inFlightRecovered = false
				o.mu.Unlock()
				return delivery, nil
			}
			wait := o.signal
			o.mu.Unlock()
			if err := waitForOrdererSignal(ctx, wait); err != nil {
				return OrderedDelivery{}, err
			}
			continue
		}
		output, exists := o.pending[o.nextRank]
		if !exists {
			if _, marked := o.missingSince[o.nextRank]; !marked {
				o.missingSince[o.nextRank] = time.Now()
			}
			wait := o.signal
			o.mu.Unlock()
			if err := waitForOrdererSignal(ctx, wait); err != nil {
				return OrderedDelivery{}, err
			}
			continue
		}
		rank := o.nextRank
		hash := append([]byte(nil), o.pendingHash[rank]...)
		if len(hash) == 0 {
			hash = orderedOutputHash(output)
		}
		if err := o.ensureInitializedLocked(); err != nil {
			o.mu.Unlock()
			return OrderedDelivery{}, err
		}
		if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "delivered", Rank: rank, Hash: append([]byte(nil), hash...)}); err != nil {
			o.mu.Unlock()
			return OrderedDelivery{}, err
		}
		delivery := newOrderedDelivery(rank, hash, output)
		o.inFlight = &orderedInFlight{rank: rank, hash: append([]byte(nil), hash...), output: cloneInstanceOutput(output), deliveryID: delivery.DeliveryID}
		o.inFlightRecovered = false
		delete(o.missingSince, rank)
		o.mu.Unlock()
		return delivery, nil
	}
}

func (o *GlobalOrderer) Ack(receipt OrderedAckReceipt) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return err
	}
	rank, hash, output, deliveryID := normalizeReceipt(receipt)
	executorReceiptDigest, activationRecordDigest, laneCutDigest, gbcCommitDigest, transitionDigest, disposition, executorReceiptDisposition := receiptMetadata(receipt)
	receiptDisposition, dispositionErr := receiptDispositionFromReceipt(receipt)
	if dispositionErr != nil {
		return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, dispositionErr.Error())
	}
	// A typed V3 no-op may retire a real predecessor-domain delivery.  In that
	// case the application-owned receipt carries a separate DeliveredBlockHash;
	// the orderer identity remains the delivered hash while NoOpHash remains the
	// canonical application no-op identity.
	noOp := isOrderedNoOpOutput(output)
	if o.ackContractMode == AckContractDurableV3 && receipt.NoOpReceipt != nil && len(receipt.NoOpReceipt.DeliveredBlockHash) != 0 {
		noOp = true
		if len(hash) == 0 {
			hash = append([]byte(nil), receipt.NoOpReceipt.DeliveredBlockHash...)
		}
	}
	if noOp {
		if o.ackContractMode == AckContractDurableV3 {
			if receipt.NoOpReceipt == nil {
				return o.rejectAckLocked(ErrGlobalOrdererNoOpReceipt, rank, hash, "V3 nil output ACK has no application-owned terminal receipt")
			}
			noOpReceipt, err := receipt.NoOpReceipt.validate()
			if err != nil {
				return o.rejectAckLocked(ErrGlobalOrdererNoOpReceipt, rank, hash, err.Error())
			}
			if rank == 0 {
				rank = noOpReceipt.Rank
			}
			deliveredHash := noOpReceipt.NoOpHash
			if len(noOpReceipt.DeliveredBlockHash) != 0 {
				deliveredHash = noOpReceipt.DeliveredBlockHash
			}
			if len(hash) == 0 {
				hash = append([]byte(nil), deliveredHash...)
			}
			if noOpReceipt.Rank != rank || !bytes.Equal(deliveredHash, hash) {
				return o.rejectAckLocked(ErrGlobalOrdererNoOpReceipt, rank, hash, "typed no-op receipt does not match the delivered block identity")
			}
			if isOrderedNoOpOutput(output) {
				if output.Rank != 0 && (output.Rank != noOpReceipt.Rank || output.InstanceID != noOpReceipt.InstanceID || output.LocalHeight != noOpReceipt.LocalHeight) {
					return o.rejectAckLocked(ErrGlobalOrdererNoOpReceipt, rank, hash, "typed no-op receipt does not match the nil output coordinates")
				}
			} else {
				outputHash := orderedOutputHash(output)
				if len(outputHash) == 0 || !bytes.Equal(outputHash, hash) {
					return o.rejectAckLocked(ErrGlobalOrdererNoOpReceipt, rank, hash, "typed no-op receipt does not match the delivered output")
				}
			}
			if len(executorReceiptDigest) != 0 && !bytes.Equal(executorReceiptDigest, noOpReceipt.ExecutorReceipt.ReceiptDigest) {
				return o.rejectAckLocked(ErrGlobalOrdererNoOpReceipt, rank, hash, "ACK executor receipt digest differs from application-owned no-op receipt")
			}
			noOpDisposition := string(noOpReceipt.ExecutorReceipt.Disposition)
			if executorReceiptDisposition != "" && normalizeOrderedDisposition(executorReceiptDisposition) != noOpDisposition {
				return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, "ACK executor receipt disposition differs from application-owned no-op receipt")
			}
			receipt.NoOpReceipt = &noOpReceipt
		}
		// main.go's compatibility builder historically used the string "nil".
		// At the durable orderer boundary it is normalized to the typed terminal
		// no-op disposition. Durable V3 requires the application-owned receipt;
		// V2 retains its historical compatibility fallback.
		if disposition == "" || disposition == "nil" {
			disposition = string(ReceiptDispositionDeterministicNoOp)
		} else if disposition != string(ReceiptDispositionDeterministicNoOp) {
			return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, "nil output cannot use a non-no-op ACK disposition")
		}
		if receiptDisposition == "" || receiptDisposition == "nil" {
			receiptDisposition = string(ReceiptDispositionDeterministicNoOp)
		}
		if receiptDisposition != disposition {
			return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, "nil output ACK and receipt dispositions differ")
		}
		if executorReceiptDisposition == "" {
			executorReceiptDisposition = receiptDisposition
		}
		if normalizeOrderedDisposition(executorReceiptDisposition) != normalizeOrderedDisposition(receiptDisposition) {
			return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, "nil output ACK and executor receipt dispositions differ")
		}
		if len(hash) == 0 {
			hash = orderedOutputHash(output)
		}
		if o.ackContractMode == AckContractDurableV3 {
			executorReceiptDigest = append([]byte(nil), receipt.NoOpReceipt.ExecutorReceipt.ReceiptDigest...)
		} else {
			expectedDigest := durableNoOpExecutorReceiptDigest(rank, hash)
			if len(executorReceiptDigest) == 0 {
				executorReceiptDigest = expectedDigest
			} else if !bytes.Equal(executorReceiptDigest, expectedDigest) {
				return o.rejectAckLocked(ErrGlobalOrdererReceipt, rank, hash, "typed durable no-op receipt digest differs from canonical digest")
			}
		}
	} else {
		if receiptDisposition == "" {
			// Existing production ACK builders expose the executor disposition as
			// Disposition. Persist a separate canonical copy while retaining this
			// source-compatible live-call fallback; replay requires the field.
			receiptDisposition = disposition
		}
		if receiptDisposition != disposition {
			return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, "ACK and executor receipt dispositions differ")
		}
		if executorReceiptDisposition == "" {
			executorReceiptDisposition = receiptDisposition
		}
		if normalizeOrderedDisposition(executorReceiptDisposition) != normalizeOrderedDisposition(receiptDisposition) {
			return o.rejectAckLocked(ErrGlobalOrdererDispositionMismatch, rank, hash, "ACK and executor receipt dispositions differ")
		}
	}
	executorReceiptDisposition = normalizeOrderedDisposition(executorReceiptDisposition)
	activationFence := false
	if fenceHash, exists := o.activationFences[rank]; exists {
		activationFence = true
		if len(hash) != 0 && !bytes.Equal(fenceHash, hash) {
			return o.enterFailClosedLocked(rank, hash, "acknowledgement does not match the durable activation fence")
		}
	}
	metadataNoOpReceipt := receipt.NoOpReceipt
	if o.ackContractMode != AckContractDurableV3 {
		// Durable V2 keeps its historical compatibility surface: a typed
		// no-op pointer is persisted when supplied, but it is not part of the
		// V2 duplicate-ACK identity. V3 is the contract that binds every
		// application-owned no-op field.
		metadataNoOpReceipt = nil
	}
	metadata := newOrderedAckMetadata(executorReceiptDigest, activationRecordDigest, laneCutDigest, gbcCommitDigest, transitionDigest, disposition, receiptDisposition, executorReceiptDisposition, metadataNoOpReceipt, activationFence)
	if o.acked[rank] {
		if previous := o.ackedHash[rank]; len(hash) == 0 || bytes.Equal(previous, hash) {
			if expected, exists := o.ackedMeta[rank]; exists && !expected.equal(metadata) {
				return o.enterFailClosedLocked(rank, hash, "duplicate acknowledgement metadata differs from durable acknowledgement")
			}
			return nil
		}
		return o.enterFailClosedLocked(rank, hash, "acknowledgement conflicts with an already acknowledged rank")
	}
	if o.inFlight == nil {
		return ErrGlobalOrdererNoInFlight
	}
	current := o.inFlight
	if rank != current.rank {
		return ErrGlobalOrdererReceipt
	}
	if len(hash) == 0 {
		hash = append([]byte(nil), current.hash...)
	}
	if !bytes.Equal(current.hash, hash) {
		return o.enterFailClosedLocked(rank, hash, "acknowledgement digest differs from delivered digest")
	}
	if deliveryID != "" && deliveryID != current.deliveryID {
		return ErrGlobalOrdererReceipt
	}
	if output.Rank == 0 {
		output = cloneInstanceOutput(current.output)
	}
	if output.Rank != 0 {
		outputHash := orderedOutputHash(output)
		if noOp && receipt.NoOpReceipt != nil && len(receipt.NoOpReceipt.DeliveredBlockHash) != 0 {
			outputHash = append([]byte(nil), receipt.NoOpReceipt.DeliveredBlockHash...)
		}
		if len(outputHash) != 0 && !bytes.Equal(outputHash, current.hash) {
			return o.enterFailClosedLocked(rank, outputHash, "acknowledgement output differs from delivered output")
		}
	}
	if activationFence {
		fenceHash := o.activationFences[rank]
		if !bytes.Equal(fenceHash, current.hash) {
			return o.enterFailClosedLocked(rank, current.hash, "acknowledgement does not match the durable activation fence")
		}
	}
	activationMetadata := len(activationRecordDigest) != 0 || len(laneCutDigest) != 0 || len(gbcCommitDigest) != 0 || len(transitionDigest) != 0
	activationRequired := activationFence || len(output.EpochTransitions) > 0 || activationMetadata
	if activationRequired && !activationFence {
		if o.ackContractMode == AckContractDurableV2 {
			return o.rejectAckLocked(ErrGlobalOrdererInvalidCut, rank, hash, "activation acknowledgement lacks a durable same-rank fence")
		}
		return ErrGlobalOrdererInvalidCut
	}
	if o.ackContractMode == AckContractDurableV2 || o.ackContractMode == AckContractDurableV3 {
		if len(executorReceiptDigest) == 0 || disposition == "" {
			return o.rejectAckLocked(ErrGlobalOrdererMissingReceipt, rank, hash, "ordinary acknowledgement lacks executor receipt metadata")
		}
		if receiptDisposition == "" {
			return o.rejectAckLocked(ErrGlobalOrdererMissingReceipt, rank, hash, "ordinary acknowledgement lacks executor receipt disposition")
		}
		if activationRequired && (len(activationRecordDigest) == 0 || len(laneCutDigest) == 0) {
			return o.rejectAckLocked(ErrGlobalOrdererMissingReceipt, rank, hash, "activation acknowledgement lacks cross-journal metadata")
		}
		if o.ackContractMode == AckContractDurableV3 && activationRequired && (len(gbcCommitDigest) == 0 || len(transitionDigest) == 0) {
			return o.rejectAckLocked(ErrGlobalOrdererMissingReceipt, rank, hash, "V3 activation acknowledgement lacks GBC/transition metadata")
		}
		if o.ackContractMode == AckContractDurableV3 && !activationRequired && (len(gbcCommitDigest) != 0 || len(transitionDigest) != 0) {
			return o.rejectAckLocked(ErrGlobalOrdererReceipt, rank, hash, "V3 ordinary acknowledgement carries activation-only metadata")
		}
	} else if o.requireDurableAck {
		if output.IsNil {
			if disposition == "" {
				return ErrGlobalOrdererMissingReceipt
			}
		} else {
			if len(executorReceiptDigest) == 0 || disposition == "" {
				return ErrGlobalOrdererMissingReceipt
			}
			if activationRequired &&
				(len(activationRecordDigest) == 0 || len(laneCutDigest) == 0) {
				return ErrGlobalOrdererMissingReceipt
			}
		}
	}
	if err := o.ensureInitializedLocked(); err != nil {
		return err
	}
	outputCopy := cloneInstanceOutput(output)
	if err := o.appendWALLocked(GlobalOrdererWALRecord{
		Event: "acked", Rank: rank, Hash: append([]byte(nil), hash...), Output: &outputCopy,
		ExecutorReceiptDigest:      append([]byte(nil), executorReceiptDigest...),
		ActivationRecordDigest:     append([]byte(nil), activationRecordDigest...),
		LaneCutDigest:              append([]byte(nil), laneCutDigest...),
		GBCCommitDigest:            append([]byte(nil), gbcCommitDigest...),
		TransitionDigest:           append([]byte(nil), transitionDigest...),
		NoOpReceipt:                cloneOrderedNoOpReceipt(receipt.NoOpReceipt),
		Disposition:                disposition,
		ReceiptDisposition:         receiptDisposition,
		ExecutorReceiptDisposition: executorReceiptDisposition,
	}); err != nil {
		return err
	}
	delete(o.pending, rank)
	delete(o.pendingHash, rank)
	delete(o.missingSince, rank)
	o.acked[rank] = true
	o.ackedHash[rank] = append([]byte(nil), hash...)
	metadata.activationFence = activationFence
	o.ackedMeta[rank] = metadata
	o.knownHash[rank] = append([]byte(nil), hash...)
	o.log = append(o.log, outputCopy)
	o.emitted++
	if outputCopy.IsNil {
		o.nilled++
	}
	o.inFlight = nil
	o.inFlightRecovered = false
	if rank >= o.nextRank {
		o.nextRank = rank + 1
	}
	o.signalLocked()
	return nil
}

func (o *GlobalOrderer) BeginActivationFence(delivery OrderedDelivery) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return err
	}
	rank, hash, output, _ := normalizeDelivery(delivery)
	if o.inFlight == nil {
		if o.fenceRank == rank && bytes.Equal(o.fenceHash, hash) {
			return nil
		}
		return ErrGlobalOrdererNoInFlight
	}
	if rank != o.inFlight.rank || !bytes.Equal(hash, o.inFlight.hash) {
		return o.enterFailClosedLocked(rank, hash, "activation fence does not match the in-flight delivery")
	}
	if output.Rank == 0 {
		output = cloneInstanceOutput(o.inFlight.output)
	}
	cutRank := delivery.CutRank
	if cutRank == 0 {
		cutRank = delivery.ActivationRank
	}
	if cutRank == 0 {
		cutRank = activationRankFromOutput(output)
	}
	if cutRank == 0 {
		cutRank = rank
	}
	if cutRank < rank {
		return ErrGlobalOrdererInvalidCut
	}
	if o.fenceRank != 0 {
		if o.fenceRank == rank && o.cutRank == cutRank && bytes.Equal(o.fenceHash, hash) {
			return nil
		}
		if rank > o.fenceRank && cutRank < o.cutRank {
			return o.enterFailClosedLocked(rank, hash, "activation cut rank is not monotone")
		}
		// Multiple certified activations are valid over the lifetime of one
		// orderer.  The next fence may replace the previous cut only after the
		// previous activation rank was durably acknowledged and the new rank is
		// strictly later.  A live or recovery fence remains a hard barrier.
		if !o.acked[o.fenceRank] || rank <= o.fenceRank {
			return o.enterFailClosedLocked(rank, hash, "conflicting activation fence")
		}
	}
	if err := o.ensureInitializedLocked(); err != nil {
		return err
	}
	if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "fence_cut", Rank: rank, Hash: append([]byte(nil), hash...), CutRank: cutRank, Output: &output, Fence: true, Cut: true}); err != nil {
		return err
	}
	// Record the explicit cut in the in-memory delivery only after the WAL
	// append succeeds. If the process dies between these two steps, replay of
	// the fence_cut record restores the same cut rank before redelivery.
	o.inFlight.cutRank = cutRank
	o.activationFences[rank] = append([]byte(nil), hash...)
	o.activationCuts[rank] = cutRank
	// The fence is anchored at the delivered rank R. Pending outputs above R
	// are the speculative predecessor-domain tail that must be purged after
	// the coordinator installs the certified lane cut. The explicit cut rank
	// is retained in WAL for audit/recovery, but does not advance execution.
	o.fenceRank = rank
	o.fenceHash = append([]byte(nil), hash...)
	o.cutRank = cutRank
	for pendingRank, pendingOutput := range o.pending {
		if pendingRank > rank && isPredecessorTail(pendingOutput, output) {
			delete(o.pending, pendingRank)
			delete(o.pendingHash, pendingRank)
			delete(o.missingSince, pendingRank)
		}
	}
	o.signalLocked()
	return nil
}

func (o *GlobalOrderer) RetryTransient(delivery OrderedDelivery, cause error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return err
	}
	rank, hash, _, _ := normalizeDelivery(delivery)
	if err := o.matchInFlightLocked(rank, hash); err != nil {
		return err
	}
	if err := o.ensureInitializedLocked(); err != nil {
		return err
	}
	if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "retry_transient", Rank: rank, Hash: append([]byte(nil), hash...), Cause: errorString(cause)}); err != nil {
		return err
	}
	o.inFlight = nil
	o.inFlightRecovered = false
	o.signalLocked()
	return nil
}

// FenceRecovery durably records a recovery-required barrier. It deliberately
// does not claim a physical transaction across the orderer, executor, and
// activation journals; the external recovery coordinator must reconcile those
// prefixes before a new orderer instance can be admitted.
func (o *GlobalOrderer) FenceRecovery(delivery OrderedDelivery, cause error) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return err
	}
	rank, hash, _, _ := normalizeDelivery(delivery)
	if err := o.matchInFlightLocked(rank, hash); err != nil {
		return err
	}
	if err := o.ensureInitializedLocked(); err != nil {
		return err
	}
	if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "fence_recovery", Rank: rank, Hash: append([]byte(nil), hash...), Cause: errorString(cause), Fence: true}); err != nil {
		return err
	}
	if o.fenceRank == 0 || rank < o.fenceRank {
		o.fenceRank = rank
		o.fenceHash = append([]byte(nil), hash...)
	}
	o.recoveryFence = true
	o.recoveryRank = rank
	o.recoveryHash = append([]byte(nil), hash...)
	o.recoveryFenceErr = fmt.Errorf("%w: %s (rank %d, hash %s)", ErrGlobalOrdererFenced, errorString(cause), rank, hex.EncodeToString(hash))
	o.inFlight = nil
	o.inFlightRecovered = false
	o.signalLocked()
	return nil
}

func (o *GlobalOrderer) operationErrorLocked() error {
	if o.storeErr != nil {
		return o.storeErr
	}
	if o.failClosed {
		if o.failClosedErr != nil {
			return o.failClosedErr
		}
		return ErrGlobalOrdererFailClosed
	}
	if o.recoveryFence {
		if o.recoveryFenceErr != nil {
			return o.recoveryFenceErr
		}
		return ErrGlobalOrdererFenced
	}
	if o.stopped {
		return ErrGlobalOrdererStopped
	}
	return nil
}

func (o *GlobalOrderer) ensureInitializedLocked() error {
	if o.storeSequence != 0 {
		return nil
	}
	if err := o.refreshStoreSequenceLocked(); err != nil {
		return err
	}
	if o.storeSequence != 0 {
		return nil
	}
	return o.appendWALLocked(GlobalOrdererWALRecord{Event: "init", NumInstances: o.numInstances, InitialRank: o.numInstances})
}

func (o *GlobalOrderer) refreshStoreSequenceLocked() error {
	// The orderer may outlive another handle opened on the same durable WAL.
	// Refresh the sequence immediately before every append so a stale orderer
	// cannot reuse the sequence it observed at construction time.  The store's
	// own lock makes this reload linearizable with the append that follows.
	records, err := o.store.Load()
	if err != nil {
		o.storeErr = err
		return err
	}
	if len(records) == 0 {
		o.storeSequence = 0
	} else {
		o.storeSequence = records[len(records)-1].Sequence
	}
	return nil
}

// refreshBeforeOperationLocked reconciles a handle with the durable WAL
// before it interprets a rank, delivery, or ACK.  Independent orderer
// handles are allowed by the durable store; without this replay boundary a
// stale handle would report NoInFlight (or accept a conflicting submission)
// even though another handle has already durably advanced the same prefix.
// The caller must hold o.mu.
func (o *GlobalOrderer) refreshBeforeOperationLocked() error {
	if o == nil {
		return ErrGlobalOrdererFailClosed
	}
	if o.store == nil {
		return o.operationErrorLocked()
	}
	records, err := o.store.Load()
	if err != nil {
		o.storeErr = err
		return err
	}
	if len(records) < len(o.durableRecords) {
		err := fmt.Errorf("%w: durable WAL prefix regressed from %d to %d records", ErrGlobalOrdererConflict, len(o.durableRecords), len(records))
		o.storeErr = err
		return err
	}
	for index, prior := range o.durableRecords {
		if !reflect.DeepEqual(prior, records[index]) {
			err := fmt.Errorf("%w: durable WAL prefix changed at record %d", ErrGlobalOrdererConflict, index+1)
			o.storeErr = err
			return err
		}
	}
	if len(records) == len(o.durableRecords) {
		if len(records) == 0 || records[len(records)-1].Sequence == o.storeSequence {
			return o.operationErrorLocked()
		}
		err := fmt.Errorf("%w: durable WAL sequence changed without extending prefix", ErrGlobalOrdererConflict)
		o.storeErr = err
		return err
	}

	// The durable prefix may contain a submitted/delivered/acked sequence that
	// this handle has never observed.  Rebuild all derived state from the
	// constructor contract, then replay the full prefix; this also preserves
	// strict ACK metadata and the single in-flight barrier.
	o.resetReplayStateLocked()
	if err := o.validateWALContractBeforeReplay(records); err != nil {
		o.storeErr = err
		return err
	}
	if err := o.replay(records); err != nil {
		o.storeErr = err
		return err
	}
	o.storeSequence = records[len(records)-1].Sequence
	o.durableRecords = cloneGlobalOrdererRecords(records)
	return o.operationErrorLocked()
}

func (o *GlobalOrderer) resetReplayStateLocked() {
	o.nextRank = o.numInstances
	o.pending = make(map[uint64]InstanceOutput)
	o.pendingHash = make(map[uint64][]byte)
	o.missingSince = make(map[uint64]time.Time)
	o.log = make([]InstanceOutput, 0, 1024)
	o.knownHash = make(map[uint64][]byte)
	o.ackedHash = make(map[uint64][]byte)
	o.acked = make(map[uint64]bool)
	o.ackedMeta = make(map[uint64]orderedAckMetadata)
	o.inFlight = nil
	o.inFlightRecovered = false
	o.fenceRank = 0
	o.fenceHash = nil
	o.cutRank = 0
	o.activationFences = make(map[uint64][]byte)
	o.activationCuts = make(map[uint64]uint64)
	o.recoveryFence = false
	o.recoveryRank = 0
	o.recoveryHash = nil
	o.recoveryFenceErr = nil
	o.emitted = 0
	o.nilled = 0
	o.late = 0
	o.dropped = 0
	o.failClosed = false
	o.failClosedErr = nil
}

func (o *GlobalOrderer) appendWALLocked(record GlobalOrdererWALRecord) error {
	if err := o.refreshStoreSequenceLocked(); err != nil {
		return err
	}
	if record.FormatVersion == 0 {
		record.FormatVersion = o.walFormatVersion
	}
	if record.FormatVersion != o.walFormatVersion {
		return fmt.Errorf("%w: WAL format %d, want %d", ErrGlobalOrdererContractMismatch, record.FormatVersion, o.walFormatVersion)
	}
	if record.ContractVersion == 0 {
		record.ContractVersion = o.contractVersion
	}
	if record.ContractVersion != o.contractVersion {
		return fmt.Errorf("%w: contract version %d, want %d", ErrGlobalOrdererContractMismatch, record.ContractVersion, o.contractVersion)
	}
	if record.AckContractMode == AckContractLegacy && o.ackContractMode != AckContractLegacy {
		record.AckContractMode = o.ackContractMode
	} else if record.AckContractMode != o.ackContractMode {
		return fmt.Errorf("%w: ACK contract mode %d, want %d", ErrGlobalOrdererContractMismatch, record.AckContractMode, o.ackContractMode)
	}
	record.Sequence = o.storeSequence + 1
	if err := o.store.Append(record); err != nil {
		// Append errors are sticky.  The store contract requires a successful
		// return to mean a complete durable frame; an error may therefore leave
		// the frame absent, partial, or visible but durability-uncertain.  A later
		// RecoverySnapshot must not clear that uncertainty merely because Load
		// happens to replay a longer prefix.
		o.storeErr = err
		return err
	}
	o.storeSequence = record.Sequence
	o.durableRecords = append(o.durableRecords, cloneGlobalOrdererRecord(record))
	return nil
}

func (o *GlobalOrderer) validateWALContractBeforeReplay(records []GlobalOrdererWALRecord) error {
	for index, record := range records {
		formatVersion := record.FormatVersion
		if formatVersion == 0 {
			formatVersion = globalOrdererStoreFormatVersion
		}
		if formatVersion != o.walFormatVersion {
			return fmt.Errorf("%w: record %d has WAL format %d, want %d", ErrGlobalOrdererContractMismatch, index+1, formatVersion, o.walFormatVersion)
		}
		if o.ackContractMode == AckContractDurableV2 {
			if record.ContractVersion != o.contractVersion || record.AckContractMode != AckContractDurableV2 {
				return fmt.Errorf("%w: record %d is not bound to durable V2 contract", ErrGlobalOrdererContractMismatch, index+1)
			}
			continue
		}
		if o.ackContractMode == AckContractDurableV3 {
			if record.ContractVersion != o.contractVersion || record.AckContractMode != AckContractDurableV3 {
				return fmt.Errorf("%w: record %d is not bound to durable V3 contract", ErrGlobalOrdererContractMismatch, index+1)
			}
			continue
		}
		if record.ContractVersion != 0 && record.ContractVersion != o.contractVersion {
			return fmt.Errorf("%w: record %d has contract version %d, want %d", ErrGlobalOrdererContractMismatch, index+1, record.ContractVersion, o.contractVersion)
		}
		if record.AckContractMode != AckContractLegacy {
			return fmt.Errorf("%w: legacy replay found ACK contract mode %d", ErrGlobalOrdererContractMismatch, record.AckContractMode)
		}
	}
	return nil
}

func (o *GlobalOrderer) enterFailClosedLocked(rank uint64, hash []byte, cause string) error {
	if o.failClosed {
		return o.operationErrorLocked()
	}
	o.failClosed = true
	o.failClosedErr = fmt.Errorf("%w: %s (rank %d, hash %s)", ErrGlobalOrdererConflict, cause, rank, hex.EncodeToString(hash))
	if o.storeSequence == 0 {
		_ = o.ensureInitializedLocked()
	}
	if o.storeSequence != 0 {
		if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "conflict", Rank: rank, Hash: append([]byte(nil), hash...), Cause: cause}); err != nil {
			return fmt.Errorf("%w: %v", o.failClosedErr, err)
		}
	}
	o.signalLocked()
	return o.failClosedErr
}

func (o *GlobalOrderer) rejectAckLocked(reason error, rank uint64, hash []byte, cause string) error {
	if o.failClosed {
		return o.operationErrorLocked()
	}
	o.failClosed = true
	// A rejected ACK is both a typed contract failure and a fail-closed orderer
	// conflict.  Preserve both sentinels for callers that classify the cause or
	// only need to observe that no further delivery is permitted.
	o.failClosedErr = fmt.Errorf("%w: %w: %s (rank %d, hash %s)", ErrGlobalOrdererConflict, reason, cause, rank, hex.EncodeToString(hash))
	if o.storeSequence == 0 {
		_ = o.ensureInitializedLocked()
	}
	if o.storeSequence != 0 {
		if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "conflict", Rank: rank, Hash: append([]byte(nil), hash...), Cause: cause}); err != nil {
			return fmt.Errorf("%w: %v", o.failClosedErr, err)
		}
	}
	o.signalLocked()
	return o.failClosedErr
}

func (o *GlobalOrderer) matchInFlightLocked(rank uint64, hash []byte) error {
	if o.inFlight == nil {
		return ErrGlobalOrdererNoInFlight
	}
	if rank != o.inFlight.rank {
		return ErrGlobalOrdererReceipt
	}
	if len(hash) != 0 && !bytes.Equal(hash, o.inFlight.hash) {
		return o.enterFailClosedLocked(rank, hash, "delivery digest does not match in-flight digest")
	}
	return nil
}

func (o *GlobalOrderer) signalLocked() {
	close(o.signal)
	o.signal = make(chan struct{})
}

func waitForOrdererSignal(ctx context.Context, signal <-chan struct{}) error {
	select {
	case <-signal:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (o *GlobalOrderer) run(in <-chan InstanceOutput) {
	defer o.outOnce.Do(func() { close(o.outChan) })
	for {
		select {
		case out, open := <-in:
			if !open {
				return
			}
			entry, ready := o.legacyInput(out)
			for ready {
				// The legacy Start adapter has no external ACK consumer.  Record
				// its durable acknowledgement before publishing the item so a
				// receiver that observes the output also observes the committed
				// prefix in Log/Stats.  The production NextDelivery/Ack path keeps
				// publication and acknowledgement separate and is unaffected.
				if !o.legacyAck(entry) {
					return
				}
				select {
				case o.outChan <- entry.Output:
				case <-o.stopCh:
					return
				}
				entry, ready = o.legacyNext()
			}
		case <-o.stopCh:
			return
		}
	}
}

func (o *GlobalOrderer) legacyInput(out InstanceOutput) (OrderedDelivery, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return OrderedDelivery{}, false
	}
	if o.failClosed || o.stopped || o.requireDurableAck {
		return OrderedDelivery{}, false
	}
	if err := o.submitCommittedLocked(out, false); err != nil {
		return OrderedDelivery{}, false
	}
	return o.legacyPrepareLocked()
}

func (o *GlobalOrderer) legacyNext() (OrderedDelivery, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return OrderedDelivery{}, false
	}
	if o.failClosed || o.stopped || o.requireDurableAck {
		return OrderedDelivery{}, false
	}
	return o.legacyPrepareLocked()
}

func (o *GlobalOrderer) legacyPrepareLocked() (OrderedDelivery, bool) {
	if o.inFlight != nil {
		return OrderedDelivery{}, false
	}
	output, exists := o.pending[o.nextRank]
	if !exists {
		if _, marked := o.missingSince[o.nextRank]; !marked {
			o.missingSince[o.nextRank] = time.Now()
		}
		return OrderedDelivery{}, false
	}
	rank := o.nextRank
	hash := append([]byte(nil), o.pendingHash[rank]...)
	if len(hash) == 0 {
		hash = orderedOutputHash(output)
	}
	if err := o.ensureInitializedLocked(); err != nil {
		return OrderedDelivery{}, false
	}
	if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "delivered", Rank: rank, Hash: append([]byte(nil), hash...)}); err != nil {
		return OrderedDelivery{}, false
	}
	delivery := newOrderedDelivery(rank, hash, output)
	o.inFlight = &orderedInFlight{rank: rank, hash: append([]byte(nil), hash...), output: cloneInstanceOutput(output), deliveryID: delivery.DeliveryID}
	o.inFlightRecovered = false
	delete(o.missingSince, rank)
	return delivery, true
}

func (o *GlobalOrderer) legacyAck(delivery OrderedDelivery) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.refreshBeforeOperationLocked(); err != nil {
		return false
	}
	if o.requireDurableAck {
		return false
	}
	if o.inFlight == nil || o.inFlight.rank != delivery.Rank || !bytes.Equal(o.inFlight.hash, delivery.Hash) {
		return false
	}
	output := cloneInstanceOutput(o.inFlight.output)
	if err := o.appendWALLocked(GlobalOrdererWALRecord{Event: "acked", Rank: delivery.Rank, Hash: append([]byte(nil), delivery.Hash...), Output: &output}); err != nil {
		return false
	}
	delete(o.pending, delivery.Rank)
	delete(o.pendingHash, delivery.Rank)
	delete(o.missingSince, delivery.Rank)
	o.acked[delivery.Rank] = true
	o.ackedHash[delivery.Rank] = append([]byte(nil), delivery.Hash...)
	o.knownHash[delivery.Rank] = append([]byte(nil), delivery.Hash...)
	o.log = append(o.log, output)
	o.emitted++
	if output.IsNil {
		o.nilled++
	}
	o.inFlight = nil
	o.inFlightRecovered = false
	o.nextRank = delivery.Rank + 1
	o.signalLocked()
	return true
}

func (o *GlobalOrderer) validRankMapping(out InstanceOutput) bool {
	return types.ValidateGlobalRank(out.Rank, out.LocalHeight, out.InstanceID, o.numInstances) == nil
}

func maxPendingRank(pending map[uint64]InstanceOutput) (uint64, bool) {
	var maxRank uint64
	found := false
	for rank := range pending {
		if !found || rank > maxRank {
			maxRank, found = rank, true
		}
	}
	return maxRank, found
}

func orderedOutputHash(out InstanceOutput) []byte {
	if len(out.BlockHash) != 0 {
		return append([]byte(nil), out.BlockHash...)
	}
	if out.Block != nil {
		if hash := out.Block.ComputeHash(); len(hash) != 0 {
			return append([]byte(nil), hash...)
		}
	}
	return nil
}

func newOrderedDelivery(rank uint64, hash []byte, output InstanceOutput) OrderedDelivery {
	return newOrderedDeliveryWithCutRank(rank, hash, output, 0)
}

func newOrderedDeliveryWithCutRank(rank uint64, hash []byte, output InstanceOutput, cutRank uint64) OrderedDelivery {
	output = cloneInstanceOutput(output)
	hash = append([]byte(nil), hash...)
	id := orderedDeliveryID(rank, hash)
	receipt := OrderedAckReceipt{Rank: rank, Hash: append([]byte(nil), hash...), OutputHash: append([]byte(nil), hash...), Digest: append([]byte(nil), hash...), BlockHash: append([]byte(nil), hash...), DeliveryID: id, ReceiptID: id, InstanceOutput: cloneInstanceOutput(output), Output: cloneInstanceOutput(output)}
	return OrderedDelivery{InstanceOutput: cloneInstanceOutput(output), Output: cloneInstanceOutput(output), Entry: cloneInstanceOutput(output), Rank: rank, Hash: append([]byte(nil), hash...), OutputHash: append([]byte(nil), hash...), Digest: append([]byte(nil), hash...), BlockHash: append([]byte(nil), hash...), Receipt: receipt, DeliveryID: id, ReceiptID: id, ActivationRank: activationRankFromOutput(output), CutRank: cutRank}
}

func orderedDeliveryID(rank uint64, hash []byte) string {
	transcript := make([]byte, 8+len(hash))
	for i := 0; i < 8; i++ {
		transcript[i] = byte(rank >> (56 - 8*i))
	}
	copy(transcript[8:], hash)
	digest := sha256.Sum256(transcript)
	return hex.EncodeToString(digest[:])
}

func activationRankFromOutput(output InstanceOutput) uint64 {
	var rank uint64
	for _, transition := range output.EpochTransitions {
		if transition != nil && transition.ActivationRank > rank {
			rank = transition.ActivationRank
		}
	}
	return rank
}

func activationTargetEpoch(output InstanceOutput) (uint64, bool) {
	var target uint64
	for _, transition := range output.EpochTransitions {
		if transition != nil && transition.NewEpoch > target {
			target = transition.NewEpoch
		}
	}
	if target != 0 {
		return target, true
	}
	if output.Block != nil && output.Block.Epoch != 0 {
		return output.Block.Epoch, true
	}
	return 0, false
}

func outputEpoch(output InstanceOutput) (uint64, bool) {
	var epoch uint64
	if output.Block != nil {
		epoch = output.Block.Epoch
	}
	for _, transition := range output.EpochTransitions {
		if transition != nil && transition.NewEpoch > epoch {
			epoch = transition.NewEpoch
		}
	}
	if epoch == 0 {
		return 0, false
	}
	return epoch, true
}

// isPredecessorTail conservatively purges unlabelled future outputs. When
// domain metadata is present, successor-epoch outputs are retained and only
// predecessor-domain tail is removed.
func isPredecessorTail(candidate, activation InstanceOutput) bool {
	targetEpoch, targetKnown := activationTargetEpoch(activation)
	if !targetKnown {
		return true
	}
	candidateEpoch, candidateKnown := outputEpoch(candidate)
	if !candidateKnown {
		return true
	}
	return candidateEpoch < targetEpoch
}

func normalizeDelivery(delivery OrderedDelivery) (uint64, []byte, InstanceOutput, string) {
	output := delivery.Output
	if output.Rank == 0 && delivery.InstanceOutput.Rank != 0 {
		output = delivery.InstanceOutput
	}
	if output.Rank == 0 && delivery.Entry.Rank != 0 {
		output = delivery.Entry
	}
	rank := delivery.Rank
	if rank == 0 {
		rank = output.Rank
	}
	hash := append([]byte(nil), delivery.Hash...)
	if len(hash) == 0 {
		hash = append([]byte(nil), delivery.OutputHash...)
	}
	if len(hash) == 0 {
		hash = append([]byte(nil), delivery.Digest...)
	}
	if len(hash) == 0 {
		hash = append([]byte(nil), delivery.BlockHash...)
	}
	if len(hash) == 0 {
		hash = orderedOutputHash(output)
	}
	id := delivery.DeliveryID
	if id == "" {
		id = delivery.ReceiptID
	}
	if id == "" && rank != 0 {
		id = orderedDeliveryID(rank, hash)
	}
	return rank, hash, cloneInstanceOutput(output), id
}

func normalizeReceipt(receipt OrderedAckReceipt) (uint64, []byte, InstanceOutput, string) {
	if receipt.Delivery != nil {
		rank, hash, output, id := normalizeDelivery(*receipt.Delivery)
		if receipt.Rank != 0 {
			rank = receipt.Rank
		}
		if len(receipt.Hash) != 0 {
			hash = append([]byte(nil), receipt.Hash...)
		} else if len(receipt.OutputHash) != 0 {
			hash = append([]byte(nil), receipt.OutputHash...)
		} else if len(receipt.Digest) != 0 {
			hash = append([]byte(nil), receipt.Digest...)
		} else if len(receipt.BlockHash) != 0 {
			hash = append([]byte(nil), receipt.BlockHash...)
		}
		if receipt.DeliveryID != "" {
			id = receipt.DeliveryID
		} else if receipt.ReceiptID != "" {
			id = receipt.ReceiptID
		}
		return rank, hash, output, id
	}
	output := receipt.Output
	if output.Rank == 0 && receipt.InstanceOutput.Rank != 0 {
		output = receipt.InstanceOutput
	}
	rank := receipt.Rank
	if rank == 0 {
		rank = output.Rank
	}
	hash := append([]byte(nil), receipt.Hash...)
	if len(hash) == 0 {
		hash = append([]byte(nil), receipt.OutputHash...)
	}
	if len(hash) == 0 {
		hash = append([]byte(nil), receipt.Digest...)
	}
	if len(hash) == 0 {
		hash = append([]byte(nil), receipt.BlockHash...)
	}
	if len(hash) == 0 {
		hash = orderedOutputHash(output)
	}
	id := receipt.DeliveryID
	if id == "" {
		id = receipt.ReceiptID
	}
	return rank, hash, cloneInstanceOutput(output), id
}

func receiptMetadata(receipt OrderedAckReceipt) (executor, activation, cut, gbcCommit, transition []byte, disposition, executorReceiptDisposition string) {
	metadata := receipt
	if receipt.Delivery != nil {
		inner := receipt.Delivery.Receipt
		if len(metadata.ExecutorReceiptDigest) == 0 {
			metadata.ExecutorReceiptDigest = inner.ExecutorReceiptDigest
		}
		if len(metadata.ActivationRecordDigest) == 0 {
			metadata.ActivationRecordDigest = inner.ActivationRecordDigest
		}
		if len(metadata.LaneCutDigest) == 0 {
			metadata.LaneCutDigest = inner.LaneCutDigest
		}
		if len(metadata.GBCCommitDigest) == 0 {
			metadata.GBCCommitDigest = inner.GBCCommitDigest
		}
		if len(metadata.TransitionDigest) == 0 {
			metadata.TransitionDigest = inner.TransitionDigest
		}
		if metadata.Disposition == "" {
			metadata.Disposition = inner.Disposition
		}
		if metadata.ReceiptDisposition == "" {
			metadata.ReceiptDisposition = inner.ReceiptDisposition
		}
		if metadata.ExecutorReceiptDisposition == "" {
			metadata.ExecutorReceiptDisposition = inner.ExecutorReceiptDisposition
		}
	}
	if metadata.NoOpReceipt != nil {
		if len(metadata.ExecutorReceiptDigest) == 0 {
			metadata.ExecutorReceiptDigest = metadata.NoOpReceipt.ExecutorReceipt.ReceiptDigest
		}
		if metadata.Disposition == "" {
			metadata.Disposition = string(metadata.NoOpReceipt.ExecutorReceipt.Disposition)
		}
		if metadata.ReceiptDisposition == "" {
			metadata.ReceiptDisposition = string(metadata.NoOpReceipt.ExecutorReceipt.Disposition)
		}
		if metadata.ExecutorReceiptDisposition == "" {
			metadata.ExecutorReceiptDisposition = string(metadata.NoOpReceipt.ExecutorReceipt.Disposition)
		}
	}
	return append([]byte(nil), metadata.ExecutorReceiptDigest...),
		append([]byte(nil), metadata.ActivationRecordDigest...),
		append([]byte(nil), metadata.LaneCutDigest...),
		append([]byte(nil), metadata.GBCCommitDigest...),
		append([]byte(nil), metadata.TransitionDigest...), metadata.Disposition,
		metadata.ExecutorReceiptDisposition
}

func receiptDispositionFromReceipt(receipt OrderedAckReceipt) (string, error) {
	ackDisposition := normalizeOrderedDisposition(receipt.Disposition)
	receiptDisposition := normalizeOrderedDisposition(receipt.ReceiptDisposition)
	executorReceiptDisposition := normalizeOrderedDisposition(receipt.ExecutorReceiptDisposition)
	if receiptDisposition != "" && executorReceiptDisposition != "" && receiptDisposition != executorReceiptDisposition {
		return "", fmt.Errorf("receipt disposition %q differs from executor receipt disposition %q", receiptDisposition, executorReceiptDisposition)
	}
	if receiptDisposition == "" {
		receiptDisposition = executorReceiptDisposition
	}
	if receipt.Delivery != nil {
		inner := receipt.Delivery.Receipt
		innerDisposition := normalizeOrderedDisposition(inner.ReceiptDisposition)
		innerExecutorDisposition := normalizeOrderedDisposition(inner.ExecutorReceiptDisposition)
		if innerDisposition != "" && innerExecutorDisposition != "" && innerDisposition != innerExecutorDisposition {
			return "", fmt.Errorf("embedded receipt disposition %q differs from embedded executor receipt disposition %q", innerDisposition, innerExecutorDisposition)
		}
		if innerDisposition == "" {
			innerDisposition = innerExecutorDisposition
		}
		if innerDisposition == "" {
			// Older delivery values carried the executor receipt disposition in
			// the only available Disposition field.
			innerDisposition = normalizeOrderedDisposition(inner.Disposition)
		}
		if receiptDisposition != "" && innerDisposition != "" && receiptDisposition != innerDisposition {
			return "", fmt.Errorf("receipt disposition %q differs from embedded receipt disposition %q", receiptDisposition, innerDisposition)
		}
		if receiptDisposition == "" {
			receiptDisposition = innerDisposition
		}
		if ackDisposition != "" && innerDisposition != "" && ackDisposition != innerDisposition {
			return "", fmt.Errorf("ACK disposition %q differs from embedded receipt disposition %q", ackDisposition, innerDisposition)
		}
		if executorReceiptDisposition != "" && innerDisposition != "" && executorReceiptDisposition != innerDisposition {
			return "", fmt.Errorf("executor receipt disposition %q differs from embedded receipt disposition %q", executorReceiptDisposition, innerDisposition)
		}
	}
	if receiptDisposition != "" && ackDisposition != "" && receiptDisposition != ackDisposition {
		return "", fmt.Errorf("ACK disposition %q differs from receipt disposition %q", ackDisposition, receiptDisposition)
	}
	if receiptDisposition == "" {
		receiptDisposition = ackDisposition
	}
	if executorReceiptDisposition != "" && receiptDisposition != "" && executorReceiptDisposition != receiptDisposition {
		return "", fmt.Errorf("receipt disposition %q differs from executor receipt disposition %q", receiptDisposition, executorReceiptDisposition)
	}
	return receiptDisposition, nil
}

func normalizeOrderedDisposition(disposition string) string {
	if disposition == "nil" {
		return string(ReceiptDispositionDeterministicNoOp)
	}
	return disposition
}

func isOrderedNoOpOutput(output InstanceOutput) bool {
	return output.IsNil || (output.Block == nil && len(output.EpochTransitions) == 0 && output.Rank != 0 && len(output.BlockHash) == 0)
}

func durableNoOpExecutorReceiptDigest(rank uint64, hash []byte) []byte {
	transcript := make([]byte, 0, len("evolvbft/durable-no-op-receipt/v2")+16+len(hash))
	transcript = append(transcript, []byte("evolvbft/durable-no-op-receipt/v2")...)
	for shift := uint(56); ; shift -= 8 {
		transcript = append(transcript, byte(rank>>shift))
		if shift == 0 {
			break
		}
	}
	transcript = append(transcript, hash...)
	digest := sha256.Sum256(transcript)
	return append([]byte(nil), digest[:]...)
}

func durableNoOpOutputDigest(numInstances, rank uint64) []byte {
	if numInstances == 0 {
		numInstances = 1
	}
	return ComputeOrderedNoOpHash(rank, rank%numInstances, rank/numInstances)
}

func cloneInstanceOutput(output InstanceOutput) InstanceOutput {
	copyOutput := output
	copyOutput.BlockHash = append([]byte(nil), output.BlockHash...)
	if output.EpochTransitions != nil {
		copyOutput.EpochTransitions = append([]*types.EpochTransition(nil), output.EpochTransitions...)
	}
	return copyOutput
}

func cloneOrderedAckReceipt(receipt OrderedAckReceipt) OrderedAckReceipt {
	copyReceipt := receipt
	copyReceipt.Hash = append([]byte(nil), receipt.Hash...)
	copyReceipt.OutputHash = append([]byte(nil), receipt.OutputHash...)
	copyReceipt.Digest = append([]byte(nil), receipt.Digest...)
	copyReceipt.BlockHash = append([]byte(nil), receipt.BlockHash...)
	copyReceipt.ExecutorReceiptDigest = append([]byte(nil), receipt.ExecutorReceiptDigest...)
	copyReceipt.ActivationRecordDigest = append([]byte(nil), receipt.ActivationRecordDigest...)
	copyReceipt.LaneCutDigest = append([]byte(nil), receipt.LaneCutDigest...)
	copyReceipt.GBCCommitDigest = append([]byte(nil), receipt.GBCCommitDigest...)
	copyReceipt.TransitionDigest = append([]byte(nil), receipt.TransitionDigest...)
	if receipt.NoOpReceipt != nil {
		noOp := receipt.NoOpReceipt.normalized()
		copyReceipt.NoOpReceipt = &noOp
	}
	copyReceipt.InstanceOutput = cloneInstanceOutput(receipt.InstanceOutput)
	copyReceipt.Output = cloneInstanceOutput(receipt.Output)
	if receipt.Delivery != nil {
		copyDelivery := cloneOrderedDelivery(*receipt.Delivery)
		copyReceipt.Delivery = &copyDelivery
	}
	return copyReceipt
}

func cloneOrderedNoOpReceipt(receipt *OrderedNoOpReceipt) *OrderedNoOpReceipt {
	if receipt == nil {
		return nil
	}
	copyReceipt := receipt.normalized()
	return &copyReceipt
}

func orderedNoOpReceiptEqual(left, right *OrderedNoOpReceipt) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	leftCopy, rightCopy := left.normalized(), right.normalized()
	return leftCopy.FormatVersion == rightCopy.FormatVersion &&
		leftCopy.Rank == rightCopy.Rank &&
		leftCopy.InstanceID == rightCopy.InstanceID &&
		leftCopy.LocalHeight == rightCopy.LocalHeight &&
		bytes.Equal(leftCopy.NoOpHash, rightCopy.NoOpHash) &&
		bytes.Equal(leftCopy.DeliveredBlockHash, rightCopy.DeliveredBlockHash) &&
		bytes.Equal(leftCopy.PreStateRoot, rightCopy.PreStateRoot) &&
		bytes.Equal(leftCopy.PostStateRoot, rightCopy.PostStateRoot) &&
		leftCopy.ReasonCode == rightCopy.ReasonCode &&
		bytes.Equal(leftCopy.ApplicationReceiptDigest, rightCopy.ApplicationReceiptDigest) &&
		receiptsEqual(leftCopy.ExecutorReceipt, rightCopy.ExecutorReceipt)
}

func cloneOrderedDelivery(delivery OrderedDelivery) OrderedDelivery {
	copyDelivery := delivery
	copyDelivery.InstanceOutput = cloneInstanceOutput(delivery.InstanceOutput)
	copyDelivery.Output = cloneInstanceOutput(delivery.Output)
	copyDelivery.Entry = cloneInstanceOutput(delivery.Entry)
	copyDelivery.Hash = append([]byte(nil), delivery.Hash...)
	copyDelivery.OutputHash = append([]byte(nil), delivery.OutputHash...)
	copyDelivery.Digest = append([]byte(nil), delivery.Digest...)
	copyDelivery.BlockHash = append([]byte(nil), delivery.BlockHash...)
	copyDelivery.Receipt = cloneOrderedAckReceipt(delivery.Receipt)
	return copyDelivery
}

func errorString(cause error) string {
	if cause == nil {
		return ""
	}
	return cause.Error()
}

func (o *GlobalOrderer) replay(records []GlobalOrdererWALRecord) error {
	for _, record := range records {
		switch record.Event {
		case "init":
			if record.NumInstances == 0 {
				return errors.New("hotstuff: global orderer init record has zero instances")
			}
			if o.ackContractMode == AckContractDurableV2 || o.ackContractMode == AckContractDurableV3 {
				// Strict durable replay is bound to the constructor's immutable
				// instance geometry. Adopting a WAL-provided count or initial rank
				// would let a stale/disjoint orderer view rewrite the global rank
				// mapping before the ACK contract is checked.
				if record.NumInstances != o.numInstances || record.InitialRank != record.NumInstances {
					return fmt.Errorf("%w: durable V2 init has instances=%d initial-rank=%d, want instances=%d initial-rank=%d", ErrGlobalOrdererContractMismatch, record.NumInstances, record.InitialRank, o.numInstances, o.numInstances)
				}
			}
			o.numInstances = record.NumInstances
			if o.nextRank == 0 || o.nextRank == 1 {
				o.nextRank = record.InitialRank
			}
		case "submitted":
			if record.Output == nil {
				return errors.New("hotstuff: submitted WAL record has no output")
			}
			output := cloneInstanceOutput(*record.Output)
			hash := append([]byte(nil), record.Hash...)
			if len(hash) == 0 {
				hash = orderedOutputHash(output)
			}
			if previous, exists := o.knownHash[record.Rank]; exists && !bytes.Equal(previous, hash) {
				return fmt.Errorf("%w: replay rank %d", ErrGlobalOrdererConflict, record.Rank)
			}
			o.knownHash[record.Rank] = append([]byte(nil), hash...)
			if record.Rank >= o.nextRank && (o.fenceRank == 0 || record.Rank >= o.fenceRank) && !o.acked[record.Rank] {
				o.pending[record.Rank] = output
				o.pendingHash[record.Rank] = append([]byte(nil), hash...)
			}
		case "delivered":
			if record.Rank == 0 || record.Rank != o.nextRank {
				return fmt.Errorf("%w: replay delivery rank %d does not match next rank %d", ErrGlobalOrdererConflict, record.Rank, o.nextRank)
			}
			output, exists := o.pending[record.Rank]
			if !exists {
				if o.acked[record.Rank] {
					return fmt.Errorf("hotstuff: delivered WAL follows acknowledgement at rank %d", record.Rank)
				}
				return fmt.Errorf("hotstuff: delivered WAL has no submitted rank %d", record.Rank)
			}
			if previous, exists := o.knownHash[record.Rank]; exists && !bytes.Equal(previous, record.Hash) {
				return fmt.Errorf("%w: replay delivery rank %d", ErrGlobalOrdererConflict, record.Rank)
			}
			if pendingHash := o.pendingHash[record.Rank]; len(pendingHash) == 0 || !bytes.Equal(pendingHash, record.Hash) {
				return fmt.Errorf("%w: replay delivery digest does not match submitted rank %d", ErrGlobalOrdererConflict, record.Rank)
			}
			if o.inFlight != nil && (o.inFlight.rank != record.Rank || !bytes.Equal(o.inFlight.hash, record.Hash)) {
				return fmt.Errorf("%w: WAL contains two in-flight deliveries", ErrGlobalOrdererConflict)
			}
			delivery := newOrderedDelivery(record.Rank, record.Hash, output)
			o.inFlight = &orderedInFlight{rank: record.Rank, hash: append([]byte(nil), record.Hash...), output: output, deliveryID: delivery.DeliveryID}
			o.inFlightRecovered = true
		case "retry_transient":
			if o.inFlight != nil {
				if o.inFlight.rank != record.Rank || !bytes.Equal(o.inFlight.hash, record.Hash) {
					return errors.New("hotstuff: retry WAL does not match in-flight delivery")
				}
				o.inFlight = nil
				o.inFlightRecovered = false
			}
		case "fence_recovery":
			if o.fenceRank == 0 || record.Rank < o.fenceRank {
				o.fenceRank = record.Rank
				o.fenceHash = append([]byte(nil), record.Hash...)
			}
			if o.recoveryFence && (o.recoveryRank != record.Rank || !bytes.Equal(o.recoveryHash, record.Hash)) {
				return fmt.Errorf("%w: conflicting recovery fence at rank %d", ErrGlobalOrdererConflict, record.Rank)
			}
			o.recoveryFence = true
			o.recoveryRank = record.Rank
			o.recoveryHash = append([]byte(nil), record.Hash...)
			o.recoveryFenceErr = fmt.Errorf("%w: %s (rank %d, hash %s)", ErrGlobalOrdererFenced, record.Cause, record.Rank, hex.EncodeToString(record.Hash))
			if o.inFlight != nil && o.inFlight.rank == record.Rank && bytes.Equal(o.inFlight.hash, record.Hash) {
				o.inFlight = nil
				o.inFlightRecovered = false
			}
		case "fence_cut":
			if record.Rank == 0 || len(record.Hash) == 0 {
				return fmt.Errorf("%w: replay activation fence has incomplete rank/hash", ErrGlobalOrdererConflict)
			}
			if record.CutRank < record.Rank {
				return ErrGlobalOrdererInvalidCut
			}
			fenceRank := record.Rank
			if fenceRank == 0 {
				fenceRank = record.CutRank
			}
			if previous, exists := o.activationFences[fenceRank]; exists {
				if !bytes.Equal(previous, record.Hash) || o.activationCuts[fenceRank] != record.CutRank {
					return fmt.Errorf("%w: replay activation fence rank %d differs from durable fence", ErrGlobalOrdererConflict, fenceRank)
				}
			}
			if o.inFlight == nil || o.inFlight.rank != fenceRank || !bytes.Equal(o.inFlight.hash, record.Hash) {
				return fmt.Errorf("%w: replay activation fence does not match in-flight delivery at rank %d", ErrGlobalOrdererConflict, fenceRank)
			}
			if o.fenceRank != 0 && !(o.fenceRank == fenceRank && bytes.Equal(o.fenceHash, record.Hash) && o.activationCuts[fenceRank] == record.CutRank) {
				if !o.acked[o.fenceRank] || fenceRank <= o.fenceRank {
					return fmt.Errorf("%w: replay activation fence crosses an unacknowledged or non-monotone cut", ErrGlobalOrdererConflict)
				}
				if record.CutRank < o.cutRank {
					return fmt.Errorf("%w: replay activation cut rank regresses from %d to %d", ErrGlobalOrdererConflict, o.cutRank, record.CutRank)
				}
			}
			if record.Output != nil {
				fenceOutput := cloneInstanceOutput(*record.Output)
				if fenceOutput.Rank != 0 && fenceOutput.Rank != fenceRank {
					return fmt.Errorf("%w: replay activation fence output rank mismatch", ErrGlobalOrdererConflict)
				}
				if outputHash := orderedOutputHash(fenceOutput); len(outputHash) != 0 && !bytes.Equal(outputHash, record.Hash) {
					return fmt.Errorf("%w: replay activation fence output digest mismatch", ErrGlobalOrdererConflict)
				}
			}
			o.activationFences[fenceRank] = append([]byte(nil), record.Hash...)
			o.activationCuts[fenceRank] = record.CutRank
			o.fenceRank = fenceRank
			o.fenceHash = append([]byte(nil), record.Hash...)
			o.cutRank = record.CutRank
			if o.inFlight != nil && o.inFlight.rank == fenceRank && bytes.Equal(o.inFlight.hash, record.Hash) {
				o.inFlight.cutRank = record.CutRank
			}
			fenceOutput := InstanceOutput{}
			if record.Output != nil {
				fenceOutput = cloneInstanceOutput(*record.Output)
			} else if o.inFlight != nil {
				fenceOutput = cloneInstanceOutput(o.inFlight.output)
			}
			for pendingRank, pendingOutput := range o.pending {
				if pendingRank > fenceRank && isPredecessorTail(pendingOutput, fenceOutput) {
					delete(o.pending, pendingRank)
					delete(o.pendingHash, pendingRank)
				}
			}
		case "acked":
			if record.Rank == 0 || len(record.Hash) == 0 {
				return fmt.Errorf("%w: replay acknowledgement has incomplete rank/hash", ErrGlobalOrdererConflict)
			}
			hash := append([]byte(nil), record.Hash...)
			var noOpReceipt *OrderedNoOpReceipt
			if record.NoOpReceipt != nil && o.ackContractMode == AckContractDurableV3 {
				validated, err := record.NoOpReceipt.validate()
				if err != nil {
					return fmt.Errorf("%w: %v", ErrGlobalOrdererNoOpReceipt, err)
				}
				noOpReceipt = &validated
			}
			metadataNoOpReceipt := noOpReceipt
			metadata := newOrderedAckMetadata(record.ExecutorReceiptDigest, record.ActivationRecordDigest, record.LaneCutDigest, record.GBCCommitDigest, record.TransitionDigest, record.Disposition, record.ReceiptDisposition, record.ExecutorReceiptDisposition, metadataNoOpReceipt, false)
			if previous, exists := o.knownHash[record.Rank]; exists && !bytes.Equal(previous, hash) {
				return fmt.Errorf("%w: replay acknowledgement rank %d", ErrGlobalOrdererConflict, record.Rank)
			}
			fenceHash, activationFence := o.activationFences[record.Rank]
			metadata.activationFence = activationFence
			if activationFence && !bytes.Equal(fenceHash, hash) {
				return fmt.Errorf("%w: replay acknowledgement does not match activation fence at rank %d", ErrGlobalOrdererConflict, record.Rank)
			}
			if o.acked[record.Rank] {
				if !bytes.Equal(o.ackedHash[record.Rank], hash) {
					return fmt.Errorf("%w: duplicate acknowledgement rank %d", ErrGlobalOrdererConflict, record.Rank)
				}
				if expected, exists := o.ackedMeta[record.Rank]; exists && !expected.equal(metadata) {
					return fmt.Errorf("%w: duplicate acknowledgement metadata rank %d", ErrGlobalOrdererConflict, record.Rank)
				}
				continue
			}
			if o.inFlight == nil || o.inFlight.rank != record.Rank || !bytes.Equal(o.inFlight.hash, hash) {
				return fmt.Errorf("%w: acknowledgement WAL does not match in-flight delivery", ErrGlobalOrdererConflict)
			}
			if record.Rank != o.nextRank {
				return fmt.Errorf("%w: replay acknowledgement rank %d does not match next rank %d", ErrGlobalOrdererConflict, record.Rank, o.nextRank)
			}
			output, exists := o.pending[record.Rank]
			if !exists && record.Output != nil {
				output, exists = cloneInstanceOutput(*record.Output), true
			}
			if !exists {
				return fmt.Errorf("hotstuff: acknowledgement WAL has no output rank %d", record.Rank)
			}
			noOp := isOrderedNoOpOutput(output)
			substitutedNoOp := o.ackContractMode == AckContractDurableV3 && noOpReceipt != nil && len(noOpReceipt.DeliveredBlockHash) != 0
			if o.ackContractMode == AckContractDurableV3 && (noOp || substitutedNoOp) {
				if noOpReceipt == nil {
					return ErrGlobalOrdererNoOpReceipt
				}
				deliveredHash := noOpReceipt.NoOpHash
				if len(noOpReceipt.DeliveredBlockHash) != 0 {
					deliveredHash = noOpReceipt.DeliveredBlockHash
				}
				if noOpReceipt.Rank != record.Rank || !bytes.Equal(deliveredHash, hash) {
					return fmt.Errorf("%w: %v", ErrGlobalOrdererNoOpReceipt, ErrOrderedNoOpReceiptConflict)
				}
				if noOp {
					if output.Rank != 0 && (output.Rank != noOpReceipt.Rank || output.InstanceID != noOpReceipt.InstanceID || output.LocalHeight != noOpReceipt.LocalHeight) {
						return fmt.Errorf("%w: no-op output coordinates differ from terminal receipt", ErrGlobalOrdererNoOpReceipt)
					}
				} else {
					outputHash := orderedOutputHash(output)
					if len(outputHash) == 0 || !bytes.Equal(outputHash, hash) {
						return fmt.Errorf("%w: substituted no-op output differs from delivered hash", ErrGlobalOrdererNoOpReceipt)
					}
				}
				noOpDisposition := string(noOpReceipt.ExecutorReceipt.Disposition)
				if !bytes.Equal(record.ExecutorReceiptDigest, noOpReceipt.ExecutorReceipt.ReceiptDigest) || record.Disposition != noOpDisposition || record.ReceiptDisposition != noOpDisposition || record.ExecutorReceiptDisposition != noOpDisposition {
					return ErrGlobalOrdererDispositionMismatch
				}
			} else if o.ackContractMode == AckContractDurableV3 && !noOp && noOpReceipt != nil {
				return ErrGlobalOrdererReceipt
			}
			activationRequired := activationFence || len(output.EpochTransitions) > 0 || len(record.ActivationRecordDigest) != 0 || len(record.LaneCutDigest) != 0 || len(record.GBCCommitDigest) != 0 || len(record.TransitionDigest) != 0
			if activationRequired && !activationFence {
				return ErrGlobalOrdererInvalidCut
			}
			if o.ackContractMode == AckContractDurableV2 || o.ackContractMode == AckContractDurableV3 {
				if len(record.ExecutorReceiptDigest) == 0 || record.Disposition == "" || record.ReceiptDisposition == "" {
					return ErrGlobalOrdererMissingReceipt
				}
				if record.ReceiptDisposition != record.Disposition {
					return ErrGlobalOrdererDispositionMismatch
				}
				if record.ExecutorReceiptDisposition != "" && record.ExecutorReceiptDisposition != record.ReceiptDisposition {
					return ErrGlobalOrdererDispositionMismatch
				}
				if o.ackContractMode == AckContractDurableV3 && record.ExecutorReceiptDisposition == "" {
					return ErrGlobalOrdererMissingReceipt
				}
				if activationRequired && (len(record.ActivationRecordDigest) == 0 || len(record.LaneCutDigest) == 0) {
					return ErrGlobalOrdererMissingReceipt
				}
				if o.ackContractMode == AckContractDurableV3 && activationRequired && (len(record.GBCCommitDigest) == 0 || len(record.TransitionDigest) == 0) {
					return ErrGlobalOrdererMissingReceipt
				}
				if o.ackContractMode == AckContractDurableV3 && !activationRequired && (len(record.GBCCommitDigest) != 0 || len(record.TransitionDigest) != 0) {
					return ErrGlobalOrdererReceipt
				}
			}
			delete(o.pending, record.Rank)
			delete(o.pendingHash, record.Rank)
			o.acked[record.Rank] = true
			o.ackedHash[record.Rank] = append([]byte(nil), hash...)
			o.ackedMeta[record.Rank] = metadata
			o.knownHash[record.Rank] = append([]byte(nil), hash...)
			o.log = append(o.log, output)
			o.emitted++
			if output.IsNil {
				o.nilled++
			}
			o.inFlight = nil
			o.inFlightRecovered = false
			if record.Rank >= o.nextRank {
				o.nextRank = record.Rank + 1
			}
		case "conflict":
			o.failClosed = true
			o.failClosedErr = fmt.Errorf("%w: %s", ErrGlobalOrdererConflict, record.Cause)
		default:
			return fmt.Errorf("hotstuff: unknown global orderer WAL event %q", record.Event)
		}
	}
	return nil
}
