package hotstuff

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// The resolver authenticates original configuration bytes against deployment
// authority held by the receiver. Configuration bytes never choose that trust.
type ReferenceSnapshotConfigResolver func([]byte, types.SigningDomain) (ReferenceConfig, ReferencePolicy, error)

type ReferenceSnapshotRecord struct {
	Receipt       ApplicationReceipt
	OriginalEntry []byte
}

type ReferenceSnapshotEpoch struct {
	Domain        types.SigningDomain
	Configuration []byte
	Records       []ReferenceSnapshotRecord
}

// Epochs contain original journal transitions, not just a claimed final root.
// All epochs are replayed from the authenticated origin. Each successor keeps
// the complete parent state and resets only its local business cursor.
type ReferenceBusinessSnapshot struct {
	Version             uint64
	Epochs              []ReferenceSnapshotEpoch
	State               ReferenceState
	TargetConfiguration []byte
}

type referenceSnapshotSupport struct {
	domain        types.SigningDomain
	configuration []byte
	initial       *referenceMachine
	resolve       ReferenceSnapshotConfigResolver
}

type referenceSnapshotReplay struct {
	state    ReferenceState
	machine  *referenceMachine
	epochs   []ReferenceSnapshotEpoch
	receipts map[uint64]ApplicationReceipt
	inputs   map[uint64][]byte
}

// ConfigureReferenceSnapshots is a startup-only binding of the origin and
// authenticated configuration resolver. It cannot replace a live authority.
func (a *FileDurableApplication) ConfigureReferenceSnapshots(domain types.SigningDomain, configuration []byte, resolver ReferenceSnapshotConfigResolver) error {
	if a == nil || a.reference == nil || resolver == nil || len(configuration) == 0 {
		return errors.New("hotstuff: reference snapshot authority is incomplete")
	}
	config, policy, err := resolver(append([]byte(nil), configuration...), domain)
	if err != nil {
		return err
	}
	machine, err := newReferenceMachine(config, policy)
	if err != nil {
		return err
	}
	if !bytes.Equal(machine.digest, a.reference.digest) {
		return errors.New("hotstuff: reference snapshot origin differs from the configured application")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.loaded || a.referenceSnapshots != nil {
		return errors.New("hotstuff: reference snapshot authority is already configured or in use")
	}
	a.referenceSnapshots = &referenceSnapshotSupport{domain, append([]byte(nil), configuration...), machine, resolver}
	a.resetReferenceLocked()
	return nil
}

func referenceSeedState(parent ReferenceState) ReferenceState {
	seed := referenceClone(parent)
	seed.Cursor = 0
	return seed
}

func decodeReferenceBusinessSnapshot(raw []byte) (ReferenceBusinessSnapshot, error) {
	var payload ReferenceBusinessSnapshot
	if len(raw) == 0 || len(raw) > 64<<20 {
		return payload, errors.New("hotstuff: reference snapshot payload is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return payload, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return payload, errors.New("hotstuff: reference snapshot has trailing input")
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(raw, canonical) || payload.Version != 1 || len(payload.Epochs) == 0 {
		return payload, errors.New("hotstuff: reference snapshot is noncanonical or has an unsupported version")
	}
	return payload, nil
}

func (a *FileDurableApplication) replayReferenceSnapshot(snapshot reconfig.StateSnapshot) (referenceSnapshotReplay, error) {
	var replay referenceSnapshotReplay
	if a == nil || a.referenceSnapshots == nil || snapshot.PayloadFormat != reconfig.ReferenceBusinessSnapshotV1 {
		return replay, errors.New("hotstuff: authenticated reference snapshot support is unavailable")
	}
	payload, err := decodeReferenceBusinessSnapshot(snapshot.Payload)
	if err != nil {
		return replay, err
	}
	authority := a.referenceSnapshots
	first := payload.Epochs[0]
	if first.Domain != authority.domain || !bytes.Equal(first.Configuration, authority.configuration) {
		return replay, errors.New("hotstuff: reference snapshot has a different authenticated origin")
	}
	working := &FileDurableApplication{receipts: make(map[uint64]ApplicationReceipt), referenceInputs: make(map[uint64][]byte)}
	for index, epoch := range payload.Epochs {
		if index > 0 && !epoch.Domain.IsSuccessorOf(payload.Epochs[index-1].Domain) {
			return replay, errors.New("hotstuff: reference snapshot mixes parent domains")
		}
		config, policy, err := authority.resolve(append([]byte(nil), epoch.Configuration...), epoch.Domain)
		if err != nil {
			return replay, err
		}
		machine, err := newReferenceMachine(config, policy)
		if err != nil {
			return replay, err
		}
		working.reference = machine
		if index == 0 {
			working.business = machine.initial()
		} else {
			working.business = referenceSeedState(working.business)
		}
		for _, record := range epoch.Records {
			receipt, err := record.Receipt.validate()
			if err != nil {
				return replay, err
			}
			frame := durableApplicationFrame{Version: 2, OriginalEntry: record.OriginalEntry, ContextDigest: machine.digest}
			expected := referenceClone(working.business)
			if receipt.Status == ApplicationReceiptCommitted {
				expected, err = machine.apply(expected, receipt.BlockHash, record.OriginalEntry)
				if err != nil {
					return replay, err
				}
			}
			frame.Business = &expected
			if err := working.loadReferenceFrameLocked(frame, receipt); err != nil {
				return replay, fmt.Errorf("hotstuff: snapshot original journal replay: %w", err)
			}
			working.receipts[receipt.Rank] = cloneApplicationReceipt(receipt)
		}
		for _, receipt := range working.receipts {
			if !applicationReceiptTerminal(receipt.Status) {
				return replay, errors.New("hotstuff: snapshot crosses an unfinished original task")
			}
		}
	}
	last := payload.Epochs[len(payload.Epochs)-1]
	if last.Domain != snapshot.OldDomain || !reflect.DeepEqual(working.business, payload.State) || !bytes.Equal(working.business.Root, snapshot.StateRoot) {
		return replay, errors.New("hotstuff: reference snapshot parent, complete state or business root disagrees with original replay")
	}
	if !snapshot.NewDomain.IsSuccessorOf(last.Domain) {
		return replay, errors.New("hotstuff: reference snapshot target is not the exact successor")
	}
	config, policy, err := authority.resolve(append([]byte(nil), payload.TargetConfiguration...), snapshot.NewDomain)
	if err != nil {
		return replay, err
	}
	target, err := newReferenceMachine(config, policy)
	if err != nil {
		return replay, err
	}
	epochs := referenceClone(payload.Epochs)
	epochs = append(epochs, ReferenceSnapshotEpoch{Domain: snapshot.NewDomain, Configuration: append([]byte(nil), payload.TargetConfiguration...)})
	return referenceSnapshotReplay{referenceSeedState(working.business), target, epochs, working.receipts, working.referenceInputs}, nil
}

func (a *FileDurableApplication) ValidateStateSnapshot(snapshot reconfig.StateSnapshot) error {
	_, err := a.replayReferenceSnapshot(snapshot)
	return err
}

// ExportReferenceStateSnapshot keeps every original task and journal phase.
// The caller supplies the already fixed transition context; this operation
// does not issue a certificate or select a new successor.
func (a *FileDurableApplication) ExportReferenceStateSnapshot(binding reconfig.StateSnapshot, targetConfiguration []byte) (reconfig.StateSnapshot, error) {
	if a == nil || a.referenceSnapshots == nil {
		return binding, errors.New("hotstuff: reference snapshot authority is unavailable")
	}
	err := a.withLockedJournal(false, func(bool) error {
		payload := ReferenceBusinessSnapshot{Version: 1, Epochs: referenceClone(a.referenceEpochs), State: referenceClone(a.business), TargetConfiguration: append([]byte(nil), targetConfiguration...)}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		binding.PayloadFormat, binding.Payload, binding.StateRoot = reconfig.ReferenceBusinessSnapshotV1, raw, append([]byte(nil), a.business.Root...)
		return binding.ValidateWithApplication(a)
	})
	return binding, err
}

func (a *FileDurableApplication) referenceSnapshotPrefixCompatible(replay referenceSnapshotReplay) error {
	if len(a.referenceEpochs) >= len(replay.epochs) {
		return errors.New("hotstuff: snapshot cannot replace the active or a newer business domain")
	}
	for index, epoch := range a.referenceEpochs {
		remote := replay.epochs[index]
		if epoch.Domain != remote.Domain || !bytes.Equal(epoch.Configuration, remote.Configuration) || len(epoch.Records) > len(remote.Records) {
			return errors.New("hotstuff: reference snapshot changes the local authenticated history")
		}
		for record := range epoch.Records {
			if !reflect.DeepEqual(epoch.Records[record], remote.Records[record]) {
				return errors.New("hotstuff: reference snapshot changes an original journal transition")
			}
		}
	}
	for rank, old := range a.receipts {
		next, exists := replay.receipts[rank]
		if !exists || !bytes.Equal(old.ReceiptDigest, next.ReceiptDigest) || !bytes.Equal(a.referenceInputs[rank], replay.inputs[rank]) {
			return errors.New("hotstuff: reference snapshot would discard or overwrite an original local task")
		}
	}
	return nil
}

func (a *FileDurableApplication) adoptReferenceSnapshotLocked(snapshot reconfig.StateSnapshot, replay referenceSnapshotReplay) {
	a.reference, a.business, a.referenceEpochs = replay.machine, referenceClone(replay.state), referenceClone(replay.epochs)
	a.receipts, a.referenceInputs = replay.receipts, replay.inputs
	digest := reconfig.StateSnapshotDigest(snapshot)
	a.referenceInstalls[digest] = referenceClone(snapshot)
}

func (a *FileDurableApplication) loadReferenceSeedLocked(frame durableApplicationFrame) error {
	if frame.Version != 3 || frame.Snapshot == nil || frame.Business != nil || len(frame.OriginalEntry) != 0 || len(frame.ContextDigest) != 0 || !reflect.DeepEqual(frame.Receipt, ApplicationReceipt{}) {
		return errors.New("hotstuff: invalid reference snapshot journal frame")
	}
	if err := frame.Snapshot.ValidateWithApplication(a); err != nil {
		return err
	}
	replay, err := a.replayReferenceSnapshot(*frame.Snapshot)
	if err != nil {
		return err
	}
	if err := a.referenceSnapshotPrefixCompatible(replay); err != nil {
		return err
	}
	a.adoptReferenceSnapshotLocked(*frame.Snapshot, replay)
	return nil
}

func (a *FileDurableApplication) InstallStateSnapshot(snapshot reconfig.StateSnapshot) error {
	if err := snapshot.ValidateWithApplication(a); err != nil {
		return err
	}
	replay, err := a.replayReferenceSnapshot(snapshot)
	if err != nil {
		return err
	}
	// Reject deterministic conflicts before creating a first journal. The write
	// lease repeats the checks, so this read grants no installation authority.
	if err := a.withLockedJournal(false, func(bool) error {
		if prior, exists := a.referenceInstalls[reconfig.StateSnapshotDigest(snapshot)]; exists {
			if !reflect.DeepEqual(prior, snapshot) {
				return errors.New("hotstuff: conflicting repeated reference snapshot")
			}
			return nil
		}
		return a.referenceSnapshotPrefixCompatible(replay)
	}); err != nil {
		return err
	}
	return a.withLockedJournal(true, func(created bool) error {
		digest := reconfig.StateSnapshotDigest(snapshot)
		if prior, exists := a.referenceInstalls[digest]; exists {
			if !reflect.DeepEqual(prior, snapshot) {
				return errors.New("hotstuff: conflicting repeated reference snapshot")
			}
			return nil // current successor effects are preserved, never reseeded
		}
		if a.sequence == ^uint64(0) {
			return errors.New("hotstuff: reference snapshot journal sequence exhausted")
		}
		if err := a.referenceSnapshotPrefixCompatible(replay); err != nil {
			return err
		}
		sequence := a.sequence + 1
		payload := durableApplicationPayload{Sequence: sequence, Version: 3, Snapshot: &snapshot}
		canonical, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		checksum := sha256.Sum256(canonical)
		frame := durableApplicationFrame{Sequence: sequence, Version: 3, Snapshot: &snapshot, ChecksumHex: hex.EncodeToString(checksum[:])}
		encoded, err := json.Marshal(frame)
		if err != nil {
			return err
		}
		file, err := os.OpenFile(a.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := file.Write(append(encoded, '\n'))
		if writeErr == nil {
			writeErr = file.Sync()
		}
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return err
		}
		if created {
			if err := a.syncFirstFrameDirectoryChainLocked(); err != nil {
				return err
			}
		}
		a.adoptReferenceSnapshotLocked(snapshot, replay)
		a.sequence = sequence
		a.prefixDigest = a.computePrefixDigestLocked()
		return nil
	})
}

func (e *Executor) ReferenceStateSnapshotApplication() (reconfig.StateSnapshotApplication, error) {
	if e == nil {
		return nil, ErrDurableApplicationRequired
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	app, ok := e.durableApplication.(*FileDurableApplication)
	if !ok || app.referenceSnapshots == nil {
		return nil, errors.New("hotstuff: executor has no configured reference snapshot application")
	}
	return app, nil
}
