package hotstuff

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

var (
	// ErrStartupReleasePermitRequired is returned when a certified engine is
	// asked to clear its activation fence without the durable startup permit.
	// The no-argument compatibility method intentionally cannot perform this
	// operation for a strict engine.
	ErrStartupReleasePermitRequired = errors.New("hotstuff: durable startup release permit is required")
	ErrStartupReleasePermitInvalid  = errors.New("hotstuff: durable startup release permit is invalid")
)

// StartupReleasePermit is an opaque capability issued only after a complete
// startup vector has been verified against the reloaded startup-decision WAL.
// The unexported method prevents callers in another package from manufacturing
// a value that a strict engine will accept.
type StartupReleasePermit interface {
	startupReleasePermit()
}

type startupReleasePermit struct {
	store        *FileStartupDecisionStore
	vector       StartupRecoveryVector
	recordDigest []byte
}

// NewStartupReleasePermit creates the only process-local capability that may
// release a strict engine's activation fence. A ready value that has not
// crossed the store's append, fsync, reload, and current-vector verification
// boundary is not accepted.
func NewStartupReleasePermit(store *FileStartupDecisionStore, vector StartupRecoveryVector) (StartupReleasePermit, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: startup decision store is unavailable", ErrStartupReleasePermitInvalid)
	}
	if !vector.RequireComplete {
		return nil, fmt.Errorf("%w: startup vector is not complete", ErrStartupReleasePermitInvalid)
	}
	if err := store.VerifyReleasePermit(vector); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStartupReleasePermitInvalid, err)
	}
	record, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("%w: reload startup decision: %v", ErrStartupReleasePermitInvalid, err)
	}
	if record == nil || len(record.RecordDigest) == 0 {
		return nil, fmt.Errorf("%w: durable ready record is unavailable", ErrStartupReleasePermitInvalid)
	}
	copyVector, err := cloneStartupRecoveryVector(vector)
	if err != nil {
		return nil, fmt.Errorf("%w: copy startup vector: %v", ErrStartupReleasePermitInvalid, err)
	}
	return &startupReleasePermit{
		store:        store,
		vector:       copyVector,
		recordDigest: append([]byte(nil), record.RecordDigest...),
	}, nil
}

func (*startupReleasePermit) startupReleasePermit() {}

func (p *startupReleasePermit) validate() error {
	if p == nil || p.store == nil || len(p.recordDigest) == 0 {
		return ErrStartupReleasePermitInvalid
	}
	if err := p.store.VerifyReleasePermit(p.vector); err != nil {
		return fmt.Errorf("%w: %v", ErrStartupReleasePermitInvalid, err)
	}
	record, err := p.store.Load()
	if err != nil {
		return fmt.Errorf("%w: reload startup decision: %v", ErrStartupReleasePermitInvalid, err)
	}
	if record == nil || !bytes.Equal(record.RecordDigest, p.recordDigest) {
		return fmt.Errorf("%w: startup decision changed after permit issuance", ErrStartupReleasePermitInvalid)
	}
	return nil
}

// cloneStartupRecoveryVector prevents a caller from changing the vector that
// the capability revalidates after issuance. JSON is appropriate here because
// the startup vector is the durable, JSON-shaped cross-journal contract and it
// also preserves nil pointers in the orderer in-flight field.
func cloneStartupRecoveryVector(vector StartupRecoveryVector) (StartupRecoveryVector, error) {
	encoded, err := json.Marshal(vector)
	if err != nil {
		return StartupRecoveryVector{}, err
	}
	var clone StartupRecoveryVector
	if err := json.Unmarshal(encoded, &clone); err != nil {
		return StartupRecoveryVector{}, err
	}
	return clone, nil
}
