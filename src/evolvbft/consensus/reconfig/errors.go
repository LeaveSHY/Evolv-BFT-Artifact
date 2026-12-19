package reconfig

import (
	"errors"
	"fmt"
	"strings"
)

// FailureClass is the protocol-level disposition of a reconfiguration
// failure.  The class is deliberately independent of a concrete transport or
// executor so that a caller can decide whether an ordered request is a
// durable no-op, remains in-flight, or requires recovery before retrying.
type FailureClass uint8

const (
	// DeterministicReject means that the ordered request or its certified
	// evidence is permanently invalid for this transition.  A caller may
	// durably acknowledge the request as a no-op; retrying the same bytes cannot
	// make it valid.
	DeterministicReject FailureClass = iota + 1
	// TransientUnavailable means that a pre-install dependency (for example,
	// GBC quorum or evidence collection) is temporarily unavailable.  The
	// request remains in-flight and must not fence a healthy predecessor.
	TransientUnavailable
	// RecoveryRequired means that durable state or an irreversible handoff
	// boundary needs reconciliation.  The request remains in-flight, local
	// voting stays fenced, and a caller must recover before retrying.
	RecoveryRequired
)

func (c FailureClass) String() string {
	switch c {
	case DeterministicReject:
		return "DeterministicReject"
	case TransientUnavailable:
		return "TransientUnavailable"
	case RecoveryRequired:
		return "RecoveryRequired"
	default:
		return "Unknown"
	}
}

// FailureDisposition is the side-effect contract for a classified error.
// DurableNoOp and KeepInFlight are mutually exclusive for the current
// protocol classes; RequiresFence is orthogonal and applies to recovery
// failures after a durable/irreversible boundary.
type FailureDisposition struct {
	DurableNoOp   bool
	KeepInFlight  bool
	RequiresFence bool
}

func (c FailureClass) Disposition() FailureDisposition {
	switch c {
	case DeterministicReject:
		return FailureDisposition{DurableNoOp: true}
	case TransientUnavailable:
		return FailureDisposition{KeepInFlight: true}
	case RecoveryRequired:
		return FailureDisposition{KeepInFlight: true, RequiresFence: true}
	default:
		// Unknown classes are fail-closed.  This is intentionally the same
		// disposition as RecoveryRequired rather than a retryable default.
		return FailureDisposition{KeepInFlight: true, RequiresFence: true}
	}
}

func (c FailureClass) DurableNoOp() bool   { return c.Disposition().DurableNoOp }
func (c FailureClass) KeepInFlight() bool  { return c.Disposition().KeepInFlight }
func (c FailureClass) RequiresFence() bool { return c.Disposition().RequiresFence }
func (c FailureClass) IsRetryable() bool   { return c == TransientUnavailable }

// Stable protocol error codes.  Codes are intentionally transport-neutral and
// can be persisted or counted without depending on human-readable causes.
const (
	CodeCoordinatorFailure     = "reconfig.coordinator.failure"
	CodeInvalidRequest         = "reconfig.request.invalid"
	CodeConflictingRequest     = "reconfig.request.conflict"
	CodeEvidenceUnavailable    = "reconfig.evidence.unavailable"
	CodeEvidenceInvalid        = "reconfig.evidence.invalid"
	CodeAuthorityStateRejected = "reconfig.authority_state.rejected"
	CodeGBCUnavailable         = "reconfig.gbc.unavailable"
	CodeGBCInvalidCertificate  = "reconfig.gbc.certificate_invalid"
	CodeJournalFailure         = "reconfig.journal.failure"
	CodeConsumerReconciliation = "reconfig.consumer.reconciliation"
	CodeIrreversibleHandoff    = "reconfig.handoff.irreversible"
	CodeRecoveryFailure        = "reconfig.recovery.required"
)

// ErrCode* aliases make the stable-code contract easy to consume from code
// that uses the conventional ErrCode naming style.
const (
	ErrCodeCoordinatorFailure     = CodeCoordinatorFailure
	ErrCodeInvalidRequest         = CodeInvalidRequest
	ErrCodeConflictingRequest     = CodeConflictingRequest
	ErrCodeEvidenceUnavailable    = CodeEvidenceUnavailable
	ErrCodeEvidenceInvalid        = CodeEvidenceInvalid
	ErrCodeAuthorityStateRejected = CodeAuthorityStateRejected
	ErrCodeGBCUnavailable         = CodeGBCUnavailable
	ErrCodeGBCInvalidCertificate  = CodeGBCInvalidCertificate
	ErrCodeJournalFailure         = CodeJournalFailure
	ErrCodeConsumerReconciliation = CodeConsumerReconciliation
	ErrCodeIrreversibleHandoff    = CodeIrreversibleHandoff
	ErrCodeRecoveryFailure        = CodeRecoveryFailure
)

// ProtocolError is the stable, unwrap-compatible representation of a
// coordinator failure.  Cause remains available to callers through both the
// field and errors.Unwrap; Code and Class are safe to persist or export.
type ProtocolError struct {
	Class FailureClass
	Code  string
	Cause error
}

func (e ProtocolError) Error() string {
	code := strings.TrimSpace(e.Code)
	if code == "" {
		code = CodeCoordinatorFailure
	}
	if e.Cause == nil {
		return code
	}
	return fmt.Sprintf("%s: %v", code, e.Cause)
}

func (e ProtocolError) Unwrap() error {
	return e.Cause
}

// FailureClass reports the normalized class carried by this error.  Invalid
// or zero values fail closed as RecoveryRequired.
func (e ProtocolError) FailureClass() FailureClass {
	return normalizeFailureClass(e.Class)
}

func (e ProtocolError) StableCode() string {
	if strings.TrimSpace(e.Code) == "" {
		return CodeCoordinatorFailure
	}
	return e.Code
}

func (e ProtocolError) Disposition() FailureDisposition {
	return e.FailureClass().Disposition()
}

// NewProtocolError constructs a typed error around the supplied cause.  The
// explicit class belongs to the boundary that observed the failure (for
// example, a handoff failure is recovery-required even if its transport cause
// says "temporarily unavailable"); the original typed error remains available
// through errors.Unwrap.
func NewProtocolError(class FailureClass, code string, cause error) error {
	if cause == nil {
		return nil
	}
	return &ProtocolError{Class: normalizeFailureClass(class), Code: stableCode(code), Cause: cause}
}

// WrapProtocolError is an exported alias for callers that want to add a
// stable protocol boundary around a dependency error.
func WrapProtocolError(class FailureClass, code string, cause error) error {
	return NewProtocolError(class, code, cause)
}

func normalizeFailureClass(class FailureClass) FailureClass {
	switch class {
	case DeterministicReject, TransientUnavailable, RecoveryRequired:
		return class
	default:
		return RecoveryRequired
	}
}

func stableCode(code string) string {
	if strings.TrimSpace(code) == "" {
		return CodeCoordinatorFailure
	}
	return code
}

func isProtocolError(err error) bool {
	var protocolErr *ProtocolError
	if err == nil {
		return false
	}
	if errors.As(err, &protocolErr) && protocolErr != nil {
		return true
	}
	var protocolValue ProtocolError
	return errors.As(err, &protocolValue)
}

// Classify returns the protocol class carried by err.  An untyped or unknown
// error is deliberately classified as RecoveryRequired so a newly introduced
// coordinator failure cannot accidentally become a retryable data-plane path.
func Classify(err error) FailureClass {
	if err == nil {
		return RecoveryRequired
	}
	var protocolErr *ProtocolError
	if errors.As(err, &protocolErr) && protocolErr != nil {
		return protocolErr.FailureClass()
	}
	var protocolValue ProtocolError
	if errors.As(err, &protocolValue) {
		return protocolValue.FailureClass()
	}
	return RecoveryRequired
}

func DispositionOf(err error) FailureDisposition {
	return Classify(err).Disposition()
}

// AsProtocolError exposes the stable class/code/cause tuple without requiring
// callers to repeat errors.As handling.  The boolean is false for untyped
// errors; such errors still classify as RecoveryRequired via Classify.
func AsProtocolError(err error) (*ProtocolError, bool) {
	if err == nil {
		return nil, false
	}
	var protocolErr *ProtocolError
	if errors.As(err, &protocolErr) && protocolErr != nil {
		return protocolErr, true
	}
	var protocolValue ProtocolError
	if errors.As(err, &protocolValue) {
		return &protocolValue, true
	}
	return nil, false
}

func DurableNoOp(err error) bool   { return DispositionOf(err).DurableNoOp }
func KeepInFlight(err error) bool  { return DispositionOf(err).KeepInFlight }
func RequiresFence(err error) bool { return DispositionOf(err).RequiresFence }
func IsDeterministicReject(err error) bool {
	return Classify(err) == DeterministicReject
}
func IsTransientUnavailable(err error) bool {
	return Classify(err) == TransientUnavailable
}
func IsRecoveryRequired(err error) bool {
	return Classify(err) == RecoveryRequired
}

// ensureProtocolError is used at coordinator API boundaries.  It ensures
// that every otherwise-unclassified failure is represented as a fail-closed
// RecoveryRequired error while leaving already-classified errors unchanged.
func ensureProtocolError(err error) error {
	if err == nil || isProtocolError(err) {
		return err
	}
	return &ProtocolError{Class: RecoveryRequired, Code: CodeCoordinatorFailure, Cause: err}
}

func coordinatorFailure(class FailureClass, code string, err error) error {
	return NewProtocolError(class, code, err)
}
