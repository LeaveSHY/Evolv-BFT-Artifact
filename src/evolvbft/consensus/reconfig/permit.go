package reconfig

import (
	"bytes"
	"errors"
)

// CertifiedInstallPermit is the sealed capability issued only after a
// ClusterActivationRecord has passed all evidence checks and has been
// durably compare-and-installed.  Consumers may inspect the immutable
// identity of the record, but cannot manufacture a permit outside this
// package because certifiedInstallPermit is unexported.
type CertifiedInstallPermit interface {
	RecordDigest() []byte
	TransitionVersion() uint64
	Recovery() bool
	certifiedInstallPermit()
}

type installPermit struct {
	recordDigest      []byte
	transitionVersion uint64
	recovery          bool
}

func (p installPermit) RecordDigest() []byte {
	return append([]byte(nil), p.recordDigest...)
}

func (p installPermit) TransitionVersion() uint64 { return p.transitionVersion }

func (p installPermit) Recovery() bool { return p.recovery }

func (p installPermit) certifiedInstallPermit() {}

func newCertifiedInstallPermit(record ClusterActivationRecord, recovering bool) CertifiedInstallPermit {
	return installPermit{
		recordDigest:      append([]byte(nil), record.RecordDigest...),
		transitionVersion: record.Request.TransitionVersion,
		recovery:          recovering,
	}
}

// NewUnsafeTestInstallPermit is retained as a source-compatible tombstone for
// old fixtures.  It never returns a capability: a permit is an authority
// token, so an exported constructor would let callers bypass durable
// coordinator installation.
func NewUnsafeTestInstallPermit(record ClusterActivationRecord, recovering bool) CertifiedInstallPermit {
	return nil
}

// ValidateCertifiedInstallPermit re-checks the capability against the exact
// durable record before a consumer mutates its local view.  It intentionally
// accepts only a permit made by this package and does not trust a caller's
// claimed digest or version.
func ValidateCertifiedInstallPermit(permit CertifiedInstallPermit, record ClusterActivationRecord, recovering bool) error {
	if permit == nil {
		return errors.New("reconfig: certified install permit is missing")
	}
	if err := record.Validate(); err != nil {
		return err
	}
	if !bytes.Equal(permit.RecordDigest(), record.RecordDigest) || permit.TransitionVersion() != record.Request.TransitionVersion || permit.Recovery() != recovering {
		return errors.New("reconfig: certified install permit does not match durable activation record")
	}
	return nil
}

// CertifiedClusterActivationInstaller is the production installation
// boundary.  The legacy ClusterActivationInstaller remains available only to
// explicit compatibility/test constructors.
type CertifiedClusterActivationInstaller interface {
	InstallClusterWithPermit(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, permit CertifiedInstallPermit, recovering bool) error
}

type CertifiedClusterActivationInstallerFunc func(ClusterActivationRecord, map[uint64]LaneSecurityContext, CertifiedInstallPermit, bool) error

func (f CertifiedClusterActivationInstallerFunc) InstallClusterWithPermit(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, permit CertifiedInstallPermit, recovering bool) error {
	if f == nil {
		return errors.New("reconfig: certified cluster activation installer is unavailable")
	}
	return f(record, contexts, permit, recovering)
}
