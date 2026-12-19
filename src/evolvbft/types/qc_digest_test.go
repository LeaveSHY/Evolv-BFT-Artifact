package types

import (
	"bytes"
	"testing"
)

func TestCanonicalBeaconDigestIsMapOrderIndependent(t *testing.T) {
	left := NewQuorumCertificateForDomain([]byte("block"), 7, SigningDomain{DeploymentVersion: 3, ConfigID: 4, Epoch: 5, Lane: 6}, PhasePrepare)
	left.AddSignature(9, []byte("sig-nine"))
	left.AddSignature(2, []byte("sig-two"))

	right := NewQuorumCertificateForDomain([]byte("block"), 7, SigningDomain{DeploymentVersion: 3, ConfigID: 4, Epoch: 5, Lane: 6}, PhasePrepare)
	right.AddSignature(2, []byte("sig-two"))
	right.AddSignature(9, []byte("sig-nine"))

	if !bytes.Equal(left.CanonicalBeaconDigest(), right.CanonicalBeaconDigest()) {
		t.Fatal("canonical QC beacon digest depends on map insertion order")
	}
}

func TestCanonicalBeaconDigestExcludesLegacyAggregateAndBindsVerifiedFields(t *testing.T) {
	qc := NewQuorumCertificateForDomain([]byte("block"), 7, SigningDomain{DeploymentVersion: 3, ConfigID: 4, Epoch: 5, Lane: 6}, PhasePrepare)
	qc.AddSignature(2, []byte("sig-two"))
	original := qc.CanonicalBeaconDigest()

	qc.AggregatedSig = []byte("proposer-controlled-cache")
	if !bytes.Equal(original, qc.CanonicalBeaconDigest()) {
		t.Fatal("legacy aggregate field changed canonical beacon digest")
	}

	qc.Signatures[2] = []byte("different-signature")
	if bytes.Equal(original, qc.CanonicalBeaconDigest()) {
		t.Fatal("verified signature transcript was not bound into beacon digest")
	}
}
