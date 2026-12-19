package types

import (
	"bytes"
	"encoding/json"
	"testing"
)

// FuzzStateSyncCertificateParserAndSigningBytes exercises the public JSON
// parser/shape verifier boundary. Arbitrary input may be rejected, but it must
// never panic or produce non-deterministic signing bytes for an accepted
// certificate.
func FuzzStateSyncCertificateParserAndSigningBytes(f *testing.F) {
	seed := StateSyncCertificate{
		TransitionVersion: 1,
		OldConfigID:       1,
		NewConfigID:       2,
		CommittedHeight:   7,
		StateRoot:         bytes.Repeat([]byte{0x11}, 32),
		SnapshotDigest:    bytes.Repeat([]byte{0x22}, 32),
		TransitionDigest:  bytes.Repeat([]byte{0x33}, 32),
		TargetIdentity:    4,
		OldDomain: SigningDomain{
			DeploymentVersion: 1,
			ConfigID:          1,
			Epoch:             1,
			Lane:              0,
		},
		NewDomain: SigningDomain{
			DeploymentVersion: 1,
			ConfigID:          2,
			Epoch:             2,
			Lane:              0,
		},
		Quorum: 3,
		TargetAcknowledgement: DomainSignature{
			SignerID:  4,
			Domain:    SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0},
			Purpose:   SigningPurposeStateSyncAck,
			Signature: bytes.Repeat([]byte{0x44}, 64),
		},
	}
	seedJSON, err := json.Marshal(seed)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seedJSON)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"transition_version":1,"old_config_id":1,"new_config_id":2}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, payload []byte) {
		var certificate StateSyncCertificate
		if err := json.Unmarshal(payload, &certificate); err != nil {
			return
		}
		first, err := StateSyncCertificateSigningBytes(certificate)
		if err != nil {
			return
		}
		second, err := StateSyncCertificateSigningBytes(certificate)
		if err != nil {
			t.Fatalf("accepted certificate became invalid: %v", err)
		}
		if !bytes.Equal(first, second) {
			t.Fatal("state-sync signing bytes are not deterministic")
		}
		if len(first) == 0 || StateSyncCertificateDigest(certificate) == ([32]byte{}) {
			t.Fatal("accepted certificate produced an empty canonical commitment")
		}
	})
}
