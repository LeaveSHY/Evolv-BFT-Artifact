package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math"
	"testing"

	"evolvbft/evolvbft/types"
)

// This independent transcript includes each uint64 word and a fixed-size
// payload hash. It cross-checks the literal native computation, not a claim
// that SHA-256 is mathematically injective.
func fieldBindingPrepareInput(entry Entry) []byte {
	input := []byte("evolvbft-gbc-prepare-v3")
	var word [8]byte
	for _, value := range []uint64{entry.DeploymentVersion, entry.CommitteeVersion, entry.Epoch, entry.Lane, entry.Height, entry.View} {
		binary.BigEndian.PutUint64(word[:], value)
		input = append(input, word[:]...)
	}
	input = append(input, []byte(entry.Type)...)
	payloadHash := sha256.Sum256(entry.Payload)
	return append(input, payloadHash[:]...)
}

func TestNativeGBCFieldBindingMatchesExactHashLayers(t *testing.T) {
	for _, value := range []uint64{0, 1, 255, math.MaxUint64} {
		entry := Entry{DeploymentVersion: 1, CommitteeVersion: value, Epoch: value, Lane: value,
			Height: value, View: value, Type: EntryType("checkpoint\x00binary"), Payload: []byte{0, 1, 255}}
		wantPrepare := sha256.Sum256(fieldBindingPrepareInput(entry))
		if digestForEntry(entry) != wantPrepare {
			t.Fatal("native prepare digest does not match its complete literal transcript")
		}
		wantCommit := sha256.Sum256(append([]byte("evolvbft-gbc-commit-v2"), wantPrepare[:]...))
		if commitDigestForEntry(entry) != wantCommit {
			t.Fatal("native commit digest omitted or changed the prepare-digest layer")
		}
		for _, phase := range []AttestationPhase{AttestationPrepare, AttestationCommit} {
			purpose, digest := types.SigningPurposeGBCPrepare, wantPrepare
			if phase == AttestationCommit {
				purpose, digest = types.SigningPurposeGBCCommit, wantCommit
			}
			domain := types.SigningDomain{DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion,
				Epoch: entry.Epoch, Lane: entry.Lane}
			actual, err := types.DomainSigningBytes(domain, purpose, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			expected := []byte("evolvbft/signing-domain/v1")
			var purposeLength [2]byte
			binary.BigEndian.PutUint16(purposeLength[:], uint16(len(purpose)))
			expected = append(expected, purposeLength[:]...)
			expected = append(expected, []byte(purpose)...)
			expected = append(expected, fieldBindingPrepareInput(entry)[len("evolvbft-gbc-prepare-v3"):len("evolvbft-gbc-prepare-v3")+32]...)
			outerHash := sha256.Sum256(digest[:])
			expected = append(expected, outerHash[:]...)
			if !bytes.Equal(actual, expected) {
				t.Fatal("actual signing preimage does not retain the outer digest hash")
			}
		}
	}
}

func TestNativeGBCFieldBindingRejectsIndividualFieldAndPurposeChanges(t *testing.T) {
	_, domain, _, signers := secureGBCFixture(t)
	entry := Entry{Height: 9, View: 11, Type: EntryCheckpoint, Payload: []byte("bound-business-input"),
		DeploymentVersion: domain.DeploymentVersion, CommitteeVersion: domain.ConfigID, Epoch: domain.Epoch, Lane: domain.Lane}
	for _, phase := range []AttestationPhase{AttestationPrepare, AttestationCommit} {
		purpose, digest := types.SigningPurposeGBCPrepare, digestForEntry(entry)
		if phase == AttestationCommit {
			purpose, digest = types.SigningPurposeGBCCommit, commitDigestForEntry(entry)
		}
		signed, err := signers[0].Sign(purpose, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		originalPreimage, _ := types.DomainSigningBytes(domain, purpose, digest[:])
		if !ed25519.Verify(signers[0].PublicKey(), originalPreimage, signed.Signature) {
			t.Fatal("legal original signing-input witness failed")
		}
		mutations := []struct {
			name string
			edit func(*Entry)
		}{
			{"deployment", func(e *Entry) { e.DeploymentVersion++ }},
			{"configuration", func(e *Entry) { e.CommitteeVersion++ }},
			{"epoch", func(e *Entry) { e.Epoch++ }},
			{"lane", func(e *Entry) { e.Lane++ }},
			{"height", func(e *Entry) { e.Height++ }},
			{"view", func(e *Entry) { e.View++ }},
			{"type", func(e *Entry) { e.Type = EntryType(string(e.Type) + "\x00") }},
			{"payload", func(e *Entry) { e.Payload = append(e.Payload, 0) }},
		}
		for _, mutation := range mutations {
			t.Run(string(purpose)+"/"+mutation.name, func(t *testing.T) {
				altered := cloneEntry(entry)
				mutation.edit(&altered)
				changedDigest := digestForEntry(altered)
				if phase == AttestationCommit {
					changedDigest = commitDigestForEntry(altered)
				}
				changedDomain := types.SigningDomain{DeploymentVersion: altered.DeploymentVersion,
					ConfigID: altered.CommitteeVersion, Epoch: altered.Epoch, Lane: altered.Lane}
				changedPreimage, err := types.DomainSigningBytes(changedDomain, purpose, changedDigest[:])
				if err != nil || bytes.Equal(originalPreimage, changedPreimage) ||
					ed25519.Verify(signers[0].PublicKey(), changedPreimage, signed.Signature) {
					t.Fatal("altered field retained the original actual signing query")
				}
			})
		}
		wrongPurpose, _ := types.DomainSigningBytes(domain, types.SigningPurposeNewView, digest[:])
		if ed25519.Verify(signers[0].PublicKey(), wrongPurpose, signed.Signature) {
			t.Fatal("unrelated signing purpose authenticated a coordination vote")
		}
	}
}

func TestNativeGBCFieldBindingJSONRoundtripKeepsFullWordAndPayload(t *testing.T) {
	entry := Entry{DeploymentVersion: 1, CommitteeVersion: math.MaxUint64, Epoch: math.MaxUint64,
		Lane: math.MaxUint64, Height: math.MaxUint64, View: math.MaxUint64,
		Type: EntryCheckpoint, Payload: []byte{0, 255}}
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Entry
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.View != entry.View || decoded.Height != entry.Height ||
		digestForEntry(decoded) != digestForEntry(entry) || commitDigestForEntry(decoded) != commitDigestForEntry(entry) {
		t.Fatal("JSON roundtrip changed the actual complete unsigned-word transcript")
	}
	entry.Payload = nil
	decoded = cloneEntry(entry)
	decoded.Payload = []byte{}
	if digestForEntry(decoded) != digestForEntry(entry) {
		t.Fatal("nil and empty payload are not the same native hash input")
	}
}

func TestNativeGBCFieldBindingOmittedViewNegativeControl(t *testing.T) {
	first := Entry{DeploymentVersion: 1, Height: 4, View: 5, Type: EntryCheckpoint, Payload: []byte("same-value")}
	second := cloneEntry(first)
	second.View = 6
	firstRaw, secondRaw := fieldBindingPrepareInput(first), fieldBindingPrepareInput(second)
	// An intentionally wrong transcript drops only the sixth uint64 word.
	viewOffset := len("evolvbft-gbc-prepare-v3") + 5*8
	withoutView := func(raw []byte) []byte {
		result := append([]byte(nil), raw[:viewOffset]...)
		return append(result, raw[viewOffset+8:]...)
	}
	if !bytes.Equal(withoutView(firstRaw), withoutView(secondRaw)) || bytes.Equal(firstRaw, secondRaw) ||
		digestForEntry(first) == digestForEntry(second) {
		t.Fatal("specified negative control did not isolate missing view binding")
	}
}
