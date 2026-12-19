package gbc

import (
	"bytes"
	"encoding/json"
	"testing"

	"evolvbft/evolvbft/types"
)

func syncFuzzSeedResponse() SyncResponse {
	response := SyncResponse{
		RequestID:            bytes.Repeat([]byte{0x11}, 32),
		ResponseID:           bytes.Repeat([]byte{0x22}, 32),
		ResponderID:          0,
		TargetID:             1,
		CommitteeVersion:     1,
		FromHeight:           1,
		PrefixHeight:         0,
		TargetHeight:         1,
		PrefixDigest:         bytes.Repeat([]byte{0x33}, 32),
		Domain:               testSyncFuzzDomain(),
		AuthenticationDomain: testSyncFuzzDomain(),
		Entries: []Entry{{
			Height: 1, View: 0, DeploymentVersion: 7, Epoch: 9,
			Type: EntryCheckpoint, Payload: []byte("fuzz-seed"),
			CommitteeVersion: 1, Lane: GBCLane,
		}},
	}
	digest, err := syncEntriesDigest(response.Entries)
	if err != nil {
		panic(err)
	}
	response.EntriesDigest = append([]byte(nil), digest[:]...)
	return response
}

func testSyncFuzzDomain() (domain types.SigningDomain) {
	return types.SigningDomain{DeploymentVersion: 7, ConfigID: 1, Epoch: 9, Lane: GBCLane}
}

// FuzzSyncResponseSigningBytes exercises the JSON/parser and canonical
// signing-bytes boundary. Arbitrary input may be rejected, but accepted input
// must produce deterministic bytes and must never panic.
func FuzzSyncResponseSigningBytes(f *testing.F) {
	seedJSON, err := json.Marshal(syncFuzzSeedResponse())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seedJSON)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"request_id":"AQ==","response_id":"Ag=="}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 1<<20 {
			return
		}
		var response SyncResponse
		if err := json.Unmarshal(payload, &response); err != nil {
			return
		}
		first, err := syncResponseSigningBytes(response)
		if err != nil {
			return
		}
		second, err := syncResponseSigningBytes(response)
		if err != nil {
			t.Fatalf("accepted response became invalid: %v", err)
		}
		if !bytes.Equal(first, second) {
			t.Fatal("sync response signing bytes are not deterministic")
		}
	})
}

// FuzzSyncEntriesDigest exercises the ordered, length-prefixed batch
// transcript with bounded arbitrary entry payloads.
func FuzzSyncEntriesDigest(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("one-entry"))
	f.Add([]byte("first-second-boundary"))

	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 4096 {
			payload = payload[:4096]
		}
		count := len(payload)%8 + 1
		entries := make([]Entry, count)
		for i := range entries {
			start := len(payload) * i / count
			end := len(payload) * (i + 1) / count
			entries[i] = Entry{
				Height: uint64(i + 1), Type: EntryCheckpoint,
				Payload: append([]byte(nil), payload[start:end]...),
			}
		}
		first, err := syncEntriesDigest(entries)
		if err != nil {
			t.Fatalf("digest failed for in-memory entries: %v", err)
		}
		second, err := syncEntriesDigest(entries)
		if err != nil {
			t.Fatalf("digest failed on repeat: %v", err)
		}
		if first != second {
			t.Fatal("sync entry digest is not deterministic")
		}
	})
}

// FuzzSyncResponseFieldMutations checks that every selected signed field
// mutation either invalidates the response transcript or changes it. The
// signature itself is intentionally excluded: it is over this transcript.
func FuzzSyncResponseFieldMutations(f *testing.F) {
	for selector := byte(0); selector < 13; selector++ {
		f.Add([]byte{selector, 0x5a})
	}

	f.Fuzz(func(t *testing.T, mutation []byte) {
		if len(mutation) < 2 {
			return
		}
		base := syncFuzzSeedResponse()
		baseBytes, err := syncResponseSigningBytes(base)
		if err != nil {
			t.Fatalf("seed response is invalid: %v", err)
		}
		candidate := cloneSyncResponse(base)
		delta := mutation[1]
		if delta == 0 {
			delta = 1
		}
		switch mutation[0] % 13 {
		case 0:
			candidate.RequestID[0] ^= delta
		case 1:
			candidate.ResponseID[0] ^= delta
		case 2:
			candidate.ResponderID ^= uint64(delta)
		case 3:
			candidate.TargetID ^= uint64(delta)
		case 4:
			candidate.CommitteeVersion ^= uint64(delta)
		case 5:
			candidate.Domain.ConfigID ^= uint64(delta)
		case 6:
			candidate.Domain.Epoch ^= uint64(delta)
		case 7:
			candidate.Domain.Lane ^= uint64(delta)
		case 8:
			candidate.FromHeight ^= uint64(delta)
		case 9:
			candidate.TargetHeight ^= uint64(delta)
		case 10:
			candidate.PrefixDigest[0] ^= delta
		case 11:
			candidate.Entries[0].Payload = append(candidate.Entries[0].Payload, delta)
		case 12:
			candidate.AuthenticationDomain.ConfigID ^= uint64(delta)
		}
		candidateBytes, err := syncResponseSigningBytes(candidate)
		if err != nil {
			return
		}
		if bytes.Equal(baseBytes, candidateBytes) {
			t.Fatal("accepted signed-field mutation did not change response transcript")
		}
	})
}
