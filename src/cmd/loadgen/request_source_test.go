package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/hotstuff"
)

func signedSourceRequest(t *testing.T, ordinal uint64) []byte {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, ed25519.SeedSize))
	open := hotstuff.ReferenceOpen{Subject: hotstuff.ReferenceSubject{Domain: 1, Group: 1, Device: 1, Generation: 1, Credential: 1},
		Purpose: "payload", Payload: []byte("original-business-input"), Ordinal: ordinal,
		Selector: bytes.Repeat([]byte{1}, 32), Root: bytes.Repeat([]byte{2}, 32), Deadline: 10}
	open.PayloadDigest = hotstuff.ReferencePayloadDigest(open.Payload)
	open.Challenge = hotstuff.ReferenceOpenChallenge(open)
	entry := hotstuff.ReferenceEntry{Version: 1, Kind: "open", Open: &open}
	message, err := hotstuff.ReferenceSigningBytes(entry)
	if err != nil {
		t.Fatal(err)
	}
	entry.Signature = ed25519.Sign(key, message)
	raw, err := hotstuff.EncodeReferenceEntry(entry)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOriginalRequestSourceStreamsOriginalSignedBytes(t *testing.T) {
	first, second := signedSourceRequest(t, 0), signedSourceRequest(t, 1)
	path := filepath.Join(t.TempDir(), "original-inputs.jsonl")
	raw := bytes.Join([][]byte{first, second, nil}, []byte{'\n'})
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	source, err := openOriginalRequestSource(path)
	if err != nil {
		t.Fatal(err)
	}
	defer source.file.Close()
	for _, expected := range [][]byte{first, second} {
		got, err := source.next()
		if err != nil || !bytes.Equal(got, expected) || requestIdentity(got) != requestIdentity(expected) {
			t.Fatal("stream changed original signed input", err)
		}
	}
	if _, err := source.next(); err != io.EOF {
		t.Fatal("original request source did not terminate", err)
	}
	digest := sha256.Sum256(raw)
	if source.rows != 2 || source.metadata()["ordered_read_records_sha256"] != hex.EncodeToString(digest[:]) {
		t.Fatal("ordered source digest is not independently reproducible")
	}
}

func TestOriginalRequestSourceRejectsRandomAndNoncanonicalRecords(t *testing.T) {
	for _, raw := range [][]byte{bytes.Repeat([]byte{'x'}, 64), append([]byte{' '}, signedSourceRequest(t, 0)...), bytes.Repeat([]byte{'x'}, maxPreparedRequestBytes+1)} {
		path := filepath.Join(t.TempDir(), "bad-inputs.jsonl")
		if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
		source, err := openOriginalRequestSource(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.next(); err == nil {
			t.Fatal("random, altered or oversized input accepted as canonical request")
		}
		_ = source.file.Close()
	}
	if err := run(config{CompletionTrust: "trust-with-no-original-inputs"}); err == nil {
		t.Fatal("random load was permitted to claim reference business completion")
	}
}

func TestPreparedOriginalInputUsesActualSubmissionPath(t *testing.T) {
	root := t.TempDir()
	first, second := signedSourceRequest(t, 0), signedSourceRequest(t, 1)
	path := filepath.Join(root, "original-inputs.jsonl")
	if err := os.WriteFile(path, bytes.Join([][]byte{first, second, nil}, []byte{'\n'}), 0600); err != nil {
		t.Fatal(err)
	}
	observed := make(chan [][]byte, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var inputs [][]byte
		if request.Header.Get("Content-Type") == "application/vnd.evolvbft.tx-batch+json" {
			_ = json.NewDecoder(request.Body).Decode(&inputs)
		} else {
			raw, _ := io.ReadAll(request.Body)
			inputs = [][]byte{raw}
		}
		observed <- inputs
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	events := filepath.Join(root, "events.jsonl")
	err := run(config{Targets: server.URL, RequestFile: path, Events: events, RatePerSec: 200,
		PayloadBytes: 64, Workers: 1, BatchSize: 2, BatchWait: 10 * time.Millisecond,
		Duration: 100 * time.Millisecond})
	if err == nil || !strings.Contains(err.Error(), "source exhausted") {
		t.Fatal("early input exhaustion did not invalidate the requested duration", err)
	}
	close(observed)
	var inputs [][]byte
	for batch := range observed {
		inputs = append(inputs, batch...)
	}
	if len(inputs) != 2 || !bytes.Equal(inputs[0], first) || !bytes.Equal(inputs[1], second) {
		t.Fatal("submission mutated original signed records")
	}
	raw, _ := os.ReadFile(events + ".metadata.json")
	var metadata struct{ Load map[string]any }
	if json.Unmarshal(raw, &metadata) != nil || metadata.Load["payload_bytes"] != nil || metadata.Load["prepared_original_requests"] == nil {
		t.Fatal("signed records were mislabeled as a 64-byte workload")
	}
	if metadata.Load["injection_complete"] != false || metadata.Load["input_exhausted"] != true {
		t.Fatal("incomplete original input stream was reported as a completed injection")
	}
}
