package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/types"
)

// This fixture tests the transport and independent verifier. The producer's
// own-execution/signing path is exercised by hotstuff's client confirmation test.
func confirmationFixture(t *testing.T) ([]byte, hotstuff.ClientBatchTrust, hotstuff.OriginalBatchConfirmation) {
	t.Helper()
	input := []byte("original-reference-input")
	digest := func(label string, object any) []byte {
		raw, err := json.Marshal(struct {
			Label  string
			Object any
		}{label, object})
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(raw)
		return h[:]
	}
	hash := bytes.Repeat([]byte{3}, 32)
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	contract := hotstuff.BatchExecutionContract{Version: 3, Domains: []types.SigningDomain{domain, {DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}}, PolicyVersion: 1, Generation: 1, FirstRank: 2, Handler: hotstuff.ReferenceBatchHandler, Schema: hotstuff.ReferenceBatchSchema, Cap: 2,
		RecordTypes: []string{"open", "resolve", "leave", "rejoin", "rotate", "recover", "remove", "invalid"}, ReferenceConfiguration: hash}
	output, err := json.Marshal(hotstuff.ReferenceResult{Kind: "value-resolved", Effect: &hotstuff.ReferenceEffect{Open: hotstuff.ReferenceOpen{Purpose: "payload"}}})
	if err != nil {
		t.Fatal(err)
	}
	result := hotstuff.OriginalBatchResult{Identity: digest("evolvbft.batch.identity.v3", input), Input: input, Outcome: "value-resolved", Output: output}
	proof, err := hotstuff.OriginalBatchProof([]hotstuff.OriginalBatchResult{result}, 0)
	if err != nil {
		t.Fatal(err)
	}
	d := hotstuff.BatchDescriptor{Version: 3, Domain: domain, Generation: 1, ContractDigest: contract.Digest(), Handler: contract.Handler, Cap: contract.Cap, BlockHeight: 1, BlockHash: hash, Begin: hotstuff.BatchCursor{Rank: 2, Position: 0}, End: hotstuff.BatchCursor{Rank: 2, Position: 1}, BlockEnd: true, Predecessor: hash, PreStateRoot: hash, PostStateRoot: hash, ResultCount: 1, ResultRoot: hotstuff.BatchResultRoot([]hotstuff.OriginalBatchResult{result})}
	bundle := hotstuff.OriginalBatchConfirmation{Descriptor: d, Proof: proof}
	trust := hotstuff.ClientBatchTrust{Contract: contract, Roster: map[uint64]ed25519.PublicKey{}, FaultBound: 1}
	payload, err := hotstuff.BatchDoneSigningBytes(d)
	if err != nil {
		t.Fatal(err)
	}
	message, err := types.DomainSigningBytes(domain, types.SigningPurposeBatchDoneV3, payload)
	if err != nil {
		t.Fatal(err)
	}
	for id := uint64(1); id <= 4; id++ {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(40 + id)}, 32))
		trust.Roster[id] = key.Public().(ed25519.PublicKey)
		if id <= 2 {
			bundle.Shares = append(bundle.Shares, hotstuff.OriginalBatchDone{Descriptor: d, Signature: types.DomainSignature{SignerID: id, Domain: domain, Purpose: types.SigningPurposeBatchDoneV3, Signature: ed25519.Sign(key, message)}})
		}
	}
	return input, trust, bundle
}

func TestCompletionCollectionAndIndependentProofReplay(t *testing.T) {
	input, trust, bundle := confirmationFixture(t)
	root := t.TempDir()
	trustPath := filepath.Join(root, "client-trust.json")
	raw, _ := json.Marshal(trust)
	if err := os.WriteFile(trustPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	eventsPath := filepath.Join(root, "transactions.jsonl")
	journal, err := openEventLog(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: localTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		}
		if r.URL.Path != "/tx/confirmation" || r.URL.Query().Get("request_id") != requestIdentity(input) {
			t.Fatal("proof retrieval lost the original request")
		}
		response := bundle
		index := 0
		if r.URL.Hostname() == "127.0.0.2" {
			index = 1
		}
		bad := bundle.Shares[0]
		bad.Signature.SignerID = 4
		response.Shares = []hotstuff.OriginalBatchDone{bad, bundle.Shares[index], bundle.Shares[index]}
		raw, _ := json.Marshal(response)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	origin := time.Now()
	c := config{Events: eventsPath, CompletionTrust: trustPath, CompletionWorkers: 1, CompletionPoll: time.Millisecond, CompletionTimeout: time.Second, CompletionDrain: time.Second}
	collector, err := newCompletionCollector(context.Background(), c, []target{{URL: "http://127.0.0.1"}, {URL: "http://127.0.0.2"}}, client, journal, origin)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := submit(context.Background(), client, target{URL: "http://127.0.0.1"}, nil, input, 1, "unit-client", origin, journal, collector); err != nil || !ok {
		t.Fatalf("submit: %v", err)
	}
	collector.close()
	if err := journal.close(); err != nil {
		t.Fatal(err)
	}
	if collector.completed.Load() != 1 {
		t.Fatal("independent original shares were not accumulated")
	}
	count, digest, err := verifyCompletionEvents(eventsPath, trustPath)
	if err != nil || count != 1 || digest == "" {
		t.Fatalf("independent replay: %d %v", count, err)
	}
	data, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	report, err := verifyCompletionEventFile(eventsPath, trustPath)
	expectedDigest := sha256.Sum256(data)
	if err != nil || report.VerifiedCompletions != 1 || report.TrustSHA256 != digest ||
		report.EventsSHA256 != hex.EncodeToString(expectedDigest[:]) || report.EventsBytes != int64(len(data)) {
		t.Fatalf("proof verification did not bind original event bytes: %+v %v", report, err)
	}
	if !bytes.Contains(data, []byte(`"confirmation"`)) || !bytes.Contains(data, []byte(`"http-received"`)) {
		t.Fatal("original receipt and proof events were not retained")
	}
	// Optional fixtures are local test vectors, never experiment measurements.
	if export := os.Getenv("EVOLVBFT_TEST_CLIENT_EXPORT"); export != "" {
		if err := os.MkdirAll(export, 0700); err != nil {
			t.Fatal(err)
		}
		for name, value := range map[string][]byte{"transactions.jsonl": data, "client-trust.json": raw} {
			f, err := os.OpenFile(filepath.Join(export, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write(value); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	var event requestEvent
	if err := json.Unmarshal(lines[len(lines)-1], &event); err != nil {
		t.Fatal(err)
	}
	event.Confirmation.Proof.Result.Output = []byte("substituted output")
	wrong, _ := json.Marshal(event)
	if err := os.WriteFile(eventsPath, append(wrong, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyCompletionEvents(eventsPath, trustPath); err == nil {
		t.Fatal("changed proof passed independent replay")
	}
}

func TestUnverifiedCompletionFieldPresence(t *testing.T) {
	_, trust, _ := confirmationFixture(t)
	root := t.TempDir()
	trustPath, eventsPath := filepath.Join(root, "trust.json"), filepath.Join(root, "events.jsonl")
	raw, _ := json.Marshal(trust)
	if err := os.WriteFile(trustPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]string{"zero": `"commit_ts":0`, "null": `"commit_ts":null`,
		"proof": `"confirmation":null`, "result": `"result_digest":""`} {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"request_id":"request","client_id":"client","clock_source":"client/monotonic","event_kind":"http-received","submit_ts":0,` + field + "}\n")
			if err := os.WriteFile(eventsPath, body, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := verifyCompletionEventFile(eventsPath, trustPath); err == nil {
				t.Fatal("non-completion event carried completion fields")
			}
		})
	}
}

func TestSingleWitnessCannotBecomeClientCompletion(t *testing.T) {
	input, trust, bundle := confirmationFixture(t)
	root := t.TempDir()
	trustPath := filepath.Join(root, "trust.json")
	raw, _ := json.Marshal(trust)
	if err := os.WriteFile(trustPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	journal, err := openEventLog(filepath.Join(root, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.close()
	bundle.Shares = []hotstuff.OriginalBatchDone{bundle.Shares[0], bundle.Shares[0]}
	raw, _ = json.Marshal(bundle)
	client := &http.Client{Transport: localTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	c := config{Events: "events", CompletionTrust: trustPath, CompletionWorkers: 1, CompletionPoll: time.Millisecond, CompletionTimeout: 15 * time.Millisecond, CompletionDrain: time.Second}
	collector, err := newCompletionCollector(context.Background(), c, []target{{URL: "http://127.0.0.1"}}, client, journal, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	collector.enqueue(requestEvent{Kind: "http-received", RequestID: requestIdentity(input)}, input)
	collector.close()
	if collector.completed.Load() != 0 || collector.unobserved.Load() != 1 {
		t.Fatal("one original witness or HTTP status became completion")
	}
}
