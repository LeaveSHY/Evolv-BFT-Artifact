package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/hotstuff"
)

func TestCursorCompletionSharedPageAndIndependentReplay(t *testing.T) {
	input, trust, bundle := confirmationFixture(t)
	page := hotstuff.OriginalBatchPage{Descriptor: bundle.Descriptor, Results: []hotstuff.OriginalBatchResult{bundle.Proof.Result}, Shares: bundle.Shares}
	verifier, err := hotstuff.NewClientBatchVerifier(trust)
	if err != nil || verifier.VerifyPage(page) != nil {
		t.Fatal("original complete page rejected", err)
	}
	bad := page
	bad.Results = append([]hotstuff.OriginalBatchResult(nil), page.Results...)
	bad.Results[0].Input = []byte("changed original input")
	if verifier.VerifyPage(bad) == nil {
		t.Fatal("page root did not bind the original input")
	}
	bad = page
	bad.Shares = []hotstuff.OriginalBatchDone{page.Shares[0], page.Shares[0]}
	if verifier.VerifyPage(bad) == nil {
		t.Fatal("duplicate witness became threshold")
	}
	root := t.TempDir()
	trustPath, eventsPath := filepath.Join(root, "trust.json"), filepath.Join(root, "events.jsonl")
	raw, _ := json.Marshal(trust)
	if err := os.WriteFile(trustPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	journal, err := openEventLog(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	var submitted atomic.Bool
	var bodyReads, signatureReads atomic.Uint64
	client := &http.Client{Transport: localTransport(func(request *http.Request) (*http.Response, error) {
		status := http.StatusOK
		var response any
		if request.Method == http.MethodPost {
			submitted.Store(true)
		} else if !submitted.Load() || request.URL.Query().Get("rank") != "2" || request.URL.Query().Get("position") != "0" {
			status = http.StatusNotFound
		} else if request.URL.Path == "/tx/batch-signature" {
			signatureReads.Add(1)
			index := 0
			if request.URL.Hostname() == "127.0.0.2" {
				index = 1
			}
			// A duplicate share and a malformed extra share cannot create a vote.
			bad := page.Shares[index]
			bad.Signature.Purpose = "invalid-purpose"
			response = hotstuff.OriginalBatchAttestation{Descriptor: page.Descriptor, Shares: []hotstuff.OriginalBatchDone{bad, page.Shares[index], page.Shares[index]}}
		} else if request.URL.Path == "/tx/batch" {
			bodyReads.Add(1)
			response = page
		} else {
			t.Errorf("cursor collection used a per-request proof endpoint: %s", request.URL)
			status = http.StatusBadRequest
		}
		raw, _ := json.Marshal(response)
		return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	c := config{Events: eventsPath, CompletionTrust: trustPath, CompletionMode: "cursor", CompletionPending: 8,
		CompletionWorkers: 1, CompletionPoll: time.Millisecond, CompletionTimeout: time.Second, CompletionDrain: time.Second}
	collector, err := newCompletionCollector(context.Background(), c, []target{{URL: "http://127.0.0.1"}, {URL: "http://127.0.0.2"}}, client, journal, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := submit(context.Background(), client, target{URL: "http://127.0.0.1"}, nil, input, 1, "cursor-client", collector.origin, journal, collector); err != nil || !ok {
		t.Fatal("original submission failed", err)
	}
	collector.close()
	if err := journal.close(); err != nil {
		t.Fatal(err)
	}
	if collector.completed.Load() != 1 || collector.unobserved.Load() != 0 || bodyReads.Load() != 1 || signatureReads.Load() < 2 {
		t.Fatal("page was not shared or original threshold was not checked", collector.completed.Load(), collector.unobserved.Load(), bodyReads.Load(), signatureReads.Load())
	}
	count, _, err := verifyCompletionEvents(eventsPath, trustPath)
	if err != nil || count != 1 {
		t.Fatal("shared page did not replay independently", count, err)
	}
	data, err := os.ReadFile(eventsPath)
	if err != nil || bytes.Count(data, []byte(`"event_kind":"batch-evidence"`)) != 1 || bytes.Count(data, []byte(`"batch_index":0`)) != 1 || bytes.Contains(data, []byte(`"confirmation":`)) {
		t.Fatal("shared page journal contains repeated per-request proof")
	}
	// Removing the original page must make the referring completion fail.
	lines := bytes.Split(bytes.TrimSpace(data), []byte{'\n'})
	filtered := make([][]byte, 0, len(lines))
	for _, line := range lines {
		if !bytes.Contains(line, []byte(`"event_kind":"batch-evidence"`)) {
			filtered = append(filtered, line)
		}
	}
	if err := os.WriteFile(eventsPath, append(bytes.Join(filtered, []byte{'\n'}), '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifyCompletionEvents(eventsPath, trustPath); err == nil {
		t.Fatal("completion without preceding original page accepted")
	}
}

func TestCursorCollectorRejectsOneWitnessAndBoundsPending(t *testing.T) {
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
	attestation := hotstuff.OriginalBatchAttestation{Descriptor: bundle.Descriptor, Shares: []hotstuff.OriginalBatchDone{bundle.Shares[0], bundle.Shares[0]}}
	raw, _ = json.Marshal(attestation)
	client := &http.Client{Transport: localTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}
	c := config{Events: "events", CompletionTrust: trustPath, CompletionMode: "cursor", CompletionPending: 1,
		CompletionWorkers: 1, CompletionPoll: time.Millisecond, CompletionTimeout: 20 * time.Millisecond, CompletionDrain: time.Second}
	collector, err := newCompletionCollector(context.Background(), c, []target{{URL: "http://127.0.0.1"}}, client, journal, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	collector.registerSubmission(requestEvent{RequestID: requestIdentity(input)}, input)
	collector.registerSubmission(requestEvent{RequestID: requestIdentity([]byte("different"))}, []byte("different"))
	collector.close()
	if collector.completed.Load() != 0 || collector.unobserved.Load() != 2 {
		t.Fatal("one witness or pending overflow became successful completion", collector.completed.Load(), collector.unobserved.Load())
	}
}
