package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/admincap"
)

func TestPayloadBatchRecordsEveryOriginalRequestAndSignsWholeBody(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{17}, ed25519.SeedSize))
	bodies := [][]byte{[]byte("first-original-input"), []byte("second-original-input"), []byte("third-original-input")}
	observed := make(chan bool, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		var inputs [][]byte
		signature, _ := base64.StdEncoding.DecodeString(request.Header.Get(admincap.SignatureHeader))
		message := admincap.CanonicalMessage(9, request.Method, request.URL.RequestURI(), request.Header.Get(admincap.TimestampHeader), request.Header.Get(admincap.NonceHeader), body)
		observed <- json.Unmarshal(body, &inputs) == nil && len(inputs) == len(bodies) && bytes.Equal(inputs[2], bodies[2]) &&
			request.Header.Get("Content-Type") == "application/vnd.evolvbft.tx-batch+json" && ed25519.Verify(key.Public().(ed25519.PublicKey), message, signature)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	journal, err := openEventLog(path)
	if err != nil {
		t.Fatal(err)
	}
	origin := time.Now().Add(-time.Second)
	submitted := []float64{0.1, 0.2, 0.3}
	count, err := submitPayloadBatch(context.Background(), server.Client(), target{URL: server.URL, ID: 9}, key, bodies, submitted, 1, "client", origin, journal, nil)
	if err != nil || count != 3 || !<-observed {
		t.Fatal("original payload list or whole-body capability lost", count, err)
	}
	if err := journal.close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	lines := bytes.Split(bytes.TrimSpace(raw), []byte{'\n'})
	if len(lines) != 6 {
		t.Fatal("missing per-request original events")
	}
	for i, line := range lines {
		var event requestEvent
		if json.Unmarshal(line, &event) != nil || event.RequestID != requestIdentity(bodies[i%3]) || event.SubmitTS != submitted[i%3] || event.ClientID != "client" || event.Clock != "client/monotonic" {
			t.Fatal("transport changed original identity or submission time")
		}
		if (i < 3 && event.Kind != "submitted") || (i >= 3 && (event.Kind != "http-received" || event.ReceivedTS < event.SubmitTS)) || event.CommitTS != 0 || event.Confirmation != nil {
			t.Fatal("HTTP admission became a completion event")
		}
	}
}

func TestPayloadBatchFailureDoesNotCountAsAdmission(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "events.jsonl")
	journal, err := openEventLog(path)
	if err != nil {
		t.Fatal(err)
	}
	count, err := submitPayloadBatch(context.Background(), server.Client(), target{URL: server.URL}, nil, [][]byte{[]byte("one"), []byte("two")}, []float64{0, 0}, 1, "client", time.Now(), journal, nil)
	if err != nil || count != 0 {
		t.Fatal("failed batch counted as accepted", count, err)
	}
	if err := journal.close(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("http-received")) || bytes.Contains(raw, []byte("client-completed")) || bytes.Count(raw, []byte("http-failed")) != 2 {
		t.Fatal("failed list did not retain individual original failures")
	}
}
