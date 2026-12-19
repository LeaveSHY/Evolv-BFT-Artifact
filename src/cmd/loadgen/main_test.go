package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/admincap"
)

type localTransport func(*http.Request) (*http.Response, error)

func (f localTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestUniquePayloadsAndIntegratedOfferedLoad(t *testing.T) {
	base := make([]byte, 64)
	copy(base, []byte("run-seed"))
	first, second := requestPayload(base, 1), requestPayload(base, 2)
	if bytes.Equal(first, second) || len(first) != 64 || !bytes.Equal(base[:8], first[:8]) {
		t.Fatal("requests lost unique identity or payload size")
	}
	if cumulativeOffered(5*time.Second, 10*time.Second, 400000) != 500000 || cumulativeOffered(20*time.Second, 10*time.Second, 400000) != 6000000 {
		t.Fatal("ramp did not integrate to the offered budget")
	}
}

func TestHTTPReceiveIsNeverACompletionAndCapabilityBindsNode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "transactions.jsonl")
	journal, err := openEventLog(path)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: localTransport(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := base64.StdEncoding.DecodeString(r.Header.Get(admincap.SignatureHeader))
		if err != nil {
			t.Fatal(err)
		}
		msg := admincap.CanonicalMessage(17, r.Method, r.URL.RequestURI(), r.Header.Get(admincap.TimestampHeader), r.Header.Get(admincap.NonceHeader), body)
		if !ed25519.Verify(pub, msg, sig) {
			t.Fatal("request is not bound to its original target/body")
		}
		wrong := admincap.CanonicalMessage(18, r.Method, r.URL.RequestURI(), r.Header.Get(admincap.TimestampHeader), r.Header.Get(admincap.NonceHeader), body)
		if ed25519.Verify(pub, wrong, sig) {
			t.Fatal("capability replayed at another node")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil)), Header: make(http.Header)}, nil
	})}
	ok, err := submit(context.Background(), client, target{"http://127.0.0.1:9000", 17}, priv, requestPayload(make([]byte, 64), 1), 1, "client-identity", time.Now(), journal)
	if err != nil || !ok {
		t.Fatalf("submit: %v, %v", ok, err)
	}
	if err := journal.close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	for i := 0; i < 2; i++ {
		var row map[string]any
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if _, ok := row["commit_ts"]; ok {
			t.Fatal("HTTP receipt became business completion")
		}
		if row["request_id"] == "" {
			t.Fatal("missing request identity")
		}
	}
	if _, err := openEventLog(path); err == nil {
		t.Fatal("raw events can be overwritten")
	}
}

func TestRemoteTargetsNeedOriginalOperatorCapability(t *testing.T) {
	if _, _, err := targetsFor(config{Targets: "http://192.0.2.1:9000"}); err == nil {
		t.Fatal("unsigned remote load was accepted")
	}
}
