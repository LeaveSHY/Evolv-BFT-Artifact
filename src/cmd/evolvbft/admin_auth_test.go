package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newLoopbackAdminRequest(method, target string, body io.Reader) *http.Request {
	req := httptest.NewRequest(method, target, body)
	req.RemoteAddr = "127.0.0.1:43123"
	return req
}

func signedAdminRequest(t *testing.T, privateKey ed25519.PrivateKey, nodeID uint64, now time.Time, nonce, method, target, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.20:43123"
	// The wire value is a base-10 Unix timestamp. Keep its exact text in the
	// signed transcript so alternate numeric encodings cannot be substituted.
	timestampText := strconv.FormatInt(now.Unix(), 10)
	message := canonicalAdminCapabilityMessage(nodeID, method, req.URL.RequestURI(), timestampText, nonce, []byte(body))
	req.Header.Set(adminCapabilityTimestampHeader, timestampText)
	req.Header.Set(adminCapabilityNonceHeader, nonce)
	req.Header.Set(adminCapabilitySignatureHeader, base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, message)))
	return req
}

func TestAdminAuthorizerRejectsUnsignedRemoteMutationAndAllowsReadOnlyPath(t *testing.T) {
	authorizer, err := newAdminRequestAuthorizer(7, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	mutationCalled := false
	handler := authorizer.guard(func(w http.ResponseWriter, _ *http.Request) {
		mutationCalled = true
		w.WriteHeader(http.StatusNoContent)
	})

	remote := httptest.NewRequest(http.MethodPost, "/leave", nil)
	remote.RemoteAddr = "198.51.100.9:1234"
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, remote)
	if resp.Code != http.StatusForbidden || mutationCalled {
		t.Fatalf("unsigned remote mutation reached handler: status=%d called=%v", resp.Code, mutationCalled)
	}

	loopback := newLoopbackAdminRequest(http.MethodPost, "/leave", nil)
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, loopback)
	if resp.Code != http.StatusNoContent || !mutationCalled {
		t.Fatalf("loopback mutation was not preserved: status=%d called=%v", resp.Code, mutationCalled)
	}
}

func TestAdminAuthorizerVerifiesBodyBoundCapabilityAndRejectsReplay(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	authorizer, err := newAdminRequestAuthorizer(7, publicKey, filepath.Join(t.TempDir(), "admin-replay.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authorizer.now = func() time.Time { return now }
	called := 0
	handler := authorizer.guard(func(w http.ResponseWriter, r *http.Request) {
		called++
		body, readErr := io.ReadAll(r.Body)
		if readErr != nil || string(body) != "payload" {
			t.Fatalf("authorized handler did not receive restored body: body=%q err=%v", body, readErr)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	req := signedAdminRequest(t, privateKey, 7, now, "0123456789abcdef", http.MethodPost, "/tx", "payload")
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusNoContent || called != 1 {
		t.Fatalf("valid signed capability rejected: status=%d called=%d", resp.Code, called)
	}

	replay := signedAdminRequest(t, privateKey, 7, now, "0123456789abcdef", http.MethodPost, "/tx", "payload")
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, replay)
	if resp.Code != http.StatusUnauthorized || called != 1 {
		t.Fatalf("replayed capability was accepted: status=%d called=%d", resp.Code, called)
	}

	mutated := signedAdminRequest(t, privateKey, 7, now, "fedcba9876543210", http.MethodPost, "/tx", "payload")
	mutated.Body = io.NopCloser(strings.NewReader("tampered"))
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, mutated)
	if resp.Code != http.StatusUnauthorized || called != 1 {
		t.Fatalf("body-substitution capability was accepted: status=%d called=%d", resp.Code, called)
	}
}

func TestAdminAuthorizerRejectsPathAndMethodSubstitution(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_100, 0)
	authorizer, err := newAdminRequestAuthorizer(7, publicKey, filepath.Join(t.TempDir(), "admin-replay.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authorizer.now = func() time.Time { return now }
	handler := authorizer.guard(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	pathSwap := signedAdminRequest(t, privateKey, 7, now, "0011223344556677", http.MethodPost, "/join", "")
	pathSwap.URL.Path = "/leave"
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, pathSwap)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("path-substituted capability accepted: %d", resp.Code)
	}

	methodSwap := signedAdminRequest(t, privateKey, 7, now, "8899aabbccddeeff", http.MethodPost, "/join", "")
	methodSwap.Method = http.MethodDelete
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, methodSwap)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("method-substituted capability accepted: %d", resp.Code)
	}
}

func TestAdminAuthorizerRejectsQuerySubstitution(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_150, 0)
	authorizer, err := newAdminRequestAuthorizer(7, publicKey, filepath.Join(t.TempDir(), "admin-replay.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authorizer.now = func() time.Time { return now }
	handler := authorizer.guard(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })

	request := signedAdminRequest(t, privateKey, 7, now, "0011223344556688", http.MethodGet, "/debug/pprof/profile?seconds=5", "")
	request.URL.RawQuery = "seconds=300"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("query-substituted capability accepted: %d", response.Code)
	}
}

func TestAdminAuthorizerBindsCapabilityToTargetNode(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_200, 0)
	authorizer, err := newAdminRequestAuthorizer(8, publicKey, filepath.Join(t.TempDir(), "admin-replay.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authorizer.now = func() time.Time { return now }
	called := false
	handler := authorizer.guard(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})

	request := signedAdminRequest(t, privateKey, 7, now, "0123456789abcdee", http.MethodPost, "/leave", "")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || called {
		t.Fatalf("capability for sibling node was accepted: status=%d called=%v", response.Code, called)
	}
}

func TestAdminAuthorizerPersistsReplayStateAcrossRestart(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_300, 0)
	path := filepath.Join(t.TempDir(), "admin-replay.jsonl")
	first, err := newAdminRequestAuthorizer(7, publicKey, path)
	if err != nil {
		t.Fatal(err)
	}
	first.now = func() time.Time { return now }
	handler := first.guard(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	request := signedAdminRequest(t, privateKey, 7, now, "1122334455667788", http.MethodPost, "/leave", "")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("initial capability rejected: %d", response.Code)
	}

	second, err := newAdminRequestAuthorizer(7, publicKey, path)
	if err != nil {
		t.Fatal(err)
	}
	second.now = func() time.Time { return now }
	called := false
	restartedHandler := second.guard(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusNoContent)
	})
	replay := signedAdminRequest(t, privateKey, 7, now, "1122334455667788", http.MethodPost, "/leave", "")
	response = httptest.NewRecorder()
	restartedHandler.ServeHTTP(response, replay)
	if response.Code != http.StatusUnauthorized || called {
		t.Fatalf("restart accepted persisted replay: status=%d called=%v", response.Code, called)
	}
}

func TestAdminReplayJournalSyncsParentOnlyOnFirstCreate(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_400, 0)
	authorizer, err := newAdminRequestAuthorizer(7, publicKey, filepath.Join(t.TempDir(), "state", "admin-replay.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	authorizer.now = func() time.Time { return now }
	directorySyncs := 0
	authorizer.syncDirectory = func(string) error {
		directorySyncs++
		return nil
	}
	handler := authorizer.guard(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for index, nonce := range []string{"0123456789abcda1", "0123456789abcda2"} {
		request := signedAdminRequest(t, privateKey, 7, now, nonce, http.MethodPost, "/leave", "")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("capability %d rejected: %d", index, response.Code)
		}
	}
	if directorySyncs != 1 {
		t.Fatalf("expected one parent-directory sync on journal creation, got %d", directorySyncs)
	}
}

func TestAdminReplayDirectorySyncPropagatesPlatformFailure(t *testing.T) {
	sentinel := errors.New("injected directory flush failure")
	err := syncAdminReplayDirectoryWith("unused", func(string) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("admin replay directory sync error was not propagated: %v", err)
	}
}
