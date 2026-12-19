package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/membership"
	"evolvbft/evolvbft/types"
)

func TestTransactionBatchIngressRetainsCapabilityAndSizeGuards(t *testing.T) {
	engine := buildAdaptiveEngineForTest(t)
	orderer := hotstuff.NewGlobalOrderer(1, 50*time.Millisecond)
	t.Cleanup(orderer.Stop)
	mux := buildAdminMux(0, &types.Keypair{PublicKey: engine.GetCurrentValidatorSet().Validators[0].PublicKey}, engine,
		membership.NewMembershipManager(engine.GetCurrentValidatorSet().Validators), []*hotstuff.Engine{engine}, orderer,
		hotstuff.NewGlobalConfirmedMetrics(50*time.Millisecond), nil, nil, nil, &evolvbftAdaptiveRuntime{}, nil, false)
	for _, kind := range []string{"valid", "empty", "trailing", "remote", "too-many", "too-large"} {
		t.Run(kind, func(t *testing.T) {
			body, _ := json.Marshal([][]byte{[]byte("first-original-payload"), []byte("second-original-payload")})
			expected := http.StatusOK
			switch kind {
			case "empty":
				body, expected = []byte("[]"), http.StatusBadRequest
			case "trailing":
				body, expected = append(body, []byte(" {}")...), http.StatusBadRequest
			case "remote":
				expected = http.StatusForbidden
			case "too-many":
				body, _ = json.Marshal(make([][]byte, 8193))
				expected = http.StatusBadRequest
			case "too-large":
				body = bytes.Repeat([]byte{'x'}, adminMaxTxBodyBytes+1)
				expected = http.StatusRequestEntityTooLarge
			}
			request := newLoopbackAdminRequest(http.MethodPost, "/tx", bytes.NewReader(body))
			request.Header.Set("Content-Type", "application/vnd.evolvbft.tx-batch+json")
			if kind == "remote" {
				request.RemoteAddr = "192.0.2.1:1234"
			}
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, request)
			if response.Code != expected {
				t.Fatalf("expected %d, got %d: %s", expected, response.Code, response.Body.String())
			}
		})
	}
}
