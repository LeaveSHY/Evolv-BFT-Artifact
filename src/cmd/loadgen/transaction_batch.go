package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"time"

	"evolvbft/evolvbft/admincap"
)

// Each original request retains its own events and identity. The HTTP response
// acknowledges only admission of this transport list; it is never completion.
func submitPayloadBatch(ctx context.Context, client *http.Client, endpoint target, key ed25519.PrivateKey, bodies [][]byte, submitted []float64, sequence uint64, clientID string, origin time.Time, journal *eventLog, collector *completionCollector) (int, error) {
	if len(bodies) == 0 || len(bodies) != len(submitted) {
		return 0, fmt.Errorf("empty transport batch")
	}
	for _, timestamp := range submitted {
		if timestamp < 0 || math.IsNaN(timestamp) || math.IsInf(timestamp, 0) || timestamp > time.Since(origin).Seconds() {
			return 0, fmt.Errorf("invalid original submission time")
		}
	}
	body, err := json.Marshal(bodies)
	if err != nil || len(body) > 1<<20 || len(bodies) > 8192 {
		return 0, fmt.Errorf("oversized transport batch")
	}
	events := make([]requestEvent, len(bodies))
	for i, input := range bodies {
		id := requestIdentity(input)
		events[i] = requestEvent{RequestID: id, ClientID: clientID, Clock: clientID + "/monotonic", InputDigest: id, Kind: "submitted", SubmitTS: submitted[i]}
		tagOriginalRequest(&events[i], input)
		if err := journal.write(events[i]); err != nil {
			return 0, err
		}
		collector.registerSubmission(events[i], input)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.URL+"/tx", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", "application/vnd.evolvbft.tx-batch+json")
	if len(key) != 0 {
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		nonce := fmt.Sprintf("%s-batch-%016x", clientID, sequence)
		message := admincap.CanonicalMessage(endpoint.ID, request.Method, request.URL.RequestURI(), timestamp, nonce, body)
		request.Header.Set(admincap.TimestampHeader, timestamp)
		request.Header.Set(admincap.NonceHeader, nonce)
		request.Header.Set(admincap.SignatureHeader, base64.StdEncoding.EncodeToString(ed25519.Sign(key, message)))
	}
	response, requestErr := client.Do(request)
	kind, failure, status := "http-failed", "", 0
	if requestErr != nil {
		failure = requestErr.Error()
	} else {
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		closeErr := response.Body.Close()
		status = response.StatusCode
		if status == http.StatusOK && readErr == nil && closeErr == nil {
			kind = "http-received"
		} else if readErr != nil {
			failure = readErr.Error()
		} else if closeErr != nil {
			failure = closeErr.Error()
		}
	}
	receivedAt := time.Since(origin).Seconds()
	for i, event := range events {
		event.Kind, event.Failure, event.HTTPStatus, event.ReceivedTS = kind, failure, status, receivedAt
		if err := journal.write(event); err != nil {
			return 0, err
		}
		if kind == "http-received" {
			collector.enqueue(event, bodies[i])
		}
	}
	if kind == "http-received" {
		return len(bodies), nil
	}
	return 0, nil
}
