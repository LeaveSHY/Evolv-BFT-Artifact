package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"evolvbft/evolvbft/admincap"
	"evolvbft/internal/durable"
)

const (
	adminCapabilityTimestampHeader = admincap.TimestampHeader
	adminCapabilityNonceHeader     = admincap.NonceHeader
	adminCapabilitySignatureHeader = admincap.SignatureHeader
	adminCapabilityMaxClockSkew    = 2 * time.Minute
	adminCapabilityMaxBodyBytes    = adminMaxTxBodyBytes
)

// adminRequestAuthorizer enforces the management-plane boundary.  With no
// operator key configured, mutation requests are accepted only from loopback.
// When a key is configured, every mutation request (including loopback) must
// carry a fresh Ed25519 capability over method, path, time, nonce, and body.
// Consensus replicas receive only the operator public key, so a Byzantine
// replica cannot authorize mutations at another honest replica.
type adminRequestAuthorizer struct {
	nodeID            uint64
	operatorPublicKey ed25519.PublicKey
	replayStatePath   string
	now               func() time.Time
	syncDirectory     func(string) error

	mu         sync.Mutex
	seenNonces map[string]time.Time
}

type adminReplayFrame struct {
	NodeID   uint64 `json:"node_id"`
	Nonce    string `json:"nonce"`
	IssuedAt int64  `json:"issued_at"`
}

func newAdminRequestAuthorizer(nodeID uint64, operatorPublicKey ed25519.PublicKey, replayStatePath string) (*adminRequestAuthorizer, error) {
	if len(operatorPublicKey) != 0 && len(operatorPublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("admin capability public key must be %d bytes", ed25519.PublicKeySize)
	}
	replayStatePath = strings.TrimSpace(replayStatePath)
	if len(operatorPublicKey) != 0 && replayStatePath == "" {
		return nil, errors.New("signed remote admin capabilities require a durable replay-state path")
	}
	authorizer := &adminRequestAuthorizer{
		nodeID:            nodeID,
		operatorPublicKey: append(ed25519.PublicKey(nil), operatorPublicKey...),
		replayStatePath:   replayStatePath,
		now:               time.Now,
		syncDirectory:     syncAdminReplayDirectory,
		seenNonces:        make(map[string]time.Time),
	}
	if len(operatorPublicKey) != 0 {
		if err := authorizer.loadReplayState(); err != nil {
			return nil, err
		}
	}
	return authorizer, nil
}

func loadAdminCapabilityPublicKey(path string) (ed25519.PublicKey, error) {
	return admincap.LoadPublicKey(path)
}

func (a *adminRequestAuthorizer) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := a.authorize(r); err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, errAdminRemoteDisabled) {
				status = http.StatusForbidden
			}
			http.Error(w, "admin mutation unauthorized", status)
			return
		}
		next(w, r)
	}
}

var errAdminRemoteDisabled = errors.New("remote admin mutations require an operator capability key")

func (a *adminRequestAuthorizer) authorize(r *http.Request) error {
	if a == nil {
		return errors.New("admin authorizer unavailable")
	}
	if len(a.operatorPublicKey) == 0 {
		if isLoopbackRemoteAddr(r.RemoteAddr) {
			return nil
		}
		return errAdminRemoteDisabled
	}

	timestampText := strings.TrimSpace(r.Header.Get(adminCapabilityTimestampHeader))
	nonce := strings.TrimSpace(r.Header.Get(adminCapabilityNonceHeader))
	signatureText := strings.TrimSpace(r.Header.Get(adminCapabilitySignatureHeader))
	if timestampText == "" || nonce == "" || signatureText == "" {
		return errors.New("admin capability headers are incomplete")
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		return errors.New("admin capability nonce length is invalid")
	}
	timestampUnix, err := strconv.ParseInt(timestampText, 10, 64)
	if err != nil {
		return errors.New("admin capability timestamp is invalid")
	}
	timestamp := time.Unix(timestampUnix, 0)
	now := a.now()
	if timestamp.Before(now.Add(-adminCapabilityMaxClockSkew)) || timestamp.After(now.Add(adminCapabilityMaxClockSkew)) {
		return errors.New("admin capability timestamp is outside the accepted window")
	}

	body, err := readAndRestoreAdminBody(r)
	if err != nil {
		return err
	}
	signature, err := base64.StdEncoding.DecodeString(signatureText)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("admin capability signature is invalid")
	}
	message := canonicalAdminCapabilityMessage(a.nodeID, r.Method, r.URL.RequestURI(), timestampText, nonce, body)
	if !ed25519.Verify(a.operatorPublicKey, message, signature) {
		return errors.New("admin capability signature verification failed")
	}
	if err := a.consumeNonce(nonce, timestamp, now); err != nil {
		return err
	}
	return nil
}

func readAndRestoreAdminBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	limited := io.LimitReader(r.Body, adminCapabilityMaxBodyBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read admin capability body: %w", err)
	}
	if len(body) > adminCapabilityMaxBodyBytes {
		return nil, errors.New("admin capability body exceeds maximum size")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

func canonicalAdminCapabilityMessage(nodeID uint64, method, requestTarget, timestamp, nonce string, body []byte) []byte {
	return admincap.CanonicalMessage(nodeID, method, requestTarget, timestamp, nonce, body)
}

func (a *adminRequestAuthorizer) loadReplayState() error {
	path := filepath.Clean(a.replayStatePath)
	payload, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read admin replay state: %w", err)
	}
	if len(payload) != 0 && payload[len(payload)-1] != '\n' {
		return errors.New("admin replay state ends with a torn frame")
	}
	cutoff := a.now().Add(-adminCapabilityMaxClockSkew)
	for lineNumber, line := range bytes.Split(payload, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var frame adminReplayFrame
		if err := json.Unmarshal(line, &frame); err != nil {
			return fmt.Errorf("decode admin replay frame %d: %w", lineNumber+1, err)
		}
		if frame.NodeID != a.nodeID || len(frame.Nonce) < 16 || len(frame.Nonce) > 128 {
			return fmt.Errorf("admin replay frame %d has invalid target or nonce", lineNumber+1)
		}
		issuedAt := time.Unix(frame.IssuedAt, 0)
		if !issuedAt.Before(cutoff) {
			if _, duplicate := a.seenNonces[frame.Nonce]; duplicate {
				return fmt.Errorf("admin replay frame %d duplicates a live nonce", lineNumber+1)
			}
			a.seenNonces[frame.Nonce] = issuedAt
		}
	}
	return nil
}

func (a *adminRequestAuthorizer) persistNonceLocked(nonce string, issuedAt time.Time) error {
	path := filepath.Clean(a.replayStatePath)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create admin replay directory: %w", err)
	}
	_, statErr := os.Stat(path)
	firstCreate := errors.Is(statErr, os.ErrNotExist)
	if statErr != nil && !firstCreate {
		return fmt.Errorf("stat admin replay state: %w", statErr)
	}
	frame, err := json.Marshal(adminReplayFrame{NodeID: a.nodeID, Nonce: nonce, IssuedAt: issuedAt.Unix()})
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open admin replay state: %w", err)
	}
	writeErr := error(nil)
	if _, err := file.Write(append(frame, '\n')); err != nil {
		writeErr = err
	} else if err := file.Sync(); err != nil {
		writeErr = err
	}
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("persist admin replay nonce: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close admin replay state: %w", closeErr)
	}
	if firstCreate {
		if a.syncDirectory == nil {
			return errors.New("admin replay directory sync is unavailable")
		}
		if err := a.syncDirectory(filepath.Dir(path)); err != nil {
			return err
		}
	}
	return nil
}

func syncAdminReplayDirectory(path string) error {
	return syncAdminReplayDirectoryWith(path, durable.SyncDirectory)
}

func syncAdminReplayDirectoryWith(path string, syncDirectory func(string) error) error {
	if syncDirectory == nil {
		return errors.New("admin replay directory sync is unavailable")
	}
	if err := syncDirectory(path); err != nil {
		return fmt.Errorf("sync admin replay directory: %w", err)
	}
	return nil
}

func (a *adminRequestAuthorizer) consumeNonce(nonce string, issuedAt, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for seenNonce, seenAt := range a.seenNonces {
		if seenAt.Before(now.Add(-adminCapabilityMaxClockSkew)) {
			delete(a.seenNonces, seenNonce)
		}
	}
	if _, exists := a.seenNonces[nonce]; exists {
		return errors.New("admin capability nonce was replayed")
	}
	if err := a.persistNonceLocked(nonce, issuedAt); err != nil {
		return err
	}
	a.seenNonces[nonce] = issuedAt
	return nil
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(remoteAddr), "[]")
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
