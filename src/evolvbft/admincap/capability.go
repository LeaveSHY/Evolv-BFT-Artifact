package admincap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	Version         = "evolvbft-admin-v2"
	TimestampHeader = "X-EvolvBFT-Admin-Timestamp"
	NonceHeader     = "X-EvolvBFT-Admin-Nonce"
	SignatureHeader = "X-EvolvBFT-Admin-Signature"
)

// CanonicalMessage binds an operator capability to one replica, HTTP method,
// complete request target (escaped path plus raw query), timestamp, nonce, and
// request body. Binding NodeID prevents a capability for /leave at one replica
// from being replayed against a sibling; binding the query prevents a valid
// pprof capability from being extended with attacker-selected duration flags.
func CanonicalMessage(nodeID uint64, method, requestTarget, timestamp, nonce string, body []byte) []byte {
	if requestTarget == "" {
		requestTarget = "/"
	}
	bodyDigest := sha256.Sum256(body)
	return []byte(strings.Join([]string{
		Version,
		strconv.FormatUint(nodeID, 10),
		strings.ToUpper(method),
		requestTarget,
		timestamp,
		nonce,
		hex.EncodeToString(bodyDigest[:]),
	}, "\n"))
}

func decodeKeyText(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("key file is empty")
	}
	decoded, err := hex.DecodeString(encoded)
	if err == nil {
		return decoded, nil
	}
	decoded, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("key must be hex or standard base64")
	}
	return decoded, nil
}

func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read admin capability public key: %w", err)
	}
	decoded, err := decodeKeyText(string(raw))
	if err != nil {
		return nil, fmt.Errorf("admin capability public key: %w", err)
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("admin capability public key must decode to %d bytes", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(decoded), nil
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("admin capability private-key path is empty")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read admin capability private key: %w", err)
	}
	decoded, err := decodeKeyText(string(raw))
	if err != nil {
		return nil, fmt.Errorf("admin capability private key: %w", err)
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("admin capability private key must decode to %d-byte seed or %d-byte private key", ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}
