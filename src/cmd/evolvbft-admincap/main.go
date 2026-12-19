package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"evolvbft/evolvbft/admincap"
)

type output struct {
	NodeID     uint64            `json:"node_id"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	BodySHA256 string            `json:"body_sha256"`
	Headers    map[string]string `json:"headers"`
}

func main() {
	var privateKeyPath string
	var method string
	var requestPath string
	var bodyPath string
	var nonce string
	var timestamp int64
	var nodeID uint64
	flag.StringVar(&privateKeyPath, "private-key", "", "operator Ed25519 private-key file (hex/base64 seed or private key)")
	flag.Uint64Var(&nodeID, "node-id", 0, "target Evolv-BFT replica identity")
	flag.StringVar(&method, "method", "POST", "HTTP method")
	flag.StringVar(&requestPath, "path", "", "escaped request target, for example /leave or /debug/pprof/profile?seconds=5")
	flag.StringVar(&bodyPath, "body-file", "", "exact request body file; empty means an empty body")
	flag.StringVar(&nonce, "nonce", "", "unique nonce (16-128 characters); generated when omitted")
	flag.Int64Var(&timestamp, "timestamp", 0, "Unix timestamp; current time when omitted")
	flag.Parse()

	privateKey, err := admincap.LoadPrivateKey(privateKeyPath)
	fatalIf(err)
	parsed, err := url.ParseRequestURI(requestPath)
	fatalIf(err)
	if parsed.Fragment != "" || parsed.EscapedPath() == "" || !strings.HasPrefix(parsed.EscapedPath(), "/") {
		fatalIf(fmt.Errorf("path must contain an absolute escaped request target without a fragment"))
	}
	requestTarget := parsed.RequestURI()
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		fatalIf(fmt.Errorf("method is empty"))
	}
	body := []byte(nil)
	if strings.TrimSpace(bodyPath) != "" {
		body, err = os.ReadFile(bodyPath)
		fatalIf(err)
	}
	if timestamp == 0 {
		timestamp = time.Now().Unix()
	}
	if nonce == "" {
		randomNonce := make([]byte, 16)
		_, err = rand.Read(randomNonce)
		fatalIf(err)
		nonce = hex.EncodeToString(randomNonce)
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		fatalIf(fmt.Errorf("nonce length must be within [16,128]"))
	}
	timestampText := strconv.FormatInt(timestamp, 10)
	message := admincap.CanonicalMessage(nodeID, method, requestTarget, timestampText, nonce, body)
	signature := ed25519.Sign(privateKey, message)
	bodyDigest := sha256.Sum256(body)
	encoded := output{
		NodeID:     nodeID,
		Method:     method,
		Path:       requestTarget,
		BodySHA256: hex.EncodeToString(bodyDigest[:]),
		Headers: map[string]string{
			admincap.TimestampHeader: timestampText,
			admincap.NonceHeader:     nonce,
			admincap.SignatureHeader: base64.StdEncoding.EncodeToString(signature),
		},
	}
	fatalIf(json.NewEncoder(os.Stdout).Encode(encoded))
}

func fatalIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
