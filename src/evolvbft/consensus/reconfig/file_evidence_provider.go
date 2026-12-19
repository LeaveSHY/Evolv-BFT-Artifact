package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxActivationEvidenceFileBytes int64 = 64 << 20

// FileActivationEvidenceProvider resolves a public, operator-provisioned
// evidence bundle by the digest of the globally ordered activation request.
// Missing or malformed files are hard failures; this provider never fabricates
// state-sync, key, bridge, budget, or GBC evidence from local runtime state.
type FileActivationEvidenceProvider struct {
	directory string
}

func NewFileActivationEvidenceProvider(directory string) (*FileActivationEvidenceProvider, error) {
	clean := filepath.Clean(directory)
	if directory == "" || clean == "." {
		return nil, errors.New("reconfig: activation evidence directory is empty")
	}
	info, err := os.Stat(clean)
	if err != nil {
		return nil, fmt.Errorf("reconfig: stat activation evidence directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("reconfig: activation evidence path is not a directory")
	}
	return &FileActivationEvidenceProvider{directory: clean}, nil
}

// ActivationEvidenceFilename is the only production filename derivation. It
// contains no caller-controlled path component and is stable across replicas.
func ActivationEvidenceFilename(request ActivationRequest) (string, error) {
	if err := request.Validate(); err != nil {
		return "", err
	}
	digest := activationRequestDigest(request)
	return "activation-" + hex.EncodeToString(digest[:]) + ".json", nil
}

func (p *FileActivationEvidenceProvider) EvidenceFor(request ActivationRequest) (ActivationEvidenceBundle, error) {
	if p == nil || p.directory == "" {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence provider is unavailable")
	}
	name, err := ActivationEvidenceFilename(request)
	if err != nil {
		return ActivationEvidenceBundle{}, err
	}
	path := filepath.Join(p.directory, name)
	info, err := os.Lstat(path)
	if err != nil {
		return ActivationEvidenceBundle{}, fmt.Errorf("reconfig: activation evidence file unavailable: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > maxActivationEvidenceFileBytes {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence file has an invalid size")
	}
	file, err := os.Open(path)
	if err != nil {
		return ActivationEvidenceBundle{}, fmt.Errorf("reconfig: open activation evidence: %w", err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxActivationEvidenceFileBytes+1))
	decoder.DisallowUnknownFields()
	var evidence ActivationEvidenceBundle
	if err := decoder.Decode(&evidence); err != nil {
		return ActivationEvidenceBundle{}, fmt.Errorf("reconfig: decode activation evidence: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence contains trailing data")
	}
	requestDigest := activationRequestDigest(request)
	if len(evidence.RequestDigest) != sha256.Size || !bytes.Equal(evidence.RequestDigest, requestDigest[:]) {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence is bound to a different request")
	}
	if len(evidence.AuthorityState) == 0 || len(evidence.Lanes) == 0 || evidence.Budget.Value < 0 {
		return ActivationEvidenceBundle{}, errors.New("reconfig: activation evidence is incomplete")
	}
	return evidence, nil
}
