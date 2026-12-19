package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"evolvbft/evolvbft/types"
)

const fileConsensusSignerBundleVersion uint64 = 1
const maxConsensusSignerBundleBytes int64 = 16 << 20

type FileConsensusSignerEntry struct {
	IdentityID    uint64              `json:"identity_id"`
	Domain        types.SigningDomain `json:"domain"`
	PrivateKeyHex string              `json:"private_key_hex"`
}

type FileConsensusSignerBundle struct {
	FormatVersion uint64                     `json:"format_version"`
	Signers       []FileConsensusSignerEntry `json:"signers"`
}

// FileConsensusSignerProvider is a domain-specific local key boundary for
// controlled deployments. Consensus modules still receive only the
// ConsensusSigner interface. Production environments should replace this
// provider with an HSM/TEE/remote implementation; genesis manifest private
// keys are never an implicit fallback.
type FileConsensusSignerProvider struct {
	path       string
	fenceStore HandoffFenceStore
	mu         sync.RWMutex
	signers    map[keyRef]ConsensusSigner
}

func NewFileConsensusSignerProvider(path string) (*FileConsensusSignerProvider, error) {
	return newFileConsensusSignerProvider(path, NewMemoryHandoffFenceStore())
}

// NewDurableFileConsensusSignerProvider is the certified-runtime constructor.
// Every domain signer resolved from the private bundle shares one append-only
// handoff-fence journal, so Reload cannot forget a predecessor vote fence.
func NewDurableFileConsensusSignerProvider(path, fenceStatePath string) (*FileConsensusSignerProvider, error) {
	store, err := NewFileHandoffFenceStore(fenceStatePath)
	if err != nil {
		return nil, err
	}
	if _, err := store.LoadAll(); err != nil {
		return nil, fmt.Errorf("load durable handoff fence journal: %w", err)
	}
	return newFileConsensusSignerProvider(path, store)
}

func newFileConsensusSignerProvider(path string, fenceStore HandoffFenceStore) (*FileConsensusSignerProvider, error) {
	clean := filepath.Clean(path)
	if path == "" || clean == "." {
		return nil, errors.New("consensus signer bundle path is empty")
	}
	if fenceStore == nil {
		return nil, errors.New("consensus signer handoff fence store is unavailable")
	}
	provider := &FileConsensusSignerProvider{path: clean, fenceStore: fenceStore}
	if err := provider.Reload(); err != nil {
		return nil, err
	}
	return provider, nil
}

func loadFileConsensusSigners(clean string, fenceStore HandoffFenceStore) (map[keyRef]ConsensusSigner, error) {
	if fenceStore == nil {
		return nil, errors.New("consensus signer handoff fence store is unavailable")
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, fmt.Errorf("stat consensus signer bundle: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > maxConsensusSignerBundleBytes {
		return nil, errors.New("consensus signer bundle must be a bounded regular non-symlink file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("consensus signer bundle must not be group/world accessible")
	}
	file, err := os.Open(clean)
	if err != nil {
		return nil, fmt.Errorf("open consensus signer bundle: %w", err)
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxConsensusSignerBundleBytes+1))
	decoder.DisallowUnknownFields()
	var bundle FileConsensusSignerBundle
	if err := decoder.Decode(&bundle); err != nil {
		return nil, fmt.Errorf("decode consensus signer bundle: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("consensus signer bundle contains trailing data")
	}
	if bundle.FormatVersion != fileConsensusSignerBundleVersion || len(bundle.Signers) == 0 {
		return nil, errors.New("consensus signer bundle has an unsupported format or no signers")
	}
	signers := make(map[keyRef]ConsensusSigner, len(bundle.Signers))
	keyOwners := make(map[string]keyRef, len(bundle.Signers))
	for _, entry := range bundle.Signers {
		if err := entry.Domain.Validate(); err != nil {
			return nil, fmt.Errorf("consensus signer identity %d has an invalid domain: %w", entry.IdentityID, err)
		}
		privateKey, err := hex.DecodeString(entry.PrivateKeyHex)
		if err != nil || len(privateKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("consensus signer identity %d has an invalid Ed25519 private key", entry.IdentityID)
		}
		ref := keyRef{identityID: entry.IdentityID, domain: entry.Domain}
		if _, duplicate := signers[ref]; duplicate {
			return nil, fmt.Errorf("consensus signer bundle duplicates identity %d and domain", entry.IdentityID)
		}
		signer, err := NewEd25519ConsensusSignerWithFenceStore(entry.IdentityID, entry.Domain, ed25519.PrivateKey(privateKey), fenceStore)
		if err != nil {
			return nil, err
		}
		fingerprint := hex.EncodeToString(signer.PublicKey())
		if owner, reused := keyOwners[fingerprint]; reused && owner != ref {
			return nil, errors.New("consensus signer bundle reuses one key across identities or signing domains")
		}
		keyOwners[fingerprint] = ref
		signers[ref] = signer
	}
	return signers, nil
}

// Reload replaces the signer view only after a complete private bundle has
// been parsed.  An external HSM/CSI/key broker may atomically replace this file
// before a certified transition.  The activation path still checks the signer
// against the authority-certified successor public key.
func (p *FileConsensusSignerProvider) Reload() error {
	if p == nil || p.path == "" {
		return errors.New("consensus signer provider is unavailable")
	}
	signers, err := loadFileConsensusSigners(p.path, p.fenceStore)
	if err != nil {
		return err
	}
	p.mu.Lock()
	p.signers = signers
	p.mu.Unlock()
	return nil
}

func (p *FileConsensusSignerProvider) HandoffFenceStore() HandoffFenceStore {
	if p == nil {
		return nil
	}
	return p.fenceStore
}

func (p *FileConsensusSignerProvider) lookup(identityID uint64, domain types.SigningDomain) (ConsensusSigner, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	signer, ok := p.signers[keyRef{identityID: identityID, domain: domain}]
	return signer, ok
}

func (p *FileConsensusSignerProvider) SignerFor(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ConsensusSigner, error) {
	if p == nil {
		return nil, errors.New("consensus signer provider is unavailable")
	}
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	if len(expectedPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("expected consensus public key is invalid")
	}
	signer, ok := p.lookup(identityID, domain)
	if !ok || signer == nil || !bytes.Equal(signer.PublicKey(), expectedPublicKey) {
		// Successor material can arrive after process start. Reload exactly once
		// on a miss/mismatch; malformed replacements fail closed and never
		// replace the last fully validated in-memory signer view.
		if err := p.Reload(); err != nil {
			return nil, fmt.Errorf("reload consensus signer bundle: %w", err)
		}
		signer, ok = p.lookup(identityID, domain)
	}
	if !ok || signer == nil {
		return nil, errors.New("no signer is provisioned for the requested identity and domain")
	}
	if signer.IdentityID() != identityID || signer.Domain() != domain || !bytes.Equal(signer.PublicKey(), expectedPublicKey) {
		return nil, errors.New("provisioned signer does not match the certified public key")
	}
	return signer, nil
}
