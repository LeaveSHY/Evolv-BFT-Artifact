package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"evolvbft/internal/durable"
)

// MigrationTestGenesisV3 is a deliberately separate test trust root. It is
// not accepted by the default command assembly or a production genesis loader.
// Contract contains the canonical original BatchExecutionContract encoding.
type MigrationTestGenesisV3 struct {
	Version  uint64            `json:"version"`
	Purpose  string            `json:"purpose"`
	Origin   MigrationOriginV3 `json:"origin"`
	Contract json.RawMessage   `json:"contract"`
}

type SignedMigrationTestGenesisV3 struct {
	Body      []byte `json:"body"`
	Signature []byte `json:"signature"`
}

type VerifiedMigrationTestGenesisV3 struct{ raw []byte }

func (g VerifiedMigrationTestGenesisV3) Genesis() (MigrationTestGenesisV3, error) {
	var result MigrationTestGenesisV3
	if len(g.raw) == 0 || strictMigrationJSON(g.raw, &result) != nil {
		return result, ErrMigrationEvidence
	}
	return result, nil
}

func MigrationTestGenesisSigningBytesV3(body []byte) []byte {
	return append([]byte("evolvbft/isolated-migration-test-genesis/v3\x00"), body...)
}

// VerifyMigrationTestGenesisV3 requires an independently provided test root,
// checks the exact signed bytes and persists them before returning a capability.
// A pre-existing unbound directory cannot be adopted as a new configuration.
func VerifyMigrationTestGenesisV3(root ed25519.PublicKey, signed SignedMigrationTestGenesisV3, directory string) (VerifiedMigrationTestGenesisV3, error) {
	if len(root) != ed25519.PublicKeySize || len(signed.Signature) != ed25519.SignatureSize || directory == "" || filepath.Clean(directory) == "." ||
		!ed25519.Verify(root, MigrationTestGenesisSigningBytesV3(signed.Body), signed.Signature) {
		return VerifiedMigrationTestGenesisV3{}, ErrMigrationEvidence
	}
	var body MigrationTestGenesisV3
	if strictMigrationJSON(signed.Body, &body) != nil || body.Version != 3 || body.Purpose != "isolated-test-only" || body.Origin.Validate() != nil || !json.Valid(body.Contract) ||
		!bytes.Equal(body.Origin.Contract, MigrationDigest("evolvbft.batch.contract.v3", body.Contract)) {
		return VerifiedMigrationTestGenesisV3{}, ErrMigrationEvidence
	}
	if info, err := os.Stat(directory); err == nil {
		if !info.IsDir() {
			return VerifiedMigrationTestGenesisV3{}, ErrMigrationEvidence
		}
		if _, err := os.Stat(filepath.Join(directory, "test-genesis")); err != nil {
			return VerifiedMigrationTestGenesisV3{}, ErrMigrationEvidence
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return VerifiedMigrationTestGenesisV3{}, err
	}
	raw, err := json.Marshal(struct {
		Root   []byte
		Signed SignedMigrationTestGenesisV3
	}{root, signed})
	if err != nil {
		return VerifiedMigrationTestGenesisV3{}, err
	}
	cell := durable.ImmutableRecord{Path: filepath.Join(directory, "test-genesis"), Format: "evolvbft.isolated-test-genesis.v3"}
	if err := cell.Save(raw); err != nil {
		return VerifiedMigrationTestGenesisV3{}, err
	}
	return VerifiedMigrationTestGenesisV3{raw: bytes.Clone(signed.Body)}, nil
}
