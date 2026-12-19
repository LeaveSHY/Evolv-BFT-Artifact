package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestW4HandoffFenceRejectsFirstFrameSequenceGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	record := types.HandoffFenceRecord{
		OldDomain:         types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 1},
		TransitionVersion: 1,
		ActivationRank:    2,
		ClosingHeight:     2,
		StatementDigest:   make([]byte, sha256.Size),
	}
	payload := handoffFenceFramePayload{
		Version:  handoffFenceFrameVersion,
		Sequence: 2,
		Record:   record,
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	checksum := sha256.Sum256(canonical)
	frame, err := json.Marshal(handoffFenceFrame{
		Version:     payload.Version,
		Sequence:    payload.Sequence,
		Record:      payload.Record,
		ChecksumHex: hex.EncodeToString(checksum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(frame, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := NewFileHandoffFenceStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadAll(); err == nil || !strings.Contains(err.Error(), "sequence") {
		t.Fatalf("first handoff-fence frame sequence gap was accepted: %v", err)
	}
}
