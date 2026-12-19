package reconfig

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"evolvbft/evolvbft/types"
)

const FullCutFormatVersion uint64 = 3

// FullCutPosition records the original mapping, including certified empty
// positions. An empty authorization is evidence, never a timeout substitute.
type FullCutPosition struct {
	Rank               uint64              `json:"rank"`
	Height             uint64              `json:"height"`
	Domain             types.SigningDomain `json:"domain"`
	BlockHash          []byte              `json:"block_hash"`
	EmptyAuthorization []byte              `json:"empty_authorization,omitempty"`
}

// FullCutLane separates terminal decision evidence from the later execution
// qualification of each individual signer. Proof and history are original
// verification material; this type's shape check does not authenticate them.
type FullCutLane struct {
	Domain          types.SigningDomain `json:"domain"`
	TerminalHeight  uint64              `json:"terminal_height"`
	ConsumedHeight  uint64              `json:"consumed_height"`
	ConsumedMapping []byte              `json:"consumed_mapping"`
	TerminalProof   []byte              `json:"terminal_proof"`
	SupportHistory  []byte              `json:"support_history"`
}

// FullMigrationCut is a new, explicit encoding. Legacy rank-derived lane
// cuts are not converted to this type and do not establish its qualification.
// The anchor slot/purpose is part of the object; the certificate returned by
// that slot is external, avoiding a circular digest containing its own proof.
type FullMigrationCut struct {
	FormatVersion   uint64            `json:"format_version"`
	Attempt         []byte            `json:"attempt"`
	SourceVersion   uint64            `json:"source_version"`
	PolicyVersion   uint64            `json:"policy_version"`
	Generation      uint64            `json:"generation"`
	SuccessorDigest []byte            `json:"successor_digest"`
	RankMapDigest   []byte            `json:"rank_map_digest"`
	AnchorSlot      uint64            `json:"anchor_slot"`
	AnchorPurpose   string            `json:"anchor_purpose"`
	FirstRank       uint64            `json:"first_rank"`
	Height          uint64            `json:"height"`
	SuccessorStart  uint64            `json:"successor_start"`
	Lanes           []FullCutLane     `json:"lanes"`
	Positions       []FullCutPosition `json:"positions"`
}

func fullCutMappingDigest(positions []FullCutPosition) []byte {
	encoded, _ := json.Marshal(positions)
	digest := sha256.Sum256(encoded)
	return digest[:]
}

// FullCutMappingDigest binds the original positions without normalizing or
// sorting them; changing their order changes the object.
func FullCutMappingDigest(positions []FullCutPosition) []byte {
	return fullCutMappingDigest(positions)
}

// ValidateShape checks completeness and arithmetic, not certificate validity.
// Control authorization and terminal/support-history authentication remain
// separate checks by the protocol's authoritative verifiers.
func (cut FullMigrationCut) ValidateShape() error {
	if cut.FormatVersion != FullCutFormatVersion || cut.SourceVersion == 0 || cut.PolicyVersion == 0 || cut.Generation == 0 ||
		cut.AnchorSlot == 0 || cut.AnchorPurpose != "full-prefix-cut" || cut.FirstRank == 0 || len(cut.Lanes) == 0 || len(cut.Positions) == 0 {
		return errors.New("reconfig: incomplete or legacy full cut")
	}
	for _, digest := range [][]byte{cut.Attempt, cut.SuccessorDigest, cut.RankMapDigest} {
		if len(digest) != sha256.Size {
			return errors.New("reconfig: full cut has an invalid binding digest")
		}
	}
	count := uint64(len(cut.Lanes))
	if cut.Height == math.MaxUint64 || cut.Height+1 > math.MaxUint64/count || cut.SuccessorStart != count*(cut.Height+1) || cut.FirstRank < count || cut.FirstRank >= cut.SuccessorStart {
		return errors.New("reconfig: full cut successor boundary overflows or disagrees")
	}
	if cut.SuccessorStart-cut.FirstRank != uint64(len(cut.Positions)) {
		return errors.New("reconfig: full cut omits original positions")
	}
	for lane, proof := range cut.Lanes {
		if proof.Domain.Validate() != nil || proof.Domain.Lane != uint64(lane) || proof.TerminalHeight == 0 ||
			proof.TerminalHeight > math.MaxUint64-3 || proof.TerminalHeight+3 > cut.Height || proof.ConsumedHeight > cut.Height ||
			len(proof.ConsumedMapping) != sha256.Size || len(proof.TerminalProof) == 0 || len(proof.SupportHistory) == 0 {
			return fmt.Errorf("reconfig: full cut lane %d is incomplete", lane)
		}
		first := cut.Lanes[0].Domain
		if proof.Domain.DeploymentVersion != first.DeploymentVersion || proof.Domain.ConfigID != first.ConfigID || proof.Domain.Epoch != first.Epoch {
			return errors.New("reconfig: full cut lanes do not share one source configuration")
		}
	}
	for index, position := range cut.Positions {
		if position.Rank != cut.FirstRank+uint64(index) || position.Height != position.Rank/count ||
			position.Domain.Validate() != nil || position.Domain.Lane != position.Rank%count || len(position.BlockHash) != sha256.Size {
			return errors.New("reconfig: full cut changed an original rank mapping")
		}
		proof := cut.Lanes[position.Domain.Lane]
		if position.Domain != proof.Domain {
			return errors.New("reconfig: full cut position changed its original signing domain")
		}
		if position.Height > proof.TerminalHeight && len(position.EmptyAuthorization) == 0 {
			return errors.New("reconfig: full cut suffix lacks exact empty authorization")
		}
	}
	if !equalBytes(cut.RankMapDigest, fullCutMappingDigest(cut.Positions)) {
		return errors.New("reconfig: full cut rank-map digest mismatch")
	}
	return nil
}

// CanonicalFullCutBytes preserves all supplied bindings. It never derives a
// complete cut from the membership carrier's scalar activation rank.
func CanonicalFullCutBytes(cut FullMigrationCut) ([]byte, error) {
	if err := cut.ValidateShape(); err != nil {
		return nil, err
	}
	return json.Marshal(cut)
}

func FullCutDigest(cut FullMigrationCut) ([sha256.Size]byte, error) {
	encoded, err := CanonicalFullCutBytes(cut)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
