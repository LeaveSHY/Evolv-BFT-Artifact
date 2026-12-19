package types

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

// CanonicalBlockHashEvidenceV2 is the production-owned value projected into
// a typed proposal event.  It is deliberately a value object rather than a
// second hash field on Block: Block.Hash remains the wire/storage field, while
// this object records the value recomputed from the complete Block transcript.
// Callers must obtain it through NewCanonicalBlockHashEvidenceV2.
type CanonicalBlockHashEvidenceV2 struct {
	CanonicalBlockHash []byte `json:"canonical_block_hash"`
}

// NewCanonicalBlockHashEvidenceV2 derives a typed source fact from a
// production Block.  A self-described or malformed hash cannot cross this
// boundary.  The returned bytes are owned by the evidence value.
func NewCanonicalBlockHashEvidenceV2(block *Block) (CanonicalBlockHashEvidenceV2, error) {
	if block == nil {
		return CanonicalBlockHashEvidenceV2{}, errors.New("canonical block hash evidence: nil block")
	}
	computed := block.ComputeHash()
	if len(computed) != sha256.Size || len(block.Hash) != sha256.Size || !bytes.Equal(block.Hash, computed) {
		return CanonicalBlockHashEvidenceV2{}, errors.New("canonical block hash evidence: block hash is not canonical")
	}
	return CanonicalBlockHashEvidenceV2{CanonicalBlockHash: append([]byte(nil), computed...)}, nil
}

// StateSyncStatementDigestEvidenceV2 is the production-owned canonical
// digest projected into a typed StateSync event.  It prevents a receipt field
// or a caller-supplied digest from being mistaken for the authoritative
// statement digest.
type StateSyncStatementDigestEvidenceV2 struct {
	StatementDigest []byte `json:"statement_digest"`
}

// NewStateSyncStatementDigestEvidenceV2 derives the digest only after the
// complete production statement validator has accepted the statement.
func NewStateSyncStatementDigestEvidenceV2(statement StateSyncStatementV2) (StateSyncStatementDigestEvidenceV2, error) {
	if err := ValidateStateSyncStatementV2(statement); err != nil {
		return StateSyncStatementDigestEvidenceV2{}, err
	}
	digest := StateSyncStatementV2Digest(statement)
	if digest == ([sha256.Size]byte{}) {
		return StateSyncStatementDigestEvidenceV2{}, errors.New("state-sync statement digest evidence: invalid digest")
	}
	return StateSyncStatementDigestEvidenceV2{StatementDigest: append([]byte(nil), digest[:]...)}, nil
}
