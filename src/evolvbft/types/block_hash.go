package types

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sort"
)

const canonicalBlockHashDomain = "evolvbft/block/v2"

// blockHashEncoder emits an unambiguous, domain-separated transcript directly
// into SHA-256. Every variable-length value is length-delimited, every pointer
// has an explicit presence marker, and every map is sorted by identity.
type blockHashEncoder struct {
	h       hash.Hash
	scratch [8]byte
}

func newBlockHashEncoder() *blockHashEncoder {
	return &blockHashEncoder{h: sha256.New()}
}

func (e *blockHashEncoder) writeByte(value byte) {
	_, _ = e.h.Write([]byte{value})
}

func (e *blockHashEncoder) writeUint64(value uint64) {
	binary.BigEndian.PutUint64(e.scratch[:], value)
	_, _ = e.h.Write(e.scratch[:])
}

func (e *blockHashEncoder) writeInt64(value int64) {
	e.writeUint64(uint64(value))
}

func (e *blockHashEncoder) writeBytes(value []byte) {
	e.writeUint64(uint64(len(value)))
	_, _ = e.h.Write(value)
}

func (e *blockHashEncoder) writeSignatureMap(signatures map[uint64][]byte) {
	ids := make([]uint64, 0, len(signatures))
	for identityID := range signatures {
		ids = append(ids, identityID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	e.writeUint64(uint64(len(ids)))
	for _, identityID := range ids {
		e.writeUint64(identityID)
		e.writeBytes(signatures[identityID])
	}
}

func (e *blockHashEncoder) writeQC(qc *QuorumCertificate) {
	if qc == nil {
		e.writeByte(0)
		return
	}
	e.writeByte(1)
	qc.mu.RLock()
	defer qc.mu.RUnlock()
	e.writeBytes(qc.BlockHash)
	e.writeBytes(qc.GetViewID().CanonicalBytes())
	e.writeUint64(qc.DeploymentVersion)
	e.writeUint64(qc.Epoch)
	e.writeUint64(qc.ConfigID)
	e.writeUint64(qc.Lane)
	e.writeInt64(int64(qc.Phase))
	e.writeSignatureMap(qc.Signatures)
	e.writeBytes(qc.AggregatedSig)
	e.writeInt64(int64(qc.NumSignatures))
}

func (e *blockHashEncoder) writeTimeoutVote(vote TimeoutVote) {
	e.writeBytes(vote.GetViewID().CanonicalBytes())
	e.writeUint64(vote.DeploymentVersion)
	e.writeUint64(vote.Epoch)
	e.writeUint64(vote.ConfigID)
	e.writeUint64(vote.Lane)
	e.writeUint64(vote.VoterID)
	e.writeUint64(vote.MetadataHeight)
	e.writeQC(vote.HighestQC)
	e.writeUint64(vote.PreparedHeight)
	e.writeBytes(vote.GetPreparedViewID().CanonicalBytes())
	e.writeBytes(vote.PreparedDigest)
	e.writeBytes(vote.Signature)
}

func (e *blockHashEncoder) writeTimeoutCertificate(tc *TimeoutCertificate) {
	if tc == nil {
		e.writeByte(0)
		return
	}
	e.writeByte(1)
	e.writeBytes(tc.GetViewID().CanonicalBytes())
	e.writeUint64(tc.DeploymentVersion)
	e.writeUint64(tc.Epoch)
	e.writeUint64(tc.ConfigID)
	e.writeUint64(tc.Lane)
	e.writeUint64(tc.MetadataHeight)
	e.writeQC(tc.HighestQC)
	e.writeSignatureMap(tc.Signatures)
	voterIDs := make([]uint64, 0, len(tc.TimeoutVotes))
	for identityID := range tc.TimeoutVotes {
		voterIDs = append(voterIDs, identityID)
	}
	sort.Slice(voterIDs, func(i, j int) bool { return voterIDs[i] < voterIDs[j] })
	e.writeUint64(uint64(len(voterIDs)))
	for _, identityID := range voterIDs {
		e.writeUint64(identityID)
		e.writeTimeoutVote(tc.TimeoutVotes[identityID])
	}
	e.writeInt64(int64(tc.NumVoters))
}

func (e *blockHashEncoder) writeVertexCertificate(certificate *VertexCertificate) {
	if certificate == nil {
		e.writeByte(0)
		return
	}
	e.writeByte(1)
	certificate.mu.RLock()
	defer certificate.mu.RUnlock()
	e.writeBytes(certificate.VertexHash[:])
	e.writeUint64(certificate.Epoch)
	e.writeUint64(certificate.Round)
	signatures := make(map[uint64][]byte, len(certificate.Signatures))
	for identityID, signature := range certificate.Signatures {
		signatures[identityID] = signature
	}
	e.writeSignatureMap(signatures)
}

func computeCanonicalBlockHash(block *Block) []byte {
	if block == nil {
		return nil
	}
	block.mu.RLock()
	defer block.mu.RUnlock()

	encoder := newBlockHashEncoder()
	encoder.writeBytes([]byte(canonicalBlockHashDomain))
	encoder.writeUint64(block.Height)
	encoder.writeBytes(block.Parent)
	encoder.writeBytes(block.Data)

	encoder.writeUint64(uint64(len(block.JoinRequests)))
	for _, publicKey := range block.JoinRequests {
		encoder.writeBytes(publicKey)
	}
	encoder.writeUint64(uint64(len(block.LeaveRequests)))
	for _, publicKey := range block.LeaveRequests {
		encoder.writeBytes(publicKey)
	}

	encoder.writeUint64(uint64(len(block.Payload)))
	for _, certificate := range block.Payload {
		encoder.writeVertexCertificate(certificate)
	}

	encoder.writeBytes(block.GetViewID().CanonicalBytes())
	encoder.writeInt64(int64(block.Phase))
	encoder.writeUint64(block.Epoch)
	encoder.writeUint64(block.DeploymentVersion)
	encoder.writeUint64(block.LeaderID)
	encoder.writeInt64(block.Rank)
	encoder.writeUint64(block.LaneID)
	encoder.writeUint64(block.ConfigID)
	encoder.writeQC(block.Justify)
	encoder.writeTimeoutCertificate(block.TimeoutCert)
	encoder.writeInt64(block.Timestamp)
	encoder.writeBytes(block.Randomness)
	return encoder.h.Sum(nil)
}

// HasCanonicalHash rejects malformed IDs and content substitution before a
// block can reach deduplication, storage, safety rules, or vote creation.
func (b *Block) HasCanonicalHash() bool {
	if b == nil || len(b.Hash) != sha256.Size {
		return false
	}
	return bytes.Equal(b.Hash, b.ComputeHash())
}
