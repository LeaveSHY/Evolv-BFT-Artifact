package types

import (
	"crypto/sha256"
	"encoding/binary"
)

// OrderedNoOpHash preserves the original v1 ordering identity. Authentication
// of an empty position is a separate check and cannot be inferred from a hash.
func OrderedNoOpHash(rank, instanceID, localHeight uint64) []byte {
	const domain = "evolvbft-ordered-noop-v1"
	transcript := make([]byte, len(domain)+3*8)
	copy(transcript, domain)
	binary.BigEndian.PutUint64(transcript[len(domain):len(domain)+8], rank)
	binary.BigEndian.PutUint64(transcript[len(domain)+8:len(domain)+16], instanceID)
	binary.BigEndian.PutUint64(transcript[len(domain)+16:], localHeight)
	digest := sha256.Sum256(transcript)
	return append([]byte(nil), digest[:]...)
}
