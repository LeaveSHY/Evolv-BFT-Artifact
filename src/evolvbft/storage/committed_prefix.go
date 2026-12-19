package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"evolvbft/evolvbft/types"
)

// CommittedPrefix is the durable, domain-scoped prefix reconstructed from
// commit frames.  Observed/speculative blocks are intentionally absent.
type CommittedPrefix struct {
	Domain types.SigningDomain
	Height uint64
	Hash   []byte
}

func (p CommittedPrefix) Validate() error {
	if err := p.Domain.Validate(); err != nil {
		return err
	}
	if p.Height == 0 {
		if len(p.Hash) != 0 {
			return errors.New("storage: empty committed prefix has a hash")
		}
		return nil
	}
	if len(p.Hash) != sha256.Size {
		return fmt.Errorf("storage: committed prefix hash has size %d", len(p.Hash))
	}
	return nil
}

// GetCommittedPrefix returns only the final frame of the reconstructed
// committed WAL prefix for domain.  It is used by startup reconciliation to
// compare the lane prefix with HotStuff safety and the global orderer.
func (sm *StorageManager) GetCommittedPrefix(domain types.SigningDomain) (CommittedPrefix, error) {
	if sm == nil {
		return CommittedPrefix{}, errors.New("storage: nil storage manager")
	}
	blocks, err := sm.GetCommittedBlocksForDomain(domain)
	if err != nil {
		return CommittedPrefix{}, err
	}
	prefix := CommittedPrefix{Domain: domain}
	if len(blocks) != 0 {
		last := blocks[len(blocks)-1]
		if last == nil || len(last.Hash) != sha256.Size {
			return CommittedPrefix{}, errors.New("storage: committed prefix has invalid tail")
		}
		prefix.Height = last.Height
		prefix.Hash = append([]byte(nil), last.Hash...)
	}
	if err := prefix.Validate(); err != nil {
		return CommittedPrefix{}, err
	}
	return prefix, nil
}

func (p CommittedPrefix) Equal(other CommittedPrefix) bool {
	return p.Domain.Equal(other.Domain) && p.Height == other.Height && bytes.Equal(p.Hash, other.Hash)
}
