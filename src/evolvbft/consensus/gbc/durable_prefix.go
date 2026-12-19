package gbc

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
)

// DurablePrefix is the committed metadata prefix recovered from the GBC
// journal.  A certificate may reference this prefix, but a local speculative
// proposal never advances it.
type DurablePrefix struct {
	Height           uint64
	Digest           []byte
	CommitteeVersion uint64
}

func (p DurablePrefix) Validate() error {
	if p.Height == 0 {
		if len(p.Digest) != 0 {
			return errors.New("gbc: empty durable prefix has a digest")
		}
		return nil
	}
	if len(p.Digest) != sha256.Size {
		return fmt.Errorf("gbc: durable prefix digest has size %d", len(p.Digest))
	}
	if p.CommitteeVersion == 0 {
		return errors.New("gbc: durable prefix has no committee version")
	}
	return nil
}

func (p DurablePrefix) Equal(other DurablePrefix) bool {
	return p.Height == other.Height && p.CommitteeVersion == other.CommitteeVersion && bytes.Equal(p.Digest, other.Digest)
}

// DurablePrefix returns the current committed GBC prefix and committee
// version under the node lock.  It is deliberately read-only and does not
// manufacture a certificate.
func (n *Node) DurablePrefix() (DurablePrefix, error) {
	if n == nil {
		return DurablePrefix{}, errors.New("gbc: nil node")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	height, digest, err := n.log.CommittedPrefix()
	if err != nil {
		return DurablePrefix{}, err
	}
	prefix := DurablePrefix{Height: height, CommitteeVersion: committeeVersion(n.config)}
	if height != 0 {
		prefix.Digest = append([]byte(nil), digest[:]...)
	}
	if err := prefix.Validate(); err != nil {
		return DurablePrefix{}, err
	}
	return prefix, nil
}
