package gbc

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// CommitteeDomainEvidenceV1 is the production-owned projection of the GBC
// committee domain used by refinement/event consumers.  The domain digest
// binds the version, ordered member identities, fault bound, quorum, and
// genesis digest; public keys remain a separate certificate-verification
// boundary.
type CommitteeDomainEvidenceV1 struct {
	Version       uint64   `json:"version"`
	MemberIDs     []uint64 `json:"member_ids"`
	Faults        int      `json:"faults"`
	Quorum        int      `json:"quorum"`
	GenesisDigest []byte   `json:"genesis_digest"`
	DomainDigest  []byte   `json:"domain_digest"`
}

// NewCommitteeDomainEvidenceV1 derives a canonical domain projection from a
// validated production committee.  The returned slices are independent of
// the committee value and are safe for an event encoder to retain.
func NewCommitteeDomainEvidenceV1(committee GBCCommitteeConfig) (CommitteeDomainEvidenceV1, error) {
	if err := committee.Validate(); err != nil {
		return CommitteeDomainEvidenceV1{}, fmt.Errorf("gbc committee domain: %w", err)
	}
	members := append([]uint64(nil), committee.MemberIDs...)
	sort.Slice(members, func(i, j int) bool { return members[i] < members[j] })
	if len(committee.GenesisDigest) != sha256.Size {
		return CommitteeDomainEvidenceV1{}, errors.New("gbc committee domain: genesis digest is incomplete")
	}
	transcript := struct {
		Version       uint64   `json:"version"`
		MemberIDs     []uint64 `json:"member_ids"`
		Faults        int      `json:"faults"`
		Quorum        int      `json:"quorum"`
		GenesisDigest []byte   `json:"genesis_digest"`
	}{
		Version: committee.Version, MemberIDs: members, Faults: committee.Faults,
		Quorum: committee.Quorum, GenesisDigest: append([]byte(nil), committee.GenesisDigest...),
	}
	raw, err := json.Marshal(transcript)
	if err != nil {
		return CommitteeDomainEvidenceV1{}, fmt.Errorf("gbc committee domain: marshal transcript: %w", err)
	}
	digest := sha256.Sum256(raw)
	if bytes.Equal(digest[:], make([]byte, sha256.Size)) {
		return CommitteeDomainEvidenceV1{}, errors.New("gbc committee domain: zero digest")
	}
	return CommitteeDomainEvidenceV1{
		Version:       committee.Version,
		MemberIDs:     members,
		Faults:        committee.Faults,
		Quorum:        committee.Quorum,
		GenesisDigest: append([]byte(nil), committee.GenesisDigest...),
		DomainDigest:  append([]byte(nil), digest[:]...),
	}, nil
}
