package gbc

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// OriginalMigrationControlRulesV3 checks the migration phases in order using
// the actual local committed prefix. No caller supplies an authorization flag.
type OriginalMigrationControlRulesV3 struct{ origin reconfig.MigrationOriginV3 }

func NewOriginalMigrationControlRulesV3(origin reconfig.MigrationOriginV3) (*OriginalMigrationControlRulesV3, error) {
	if origin.Validate() != nil {
		return nil, reconfig.ErrMigrationEvidence
	}
	raw, _ := json.Marshal(origin)
	var copy reconfig.MigrationOriginV3
	_ = json.Unmarshal(raw, &copy)
	return &OriginalMigrationControlRulesV3{origin: copy}, nil
}

// originalContext checks the immutable inputs, not a proposed payload. This
// prevents restart with a different execution contract or data committee while
// reusing the same control committee and original evidence directory.
func (r *OriginalMigrationControlRulesV3) originalContext(cfg NodeConfig) ([]byte, error) {
	if r == nil || r.origin.Validate() != nil || cfg.Committee == nil || r.origin.ControlDomain != gbcSigningDomain(cfg) || r.origin.ControlFaults != uint64(cfg.Committee.Faults) || len(r.origin.ControlKeys) != len(cfg.Committee.MemberIDs) {
		return nil, reconfig.ErrMigrationEvidence
	}
	for _, id := range cfg.Committee.MemberIDs {
		if !bytes.Equal(r.origin.ControlKeys[id], cfg.Committee.PublicKeys[id]) {
			return nil, reconfig.ErrMigrationEvidence
		}
	}
	return reconfig.MigrationDigest("migration-origin/v3", r.origin), nil
}
func MigrationControlRecordFromEntryV3(entry Entry) reconfig.MigrationControlRecordV3 {
	domain := types.SigningDomain{DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion, Epoch: entry.Epoch, Lane: entry.Lane}
	record := reconfig.MigrationControlRecordV3{Height: entry.Height, View: entry.View, Domain: domain, Type: string(entry.Type), Payload: bytes.Clone(entry.Payload)}
	for _, att := range entry.Attestations {
		record.Prepare = append(record.Prepare, types.DomainSignature{SignerID: att.SignerID, Domain: domain, Purpose: types.SigningPurposeGBCPrepare, Signature: bytes.Clone(att.Signature)})
	}
	for _, att := range entry.CommitAttestations {
		record.Commit = append(record.Commit, types.DomainSignature{SignerID: att.SignerID, Domain: domain, Purpose: types.SigningPurposeGBCCommit, Signature: bytes.Clone(att.Signature)})
	}
	sort.Slice(record.Prepare, func(i, j int) bool { return record.Prepare[i].SignerID < record.Prepare[j].SignerID })
	sort.Slice(record.Commit, func(i, j int) bool { return record.Commit[i].SignerID < record.Commit[j].SignerID })
	return record
}
func (r *OriginalMigrationControlRulesV3) ValidateMigrationControl(entry Entry, history []Entry) error {
	if r == nil || entry.Type != EntryMigrationV3 {
		return reconfig.ErrMigrationEvidence
	}
	var prior []reconfig.MigrationControlRecordV3
	for _, old := range history {
		if old.Type != EntryMigrationV3 {
			continue
		}
		prior = append(prior, MigrationControlRecordFromEntryV3(old))
	}
	return reconfig.ValidateMigrationControlProposalV3(r.origin, MigrationControlRecordFromEntryV3(entry), prior)
}

// MigrationControlRules validates actual migration proposal bodies before
// prepare and commit. The new entry class rejects when it is not assembled.
type MigrationControlRules interface {
	ValidateMigrationControl(Entry, []Entry) error
}

func (n *Node) retainOriginalControl(label string, value any) error {
	if n.originalEvidence == nil {
		return nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := n.originalEvidence.Put(label, raw); err != nil {
		n.persistenceErr = err
		return err
	}
	return nil
}

func (n *Node) reserveOriginalControl(label string, key, value any) error {
	if n.originalEvidence == nil {
		return nil
	}
	keyBytes, err := json.Marshal(key)
	if err != nil {
		return err
	}
	valueBytes, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if err := n.originalEvidence.Reserve(label, keyBytes, valueBytes); err != nil {
		n.persistenceErr = err
		return err
	}
	return nil
}

func (n *Node) OriginalControlEvidence() ([]durable.ProtocolEvidence, error) {
	if n == nil {
		return nil, errors.New("gbc: no original evidence journal")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.originalEvidence == nil {
		return nil, errors.New("gbc: no original evidence journal")
	}
	return n.originalEvidence.Snapshot()
}

func (n *Node) retainOriginalAttestation(phase AttestationPhase, digest [32]byte, signature []byte) error {
	return n.retainOriginalControl("signature", struct {
		Node      uint64
		Domain    types.SigningDomain
		Phase     AttestationPhase
		Digest    [32]byte
		Signature []byte
	}{n.config.NodeID, gbcSigningDomain(n.config), phase, digest, signature})
}
