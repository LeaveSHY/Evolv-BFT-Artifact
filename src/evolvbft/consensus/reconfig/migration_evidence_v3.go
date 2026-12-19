package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"evolvbft/evolvbft/types"
)

var ErrMigrationEvidence = errors.New("reconfig: migration evidence is missing, conflicting or unauthenticated")

// MigrationOriginV3 is fixed and authenticated before execution. Tests use a
// signed test genesis; no production default is provided by this package.
type MigrationOriginV3 struct {
	Version       uint64                `json:"version"`
	Domains       []types.SigningDomain `json:"domains"`
	DataKeys      []map[uint64][]byte   `json:"data_keys"`
	Faults        uint64                `json:"faults"`
	ControlDomain types.SigningDomain   `json:"control_domain"`
	ControlKeys   map[uint64][]byte     `json:"control_keys"`
	ControlFaults uint64                `json:"control_faults"`
	Contract      []byte                `json:"contract"`
	FirstRank     uint64                `json:"first_rank"`
	Policy        uint64                `json:"policy"`
	Generation    uint64                `json:"generation"`
	SourceVersion uint64                `json:"source_version"`
	Consumers     []string              `json:"consumers"`
	// These are original authenticated schedule inputs, not an inferred sort
	// of committee identities. They are part of the signed genesis object.
	LeaderOrder   [][]uint64 `json:"leader_order"`
	LeaderOffsets []uint64   `json:"leader_offsets"`
}

func validMigrationKeys(keys map[uint64][]byte, faults uint64) bool {
	if len(keys) == 0 || faults > uint64(len(keys))/3 || uint64(len(keys)) < 3*faults+1 {
		return false
	}
	seen := map[string]bool{}
	for _, key := range keys {
		if len(key) != ed25519.PublicKeySize || seen[string(key)] {
			return false
		}
		seen[string(key)] = true
	}
	return true
}
func (origin MigrationOriginV3) Validate() error {
	if origin.Version != 3 || len(origin.Domains) == 0 || len(origin.Domains) != len(origin.DataKeys) || len(origin.Contract) != 32 || origin.FirstRank < uint64(len(origin.Domains)) || origin.FirstRank%uint64(len(origin.Domains)) != 0 || origin.Policy == 0 || origin.Generation == 0 || origin.SourceVersion == 0 || origin.ControlDomain.Validate() != nil || !validMigrationKeys(origin.ControlKeys, origin.ControlFaults) || len(origin.Consumers) == 0 || len(origin.LeaderOrder) != len(origin.Domains) || len(origin.LeaderOffsets) != len(origin.Domains) {
		return ErrMigrationEvidence
	}
	for lane, domain := range origin.Domains {
		if domain.Validate() != nil || domain.Lane != uint64(lane) || domain.DeploymentVersion != origin.Domains[0].DeploymentVersion || domain.ConfigID != origin.Domains[0].ConfigID || domain.Epoch != origin.Domains[0].Epoch || !validMigrationKeys(origin.DataKeys[lane], origin.Faults) {
			return ErrMigrationEvidence
		}
		seenLeaders := map[uint64]bool{}
		for _, id := range origin.LeaderOrder[lane] {
			if origin.DataKeys[lane][id] == nil || seenLeaders[id] {
				return ErrMigrationEvidence
			}
			seenLeaders[id] = true
		}
		if len(seenLeaders) == 0 {
			return ErrMigrationEvidence
		}
		// The independent control committee cannot share data signing keys.
		for _, key := range origin.DataKeys[lane] {
			for _, controlKey := range origin.ControlKeys {
				if bytes.Equal(key, controlKey) {
					return ErrMigrationEvidence
				}
			}
		}
	}
	seen := map[string]bool{}
	for _, id := range origin.Consumers {
		if id == "" || seen[id] {
			return ErrMigrationEvidence
		}
		seen[id] = true
	}
	return nil
}

func MigrationDigest(label string, object any) []byte {
	raw, err := json.Marshal(struct {
		Label  string
		Object any
	}{label, object})
	if err != nil {
		panic(err)
	}
	d := sha256.Sum256(raw)
	return bytes.Clone(d[:])
}

func strictMigrationJSON(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return ErrMigrationEvidence
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return ErrMigrationEvidence
	}
	encoded, err := json.Marshal(value)
	if err != nil || !bytes.Equal(encoded, raw) {
		return ErrMigrationEvidence
	}
	return nil
}

type MigrationSignedBodyV3 struct {
	Body      []byte                `json:"body"`
	Signature types.DomainSignature `json:"signature"`
}

func verifyMigrationBody(keys map[uint64][]byte, domain types.SigningDomain, purpose types.SigningPurpose, body MigrationSignedBodyV3) error {
	s := body.Signature
	if s.Domain != domain || s.Purpose != purpose {
		return ErrMigrationEvidence
	}
	key := keys[s.SignerID]
	encoded, err := types.DomainSigningBytes(domain, purpose, body.Body)
	if err != nil || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, encoded, s.Signature) {
		return ErrMigrationEvidence
	}
	return nil
}

// MigrationLaneReportV3 contains the complete retained report, including lower
// reservations and original signed message envelopes. A QC or highest cursor
// is not a substitute. Complete history is certified by each original author.
type MigrationLaneReportV3 struct {
	Version        uint64                   `json:"version"`
	Attempt        []byte                   `json:"attempt"`
	Contract       []byte                   `json:"contract"`
	Domain         types.SigningDomain      `json:"domain"`
	Node           uint64                   `json:"node"`
	TargetView     types.ViewID             `json:"target_view"`
	History        []byte                   `json:"history"`
	HighQC         *types.QuorumCertificate `json:"high_qc"`
	LockedQC       *types.QuorumCertificate `json:"locked_qc"`
	ConsumedHeight uint64                   `json:"consumed_height"`
	Consumed       []FullCutPosition        `json:"consumed"`
}

// ControlRecordV3 preserves both actual prepare and commit shares. Its digest
// is exactly the existing GBC v3 prepare / v2 commit encoding, not a new use of
// data-plane shares. Adapters copy these fields from the actual committed log.
type MigrationControlRecordV3 struct {
	Height  uint64                  `json:"height"`
	View    uint64                  `json:"view"`
	Domain  types.SigningDomain     `json:"domain"`
	Type    string                  `json:"type"`
	Payload []byte                  `json:"payload"`
	Prepare []types.DomainSignature `json:"prepare"`
	Commit  []types.DomainSignature `json:"commit"`
}

func MigrationControlPrepareDigest(record MigrationControlRecordV3) []byte {
	p := sha256.Sum256(record.Payload)
	h := sha256.New()
	h.Write([]byte("evolvbft-gbc-prepare-v3"))
	var buf [8]byte
	for _, v := range []uint64{record.Domain.DeploymentVersion, record.Domain.ConfigID, record.Domain.Epoch, record.Domain.Lane, record.Height, record.View} {
		binary.BigEndian.PutUint64(buf[:], v)
		h.Write(buf[:])
	}
	h.Write([]byte(record.Type))
	h.Write(p[:])
	return h.Sum(nil)
}
func MigrationControlCommitDigest(record MigrationControlRecordV3) []byte {
	h := sha256.New()
	h.Write([]byte("evolvbft-gbc-commit-v2"))
	h.Write(MigrationControlPrepareDigest(record))
	return h.Sum(nil)
}

// MigrationControlIDV3 identifies the original decided core, not the set or
// order of valid certificate shares a particular receiver happened to collect.
func MigrationControlIDV3(record MigrationControlRecordV3) []byte {
	return MigrationControlPrepareDigest(record)
}

func verifyMigrationShares(keys map[uint64][]byte, quorum uint64, domain types.SigningDomain, purpose types.SigningPurpose, payload []byte, shares []types.DomainSignature) error {
	seen := map[uint64]bool{}
	for _, s := range shares {
		if seen[s.SignerID] {
			return ErrMigrationEvidence
		}
		seen[s.SignerID] = true
		if verifyMigrationBody(keys, domain, purpose, MigrationSignedBodyV3{Body: payload, Signature: s}) != nil {
			return ErrMigrationEvidence
		}
	}
	if uint64(len(seen)) < quorum {
		return ErrMigrationEvidence
	}
	return nil
}

func VerifyMigrationControl(origin MigrationOriginV3, record MigrationControlRecordV3) error {
	if origin.Validate() != nil || record.Height == 0 || record.Domain != origin.ControlDomain || record.Type != "migration_evidence_v3" {
		return ErrMigrationEvidence
	}
	q := uint64(len(origin.ControlKeys)) - origin.ControlFaults
	if verifyMigrationShares(origin.ControlKeys, q, record.Domain, types.SigningPurposeGBCPrepare, MigrationControlPrepareDigest(record), record.Prepare) != nil {
		return ErrMigrationEvidence
	}
	return verifyMigrationShares(origin.ControlKeys, q, record.Domain, types.SigningPurposeGBCCommit, MigrationControlCommitDigest(record), record.Commit)
}

type MigrationControlBodyV3 struct {
	Version       uint64                    `json:"version"`
	Phase         string                    `json:"phase"`
	Attempt       []byte                    `json:"attempt"`
	SourceVersion uint64                    `json:"source_version"`
	Policy        uint64                    `json:"policy"`
	Generation    uint64                    `json:"generation"`
	Contract      []byte                    `json:"contract"`
	Previous      []byte                    `json:"previous"`
	Successor     []byte                    `json:"successor"`
	Reports       [][]MigrationSignedBodyV3 `json:"reports,omitempty"`
	Cut           *FullMigrationCut         `json:"cut,omitempty"`
	Task          []byte                    `json:"task,omitempty"`
}

// ValidateMigrationControlProposalV3 applies the same sequential semantics
// before a control vote, during replay and at the independent cut verifier.
// The current record need not have signatures yet; all predecessor records do.
func ValidateMigrationControlProposalV3(origin MigrationOriginV3, record MigrationControlRecordV3, history []MigrationControlRecordV3) error {
	if origin.Validate() != nil || record.Type != "migration_evidence_v3" || record.Domain != origin.ControlDomain || record.Height == 0 {
		return ErrMigrationEvidence
	}
	var body MigrationControlBodyV3
	if strictMigrationJSON(record.Payload, &body) != nil || body.Version != 3 || len(body.Attempt) != 32 || len(body.Successor) != 32 || body.SourceVersion != origin.SourceVersion || body.Policy != origin.Policy || body.Generation != origin.Generation || !bytes.Equal(body.Contract, origin.Contract) {
		return ErrMigrationEvidence
	}
	phases := []string{"carry-intent", "candidate-auth", "cut-auth", "anchor"}
	var prior []MigrationControlRecordV3
	for _, old := range history {
		var b MigrationControlBodyV3
		if strictMigrationJSON(old.Payload, &b) != nil {
			return ErrMigrationEvidence
		}
		if bytes.Equal(b.Attempt, body.Attempt) {
			prior = append(prior, old)
		}
	}
	if len(prior) >= len(phases) || body.Phase != phases[len(prior)] {
		return ErrMigrationEvidence
	}
	for i, old := range prior {
		if VerifyMigrationControl(origin, old) != nil {
			return ErrMigrationEvidence
		}
		var b MigrationControlBodyV3
		_ = strictMigrationJSON(old.Payload, &b)
		if b.Phase != phases[i] || !bytes.Equal(b.Successor, body.Successor) || b.SourceVersion != body.SourceVersion || b.Policy != body.Policy || b.Generation != body.Generation || !bytes.Equal(b.Contract, body.Contract) {
			return ErrMigrationEvidence
		}
	}
	if len(prior) == 0 {
		if len(body.Previous) != 0 || body.Cut != nil || len(body.Task) != 0 {
			return ErrMigrationEvidence
		}
		return VerifyMigrationReports(origin, body.Attempt, body.Reports)
	}
	previous := prior[len(prior)-1]
	if previous.Height == ^uint64(0) || record.Height != previous.Height+1 || !bytes.Equal(body.Previous, MigrationControlIDV3(previous)) {
		return ErrMigrationEvidence
	}
	switch body.Phase {
	case "candidate-auth":
		var carry MigrationControlBodyV3
		_ = strictMigrationJSON(prior[0].Payload, &carry)
		left, _ := json.Marshal(carry.Reports)
		right, _ := json.Marshal(body.Reports)
		if !bytes.Equal(left, right) || body.Cut != nil || len(body.Task) != 0 {
			return ErrMigrationEvidence
		}
		return VerifyMigrationReports(origin, body.Attempt, body.Reports)
	case "cut-auth":
		var candidate MigrationControlBodyV3
		_ = strictMigrationJSON(previous.Payload, &candidate)
		if record.Height == ^uint64(0) || body.Cut == nil || body.Cut.AnchorSlot != record.Height+1 || len(body.Reports) != 0 || len(body.Task) != 0 || !bytes.Equal(body.Cut.Attempt, body.Attempt) || !bytes.Equal(body.Cut.SuccessorDigest, body.Successor) {
			return ErrMigrationEvidence
		}
		return VerifyMigrationCutContentV3(origin, *body.Cut, previous, candidate.Reports)
	case "anchor":
		var selected MigrationControlBodyV3
		_ = strictMigrationJSON(previous.Payload, &selected)
		if selected.Cut == nil || body.Cut != nil || len(body.Reports) != 0 || selected.Cut.AnchorSlot != record.Height || !bytes.Equal(body.Task, MigrationDigest("full-cut-task/v3", *selected.Cut)) {
			return ErrMigrationEvidence
		}
		return nil
	}
	return ErrMigrationEvidence
}

// MigrationLaneDecisionV3 is a complete independently signed three-chain and
// trigger. Original proposal envelopes are retained for all four blocks.
type MigrationLaneDecisionV3 struct {
	Proposals []*types.Message           `json:"proposals"`
	QCs       []*types.QuorumCertificate `json:"qcs"`
}

func VerifyMigrationDataQC(origin MigrationOriginV3, lane uint64, qc *types.QuorumCertificate) error {
	if lane >= uint64(len(origin.Domains)) || qc == nil || qc.Phase != types.PhasePrepare || len(qc.BlockHash) != 32 || qc.NumSignatures != len(qc.Signatures) {
		return ErrMigrationEvidence
	}
	domain := origin.Domains[lane]
	if qc.DeploymentVersion != domain.DeploymentVersion || qc.ConfigID != domain.ConfigID || qc.Epoch != domain.Epoch || qc.Lane != domain.Lane {
		return ErrMigrationEvidence
	}
	payload, err := types.QCSigningBytesForDomain(qc.BlockHash, qc.GetViewID(), domain)
	if err != nil {
		return err
	}
	var shares []types.DomainSignature
	for id, sig := range qc.Signatures {
		shares = append(shares, types.DomainSignature{SignerID: id, Domain: domain, Purpose: types.SigningPurposeVote, Signature: sig})
	}
	return verifyMigrationShares(origin.DataKeys[lane], uint64(len(origin.DataKeys[lane]))-origin.Faults, domain, types.SigningPurposeVote, payload, shares)
}

func verifyMigrationProposal(origin MigrationOriginV3, lane uint64, message *types.Message) error {
	if lane >= uint64(len(origin.Domains)) || message == nil || message.Type != types.MsgProposal || message.Block == nil {
		return ErrMigrationEvidence
	}
	d := origin.Domains[lane]
	b := message.Block
	if !b.HasCanonicalHash() || message.Instance != lane || message.Lane != lane || message.DeploymentVersion != d.DeploymentVersion || message.ConfigID != d.ConfigID || message.Epoch != d.Epoch || b.DeploymentVersion != d.DeploymentVersion || b.ConfigID != d.ConfigID || b.Epoch != d.Epoch || b.LaneID != lane || b.LeaderID != message.SenderID || !b.GetViewID().Equal(message.GetViewID()) || !message.GetBarrierViewID().Equal(message.GetViewID()) {
		return ErrMigrationEvidence
	}
	if len(origin.LeaderOrder) != len(origin.Domains) || len(origin.LeaderOffsets) != len(origin.Domains) || len(origin.LeaderOrder[lane]) == 0 {
		return ErrMigrationEvidence
	}
	ids := origin.LeaderOrder[lane]
	v, err := b.GetViewID().ModUint64(uint64(len(ids)))
	if err != nil || b.GetViewID().IsZero() || ids[((v+uint64(len(ids))-1)%uint64(len(ids))+origin.LeaderOffsets[lane]%uint64(len(ids)))%uint64(len(ids))] != b.LeaderID || b.Rank < 0 || uint64(b.Rank) != b.Height*uint64(len(origin.Domains))+lane || b.Height > (^uint64(0)-lane)/uint64(len(origin.Domains)) {
		return ErrMigrationEvidence
	}
	payload, err := message.SigningBytes()
	if err != nil {
		return err
	}
	return verifyMigrationBody(origin.DataKeys[lane], d, types.SigningPurposeProposal, MigrationSignedBodyV3{Body: payload, Signature: types.DomainSignature{SignerID: message.SenderID, Domain: d, Purpose: types.SigningPurposeProposal, Signature: message.Signature}})
}

func VerifyMigrationLaneDecision(origin MigrationOriginV3, lane uint64, proof MigrationLaneDecisionV3) error {
	if origin.Validate() != nil || len(proof.Proposals) != 4 || len(proof.QCs) != 3 {
		return ErrMigrationEvidence
	}
	for i, p := range proof.Proposals {
		if verifyMigrationProposal(origin, lane, p) != nil {
			return ErrMigrationEvidence
		}
		if len(p.Block.Data) != 0 || len(p.Block.Payload) != 0 || len(p.Block.JoinRequests) != 0 || len(p.Block.LeaveRequests) != 0 {
			return ErrMigrationEvidence
		}
		if i < 3 && (VerifyMigrationDataQC(origin, lane, proof.QCs[i]) != nil || !bytes.Equal(proof.QCs[i].BlockHash, p.Block.Hash) || !proof.QCs[i].GetViewID().Equal(p.GetViewID())) {
			return ErrMigrationEvidence
		}
		if i > 0 {
			before := proof.Proposals[i-1].Block
			b := p.Block
			if b.Height != before.Height+1 || !bytes.Equal(b.Parent, before.Hash) || b.Justify == nil || !bytes.Equal(b.Justify.BlockHash, proof.QCs[i-1].BlockHash) || VerifyMigrationDataQC(origin, lane, b.Justify) != nil || b.GetViewID().Cmp(before.GetViewID()) <= 0 {
				return ErrMigrationEvidence
			}
			if i < 3 && !b.GetViewID().Equal(before.GetViewID().Succ()) {
				return ErrMigrationEvidence
			}
		}
	}
	return nil
}

// AuthenticatedFullCutV3 exposes copies only. Its zero value cannot authorize
// execution, signing or installation. It is produced exclusively by verifier.
type AuthenticatedFullCutV3 struct {
	raw    []byte
	origin []byte
	anchor MigrationControlRecordV3
}

func (c AuthenticatedFullCutV3) Cut() (FullMigrationCut, error) {
	var cut FullMigrationCut
	if len(c.raw) == 0 || strictMigrationJSON(c.raw, &cut) != nil {
		return cut, ErrMigrationEvidence
	}
	return cut, nil
}
func (c AuthenticatedFullCutV3) Digest() []byte {
	if len(c.raw) == 0 {
		return nil
	}
	d := sha256.Sum256(c.raw)
	return bytes.Clone(d[:])
}
func (c AuthenticatedFullCutV3) OriginDigest() []byte { return bytes.Clone(c.origin) }

// VerifyAuthenticatedFullCutV3 authenticates control order, original lane
// decisions, all mapping entries and the exact authorized suffix. Cut and
// anchor precede own terminal completion, avoiding a future-signature cycle.
func VerifyAuthenticatedFullCutV3(origin MigrationOriginV3, cut FullMigrationCut, controls []MigrationControlRecordV3) (AuthenticatedFullCutV3, error) {
	fail := func(reason string) (AuthenticatedFullCutV3, error) {
		return AuthenticatedFullCutV3{}, fmt.Errorf("%w: %s", ErrMigrationEvidence, reason)
	}
	if origin.Validate() != nil || cut.ValidateShape() != nil || cut.FirstRank != origin.FirstRank || cut.SourceVersion != origin.SourceVersion || cut.PolicyVersion != origin.Policy || cut.Generation != origin.Generation || len(cut.Lanes) != len(origin.Domains) || len(controls) != 4 {
		return fail("origin or shape")
	}
	phases := []string{"carry-intent", "candidate-auth", "cut-auth", "anchor"}
	var bodies []MigrationControlBodyV3
	for i, record := range controls {
		if VerifyMigrationControl(origin, record) != nil {
			return fail("control signature")
		}
		if ValidateMigrationControlProposalV3(origin, record, controls[:i]) != nil {
			return fail("control phase semantics")
		}
		var body MigrationControlBodyV3
		if strictMigrationJSON(record.Payload, &body) != nil || body.Version != 3 || body.Phase != phases[i] || !bytes.Equal(body.Attempt, cut.Attempt) || body.SourceVersion != cut.SourceVersion || body.Policy != cut.PolicyVersion || body.Generation != cut.Generation || !bytes.Equal(body.Contract, origin.Contract) || !bytes.Equal(body.Successor, cut.SuccessorDigest) {
			return fail("control binding")
		}
		if i > 0 && (record.Height != controls[i-1].Height+1 || !bytes.Equal(body.Previous, MigrationControlIDV3(controls[i-1]))) {
			return fail("control order")
		}
		bodies = append(bodies, body)
	}
	encoded, err := CanonicalFullCutBytes(cut)
	if err != nil {
		return fail("cut bytes")
	}
	if bodies[2].Cut == nil {
		return fail("no cut authorization")
	}
	authorized, _ := CanonicalFullCutBytes(*bodies[2].Cut)
	if !bytes.Equal(encoded, authorized) || controls[3].Height != cut.AnchorSlot || !bytes.Equal(bodies[3].Task, MigrationDigest("full-cut-task/v3", cut)) {
		return fail("fixed cut or independent anchor")
	}
	if err := VerifyMigrationReports(origin, cut.Attempt, bodies[1].Reports); err != nil {
		return fail("complete reports")
	}
	if err := VerifyMigrationCutContentV3(origin, cut, controls[1], bodies[1].Reports); err != nil {
		return fail(err.Error())
	}
	return AuthenticatedFullCutV3{raw: bytes.Clone(encoded), origin: MigrationDigest("migration-origin/v3", origin), anchor: controls[3]}, nil
}

// VerifyMigrationCutContentV3 is also used before the control prepare vote.
// Its candidate is already committed; the cut is the proposed next value.
func VerifyMigrationCutContentV3(origin MigrationOriginV3, cut FullMigrationCut, candidate MigrationControlRecordV3, reports [][]MigrationSignedBodyV3) error {
	fail := func(reason string) error { return fmt.Errorf("%w: %s", ErrMigrationEvidence, reason) }
	if origin.Validate() != nil || cut.ValidateShape() != nil || cut.FirstRank != origin.FirstRank || cut.SourceVersion != origin.SourceVersion || cut.PolicyVersion != origin.Policy || cut.Generation != origin.Generation || len(cut.Lanes) != len(origin.Domains) || VerifyMigrationControl(origin, candidate) != nil || VerifyMigrationReports(origin, cut.Attempt, reports) != nil {
		return fail("origin/candidate/reports")
	}
	var candidateBody MigrationControlBodyV3
	if strictMigrationJSON(candidate.Payload, &candidateBody) != nil || candidateBody.Phase != "candidate-auth" || !bytes.Equal(candidateBody.Attempt, cut.Attempt) || !bytes.Equal(candidateBody.Contract, origin.Contract) || !bytes.Equal(candidateBody.Successor, cut.SuccessorDigest) || candidateBody.SourceVersion != cut.SourceVersion || candidateBody.Policy != cut.PolicyVersion || candidateBody.Generation != cut.Generation {
		return fail("candidate authorization binding")
	}
	left, _ := json.Marshal(candidateBody.Reports)
	right, _ := json.Marshal(reports)
	if !bytes.Equal(left, right) {
		return fail("candidate report selection changed")
	}
	for lane, record := range cut.Lanes {
		if record.Domain != origin.Domains[lane] {
			return fail("lane domain")
		}
		var proof MigrationLaneDecisionV3
		if strictMigrationJSON(record.TerminalProof, &proof) != nil || VerifyMigrationLaneDecision(origin, uint64(lane), proof) != nil || proof.Proposals[0].Block.Height != record.TerminalHeight {
			return fail("terminal decision")
		}
		var support []*types.Message
		if strictMigrationJSON(record.SupportHistory, &support) != nil {
			return fail("support history")
		}
		byHeight := map[uint64]*types.Message{}
		for _, message := range support {
			if verifyMigrationProposal(origin, uint64(lane), message) != nil {
				return fail("original proposal")
			}
			h := message.Block.Height
			if previous := byHeight[h]; previous != nil && !bytes.Equal(previous.Block.Hash, message.Block.Hash) {
				return fail("conflicting history")
			}
			byHeight[h] = message
		}
		for _, p := range proof.Proposals {
			if old := byHeight[p.Block.Height]; old != nil && !bytes.Equal(old.Block.Hash, p.Block.Hash) {
				return fail("terminal replaces support history")
			}
			byHeight[p.Block.Height] = p
		}
		var frontier *types.QuorumCertificate
		for _, signed := range reports[lane] {
			var report MigrationLaneReportV3
			_ = strictMigrationJSON(signed.Body, &report)
			history, err := inspectMigrationReportHistory(origin, uint64(lane), report)
			if err != nil || record.TerminalHeight <= history.businessCeiling || proof.Proposals[0].GetViewID().Cmp(report.TargetView) < 0 {
				return fail("frozen business ceiling or candidate floor")
			}
			for _, qc := range append(history.qcs, report.HighQC, report.LockedQC) {
				if qc == nil || qc.GetViewID().IsZero() {
					continue
				}
				if frontier == nil || qc.GetViewID().Cmp(frontier.GetViewID()) > 0 {
					frontier = qc
				}
				if qc.GetViewID().Equal(frontier.GetViewID()) && !bytes.Equal(qc.BlockHash, frontier.BlockHash) {
					return fail("conflicting frontier maxima")
				}
			}
		}
		if frontier != nil {
			found := false
			for _, p := range byHeight {
				if bytes.Equal(p.Block.Hash, frontier.BlockHash) && p.Block.Height < record.TerminalHeight {
					found = true
				}
			}
			if !found {
				return fail("terminal does not extend frozen frontier")
			}
		}
		var consumed []FullCutPosition
		for _, position := range cut.Positions {
			if position.Domain.Lane != uint64(lane) {
				continue
			}
			if position.Height <= record.TerminalHeight {
				p := byHeight[position.Height]
				if p == nil || !bytes.Equal(p.Block.Hash, position.BlockHash) {
					return fail("missing original position")
				}
				if position.Height < record.TerminalHeight {
					next := byHeight[position.Height+1]
					if next == nil || next.Block.Justify == nil || !bytes.Equal(next.Block.Parent, p.Block.Hash) || !bytes.Equal(next.Block.Justify.BlockHash, p.Block.Hash) || VerifyMigrationDataQC(origin, uint64(lane), next.Block.Justify) != nil {
						return fail("undecided support prefix")
					}
				}
			} else {
				// Each empty marker is bound to the pre-fixed candidate authority
				// and original lane/height, never a timeout or unknown business.
				auth := MigrationDigest("authorized-empty/v3", struct {
					Candidate []byte
					Domain    types.SigningDomain
					Height    uint64
				}{MigrationControlIDV3(candidate), position.Domain, position.Height})
				expected := types.OrderedNoOpHash(position.Rank, uint64(lane), position.Height)
				if p := byHeight[position.Height]; p != nil {
					if len(p.Block.Data) != 0 || len(p.Block.Payload) != 0 || len(p.Block.JoinRequests) != 0 || len(p.Block.LeaveRequests) != 0 {
						return fail("business in authorized empty suffix")
					}
					expected = p.Block.Hash
				}
				if !bytes.Equal(position.EmptyAuthorization, auth) || !bytes.Equal(position.BlockHash, expected) {
					return fail("empty authorization")
				}
			}
			if position.Height <= record.ConsumedHeight {
				consumed = append(consumed, position)
			}
		}
		if !bytes.Equal(record.ConsumedMapping, FullCutMappingDigest(consumed)) {
			return fail("consumed mapping")
		}
		// Every report's already-consumed mapping remains unchanged.
		for _, signed := range reports[lane] {
			var report MigrationLaneReportV3
			_ = strictMigrationJSON(signed.Body, &report)
			for _, old := range report.Consumed {
				found := false
				for _, p := range cut.Positions {
					if p.Rank == old.Rank {
						a, _ := json.Marshal(p)
						b, _ := json.Marshal(old)
						found = bytes.Equal(a, b)
					}
				}
				if !found {
					return fail("private consumed position changed")
				}
			}
		}
	}
	return nil
}

func VerifyMigrationReports(origin MigrationOriginV3, attempt []byte, reports [][]MigrationSignedBodyV3) error {
	if origin.Validate() != nil || len(attempt) != 32 || len(reports) != len(origin.Domains) {
		return ErrMigrationEvidence
	}
	for lane, list := range reports {
		seen := map[uint64]bool{}
		var target types.ViewID
		for _, signed := range list {
			if verifyMigrationBody(origin.DataKeys[lane], origin.Domains[lane], types.SigningPurposeMigrationReportV3, signed) != nil {
				return ErrMigrationEvidence
			}
			var report MigrationLaneReportV3
			if strictMigrationJSON(signed.Body, &report) != nil || report.Version != 3 || !bytes.Equal(report.Attempt, attempt) || !bytes.Equal(report.Contract, origin.Contract) || report.Domain != origin.Domains[lane] || report.Node != signed.Signature.SignerID || len(report.History) == 0 || seen[report.Node] || report.TargetView.IsZero() {
				return ErrMigrationEvidence
			}
			seen[report.Node] = true
			if target.IsZero() {
				target = report.TargetView
			}
			if !target.Equal(report.TargetView) {
				return ErrMigrationEvidence
			}
			if _, err := inspectMigrationReportHistory(origin, uint64(lane), report); err != nil {
				return err
			}
			if report.HighQC != nil && len(report.HighQC.BlockHash) > 0 && VerifyMigrationDataQC(origin, uint64(lane), report.HighQC) != nil {
				return ErrMigrationEvidence
			}
			if report.LockedQC != nil && len(report.LockedQC.BlockHash) > 0 && VerifyMigrationDataQC(origin, uint64(lane), report.LockedQC) != nil {
				return ErrMigrationEvidence
			}
			for _, qc := range []*types.QuorumCertificate{report.HighQC, report.LockedQC} {
				if qc != nil && qc.GetViewID().Cmp(target) >= 0 {
					return ErrMigrationEvidence
				}
			}
		}
		if uint64(len(seen)) < uint64(len(origin.DataKeys[lane]))-origin.Faults {
			return ErrMigrationEvidence
		}
	}
	return nil
}
