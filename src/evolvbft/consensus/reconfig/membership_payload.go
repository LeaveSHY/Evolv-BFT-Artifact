package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"

	"evolvbft/evolvbft/types"
)

const membershipPayloadProtocol = "evolvbft/gbc-membership-transition/v2"

// CertifiedLaneCut is the per-lane committed prefix that the successor
// extends.  A single triggering block height is insufficient when lanes can be
// at different local heights.  The GBC payload binds the old decision QC and
// the exact state snapshot for every lane.
type CertifiedLaneCut struct {
	Lane                     uint64              `json:"lane"`
	CommittedHeight          uint64              `json:"committed_height"`
	CommittedBlockHash       []byte              `json:"committed_block_hash"`
	OldDomain                types.SigningDomain `json:"old_domain"`
	NewDomain                types.SigningDomain `json:"new_domain"`
	ClosingCertificateDigest []byte              `json:"closing_certificate_digest"`
	StateRoot                []byte              `json:"state_root"`
	SnapshotDigest           []byte              `json:"snapshot_digest"`
	SnapshotStart            uint64              `json:"snapshot_start"`
	SnapshotEnd              uint64              `json:"snapshot_end"`
	PredecessorPrefixDigest  []byte              `json:"predecessor_prefix_digest"`
	RequestID                []byte              `json:"request_id"`
}

// LaneCutsDigest returns the canonical digest of a complete ordered lane-cut
// set.  The digest is used by the durable executor/orderer ACK crosswalk; it
// is not an additional authority and must always be checked against the
// activation record's GBC payload before installation.
func LaneCutsDigest(cuts []CertifiedLaneCut) ([32]byte, error) {
	ordered := cloneCertifiedLaneCuts(cuts)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Lane < ordered[j].Lane })
	canonical, err := json.Marshal(ordered)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

func (c CertifiedLaneCut) validate() error {
	if c.CommittedHeight == 0 || c.OldDomain.Lane != c.Lane || c.NewDomain.Lane != c.Lane || !c.NewDomain.IsSuccessorOf(c.OldDomain) {
		return errors.New("reconfig: certified lane cut has invalid height or domains")
	}
	for name, digest := range map[string][]byte{
		"closing certificate": c.ClosingCertificateDigest,
		"committed block":     c.CommittedBlockHash,
		"state root":          c.StateRoot,
		"snapshot":            c.SnapshotDigest,
		"predecessor prefix":  c.PredecessorPrefixDigest,
		"request":             c.RequestID,
	} {
		if len(digest) != sha256.Size {
			return errors.New("reconfig: certified lane cut has invalid " + name + " digest")
		}
	}
	if c.SnapshotEnd < c.SnapshotStart {
		return errors.New("reconfig: certified lane cut snapshot interval is reversed")
	}
	return nil
}

// Validate exposes the structural cut check to the runtime installer without
// granting authority to synthesize a cut; record validation still re-derives
// it from the old decision and state-sync certificates.
func (c CertifiedLaneCut) Validate() error {
	return c.validate()
}

func cloneCertifiedLaneCuts(cuts []CertifiedLaneCut) []CertifiedLaneCut {
	out := make([]CertifiedLaneCut, len(cuts))
	for i, cut := range cuts {
		out[i] = cut
		out[i].CommittedBlockHash = append([]byte(nil), cut.CommittedBlockHash...)
		out[i].ClosingCertificateDigest = append([]byte(nil), cut.ClosingCertificateDigest...)
		out[i].StateRoot = append([]byte(nil), cut.StateRoot...)
		out[i].SnapshotDigest = append([]byte(nil), cut.SnapshotDigest...)
		out[i].PredecessorPrefixDigest = append([]byte(nil), cut.PredecessorPrefixDigest...)
		out[i].RequestID = append([]byte(nil), cut.RequestID...)
	}
	return out
}

func sameCertifiedLaneCut(left, right CertifiedLaneCut) bool {
	return left.Lane == right.Lane && left.CommittedHeight == right.CommittedHeight && left.OldDomain == right.OldDomain && left.NewDomain == right.NewDomain &&
		bytes.Equal(left.CommittedBlockHash, right.CommittedBlockHash) && bytes.Equal(left.ClosingCertificateDigest, right.ClosingCertificateDigest) && bytes.Equal(left.StateRoot, right.StateRoot) && bytes.Equal(left.SnapshotDigest, right.SnapshotDigest) &&
		left.SnapshotStart == right.SnapshotStart && left.SnapshotEnd == right.SnapshotEnd && bytes.Equal(left.PredecessorPrefixDigest, right.PredecessorPrefixDigest) && bytes.Equal(left.RequestID, right.RequestID)
}

func certifiedLaneCutFromEvidence(lane uint64, decision DecisionCertificate, certificates []types.StateSyncCertificate) (CertifiedLaneCut, error) {
	if decision.Height == 0 || decision.Domain.Lane != lane || len(certificates) == 0 {
		return CertifiedLaneCut{}, errors.New("reconfig: lane cut evidence is incomplete")
	}
	first, err := stateSyncCertificateViewOf(certificates[0], true)
	if err != nil || first.committedHeight != decision.Height || first.oldDomain != decision.Domain || first.oldDomain.Lane != lane || first.newDomain.Lane != lane {
		return CertifiedLaneCut{}, errors.New("reconfig: lane cut state-sync evidence does not bind the old decision")
	}
	for _, certificate := range certificates[1:] {
		view, viewErr := stateSyncCertificateViewOf(certificate, true)
		if viewErr != nil || view.committedHeight != first.committedHeight || view.oldDomain != first.oldDomain || view.newDomain != first.newDomain || !bytes.Equal(view.committedBlockHash, first.committedBlockHash) || !bytes.Equal(view.stateRoot, first.stateRoot) || !bytes.Equal(view.snapshotDigest, first.snapshotDigest) || view.snapshotStart != first.snapshotStart || view.snapshotEnd != first.snapshotEnd || !bytes.Equal(view.predecessorPrefixDigest, first.predecessorPrefixDigest) || !bytes.Equal(view.requestID, first.requestID) {
			return CertifiedLaneCut{}, errors.New("reconfig: lane cut state-sync certificates disagree")
		}
	}
	closingDigest := decisionCertificateDigest(decision)
	cut := CertifiedLaneCut{
		Lane:                     lane,
		CommittedHeight:          decision.Height,
		CommittedBlockHash:       append([]byte(nil), first.committedBlockHash...),
		OldDomain:                decision.Domain,
		NewDomain:                first.newDomain,
		ClosingCertificateDigest: closingDigest[:],
		StateRoot:                append([]byte(nil), first.stateRoot...),
		SnapshotDigest:           append([]byte(nil), first.snapshotDigest...),
		SnapshotStart:            first.snapshotStart,
		SnapshotEnd:              first.snapshotEnd,
		PredecessorPrefixDigest:  append([]byte(nil), first.predecessorPrefixDigest...),
		RequestID:                append([]byte(nil), first.requestID...),
	}
	if err := cut.validate(); err != nil {
		return CertifiedLaneCut{}, err
	}
	return cut, nil
}

// stateSyncAuthorityContextForLane reconstructs the canonical V2 state-sync
// tuple from the ordered activation request and the certified lane cut. The
// target identity is supplied as an explicit selector into the authoritative
// successor membership; no certificate object is needed to build the context.
func stateSyncAuthorityContextForLane(request ActivationRequest, tx Transition, cut CertifiedLaneCut, targetIdentity uint64, quorum int) (types.StateSyncAuthorityContextV2, error) {
	if err := request.Validate(); err != nil {
		return types.StateSyncAuthorityContextV2{}, err
	}
	if err := cut.Validate(); err != nil {
		return types.StateSyncAuthorityContextV2{}, err
	}
	transitionDigest := CanonicalTransitionDigest(tx)
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion:       request.TransitionVersion,
		OldConfigID:             request.OldConfigID,
		NewConfigID:             request.NewConfigID,
		OldDomain:               cut.OldDomain,
		NewDomain:               cut.NewDomain,
		TransitionDigest:        append([]byte(nil), transitionDigest[:]...),
		CommittedHeight:         cut.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), request.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), cut.StateRoot...),
		SnapshotStart:           cut.SnapshotStart,
		SnapshotEnd:             cut.SnapshotEnd,
		SnapshotDigest:          append([]byte(nil), cut.SnapshotDigest...),
		PredecessorPrefixDigest: append([]byte(nil), cut.PredecessorPrefixDigest...),
		TargetIdentity:          targetIdentity,
		RequestID:               append([]byte(nil), cut.RequestID...),
		OldMembers:              append([]uint64(nil), request.OldMembers...),
		ExpectedQuorum:          quorum,
	}
	if context.TransitionVersion != tx.Version || context.OldConfigID != tx.OldConfigID || context.NewConfigID != tx.NewConfigID ||
		!sameSet(context.OldMembers, tx.OldMembers) || context.OldDomain != tx.OldDecisionQC.Domain ||
		cut.CommittedHeight != tx.OldDecisionQC.Height || cut.NewDomain.ConfigID != request.NewConfigID ||
		!bytes.Equal(cut.CommittedBlockHash, request.CommittedBlockHash) {
		return types.StateSyncAuthorityContextV2{}, errors.New("reconfig: state-sync authority context does not bind the transition")
	}
	if _, ok := setOf(request.NewMembers)[targetIdentity]; !ok {
		return types.StateSyncAuthorityContextV2{}, errors.New("reconfig: state-sync authority context target is outside the successor")
	}
	if err := context.Validate(); err != nil {
		return types.StateSyncAuthorityContextV2{}, err
	}
	return context, nil
}

func stateSyncContextBuilderForLane(request ActivationRequest, cut CertifiedLaneCut) StateSyncAuthorityContextBuilder {
	return func(targetIdentity uint64, tx Transition, budget CertifiedFaultBudget) (types.StateSyncAuthorityContextV2, error) {
		return stateSyncAuthorityContextForLane(request, tx, cut, targetIdentity, len(tx.OldMembers)-budget.Value)
	}
}

func certifiedLaneCutsFromEvidence(request ActivationRequest, byLane map[uint64]LaneActivationEvidence) ([]CertifiedLaneCut, error) {
	ordered := append([]uint64(nil), request.Lanes...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	cuts := make([]CertifiedLaneCut, 0, len(ordered))
	for _, lane := range ordered {
		evidence, ok := byLane[lane]
		if !ok {
			return nil, errors.New("reconfig: missing lane evidence for certified cut")
		}
		cut, err := certifiedLaneCutFromEvidence(lane, evidence.OldDecisionQC, evidence.Preparation.StateSyncCertificates)
		if err != nil {
			return nil, err
		}
		expected, err := expectedLaneCutHeight(request.ActivationRank, lane, uint64(len(ordered)))
		if err != nil || cut.CommittedHeight != expected {
			return nil, errors.New("reconfig: certified lane cut does not match the global activation rank")
		}
		cuts = append(cuts, cut)
	}
	return cuts, nil
}

func expectedLaneCutHeight(activationRank, lane, laneCount uint64) (uint64, error) {
	if laneCount == 0 || lane >= laneCount || activationRank < lane {
		return 0, errors.New("reconfig: activation rank cannot define the requested lane cut")
	}
	return (activationRank - lane) / laneCount, nil
}

// MembershipTransitionPayload is the complete authority-bearing metadata
// value ordered by the independent GBC.  It deliberately contains more than
// the core transition digest: a certificate for the same old/new membership
// cannot be replayed for another ordered block, lane set, validator-key set,
// or identity/fault-ledger successor.
type MembershipTransitionPayload struct {
	Protocol                 string             `json:"protocol"`
	CommittedBlockHash       []byte             `json:"committed_block_hash"`
	ActivationRank           uint64             `json:"activation_rank"`
	ActivationHeight         uint64             `json:"activation_height"`
	TransitionVersion        uint64             `json:"transition_version"`
	OldConfigID              uint64             `json:"old_config_id"`
	NewConfigID              uint64             `json:"new_config_id"`
	TransitionDigest         []byte             `json:"transition_digest"`
	TargetValidatorSetDigest []byte             `json:"target_validator_set_digest"`
	Lanes                    []uint64           `json:"lanes"`
	LaneCuts                 []CertifiedLaneCut `json:"lane_cuts"`
	AuthorityStateDigest     []byte             `json:"authority_state_digest"`
}

// CanonicalMembershipTransitionBytes builds the exact EntryMembership
// payload.  The request and authority state have already been verified by the
// coordinator, but this function re-checks their shape so no caller can obtain
// a canonical encoding for an incomplete activation.
func CanonicalMembershipTransitionBytes(request ActivationRequest, authorityState []byte, laneCuts []CertifiedLaneCut) ([]byte, error) {
	if err := request.Validate(); err != nil {
		return nil, err
	}
	if len(authorityState) == 0 {
		return nil, errors.New("reconfig: membership payload lacks authority state")
	}
	lanes := append([]uint64(nil), request.Lanes...)
	sort.Slice(lanes, func(i, j int) bool { return lanes[i] < lanes[j] })
	cuts := cloneCertifiedLaneCuts(laneCuts)
	sort.Slice(cuts, func(i, j int) bool { return cuts[i].Lane < cuts[j].Lane })
	if len(cuts) != len(lanes) {
		return nil, errors.New("reconfig: membership payload lacks one certified cut per lane")
	}
	for i, cut := range cuts {
		if err := cut.validate(); err != nil || cut.Lane != lanes[i] {
			if err != nil {
				return nil, err
			}
			return nil, errors.New("reconfig: membership payload lane cuts do not match the requested lanes")
		}
	}
	transition := Transition{
		Version:     request.TransitionVersion,
		OldConfigID: request.OldConfigID,
		NewConfigID: request.NewConfigID,
		OldMembers:  append([]uint64(nil), request.OldMembers...),
		NewMembers:  append([]uint64(nil), request.NewMembers...),
	}
	transitionDigest := CanonicalTransitionDigest(transition)
	authorityDigest := sha256.Sum256(authorityState)
	targetDigest := request.TargetValidatorSet.Hash()
	payload := MembershipTransitionPayload{
		Protocol:                 membershipPayloadProtocol,
		CommittedBlockHash:       append([]byte(nil), request.CommittedBlockHash...),
		ActivationRank:           request.ActivationRank,
		ActivationHeight:         request.ActivationHeight,
		TransitionVersion:        request.TransitionVersion,
		OldConfigID:              request.OldConfigID,
		NewConfigID:              request.NewConfigID,
		TransitionDigest:         append([]byte(nil), transitionDigest[:]...),
		TargetValidatorSetDigest: append([]byte(nil), targetDigest...),
		Lanes:                    lanes,
		LaneCuts:                 cuts,
		AuthorityStateDigest:     append([]byte(nil), authorityDigest[:]...),
	}
	return json.Marshal(payload)
}

func CanonicalMembershipTransitionDigest(request ActivationRequest, authorityState []byte, laneCuts []CertifiedLaneCut) ([32]byte, error) {
	payload, err := CanonicalMembershipTransitionBytes(request, authorityState, laneCuts)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(payload), nil
}

// BuildActivationRequest converts the executor's globally ordered commit into
// the one deterministic coordinator input.  Runtime code must use this
// builder instead of assembling security-critical fields piecemeal.
func BuildActivationRequest(
	committedBlock *types.Block,
	activationRank uint64,
	target *types.ValidatorSet,
	transitions []*types.EpochTransition,
	lanes []uint64,
	oldMembers []uint64,
) (ActivationRequest, error) {
	if committedBlock == nil || len(committedBlock.Hash) != sha256.Size || target == nil {
		return ActivationRequest{}, errors.New("reconfig: ordered activation input is incomplete")
	}
	if len(transitions) != 1 || transitions[0] == nil {
		return ActivationRequest{}, errors.New("reconfig: ordered activation requires exactly one epoch transition")
	}
	if len(lanes) == 0 {
		return ActivationRequest{}, errors.New("reconfig: ordered activation has no data-plane lanes")
	}
	laneCount := uint64(len(lanes))
	if committedBlock.LaneID != activationRank%laneCount || committedBlock.Height != activationRank/laneCount {
		return ActivationRequest{}, errors.New("reconfig: ordered block height/lane does not match its global activation rank")
	}
	tx := transitions[0]
	if tx.ActivationHeight != committedBlock.Height {
		return ActivationRequest{}, errors.New("reconfig: executor transition height does not match the ordered activation block")
	}
	newMembers := make([]uint64, 0, len(target.Validators))
	for identityID, validator := range target.Validators {
		if validator != nil && validator.IsActive {
			newMembers = append(newMembers, identityID)
		}
	}
	sort.Slice(newMembers, func(i, j int) bool { return newMembers[i] < newMembers[j] })
	request := ActivationRequest{
		CommittedBlockHash: append([]byte(nil), committedBlock.Hash...),
		ActivationRank:     activationRank,
		ActivationHeight:   tx.ActivationHeight,
		TransitionVersion:  tx.NewEpoch,
		OldConfigID:        tx.OldEpoch,
		NewConfigID:        tx.NewEpoch,
		Lanes:              append([]uint64(nil), lanes...),
		OldMembers:         append([]uint64(nil), oldMembers...),
		NewMembers:         newMembers,
		TargetValidatorSet: target.Copy(),
		EpochTransitions:   cloneEpochTransitionRecords(transitions),
	}
	if err := request.Validate(); err != nil {
		return ActivationRequest{}, err
	}
	return request, nil
}
