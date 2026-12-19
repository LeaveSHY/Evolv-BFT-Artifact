package adaptive

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"sort"

	"evolvbft/evolvbft/consensus/reconfig"
	"evolvbft/evolvbft/types"
)

// PipelineIdentityRecord is the deployment-time identity view for one data
// plane pipeline.  It is intentionally separate from trust observations:
// membership and the certified budget are authority-bearing inputs.
type PipelineIdentityRecord struct {
	InstanceID uint64
	Members    []uint64
	Budget     CertifiedFaultBudget
}

// DeploymentFaultAuthority is the verified provenance carried from the signed
// genesis certificate.  The ledger retains the authority keys because later
// identity-retirement certificates must be verified against the same root.
type DeploymentFaultAuthority struct {
	DeploymentVersion uint64
	ConfigVersion     uint64
	IssuerKeyID       string
	CanonicalDigest   []byte
	PublicKeys        map[string]ed25519.PublicKey
}

// DeploymentFaultLedger is the identity-accounting contract shared by all
// pipelines.  The global replica set counts an overlapping identity once;
// each pipeline keeps its local intersection budget.  The GBC and application
// budgets are separate capability classes and are never inferred from trust.
type DeploymentFaultLedger struct {
	GlobalReplicaMembers   []uint64
	GlobalReplicaBudget    int
	PipelineMembers        map[uint64][]uint64
	PipelineBudgets        map[uint64]CertifiedFaultBudget
	GBCCommitteeMembers    []uint64
	GBCFaultBudget         int
	ApplicationFaultBudget int
	Authority              DeploymentFaultAuthority
	// The GBC prefix gate is runtime-only verifier wiring.  It is deliberately
	// excluded from the canonical ledger payload: durable ledger state carries
	// the deployment authority, while the live GBC node must be rebound after
	// restart before a global retirement can lower the budget.
	gbcPrefixEvidence     *reconfig.CertifiedGBCPrefixEvidence
	gbcPrefixVerifier     reconfig.GBCPrefixEvidenceVerifier
	requireFreshGBCPrefix bool
}

// NewDeploymentFaultLedger builds the canonical overlap graph from an
// identity-bound deployment manifest.  It rejects duplicate identities and
// incomplete provenance before the ledger can be consumed by a runtime.
func NewDeploymentFaultLedger(pipelines []PipelineIdentityRecord, globalBudget int, gbcMembers []uint64, gbcBudget, applicationBudget int, authority DeploymentFaultAuthority) (DeploymentFaultLedger, error) {
	ledger := DeploymentFaultLedger{
		GlobalReplicaBudget:    globalBudget,
		PipelineMembers:        make(map[uint64][]uint64, len(pipelines)),
		PipelineBudgets:        make(map[uint64]CertifiedFaultBudget, len(pipelines)),
		GBCCommitteeMembers:    append([]uint64(nil), gbcMembers...),
		GBCFaultBudget:         gbcBudget,
		ApplicationFaultBudget: applicationBudget,
		Authority:              cloneDeploymentFaultAuthority(authority),
	}
	for _, pipeline := range pipelines {
		if _, exists := ledger.PipelineMembers[pipeline.InstanceID]; exists {
			return DeploymentFaultLedger{}, fmt.Errorf("adaptive: duplicate pipeline identity record %d", pipeline.InstanceID)
		}
		members := append([]uint64(nil), pipeline.Members...)
		if err := requireUniqueNonEmpty(members, fmt.Sprintf("pipeline %d members", pipeline.InstanceID)); err != nil {
			return DeploymentFaultLedger{}, err
		}
		ledger.PipelineMembers[pipeline.InstanceID] = members
		ledger.PipelineBudgets[pipeline.InstanceID] = cloneCertifiedBudget(pipeline.Budget)
	}
	ledger.GlobalReplicaMembers = unionPipelineMembers(ledger.PipelineMembers)
	if err := ledger.Validate(); err != nil {
		return DeploymentFaultLedger{}, err
	}
	return ledger, nil
}

// Validate checks the installed deployment contract. Duplicate identities,
// undersized memberships, inconsistent global unions, or a pipeline budget
// version that is not bound to the installed configuration are hard
// rejection/freeze conditions; no soft signal can repair them.
func (l DeploymentFaultLedger) Validate() error {
	return l.validate(true)
}

// validate optionally permits a staged multi-pipeline transition. During a
// staged transition some pipeline budgets have advanced to the successor
// version while Authority.ConfigVersion deliberately remains at the installed
// version. Only FinalizeConfigTransition can publish that successor version.
func (l DeploymentFaultLedger) validate(requireInstalledVersion bool) error {
	if err := validateDeploymentFaultAuthority(l.Authority); err != nil {
		return err
	}
	if l.GlobalReplicaBudget < 0 || l.GBCFaultBudget < 0 || l.ApplicationFaultBudget < 0 {
		return errors.New("adaptive: deployment fault budget is negative")
	}
	if len(l.PipelineMembers) == 0 || len(l.PipelineMembers) != len(l.PipelineBudgets) {
		return errors.New("adaptive: pipeline identity/budget maps are incomplete")
	}
	for instanceID, members := range l.PipelineMembers {
		if err := requireUniqueNonEmpty(members, fmt.Sprintf("pipeline %d members", instanceID)); err != nil {
			return err
		}
		budget, ok := l.PipelineBudgets[instanceID]
		if !ok || budget.Value < 0 || len(members) < 3*budget.Value+1 {
			return fmt.Errorf("adaptive: pipeline %d violates its certified 3f+1 budget", instanceID)
		}
		if requireInstalledVersion && budget.Version != l.Authority.ConfigVersion {
			return fmt.Errorf("adaptive: pipeline %d budget version %d is not bound to installed config %d", instanceID, budget.Version, l.Authority.ConfigVersion)
		}
		if len(budget.ProvenByzantine) > 0 {
			if err := requireUniqueNonEmpty(budget.ProvenByzantine, fmt.Sprintf("pipeline %d proven identities", instanceID)); err != nil {
				return err
			}
			for _, id := range budget.ProvenByzantine {
				if !containsIdentity(members, id) {
					return fmt.Errorf("adaptive: pipeline %d proven identity %d is outside its installed membership", instanceID, id)
				}
			}
		}
	}
	global := unionPipelineMembers(l.PipelineMembers)
	if !sameIdentitySet(global, l.GlobalReplicaMembers) {
		return errors.New("adaptive: global replica set does not match the pipeline union")
	}
	provenGlobal := make(map[uint64]struct{})
	maxLocalBudget := 0
	for _, budget := range l.PipelineBudgets {
		if budget.Value > maxLocalBudget {
			maxLocalBudget = budget.Value
		}
		for _, id := range budget.ProvenByzantine {
			provenGlobal[id] = struct{}{}
		}
	}
	if l.GlobalReplicaBudget < maxLocalBudget || l.GlobalReplicaBudget < len(provenGlobal) {
		return errors.New("adaptive: global replica budget is below certified local/correlated-fault evidence")
	}
	if err := requireUniqueNonEmpty(l.GBCCommitteeMembers, "GBC committee members"); err != nil {
		return err
	}
	if len(l.GBCCommitteeMembers) < 3*l.GBCFaultBudget+1 {
		return errors.New("adaptive: GBC committee violates its certified 3f+1 budget")
	}
	return nil
}

// Copy returns a defensive deep copy suitable for all-or-nothing validation
// before the runtime publishes a new installed configuration.
func (l DeploymentFaultLedger) Copy() DeploymentFaultLedger {
	copyLedger := l
	copyLedger.GlobalReplicaMembers = append([]uint64(nil), l.GlobalReplicaMembers...)
	copyLedger.GBCCommitteeMembers = append([]uint64(nil), l.GBCCommitteeMembers...)
	copyLedger.PipelineMembers = make(map[uint64][]uint64, len(l.PipelineMembers))
	for instanceID, members := range l.PipelineMembers {
		copyLedger.PipelineMembers[instanceID] = append([]uint64(nil), members...)
	}
	copyLedger.PipelineBudgets = make(map[uint64]CertifiedFaultBudget, len(l.PipelineBudgets))
	for instanceID, budget := range l.PipelineBudgets {
		copyLedger.PipelineBudgets[instanceID] = cloneCertifiedBudget(budget)
	}
	copyLedger.Authority = cloneDeploymentFaultAuthority(l.Authority)
	if l.gbcPrefixEvidence != nil {
		evidence := *l.gbcPrefixEvidence
		evidence.TransitionDigest = append([]byte(nil), l.gbcPrefixEvidence.TransitionDigest...)
		evidence.PrefixDigest = append([]byte(nil), l.gbcPrefixEvidence.PrefixDigest...)
		evidence.RetirementEntryDigest = append([]byte(nil), l.gbcPrefixEvidence.RetirementEntryDigest...)
		copyLedger.gbcPrefixEvidence = &evidence
	}
	return copyLedger
}

// SetCertifiedGBCPrefixEvidence enables the strict global-retirement gate.
// The evidence is copied and structurally checked, while freshness and
// committee/entry provenance are delegated to verifier.  Passing nil is
// intentional: it arms the gate before evidence is available, so a missing
// prefix fails closed rather than silently taking the legacy path.
func (l *DeploymentFaultLedger) SetCertifiedGBCPrefixEvidence(evidence *reconfig.CertifiedGBCPrefixEvidence, verifier reconfig.GBCPrefixEvidenceVerifier) error {
	if l == nil {
		return errors.New("adaptive: nil deployment fault ledger")
	}
	l.requireFreshGBCPrefix = true
	l.gbcPrefixVerifier = verifier
	l.gbcPrefixEvidence = nil
	if evidence == nil {
		return nil
	}
	if evidence.Version == 0 {
		return errors.New("adaptive: GBC prefix evidence is missing its format version")
	}
	copyEvidence := *evidence
	copyEvidence.TransitionDigest = append([]byte(nil), evidence.TransitionDigest...)
	copyEvidence.PrefixDigest = append([]byte(nil), evidence.PrefixDigest...)
	copyEvidence.RetirementEntryDigest = append([]byte(nil), evidence.RetirementEntryDigest...)
	l.gbcPrefixEvidence = &copyEvidence
	return nil
}

func validateDeploymentFaultAuthority(authority DeploymentFaultAuthority) error {
	if authority.DeploymentVersion == 0 || authority.ConfigVersion == 0 || authority.IssuerKeyID == "" || len(authority.CanonicalDigest) != 32 {
		return errors.New("adaptive: verified deployment fault authority is missing or incomplete")
	}
	key, ok := authority.PublicKeys[authority.IssuerKeyID]
	if !ok || len(key) != ed25519.PublicKeySize {
		return errors.New("adaptive: deployment fault authority issuer key is unavailable")
	}
	for keyID, publicKey := range authority.PublicKeys {
		if keyID == "" || len(publicKey) != ed25519.PublicKeySize {
			return errors.New("adaptive: deployment fault authority contains an invalid verification key")
		}
	}
	return nil
}

func cloneDeploymentFaultAuthority(authority DeploymentFaultAuthority) DeploymentFaultAuthority {
	authority.CanonicalDigest = append([]byte(nil), authority.CanonicalDigest...)
	keys := authority.PublicKeys
	authority.PublicKeys = make(map[string]ed25519.PublicKey, len(keys))
	for keyID, publicKey := range keys {
		authority.PublicKeys[keyID] = append(ed25519.PublicKey(nil), publicKey...)
	}
	return authority
}

// OverlapGraph returns the symmetric logical-pipeline overlap graph.  It is
// derived from identity sets, so a shared identity cannot be hidden by a
// count-only representation.
func (l DeploymentFaultLedger) OverlapGraph() map[uint64][]uint64 {
	graph := make(map[uint64][]uint64, len(l.PipelineMembers))
	ids := make([]uint64, 0, len(l.PipelineMembers))
	for id := range l.PipelineMembers {
		ids = append(ids, id)
		graph[id] = nil
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for i, leftID := range ids {
		for _, rightID := range ids[i+1:] {
			if intersects(l.PipelineMembers[leftID], l.PipelineMembers[rightID]) {
				graph[leftID] = append(graph[leftID], rightID)
				graph[rightID] = append(graph[rightID], leftID)
			}
		}
	}
	return graph
}

// ValidateIdentityTransition validates one pipeline successor and updates the
// ledger only on success.  An identity evicted from one pipeline but retained
// by a sibling is not retired globally; a fresh identity increases the global
// conservative budget.  Global budget reduction requires an authenticated
// proof for an actually retired identity.
func (l *DeploymentFaultLedger) ValidateIdentityTransition(instanceID, oldConfigID, newConfigID uint64, successor []uint64, successorBudget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate) error {
	if l == nil {
		return errors.New("adaptive: nil deployment fault ledger")
	}
	if err := l.validate(false); err != nil {
		return err
	}
	if _, ok := l.PipelineMembers[instanceID]; !ok {
		return fmt.Errorf("adaptive: unknown pipeline %d", instanceID)
	}
	oldBudget := l.PipelineBudgets[instanceID]
	if oldConfigID != l.Authority.ConfigVersion || newConfigID != oldConfigID+1 {
		return fmt.Errorf("adaptive: transition config %d->%d is stale or does not extend installed config %d", oldConfigID, newConfigID, l.Authority.ConfigVersion)
	}
	if oldBudget.Version != oldConfigID {
		return fmt.Errorf("adaptive: pipeline %d budget version %d is not the installed config %d", instanceID, oldBudget.Version, oldConfigID)
	}
	expected, err := l.NextPipelineBudget(instanceID, oldConfigID, newConfigID, successor, retirements)
	if err != nil {
		return err
	}
	if expected.Value != successorBudget.Value || expected.Version != successorBudget.Version || !sameIdentitySet(expected.ProvenByzantine, successorBudget.ProvenByzantine) {
		return errors.New("adaptive: successor budget does not match the identity-bound recurrence")
	}
	if err := requireUniqueNonEmpty(successor, "successor members"); err != nil {
		return err
	}
	if len(successor) < 3*successorBudget.Value+1 {
		return errors.New("adaptive: successor violates certified 3f+1 budget")
	}
	// The local pipeline recurrence verifies retirement certificates for the
	// lane being staged.  The independent GBC-prefix gate is applied below only
	// after the global union proves that an identity is actually retired from
	// every sibling; otherwise a sibling-retained identity would be mistaken for
	// a global eviction.
	retirement := l.retirementEvidence(oldConfigID, newConfigID, retirements)
	verifiedRetirements, err := retirement.VerifiedIdentities()
	if err != nil {
		return err
	}
	for _, id := range verifiedRetirements {
		if containsIdentity(l.GlobalReplicaMembers, id) == false || containsIdentity(successor, id) {
			return fmt.Errorf("adaptive: global fault proof %d is not a retired identity", id)
		}
	}
	nextMembers := make(map[uint64][]uint64, len(l.PipelineMembers))
	nextBudgets := make(map[uint64]CertifiedFaultBudget, len(l.PipelineBudgets))
	for id, members := range l.PipelineMembers {
		nextMembers[id] = append([]uint64(nil), members...)
		nextBudgets[id] = cloneCertifiedBudget(l.PipelineBudgets[id])
	}
	nextMembers[instanceID] = append([]uint64(nil), successor...)
	nextBudgets[instanceID] = cloneCertifiedBudget(successorBudget)
	oldGlobal := identitySet(l.GlobalReplicaMembers)
	nextGlobalMembers := unionPipelineMembers(nextMembers)
	added, retired := 0, 0
	for _, id := range nextGlobalMembers {
		if _, exists := oldGlobal[id]; !exists {
			added++
		}
	}
	for id := range oldGlobal {
		if !containsIdentity(nextGlobalMembers, id) {
			retired++
		}
	}
	nextGlobalBudget := l.GlobalReplicaBudget + added
	proofSet := identitySet(verifiedRetirements)
	for id := range oldGlobal {
		if !containsIdentity(nextGlobalMembers, id) {
			if _, proven := proofSet[id]; proven {
				nextGlobalBudget--
			}
		}
	}
	if successorBudget.Value > nextGlobalBudget {
		nextGlobalBudget = successorBudget.Value
	}
	globalRetirements := make([]types.IdentityRetirementCertificate, 0, len(retirements))
	for _, certificate := range retirements {
		if !containsIdentity(nextGlobalMembers, certificate.IdentityID) {
			globalRetirements = append(globalRetirements, certificate)
		}
	}
	if len(globalRetirements) > 0 {
		globalEvidence := l.globalRetirementEvidence(oldConfigID, newConfigID, globalRetirements)
		transition := reconfig.Transition{
			Version:     newConfigID,
			OldConfigID: oldConfigID,
			NewConfigID: newConfigID,
			OldMembers:  append([]uint64(nil), l.PipelineMembers[instanceID]...),
			NewMembers:  append([]uint64(nil), successor...),
		}
		transitionDigest := reconfig.CanonicalTransitionDigest(transition)
		globalEvidence.TransitionDigest = append([]byte(nil), transitionDigest[:]...)
		if _, err := globalEvidence.VerifiedIdentities(); err != nil {
			return err
		}
	}
	if retired > 0 && nextGlobalBudget < l.GlobalReplicaBudget-retired {
		return errors.New("adaptive: unproven global retirement cannot lower the certified budget")
	}
	l.PipelineMembers = nextMembers
	l.PipelineBudgets = nextBudgets
	l.GlobalReplicaMembers = nextGlobalMembers
	l.GlobalReplicaBudget = nextGlobalBudget
	return l.validate(false)
}

// NextPipelineBudget derives the only acceptable successor budget from the
// installed identity ledger and authority-signed retirement certificates.
func (l DeploymentFaultLedger) NextPipelineBudget(instanceID, oldConfigID, newConfigID uint64, successor []uint64, retirements []types.IdentityRetirementCertificate) (CertifiedFaultBudget, error) {
	oldMembers, ok := l.PipelineMembers[instanceID]
	if !ok {
		return CertifiedFaultBudget{}, fmt.Errorf("adaptive: unknown pipeline %d", instanceID)
	}
	oldBudget, ok := l.PipelineBudgets[instanceID]
	if !ok {
		return CertifiedFaultBudget{}, fmt.Errorf("adaptive: pipeline %d has no certified budget", instanceID)
	}
	if oldConfigID != l.Authority.ConfigVersion || newConfigID != oldConfigID+1 || oldBudget.Version != oldConfigID {
		return CertifiedFaultBudget{}, fmt.Errorf("adaptive: pipeline %d transition %d->%d is not bound to installed config/budget", instanceID, oldConfigID, newConfigID)
	}
	return UpdateCertifiedFaultBudget(oldBudget, oldMembers, successor, l.retirementEvidence(oldConfigID, newConfigID, retirements))
}

func (l DeploymentFaultLedger) retirementEvidence(oldConfigID, newConfigID uint64, retirements []types.IdentityRetirementCertificate) reconfig.RetirementEvidence {
	return reconfig.RetirementEvidence{
		DeploymentVersion: l.Authority.DeploymentVersion,
		OldConfigID:       oldConfigID,
		NewConfigID:       newConfigID,
		Certificates:      cloneRetirementCertificates(retirements),
		Verify: func(certificate types.IdentityRetirementCertificate) bool {
			return types.VerifyIdentityRetirementCertificate(certificate, l.Authority.PublicKeys)
		},
	}
}

func (l DeploymentFaultLedger) globalRetirementEvidence(oldConfigID, newConfigID uint64, retirements []types.IdentityRetirementCertificate) reconfig.RetirementEvidence {
	evidence := l.retirementEvidence(oldConfigID, newConfigID, retirements)
	if !l.requireFreshGBCPrefix {
		return evidence
	}
	evidence.RequireFreshGBCPrefix = true
	evidence.VerifyGBCPrefix = l.gbcPrefixVerifier
	if l.gbcPrefixEvidence != nil {
		copyEvidence := *l.gbcPrefixEvidence
		copyEvidence.TransitionDigest = append([]byte(nil), l.gbcPrefixEvidence.TransitionDigest...)
		copyEvidence.PrefixDigest = append([]byte(nil), l.gbcPrefixEvidence.PrefixDigest...)
		copyEvidence.RetirementEntryDigest = append([]byte(nil), l.gbcPrefixEvidence.RetirementEntryDigest...)
		evidence.GBCPrefix = &copyEvidence
	}
	return evidence
}

// FinalizeConfigTransition is the single publication point for a staged
// multi-pipeline ledger update. Every pipeline must already carry the same
// successor version; otherwise the candidate remains invalid and the old
// installed ledger is left untouched by callers that stage on Copy().
func (l *DeploymentFaultLedger) FinalizeConfigTransition(oldConfigID, newConfigID uint64) error {
	if l == nil {
		return errors.New("adaptive: nil deployment fault ledger")
	}
	if oldConfigID != l.Authority.ConfigVersion || newConfigID != oldConfigID+1 {
		return fmt.Errorf("adaptive: cannot finalize stale/non-successor config %d->%d from installed %d", oldConfigID, newConfigID, l.Authority.ConfigVersion)
	}
	for instanceID, budget := range l.PipelineBudgets {
		if budget.Version != newConfigID {
			return fmt.Errorf("adaptive: pipeline %d budget remains at version %d while finalizing config %d", instanceID, budget.Version, newConfigID)
		}
	}
	candidate := l.Copy()
	candidate.Authority.ConfigVersion = newConfigID
	if err := candidate.Validate(); err != nil {
		return err
	}
	*l = candidate
	return nil
}

func requireUniqueNonEmpty(ids []uint64, label string) error {
	if len(ids) == 0 {
		return fmt.Errorf("adaptive: %s is empty", label)
	}
	seen := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		if _, exists := seen[id]; exists {
			return fmt.Errorf("adaptive: duplicate identity %d in %s", id, label)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func unionPipelineMembers(pipelines map[uint64][]uint64) []uint64 {
	set := make(map[uint64]struct{})
	for _, members := range pipelines {
		for _, id := range members {
			set[id] = struct{}{}
		}
	}
	ids := make([]uint64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func containsIdentity(ids []uint64, want uint64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

func intersects(left, right []uint64) bool {
	seen := identitySet(left)
	for _, id := range right {
		if _, ok := seen[id]; ok {
			return true
		}
	}
	return false
}

func cloneCertifiedBudget(b CertifiedFaultBudget) CertifiedFaultBudget {
	b.ProvenByzantine = append([]uint64(nil), b.ProvenByzantine...)
	return b
}

func identitySet(ids []uint64) map[uint64]struct{} {
	set := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}

// CertifiedFaultBudget aliases the activation-layer budget so the adaptive
// policy cannot maintain a second, weaker fault authority.
type CertifiedFaultBudget = reconfig.CertifiedFaultBudget
type RetirementEvidence = reconfig.RetirementEvidence

// TransitionEvidence separates soft trust evidence from cryptographic proof.
// Soft evidence may select a candidate, but it cannot alter the certified
// bound or authorize installation by itself.
type TransitionEvidence struct {
	EvidenceProvenance bool
	StateSynchronized  bool
	BridgeCertificate  bool
	TrustOnlyEviction  bool
	CandidateEvictions []uint64
	// Retirement carries authority-signed, boundary-bound certificates. The
	// transition guard verifies them before considering a budget reduction.
	Retirement RetirementEvidence
}

// EvidenceDecision is the action taken when evidence cannot certify a safe
// successor configuration.
type EvidenceDecision uint8

const (
	EvidenceAccepted EvidenceDecision = iota
	EvidenceQuarantine
	EvidenceRejected
)

func (d EvidenceDecision) String() string {
	switch d {
	case EvidenceAccepted:
		return "accepted"
	case EvidenceQuarantine:
		return "quarantine/no-op"
	default:
		return "rejected"
	}
}

// UpdateCertifiedFaultBudget applies the monotone update and only permits a
// budget reduction for an identity already recorded as proven Byzantine.
func UpdateCertifiedFaultBudget(current CertifiedFaultBudget, currentMembers, successorMembers []uint64, retirement RetirementEvidence) (CertifiedFaultBudget, error) {
	return reconfig.UpdateCertifiedFaultBudget(current, currentMembers, successorMembers, retirement)
}

// ValidateCertifiedBudgetTransition recomputes the authority-bearing budget
// from the installed record and rejects a caller-supplied value that was
// lowered by trust, timing, or policy output.  Keeping this check separate
// makes it easy for every membership-installation call site to fail closed.
func ValidateCertifiedBudgetTransition(current CertifiedFaultBudget, currentMembers, successorMembers []uint64, proposed CertifiedFaultBudget, retirement RetirementEvidence) error {
	expected, err := UpdateCertifiedFaultBudget(current, currentMembers, successorMembers, retirement)
	if err != nil {
		return err
	}
	if expected.Value != proposed.Value || expected.Version != proposed.Version || !sameIdentitySet(expected.ProvenByzantine, proposed.ProvenByzantine) {
		return fmt.Errorf("adaptive: proposed certified budget %+v does not match authenticated recurrence %+v", proposed, expected)
	}
	return nil
}

func sameIdentitySet(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	seen := make(map[uint64]struct{}, len(left))
	for _, id := range left {
		if _, exists := seen[id]; exists {
			return false
		}
		seen[id] = struct{}{}
	}
	for _, id := range right {
		if _, exists := seen[id]; !exists {
			return false
		}
	}
	return true
}

// ValidateCertifiedTransition verifies identity overlap, provenance, state
// synchronization, and the explicit 3f+1+delta guard before installation.
func ValidateCertifiedTransition(currentMembers, successorMembers []uint64, budget CertifiedFaultBudget, evidence TransitionEvidence, deltaS int) error {
	if budget.Value < 0 || deltaS < 0 {
		return errors.New("adaptive: invalid certified fault budget or safety margin")
	}
	if len(successorMembers) == 0 {
		return errors.New("adaptive: empty successor identity set")
	}
	current := make(map[uint64]struct{}, len(currentMembers))
	for _, id := range currentMembers {
		if _, exists := current[id]; exists {
			return errors.New("adaptive: current identity set contains duplicates")
		}
		current[id] = struct{}{}
	}
	successor := make(map[uint64]struct{}, len(successorMembers))
	for _, id := range successorMembers {
		if _, exists := successor[id]; exists {
			return errors.New("adaptive: successor identity set contains duplicates")
		}
		successor[id] = struct{}{}
	}
	removed := make(map[uint64]struct{})
	for id := range current {
		if _, ok := successor[id]; !ok {
			removed[id] = struct{}{}
		}
	}
	for _, id := range evidence.CandidateEvictions {
		if _, ok := removed[id]; !ok {
			return fmt.Errorf("adaptive: candidate eviction %d is not removed from successor", id)
		}
	}
	proven := make(map[uint64]struct{}, len(budget.ProvenByzantine))
	for _, id := range budget.ProvenByzantine {
		proven[id] = struct{}{}
	}
	verifiedRetirements, err := evidence.Retirement.VerifiedIdentities()
	if err != nil {
		return err
	}
	for _, id := range verifiedRetirements {
		if _, ok := proven[id]; !ok {
			return fmt.Errorf("adaptive: cryptographic fault proof %d is not identity-bound to the installed budget", id)
		}
	}
	overlap := 0
	for id := range current {
		if _, ok := successor[id]; ok {
			overlap++
		}
	}
	requiredOverlap := len(current) - budget.Value
	if requiredOverlap < 0 || overlap < requiredOverlap {
		return fmt.Errorf("adaptive: successor overlap %d is below old quorum %d", overlap, requiredOverlap)
	}
	if !evidence.EvidenceProvenance {
		return errors.New("adaptive: evidence provenance is not certified")
	}
	if !evidence.StateSynchronized {
		return errors.New("adaptive: successor state synchronization is incomplete")
	}
	if !evidence.BridgeCertificate {
		return errors.New("adaptive: bridge certificate is missing")
	}
	if len(successorMembers) < 3*budget.Value+1+deltaS {
		return fmt.Errorf("adaptive: successor size %d violates 3b+1+delta=%d", len(successorMembers), 3*budget.Value+1+deltaS)
	}
	if evidence.TrustOnlyEviction && len(evidence.Retirement.Certificates) > 0 {
		return errors.New("adaptive: trust-only transition cannot carry a cryptographic budget reduction")
	}
	return nil
}

func cloneRetirementCertificates(certificates []types.IdentityRetirementCertificate) []types.IdentityRetirementCertificate {
	if len(certificates) == 0 {
		return nil
	}
	out := make([]types.IdentityRetirementCertificate, len(certificates))
	for i, certificate := range certificates {
		out[i] = certificate
		out[i].EvidenceDigest = append([]byte(nil), certificate.EvidenceDigest...)
		out[i].Signature = append([]byte(nil), certificate.Signature...)
	}
	return out
}

// EvaluateEvictionEvidence turns an unsafe soft-evidence candidate into a
// quarantine/no-op instead of allowing it to mutate the installed view.
func EvaluateEvictionEvidence(currentMembers, successorMembers []uint64, budget CertifiedFaultBudget, evidence TransitionEvidence, deltaS int) EvidenceDecision {
	if err := ValidateCertifiedTransition(currentMembers, successorMembers, budget, evidence, deltaS); err == nil {
		return EvidenceAccepted
	} else if evidence.TrustOnlyEviction {
		return EvidenceQuarantine
	}
	return EvidenceRejected
}
