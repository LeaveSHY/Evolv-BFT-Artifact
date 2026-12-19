package bootstrap

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

const deploymentFaultCertificateDomain = "evolvbft/deployment-fault-certificate/v1"

// DeploymentAuthorityManifest binds an operator-controlled key identifier to
// a trusted Ed25519 verification key in the genesis root of trust.
type DeploymentAuthorityManifest struct {
	KeyID        string `json:"key_id"`
	PublicKeyHex string `json:"public_key_hex"`
}

// FaultBudgetManifest is an authority-supplied, identity-aware bound. Version
// is the monotone recurrence version; ProvenByzantine is evidence carried by
// the authority, never inferred from a trust score.
type FaultBudgetManifest struct {
	Value           int      `json:"value"`
	Version         uint64   `json:"version"`
	ProvenByzantine []uint64 `json:"proven_byzantine,omitempty"`
}

// PipelineFaultManifest binds one logical data-plane pipeline to its exact
// identities and certified budget.
type PipelineFaultManifest struct {
	InstanceID uint64              `json:"instance_id"`
	MemberIDs  []uint64            `json:"member_ids"`
	Budget     FaultBudgetManifest `json:"budget"`
}

// DeploymentFaultCertificate is the signed authority input from which the
// runtime constructs its DeploymentFaultLedger.  Digest and signature cover a
// canonical, sorted payload containing every identity and budget below.
type DeploymentFaultCertificate struct {
	DeploymentVersion  uint64                  `json:"deployment_version"`
	ConfigVersion      uint64                  `json:"config_version"`
	GlobalIdentities   []uint64                `json:"global_identities"`
	GlobalBudget       int                     `json:"global_budget"`
	Pipelines          []PipelineFaultManifest `json:"pipelines"`
	GBCIdentities      []uint64                `json:"gbc_identities"`
	GBCBudget          int                     `json:"gbc_budget"`
	ApplicationBudget  int                     `json:"application_budget"`
	IssuerKeyID        string                  `json:"issuer_key_id"`
	CanonicalDigestHex string                  `json:"canonical_digest_hex"`
	SignatureHex       string                  `json:"signature_hex"`
}

type deploymentFaultCertificatePayload struct {
	Domain            string                  `json:"domain"`
	DeploymentVersion uint64                  `json:"deployment_version"`
	ConfigVersion     uint64                  `json:"config_version"`
	GlobalIdentities  []uint64                `json:"global_identities"`
	GlobalBudget      int                     `json:"global_budget"`
	Pipelines         []PipelineFaultManifest `json:"pipelines"`
	GBCIdentities     []uint64                `json:"gbc_identities"`
	GBCBudget         int                     `json:"gbc_budget"`
	ApplicationBudget int                     `json:"application_budget"`
	IssuerKeyID       string                  `json:"issuer_key_id"`
}

// SealDeploymentFaultCertificate canonicalizes and signs a certificate.  It
// is intended for the genesis generator and deployment tooling, not runtime
// inference of fault budgets.
func SealDeploymentFaultCertificate(cert *DeploymentFaultCertificate, issuerKeyID string, privateKey ed25519.PrivateKey) error {
	if cert == nil {
		return fmt.Errorf("deployment fault certificate is nil")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("deployment authority private key has size %d, want %d", len(privateKey), ed25519.PrivateKeySize)
	}
	cert.IssuerKeyID = strings.TrimSpace(issuerKeyID)
	canonical, payload, err := canonicalDeploymentFaultCertificate(*cert)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	canonical.CanonicalDigestHex = hex.EncodeToString(digest[:])
	canonical.SignatureHex = hex.EncodeToString(ed25519.Sign(privateKey, deploymentFaultSigningBytes(digest[:])))
	*cert = canonical
	return nil
}

// BuildDeploymentFaultCertificate validates the signed certificate against
// the genesis authority key and the exact node/GBC identity roots.
func (m *GenesisManifest) BuildDeploymentFaultCertificate() (*DeploymentFaultCertificate, error) {
	if m == nil || m.DeploymentFaultCertificate == nil {
		return nil, fmt.Errorf("manifest has no signed deployment fault certificate")
	}
	canonical, payload, err := canonicalDeploymentFaultCertificate(*m.DeploymentFaultCertificate)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	providedDigest, err := decodeSizedHex(canonical.CanonicalDigestHex, sha256.Size, "deployment fault certificate digest")
	if err != nil || !bytes.Equal(providedDigest, digest[:]) {
		return nil, fmt.Errorf("deployment fault certificate canonical digest mismatch")
	}
	signature, err := decodeSizedHex(canonical.SignatureHex, ed25519.SignatureSize, "deployment fault certificate signature")
	if err != nil {
		return nil, err
	}
	publicKey, err := m.deploymentAuthorityKey(canonical.IssuerKeyID)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(publicKey, deploymentFaultSigningBytes(digest[:]), signature) {
		return nil, fmt.Errorf("deployment fault certificate signature is invalid")
	}

	nodeIDs := make([]uint64, 0, len(m.Nodes))
	for _, node := range m.Nodes {
		nodeIDs = append(nodeIDs, node.ID)
	}
	sort.Slice(nodeIDs, func(i, j int) bool { return nodeIDs[i] < nodeIDs[j] })
	if !equalSortedIDs(nodeIDs, canonical.GlobalIdentities) {
		return nil, fmt.Errorf("deployment fault certificate global identities do not match genesis nodes")
	}
	committee, err := m.BuildGBCCommittee()
	if err != nil {
		return nil, err
	}
	if canonical.GBCBudget != committee.Faults || !equalSortedIDs(canonical.GBCIdentities, committee.MemberIDs) {
		return nil, fmt.Errorf("deployment fault certificate GBC identities/budget do not match the genesis committee")
	}
	canonical.CanonicalDigestHex = hex.EncodeToString(digest[:])
	canonical.SignatureHex = hex.EncodeToString(signature)
	return &canonical, nil
}

func (m *GenesisManifest) deploymentAuthorityKey(keyID string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(keyID)
	if trimmed == "" {
		return nil, fmt.Errorf("deployment fault certificate issuer key id is empty")
	}
	for _, authority := range m.DeploymentAuthorities {
		if strings.TrimSpace(authority.KeyID) != trimmed {
			continue
		}
		key, err := decodeSizedHex(authority.PublicKeyHex, ed25519.PublicKeySize, "deployment authority public key")
		if err != nil {
			return nil, err
		}
		return ed25519.PublicKey(key), nil
	}
	return nil, fmt.Errorf("deployment authority key %q is not trusted by genesis", trimmed)
}

// BuildDeploymentAuthorityKeys returns defensive copies of the trusted
// genesis authority keys for downstream retirement-certificate verification.
func (m *GenesisManifest) BuildDeploymentAuthorityKeys() (map[string]ed25519.PublicKey, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	if len(m.DeploymentAuthorities) == 0 {
		return nil, fmt.Errorf("manifest has no deployment authority keys")
	}
	keys := make(map[string]ed25519.PublicKey, len(m.DeploymentAuthorities))
	for _, authority := range m.DeploymentAuthorities {
		keyID := strings.TrimSpace(authority.KeyID)
		if keyID == "" {
			return nil, fmt.Errorf("deployment authority key id is empty")
		}
		if _, duplicate := keys[keyID]; duplicate {
			return nil, fmt.Errorf("duplicate deployment authority key id %q", keyID)
		}
		key, err := decodeSizedHex(authority.PublicKeyHex, ed25519.PublicKeySize, "deployment authority public key")
		if err != nil {
			return nil, err
		}
		keys[keyID] = append(ed25519.PublicKey(nil), key...)
	}
	return keys, nil
}

func (m *GenesisManifest) normalizeDeploymentAuthorities() error {
	if m == nil {
		return fmt.Errorf("manifest is nil")
	}
	seen := make(map[string]struct{}, len(m.DeploymentAuthorities))
	for i := range m.DeploymentAuthorities {
		authority := &m.DeploymentAuthorities[i]
		authority.KeyID = strings.TrimSpace(authority.KeyID)
		if authority.KeyID == "" {
			return fmt.Errorf("deployment authority key id is empty")
		}
		if _, duplicate := seen[authority.KeyID]; duplicate {
			return fmt.Errorf("duplicate deployment authority key id %q", authority.KeyID)
		}
		seen[authority.KeyID] = struct{}{}
		key, err := decodeSizedHex(authority.PublicKeyHex, ed25519.PublicKeySize, "deployment authority public key")
		if err != nil {
			return err
		}
		authority.PublicKeyHex = hex.EncodeToString(key)
	}
	sort.Slice(m.DeploymentAuthorities, func(i, j int) bool {
		return m.DeploymentAuthorities[i].KeyID < m.DeploymentAuthorities[j].KeyID
	})
	return nil
}

func canonicalDeploymentFaultCertificate(cert DeploymentFaultCertificate) (DeploymentFaultCertificate, []byte, error) {
	cert.IssuerKeyID = strings.TrimSpace(cert.IssuerKeyID)
	if cert.DeploymentVersion == 0 || cert.ConfigVersion == 0 || cert.IssuerKeyID == "" {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("deployment fault certificate version/config/issuer is incomplete")
	}
	if cert.GlobalBudget < 0 || cert.GBCBudget < 0 || cert.ApplicationBudget < 0 {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("deployment fault certificate contains a negative budget")
	}
	global, err := canonicalUniqueIDs(cert.GlobalIdentities, "global identities", true)
	if err != nil {
		return DeploymentFaultCertificate{}, nil, err
	}
	gbcIDs, err := canonicalUniqueIDs(cert.GBCIdentities, "GBC identities", true)
	if err != nil {
		return DeploymentFaultCertificate{}, nil, err
	}
	if len(global) < 3*cert.GlobalBudget+1 {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("global identity set violates its certified 3f+1 budget")
	}
	if len(gbcIDs) < 3*cert.GBCBudget+1 {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("GBC identity set violates its certified 3f+1 budget")
	}
	if len(cert.Pipelines) == 0 {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("deployment fault certificate has no pipeline records")
	}
	pipelines := make([]PipelineFaultManifest, len(cert.Pipelines))
	copy(pipelines, cert.Pipelines)
	sort.Slice(pipelines, func(i, j int) bool { return pipelines[i].InstanceID < pipelines[j].InstanceID })
	globalSet := idSet(global)
	union := make(map[uint64]struct{})
	seenInstances := make(map[uint64]struct{}, len(pipelines))
	maxLocalBudget := 0
	provenGlobal := make(map[uint64]struct{})
	for i := range pipelines {
		pipeline := &pipelines[i]
		if _, duplicate := seenInstances[pipeline.InstanceID]; duplicate {
			return DeploymentFaultCertificate{}, nil, fmt.Errorf("duplicate pipeline fault record %d", pipeline.InstanceID)
		}
		seenInstances[pipeline.InstanceID] = struct{}{}
		members, err := canonicalUniqueIDs(pipeline.MemberIDs, fmt.Sprintf("pipeline %d identities", pipeline.InstanceID), true)
		if err != nil {
			return DeploymentFaultCertificate{}, nil, err
		}
		proven, err := canonicalUniqueIDs(pipeline.Budget.ProvenByzantine, fmt.Sprintf("pipeline %d proven identities", pipeline.InstanceID), false)
		if err != nil {
			return DeploymentFaultCertificate{}, nil, err
		}
		if pipeline.Budget.Value < 0 || len(members) < 3*pipeline.Budget.Value+1 || len(proven) > pipeline.Budget.Value {
			return DeploymentFaultCertificate{}, nil, fmt.Errorf("pipeline %d violates its certified identity budget", pipeline.InstanceID)
		}
		if pipeline.Budget.Version != cert.ConfigVersion {
			return DeploymentFaultCertificate{}, nil, fmt.Errorf("pipeline %d budget version %d does not bind certificate config %d", pipeline.InstanceID, pipeline.Budget.Version, cert.ConfigVersion)
		}
		if pipeline.Budget.Value > maxLocalBudget {
			maxLocalBudget = pipeline.Budget.Value
		}
		for _, id := range members {
			if _, ok := globalSet[id]; !ok {
				return DeploymentFaultCertificate{}, nil, fmt.Errorf("pipeline %d identity %d is outside the global identity set", pipeline.InstanceID, id)
			}
			union[id] = struct{}{}
		}
		memberSet := idSet(members)
		for _, id := range proven {
			if _, ok := memberSet[id]; !ok {
				return DeploymentFaultCertificate{}, nil, fmt.Errorf("pipeline %d proven identity %d is outside membership", pipeline.InstanceID, id)
			}
			provenGlobal[id] = struct{}{}
		}
		pipeline.MemberIDs = members
		pipeline.Budget.ProvenByzantine = proven
	}
	if !equalIDSet(globalSet, union) {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("pipeline identity union does not match global identities")
	}
	if cert.GlobalBudget < maxLocalBudget || cert.GlobalBudget < len(provenGlobal) {
		return DeploymentFaultCertificate{}, nil, fmt.Errorf("global budget is below certified local/correlated evidence")
	}

	canonical := cert
	canonical.GlobalIdentities = global
	canonical.GBCIdentities = gbcIDs
	canonical.Pipelines = pipelines
	payload, err := json.Marshal(deploymentFaultCertificatePayload{
		Domain:            deploymentFaultCertificateDomain,
		DeploymentVersion: canonical.DeploymentVersion,
		ConfigVersion:     canonical.ConfigVersion,
		GlobalIdentities:  canonical.GlobalIdentities,
		GlobalBudget:      canonical.GlobalBudget,
		Pipelines:         canonical.Pipelines,
		GBCIdentities:     canonical.GBCIdentities,
		GBCBudget:         canonical.GBCBudget,
		ApplicationBudget: canonical.ApplicationBudget,
		IssuerKeyID:       canonical.IssuerKeyID,
	})
	if err != nil {
		return DeploymentFaultCertificate{}, nil, err
	}
	return canonical, payload, nil
}

func deploymentFaultSigningBytes(digest []byte) []byte {
	out := make([]byte, 0, len(deploymentFaultCertificateDomain)+1+len(digest))
	out = append(out, deploymentFaultCertificateDomain...)
	out = append(out, 0)
	out = append(out, digest...)
	return out
}

func canonicalUniqueIDs(ids []uint64, label string, requireNonEmpty bool) ([]uint64, error) {
	if requireNonEmpty && len(ids) == 0 {
		return nil, fmt.Errorf("%s are empty", label)
	}
	out := append([]uint64(nil), ids...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, fmt.Errorf("duplicate identity %d in %s", out[i], label)
		}
	}
	return out, nil
}

func idSet(ids []uint64) map[uint64]struct{} {
	out := make(map[uint64]struct{}, len(ids))
	for _, id := range ids {
		out[id] = struct{}{}
	}
	return out
}

func equalIDSet(left, right map[uint64]struct{}) bool {
	if len(left) != len(right) {
		return false
	}
	for id := range left {
		if _, ok := right[id]; !ok {
			return false
		}
	}
	return true
}

func equalSortedIDs(left, right []uint64) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
