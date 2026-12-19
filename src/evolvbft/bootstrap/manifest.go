package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/suites"

	"evolvbft/evolvbft/types"
)

// GenesisManifest defines the stable node identities used by an Evolv-BFT cluster.
// A source manifest may contain experiment material, but a certified runtime
// manifest contains only the local libp2p transport key. Consensus-domain keys
// live behind ConsensusSignerProvider, and legacy VRF secrets are experiment-only.
type GenesisManifest struct {
	Version                    int                           `json:"version"`
	Nodes                      []ManifestNode                `json:"nodes"`
	GBCCommittee               *GBCCommitteeManifest         `json:"gbc_committee,omitempty"`
	DeploymentAuthorities      []DeploymentAuthorityManifest `json:"deployment_authorities,omitempty"`
	DeploymentFaultCertificate *DeploymentFaultCertificate   `json:"deployment_fault_certificate,omitempty"`
}

// GBCCommitteeManifest is the explicit genesis record for the independent
// metadata committee. It is intentionally separate from node activity and
// data-plane leader selection. The digest is the canonical commitment to the
// sorted member IDs and fault bound and is checked before runtime use.
type GBCCommitteeManifest struct {
	Version          uint64   `json:"version"`
	MemberIDs        []uint64 `json:"member_ids"`
	Faults           int      `json:"faults"`
	GenesisDigestHex string   `json:"genesis_digest_hex"`
}

type ManifestNode struct {
	ID               uint64 `json:"id"`
	Power            uint64 `json:"power"`
	IsActive         bool   `json:"is_active"`
	PublicKeyHex     string `json:"public_key_hex"`
	PrivateKeyHex    string `json:"private_key_hex"`
	VRFPublicKeyHex  string `json:"vrf_public_key_hex,omitempty"`
	VRFPrivateKeyHex string `json:"vrf_private_key_hex,omitempty"`
	PeerID           string `json:"peer_id"`
	P2PMultiaddr     string `json:"p2p_multiaddr,omitempty"`
	// ConsensusKeys is the explicit per-domain key authority.  The legacy
	// node key above is retained for libp2p/experiment compatibility only; a
	// certified consensus runtime must resolve one distinct key for every
	// (deployment, configuration, epoch, lane) domain.
	ConsensusKeys []ManifestConsensusKey `json:"consensus_keys,omitempty"`
}

type ManifestConsensusKey struct {
	Domain        types.SigningDomain `json:"domain"`
	PublicKeyHex  string              `json:"public_key_hex"`
	PrivateKeyHex string              `json:"private_key_hex,omitempty"`
}

var manifestVRFSuite = suites.MustFind("Ed25519")

func LoadGenesisManifest(path string) (*GenesisManifest, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("manifest path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var manifest GenesisManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}
	if err := manifest.Normalize(); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func (m *GenesisManifest) ValidateRuntimeBootstrap(nodeID uint64, experimentMode bool) error {
	if m == nil {
		return fmt.Errorf("manifest is nil")
	}
	if experimentMode {
		return m.validateExperimentRuntimeBootstrap(nodeID)
	}
	return m.validateCertifiedRuntimeBootstrap(nodeID)
}

func (m *GenesisManifest) validateCertifiedRuntimeBootstrap(nodeID uint64) error {
	if m.DeploymentFaultCertificate == nil {
		return fmt.Errorf("certified runtime requires a signed deployment fault certificate; use explicit experiment mode only for legacy harnesses")
	}
	if _, err := m.LocalKeypair(nodeID); err != nil {
		return err
	}
	if _, err := m.BuildValidators(); err != nil {
		return err
	}
	if _, err := m.BuildDeploymentFaultCertificate(); err != nil {
		return err
	}
	if err := validateCertifiedUnitVotingPower(m.Nodes); err != nil {
		return err
	}
	for _, node := range m.Nodes {
		if strings.TrimSpace(node.VRFPrivateKeyHex) != "" {
			return fmt.Errorf("certified runtime rejects manifest-embedded VRF private key for identity %d", node.ID)
		}
		for _, key := range node.ConsensusKeys {
			if strings.TrimSpace(key.PrivateKeyHex) != "" {
				return fmt.Errorf("certified runtime rejects manifest-embedded consensus private key for identity %d domain %+v", node.ID, key.Domain)
			}
		}
		if node.ID != nodeID && strings.TrimSpace(node.PrivateKeyHex) != "" {
			return fmt.Errorf("certified runtime rejects foreign libp2p private key for identity %d", node.ID)
		}
	}
	return m.validatePeerBootstrap()
}

func (m *GenesisManifest) validateExperimentRuntimeBootstrap(nodeID uint64) error {
	if m.DeploymentFaultCertificate != nil {
		return fmt.Errorf("refusing to downgrade an authority-certified manifest into experiment mode")
	}
	if _, err := m.LocalKeypair(nodeID); err != nil {
		return err
	}
	if _, _, err := m.LocalVRFKeypair(nodeID); err != nil {
		return err
	}
	if _, err := m.BuildValidators(); err != nil {
		return err
	}
	if _, err := m.BuildVRFPublicKeys(); err != nil {
		return err
	}
	return m.validatePeerBootstrap()
}

func (m *GenesisManifest) validatePeerBootstrap() error {
	if len(m.Nodes) <= 1 {
		return nil
	}
	for _, node := range m.Nodes {
		if strings.TrimSpace(node.P2PMultiaddr) == "" {
			return fmt.Errorf("node %d has no p2p multiaddr in manifest", node.ID)
		}
	}
	peers, err := m.BuildPeerMap()
	if err != nil {
		return err
	}
	if len(peers) != len(m.Nodes) {
		return fmt.Errorf("manifest peer map incomplete: have %d entries, want %d", len(peers), len(m.Nodes))
	}
	return nil
}

// The current deployment fault certificate carries identity-count budgets,
// not weighted Byzantine-power budgets. Certified deployments therefore use
// unit power so the runtime QC threshold and the theorem's identity quorum are
// the same object. Weighted ValidatorSet support remains experiment-only until
// a signed power-aware fault certificate and corresponding proof are added.
func validateCertifiedUnitVotingPower(nodes []ManifestNode) error {
	for _, node := range nodes {
		if node.IsActive && node.Power != 1 {
			return fmt.Errorf("certified deployment requires unit voting power: identity %d has power %d", node.ID, node.Power)
		}
	}
	return nil
}

// BuildGBCCommittee validates and returns the explicit genesis committee
// record. A missing or incomplete record is a production bootstrap error;
// callers may still load legacy manifests for read-only unit tests, but the
// certified runtime path must call this method before creating a GBC node.
func (m *GenesisManifest) BuildGBCCommittee() (*GBCCommitteeManifest, error) {
	if m == nil || m.GBCCommittee == nil {
		return nil, fmt.Errorf("manifest has no explicit genesis GBC committee")
	}
	c := *m.GBCCommittee
	c.MemberIDs = append([]uint64(nil), c.MemberIDs...)
	if c.Faults < 0 || len(c.MemberIDs) < 3*c.Faults+1 {
		return nil, fmt.Errorf("invalid GBC committee size/fault bound: members=%d faults=%d", len(c.MemberIDs), c.Faults)
	}
	seen := make(map[uint64]struct{}, len(c.MemberIDs))
	nodeIDs := make(map[uint64]struct{}, len(m.Nodes))
	for _, node := range m.Nodes {
		nodeIDs[node.ID] = struct{}{}
	}
	for _, id := range c.MemberIDs {
		if _, duplicate := seen[id]; duplicate {
			return nil, fmt.Errorf("duplicate GBC committee member %d", id)
		}
		seen[id] = struct{}{}
		if _, present := nodeIDs[id]; !present {
			return nil, fmt.Errorf("GBC committee member %d is absent from genesis nodes", id)
		}
	}
	digest, err := hex.DecodeString(strings.TrimSpace(c.GenesisDigestHex))
	if err != nil || len(digest) == 0 {
		return nil, fmt.Errorf("invalid GBC genesis digest")
	}
	if len(digest) != 32 {
		return nil, fmt.Errorf("GBC genesis digest must be 32 bytes")
	}
	expected := canonicalGBCDigest(c.MemberIDs, c.Faults)
	if hex.EncodeToString(digest) != hex.EncodeToString(expected) {
		return nil, fmt.Errorf("GBC genesis digest does not match committee membership and fault bound")
	}
	c.GenesisDigestHex = hex.EncodeToString(digest)
	sort.Slice(c.MemberIDs, func(i, j int) bool { return c.MemberIDs[i] < c.MemberIDs[j] })
	return &c, nil
}

// canonicalGBCDigest mirrors the committee commitment used by the GBC
// implementation without introducing a bootstrap↔consensus import cycle.
func canonicalGBCDigest(memberIDs []uint64, faults int) []byte {
	ids := append([]uint64(nil), memberIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	h := sha256.New()
	for _, id := range ids {
		var b [8]byte
		for i := uint(0); i < 8; i++ {
			b[7-i] = byte(id >> (i * 8))
		}
		h.Write(b[:])
	}
	// Keep the bootstrap commitment byte-for-byte identical to the GBC
	// committee digest.  A one-byte fault encoding aliases f and f+256 and,
	// more importantly, makes a manifest generated by one layer unverifiable
	// by the other.  The full-width encoding is part of the certificate domain.
	var faultBytes [8]byte
	binary.BigEndian.PutUint64(faultBytes[:], uint64(faults))
	h.Write(faultBytes[:])
	return h.Sum(nil)
}

func (m *GenesisManifest) Normalize() error {
	if m == nil {
		return fmt.Errorf("manifest is nil")
	}
	if len(m.Nodes) == 0 {
		return fmt.Errorf("manifest has no nodes")
	}
	seen := make(map[uint64]struct{}, len(m.Nodes))
	for i := range m.Nodes {
		node := &m.Nodes[i]
		if _, exists := seen[node.ID]; exists {
			return fmt.Errorf("duplicate node id %d in manifest", node.ID)
		}
		seen[node.ID] = struct{}{}
		if node.Power == 0 {
			node.Power = 1
		}
		pub, priv, err := normalizeEd25519Keys(node)
		if err != nil {
			return fmt.Errorf("normalize node %d: %w", node.ID, err)
		}
		node.PublicKeyHex = hex.EncodeToString(pub)
		if len(priv) > 0 {
			node.PrivateKeyHex = hex.EncodeToString(priv)
		}
		vrfPub, vrfPriv, err := normalizeVRFKeys(node)
		if err != nil {
			return fmt.Errorf("normalize node %d vrf keys: %w", node.ID, err)
		}
		if vrfPub != nil {
			vrfPubRaw, err := vrfPub.MarshalBinary()
			if err != nil {
				return fmt.Errorf("marshal node %d vrf public key: %w", node.ID, err)
			}
			node.VRFPublicKeyHex = hex.EncodeToString(vrfPubRaw)
		}
		if vrfPriv != nil {
			vrfPrivRaw, err := vrfPriv.MarshalBinary()
			if err != nil {
				return fmt.Errorf("marshal node %d vrf private key: %w", node.ID, err)
			}
			node.VRFPrivateKeyHex = hex.EncodeToString(vrfPrivRaw)
		}
		peerID, err := peerIDFromEd25519PublicKey(pub)
		if err != nil {
			return fmt.Errorf("derive peer id for node %d: %w", node.ID, err)
		}
		if strings.TrimSpace(node.PeerID) != "" && node.PeerID != peerID.String() {
			return fmt.Errorf("manifest peer id mismatch for node %d", node.ID)
		}
		node.PeerID = peerID.String()
		if err := normalizeConsensusKeys(node); err != nil {
			return fmt.Errorf("normalize node %d consensus keys: %w", node.ID, err)
		}
		if strings.TrimSpace(node.P2PMultiaddr) != "" {
			maddr, err := ma.NewMultiaddr(node.P2PMultiaddr)
			if err != nil {
				return fmt.Errorf("invalid multiaddr for node %d: %w", node.ID, err)
			}
			info, err := peer.AddrInfoFromP2pAddr(maddr)
			if err != nil {
				return fmt.Errorf("invalid p2p multiaddr for node %d: %w", node.ID, err)
			}
			if info.ID.String() != node.PeerID {
				return fmt.Errorf("multiaddr peer id mismatch for node %d", node.ID)
			}
		}
	}
	sort.Slice(m.Nodes, func(i, j int) bool { return m.Nodes[i].ID < m.Nodes[j].ID })
	if err := validateGlobalConsensusKeyUniqueness(m.Nodes); err != nil {
		return err
	}
	if err := m.normalizeDeploymentAuthorities(); err != nil {
		return err
	}
	return nil
}

func validateGlobalConsensusKeyUniqueness(nodes []ManifestNode) error {
	type keyOwner struct {
		identityID uint64
		domain     types.SigningDomain
	}
	owners := make(map[string]keyOwner)
	for _, node := range nodes {
		for _, key := range node.ConsensusKeys {
			publicKey, err := decodeSizedHex(key.PublicKeyHex, ed25519.PublicKeySize, "consensus public key")
			if err != nil {
				return fmt.Errorf("normalize node %d consensus keys: %w", node.ID, err)
			}
			fingerprint := hex.EncodeToString(publicKey)
			owner, exists := owners[fingerprint]
			if exists {
				return fmt.Errorf("consensus key reused by identity %d domain %+v and identity %d domain %+v", owner.identityID, owner.domain, node.ID, key.Domain)
			}
			owners[fingerprint] = keyOwner{identityID: node.ID, domain: key.Domain}
		}
	}
	return nil
}

func normalizeConsensusKeys(node *ManifestNode) error {
	if node == nil || len(node.ConsensusKeys) == 0 {
		return nil
	}
	seenDomains := make(map[types.SigningDomain]struct{}, len(node.ConsensusKeys))
	seenKeys := make(map[string]struct{}, len(node.ConsensusKeys))
	for i := range node.ConsensusKeys {
		key := &node.ConsensusKeys[i]
		if err := key.Domain.Validate(); err != nil {
			return err
		}
		if _, duplicate := seenDomains[key.Domain]; duplicate {
			return fmt.Errorf("duplicate signing domain %+v", key.Domain)
		}
		pub, err := decodeSizedHex(key.PublicKeyHex, ed25519.PublicKeySize, "consensus public key")
		if err != nil {
			return err
		}
		if strings.TrimSpace(key.PrivateKeyHex) != "" {
			priv, err := decodeSizedHex(key.PrivateKeyHex, ed25519.PrivateKeySize, "consensus private key")
			if err != nil {
				return err
			}
			derived := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
			if !ed25519.PublicKey(pub).Equal(derived) {
				return errors.New("consensus public key does not match private key")
			}
			key.PrivateKeyHex = hex.EncodeToString(priv)
		}
		fingerprint := hex.EncodeToString(pub)
		if _, duplicate := seenKeys[fingerprint]; duplicate {
			return errors.New("one consensus key is reused by multiple domains for this identity")
		}
		seenDomains[key.Domain] = struct{}{}
		seenKeys[fingerprint] = struct{}{}
		key.PublicKeyHex = hex.EncodeToString(pub)
	}
	sort.Slice(node.ConsensusKeys, func(i, j int) bool {
		left, right := node.ConsensusKeys[i].Domain, node.ConsensusKeys[j].Domain
		if left.ConfigID != right.ConfigID {
			return left.ConfigID < right.ConfigID
		}
		if left.Epoch != right.Epoch {
			return left.Epoch < right.Epoch
		}
		return left.Lane < right.Lane
	})
	return nil
}

func (m *GenesisManifest) NodeByID(nodeID uint64) (*ManifestNode, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	for i := range m.Nodes {
		if m.Nodes[i].ID == nodeID {
			return &m.Nodes[i], nil
		}
	}
	return nil, fmt.Errorf("node %d not found in manifest", nodeID)
}

func (m *GenesisManifest) LocalKeypair(nodeID uint64) (*types.Keypair, error) {
	node, err := m.NodeByID(nodeID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(node.PrivateKeyHex) == "" {
		return nil, fmt.Errorf("node %d has no private key in manifest", nodeID)
	}
	priv, err := decodeSizedHex(node.PrivateKeyHex, ed25519.PrivateKeySize, "ed25519 private key")
	if err != nil {
		return nil, err
	}
	pub := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
	return &types.Keypair{
		PublicKey:  append(types.PublicKey(nil), pub...),
		PrivateKey: append(types.PrivateKey(nil), priv...),
	}, nil
}

// ConsensusKeypair returns the explicitly provisioned key for one exact
// signing domain. It never falls back to ManifestNode.PrivateKeyHex.
func (m *GenesisManifest) ConsensusKeypair(nodeID uint64, domain types.SigningDomain) (*types.Keypair, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	node, err := m.NodeByID(nodeID)
	if err != nil {
		return nil, err
	}
	for _, entry := range node.ConsensusKeys {
		if entry.Domain != domain {
			continue
		}
		pub, err := decodeSizedHex(entry.PublicKeyHex, ed25519.PublicKeySize, "consensus public key")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(entry.PrivateKeyHex) == "" {
			return &types.Keypair{PublicKey: append(types.PublicKey(nil), pub...)}, nil
		}
		priv, err := decodeSizedHex(entry.PrivateKeyHex, ed25519.PrivateKeySize, "consensus private key")
		if err != nil {
			return nil, err
		}
		return &types.Keypair{PublicKey: append(types.PublicKey(nil), pub...), PrivateKey: append(types.PrivateKey(nil), priv...)}, nil
	}
	return nil, fmt.Errorf("node %d has no consensus key for domain %+v", nodeID, domain)
}

// ConsensusPublicKeys returns the exact public-key registry for a domain.
// Missing entries and key reuse are rejected rather than silently borrowing
// the node's libp2p key.
func (m *GenesisManifest) ConsensusPublicKeys(domain types.SigningDomain, identities []uint64) (map[uint64]ed25519.PublicKey, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	if err := domain.Validate(); err != nil {
		return nil, err
	}
	ids := append([]uint64(nil), identities...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make(map[uint64]ed25519.PublicKey, len(ids))
	owners := make(map[string]uint64, len(ids))
	for _, id := range ids {
		keypair, err := m.ConsensusKeypair(id, domain)
		if err != nil {
			return nil, err
		}
		if len(keypair.PublicKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid consensus public key for identity %d", id)
		}
		fingerprint := hex.EncodeToString(keypair.PublicKey)
		if prior, duplicate := owners[fingerprint]; duplicate && prior != id {
			return nil, fmt.Errorf("consensus key reused by identities %d and %d", prior, id)
		}
		owners[fingerprint] = id
		out[id] = append(ed25519.PublicKey(nil), keypair.PublicKey...)
	}
	return out, nil
}

func (m *GenesisManifest) BuildValidators() (map[uint64]*types.Validator, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	validators := make(map[uint64]*types.Validator, len(m.Nodes))
	for _, node := range m.Nodes {
		pub, err := decodeSizedHex(node.PublicKeyHex, ed25519.PublicKeySize, "ed25519 public key")
		if err != nil {
			return nil, fmt.Errorf("node %d public key: %w", node.ID, err)
		}
		validators[node.ID] = &types.Validator{
			ID:        node.ID,
			PublicKey: append(types.PublicKey(nil), pub...),
			Power:     node.Power,
			IsActive:  node.IsActive,
		}
	}
	return validators, nil
}

func (m *GenesisManifest) BuildPeerMap() (map[uint64]peer.AddrInfo, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	peers := make(map[uint64]peer.AddrInfo)
	for _, node := range m.Nodes {
		if strings.TrimSpace(node.P2PMultiaddr) == "" {
			continue
		}
		maddr, err := ma.NewMultiaddr(node.P2PMultiaddr)
		if err != nil {
			return nil, fmt.Errorf("invalid multiaddr for node %d: %w", node.ID, err)
		}
		info, err := peer.AddrInfoFromP2pAddr(maddr)
		if err != nil {
			return nil, fmt.Errorf("invalid p2p multiaddr for node %d: %w", node.ID, err)
		}
		peers[node.ID] = *info
	}
	return peers, nil
}

func (m *GenesisManifest) LocalVRFKeypair(nodeID uint64) (kyber.Scalar, kyber.Point, error) {
	node, err := m.NodeByID(nodeID)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(node.VRFPrivateKeyHex) == "" {
		return nil, nil, fmt.Errorf("node %d has no vrf private key in manifest", nodeID)
	}
	priv, err := decodeVRFPrivateKey(node.VRFPrivateKeyHex)
	if err != nil {
		return nil, nil, err
	}
	pub := manifestVRFSuite.Point().Mul(priv, nil)
	return priv, pub, nil
}

func (m *GenesisManifest) BuildVRFPublicKeys() (map[uint64]kyber.Point, error) {
	if m == nil {
		return nil, fmt.Errorf("manifest is nil")
	}
	keys := make(map[uint64]kyber.Point, len(m.Nodes))
	for _, node := range m.Nodes {
		if strings.TrimSpace(node.VRFPublicKeyHex) == "" {
			return nil, fmt.Errorf("node %d has no vrf public key in manifest", node.ID)
		}
		pub, err := decodeVRFPublicKey(node.VRFPublicKeyHex)
		if err != nil {
			return nil, fmt.Errorf("node %d vrf public key: %w", node.ID, err)
		}
		keys[node.ID] = pub
	}
	return keys, nil
}

func normalizeEd25519Keys(node *ManifestNode) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	if node == nil {
		return nil, nil, fmt.Errorf("manifest node is nil")
	}
	switch {
	case strings.TrimSpace(node.PrivateKeyHex) != "":
		priv, err := decodeSizedHex(node.PrivateKeyHex, ed25519.PrivateKeySize, "ed25519 private key")
		if err != nil {
			return nil, nil, err
		}
		pub := ed25519.PrivateKey(priv).Public().(ed25519.PublicKey)
		if strings.TrimSpace(node.PublicKeyHex) != "" {
			expected, err := decodeSizedHex(node.PublicKeyHex, ed25519.PublicKeySize, "ed25519 public key")
			if err != nil {
				return nil, nil, err
			}
			if !ed25519.PublicKey(expected).Equal(pub) {
				return nil, nil, fmt.Errorf("public key does not match private key")
			}
		}
		return pub, priv, nil
	case strings.TrimSpace(node.PublicKeyHex) != "":
		pub, err := decodeSizedHex(node.PublicKeyHex, ed25519.PublicKeySize, "ed25519 public key")
		if err != nil {
			return nil, nil, err
		}
		return ed25519.PublicKey(pub), nil, nil
	default:
		return nil, nil, fmt.Errorf("node %d must provide at least a public key", node.ID)
	}
}

func normalizeVRFKeys(node *ManifestNode) (kyber.Point, kyber.Scalar, error) {
	if node == nil {
		return nil, nil, fmt.Errorf("manifest node is nil")
	}
	hasPrivate := strings.TrimSpace(node.VRFPrivateKeyHex) != ""
	hasPublic := strings.TrimSpace(node.VRFPublicKeyHex) != ""
	if !hasPrivate && !hasPublic {
		return nil, nil, nil
	}
	if hasPrivate {
		priv, err := decodeVRFPrivateKey(node.VRFPrivateKeyHex)
		if err != nil {
			return nil, nil, err
		}
		pub := manifestVRFSuite.Point().Mul(priv, nil)
		if hasPublic {
			expected, err := decodeVRFPublicKey(node.VRFPublicKeyHex)
			if err != nil {
				return nil, nil, err
			}
			derivedRaw, err := pub.MarshalBinary()
			if err != nil {
				return nil, nil, err
			}
			expectedRaw, err := expected.MarshalBinary()
			if err != nil {
				return nil, nil, err
			}
			if hex.EncodeToString(derivedRaw) != hex.EncodeToString(expectedRaw) {
				return nil, nil, fmt.Errorf("vrf public key does not match private key")
			}
		}
		return pub, priv, nil
	}
	pub, err := decodeVRFPublicKey(node.VRFPublicKeyHex)
	if err != nil {
		return nil, nil, err
	}
	return pub, nil, nil
}

func decodeSizedHex(raw string, size int, label string) ([]byte, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", label, err)
	}
	if len(decoded) != size {
		return nil, fmt.Errorf("%s has size %d, want %d", label, len(decoded), size)
	}
	return decoded, nil
}

func decodeVRFPrivateKey(raw string) (kyber.Scalar, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("decode vrf private key: %w", err)
	}
	scalar := manifestVRFSuite.Scalar()
	if err := scalar.UnmarshalBinary(decoded); err != nil {
		return nil, fmt.Errorf("decode vrf private key: %w", err)
	}
	return scalar, nil
}

func decodeVRFPublicKey(raw string) (kyber.Point, error) {
	decoded, err := hex.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("decode vrf public key: %w", err)
	}
	point := manifestVRFSuite.Point()
	if err := point.UnmarshalBinary(decoded); err != nil {
		return nil, fmt.Errorf("decode vrf public key: %w", err)
	}
	return point, nil
}

func peerIDFromEd25519PublicKey(pub ed25519.PublicKey) (peer.ID, error) {
	libp2pPub, err := libp2pcrypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		return "", err
	}
	return peer.IDFromPublicKey(libp2pPub)
}
