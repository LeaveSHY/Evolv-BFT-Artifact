package main

import (
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"

	libp2pcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"go.dedis.ch/kyber/v3"
	"go.dedis.ch/kyber/v3/suites"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/types"
)

var genesisVRFSuite = suites.MustFind("Ed25519")

func main() {
	var (
		nodes                  = flag.Int("nodes", 4, "Number of nodes in the genesis manifest")
		out                    = flag.String("out", "genesis.json", "Output manifest path")
		seed                   = flag.String("seed", "", "Test-only deterministic cluster seed (requires -insecure-deterministic-test-keys)")
		insecureDeterministic  = flag.Bool("insecure-deterministic-test-keys", false, "Allow predictable deterministic keys for local tests only; never use for a certified deployment")
		power                  = flag.Uint64("power", 1, "Voting power per node (certified identity-budget manifests require 1)")
		pipelines              = flag.Int("pipelines", 10, "Number of logical data-plane pipelines bound by the deployment certificate")
		globalFaultBudget      = flag.Int("global-fault-budget", -1, "Required authority-certified global replica fault budget")
		pipelineFaultBudget    = flag.Int("pipeline-fault-budget", -1, "Required authority-certified per-pipeline fault budget")
		gbcMembers             = flag.Int("gbc-members", 0, "Independent GBC committee size (0 selects min(nodes,4))")
		gbcFaultBudget         = flag.Int("gbc-fault-budget", -1, "Required authority-certified GBC fault budget")
		applicationFaultBudget = flag.Int("application-fault-budget", 0, "Authority-certified application/contributor fault budget")
		deploymentVersion      = flag.Uint64("deployment-version", 1, "Deployment fault-certificate version")
		configVersion          = flag.Uint64("config-version", 1, "Genesis installed configuration version")
		authorityKeyID         = flag.String("authority-key-id", "deployment-authority-1", "Deployment authority key identifier")
		authoritySeed          = flag.String("authority-seed", "", "Optional test-only deterministic seed for the deployment authority key (empty uses crypto/rand)")
		authorityPrivateKeyOut = flag.String("authority-private-key-out", "", "Optional path for the deployment authority private key (hex, mode 0600, never overwritten)")
		baseHost               = flag.String("base-host", "", "Base IPv4 or hostname for P2P multiaddr generation (e.g. 127.0.0.1 or localhost)")
		basePort               = flag.Int("base-port", 8080, "Base TCP port; node i listens on base-port+i")
		verbose                = flag.Bool("verbose", false, "Print generated peer IDs")
	)
	flag.Parse()
	if err := validateKeyGenerationMode(*seed, *authoritySeed, *insecureDeterministic); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *insecureDeterministic {
		fmt.Fprintln(os.Stderr, "WARNING: generating predictable TEST-ONLY keys; this manifest is not eligible for a certified deployment")
	}

	if *nodes <= 0 {
		fmt.Fprintln(os.Stderr, "nodes must be > 0")
		os.Exit(1)
	}
	if *power != 1 {
		fmt.Fprintln(os.Stderr, "certified genesis requires -power=1 because the signed fault budget is identity-counted")
		os.Exit(1)
	}
	if *pipelines <= 0 || *deploymentVersion == 0 || *configVersion == 0 || strings.TrimSpace(*authorityKeyID) == "" {
		fmt.Fprintln(os.Stderr, "pipelines, deployment-version, config-version, and authority-key-id must be non-zero")
		os.Exit(1)
	}
	committeeSize := *gbcMembers
	if committeeSize == 0 {
		committeeSize = *nodes
		if committeeSize > 4 {
			committeeSize = 4
		}
	}
	if committeeSize <= 0 || committeeSize > *nodes {
		fmt.Fprintf(os.Stderr, "gbc-members must be in [1,%d]\n", *nodes)
		os.Exit(1)
	}
	globalBudget, err := resolveCertifiedBudget(*globalFaultBudget, *nodes, "global")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	pipelineBudget, err := resolveCertifiedBudget(*pipelineFaultBudget, *nodes, "pipeline")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	committeeBudget, err := resolveCertifiedBudget(*gbcFaultBudget, committeeSize, "GBC")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *applicationFaultBudget < 0 {
		fmt.Fprintln(os.Stderr, "application-fault-budget must be non-negative")
		os.Exit(1)
	}

	manifest := &bootstrap.GenesisManifest{
		Version: 1,
		Nodes:   make([]bootstrap.ManifestNode, 0, *nodes),
	}

	for i := 0; i < *nodes; i++ {
		seedBytes, err := deriveSeed(*seed, uint64(i))
		if err != nil {
			fmt.Fprintf(os.Stderr, "derive seed for node %d: %v\n", i, err)
			os.Exit(1)
		}
		priv := ed25519.NewKeyFromSeed(seedBytes)
		pub := priv.Public().(ed25519.PublicKey)

		hostPrivKey, err := libp2pcrypto.UnmarshalEd25519PrivateKey(priv)
		if err != nil {
			fmt.Fprintf(os.Stderr, "decode libp2p key for node %d: %v\n", i, err)
			os.Exit(1)
		}
		peerID, err := peer.IDFromPrivateKey(hostPrivKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "peer id for node %d: %v\n", i, err)
			os.Exit(1)
		}

		vrfSeedBytes, err := deriveVRFSeed(*seed, uint64(i))
		if err != nil {
			fmt.Fprintf(os.Stderr, "derive vrf seed for node %d: %v\n", i, err)
			os.Exit(1)
		}
		vrfPriv := genesisVRFScalar(vrfSeedBytes)
		vrfPub := genesisVRFSuite.Point().Mul(vrfPriv, nil)
		vrfPrivRaw, err := vrfPriv.MarshalBinary()
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal vrf private key for node %d: %v\n", i, err)
			os.Exit(1)
		}
		vrfPubRaw, err := vrfPub.MarshalBinary()
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal vrf public key for node %d: %v\n", i, err)
			os.Exit(1)
		}

		node := bootstrap.ManifestNode{
			ID:               uint64(i),
			Power:            *power,
			IsActive:         true,
			PublicKeyHex:     hex.EncodeToString(pub),
			PrivateKeyHex:    hex.EncodeToString(priv),
			VRFPublicKeyHex:  hex.EncodeToString(vrfPubRaw),
			VRFPrivateKeyHex: hex.EncodeToString(vrfPrivRaw),
			PeerID:           peerID.String(),
		}
		// Certified consensus keys are domain-specific.  The node/libp2p key
		// above is never reused for a data-plane or GBC signature.
		for lane := 0; lane < *pipelines; lane++ {
			domain := types.SigningDomain{DeploymentVersion: *deploymentVersion, ConfigID: *configVersion, Epoch: *configVersion, Lane: uint64(lane)}
			keySeed, seedErr := deriveDomainSeed(*seed, uint64(i), domain, "data")
			if seedErr != nil {
				fmt.Fprintf(os.Stderr, "derive data-plane key for node %d lane %d: %v\n", i, lane, seedErr)
				os.Exit(1)
			}
			consensusPriv := ed25519.NewKeyFromSeed(keySeed)
			node.ConsensusKeys = append(node.ConsensusKeys, bootstrap.ManifestConsensusKey{
				Domain: domain, PublicKeyHex: hex.EncodeToString(consensusPriv.Public().(ed25519.PublicKey)), PrivateKeyHex: hex.EncodeToString(consensusPriv),
			})
		}
		if *baseHost != "" {
			multiaddr, err := buildP2PMultiaddr(*baseHost, *basePort+i, peerID.String())
			if err != nil {
				fmt.Fprintf(os.Stderr, "build p2p multiaddr for node %d: %v\n", i, err)
				os.Exit(1)
			}
			node.P2PMultiaddr = multiaddr
		}
		manifest.Nodes = append(manifest.Nodes, node)
		if *verbose {
			fmt.Printf("node=%d peer_id=%s multiaddr=%s\n", i, peerID, node.P2PMultiaddr)
		}
	}
	allNodeIDs := make([]uint64, 0, len(manifest.Nodes))
	for _, node := range manifest.Nodes {
		allNodeIDs = append(allNodeIDs, node.ID)
	}
	committeeIDs := append([]uint64(nil), allNodeIDs[:committeeSize]...)
	committee, err := gbc.NewGenesisCommitteeConfig(committeeIDs, committeeBudget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build genesis GBC committee: %v\n", err)
		os.Exit(1)
	}
	manifest.GBCCommittee = &bootstrap.GBCCommitteeManifest{
		Version:          committee.Version,
		MemberIDs:        committee.MemberIDs,
		Faults:           committee.Faults,
		GenesisDigestHex: hex.EncodeToString(committee.GenesisDigest),
	}
	for i := range manifest.Nodes {
		domain := types.SigningDomain{DeploymentVersion: *deploymentVersion, ConfigID: committee.Version, Epoch: *configVersion, Lane: gbc.GBCLane}
		keySeed, seedErr := deriveDomainSeed(*seed, manifest.Nodes[i].ID, domain, "gbc")
		if seedErr != nil {
			fmt.Fprintf(os.Stderr, "derive GBC key for node %d: %v\n", manifest.Nodes[i].ID, seedErr)
			os.Exit(1)
		}
		consensusPriv := ed25519.NewKeyFromSeed(keySeed)
		manifest.Nodes[i].ConsensusKeys = append(manifest.Nodes[i].ConsensusKeys, bootstrap.ManifestConsensusKey{
			Domain: domain, PublicKeyHex: hex.EncodeToString(consensusPriv.Public().(ed25519.PublicKey)), PrivateKeyHex: hex.EncodeToString(consensusPriv),
		})
	}
	authoritySeedBytes, err := deriveDeploymentAuthoritySeed(*authoritySeed)
	if err != nil {
		fmt.Fprintf(os.Stderr, "derive deployment authority seed: %v\n", err)
		os.Exit(1)
	}
	authorityPrivateKey := ed25519.NewKeyFromSeed(authoritySeedBytes)
	authorityPublicKey := authorityPrivateKey.Public().(ed25519.PublicKey)
	manifest.DeploymentAuthorities = []bootstrap.DeploymentAuthorityManifest{{
		KeyID:        strings.TrimSpace(*authorityKeyID),
		PublicKeyHex: hex.EncodeToString(authorityPublicKey),
	}}
	pipelineRecords := make([]bootstrap.PipelineFaultManifest, 0, *pipelines)
	for instanceID := 0; instanceID < *pipelines; instanceID++ {
		pipelineRecords = append(pipelineRecords, bootstrap.PipelineFaultManifest{
			InstanceID: uint64(instanceID),
			MemberIDs:  append([]uint64(nil), allNodeIDs...),
			Budget: bootstrap.FaultBudgetManifest{
				Value:   pipelineBudget,
				Version: *configVersion,
			},
		})
	}
	deploymentCertificate := &bootstrap.DeploymentFaultCertificate{
		DeploymentVersion: *deploymentVersion,
		ConfigVersion:     *configVersion,
		GlobalIdentities:  append([]uint64(nil), allNodeIDs...),
		GlobalBudget:      globalBudget,
		Pipelines:         pipelineRecords,
		GBCIdentities:     append([]uint64(nil), committee.MemberIDs...),
		GBCBudget:         committee.Faults,
		ApplicationBudget: *applicationFaultBudget,
	}
	if err := bootstrap.SealDeploymentFaultCertificate(deploymentCertificate, *authorityKeyID, authorityPrivateKey); err != nil {
		fmt.Fprintf(os.Stderr, "seal deployment fault certificate: %v\n", err)
		os.Exit(1)
	}
	manifest.DeploymentFaultCertificate = deploymentCertificate

	if err := manifest.Normalize(); err != nil {
		fmt.Fprintf(os.Stderr, "normalize manifest: %v\n", err)
		os.Exit(1)
	}
	if _, err := manifest.BuildDeploymentFaultCertificate(); err != nil {
		fmt.Fprintf(os.Stderr, "verify generated deployment fault certificate: %v\n", err)
		os.Exit(1)
	}
	payload, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal manifest: %v\n", err)
		os.Exit(1)
	}
	authorityKeyPath := strings.TrimSpace(*authorityPrivateKeyOut)
	// Persist the authority key before publishing a manifest that names its
	// public counterpart. A protected/existing key path therefore cannot leave
	// a newly overwritten manifest whose private authority is unavailable.
	if authorityKeyPath != "" {
		if err := persistDeploymentAuthorityPrivateKey(authorityKeyPath, authorityPrivateKey); err != nil {
			fmt.Fprintf(os.Stderr, "write deployment authority private key: %v\n", err)
			os.Exit(1)
		}
	}
	if err := os.WriteFile(*out, payload, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write manifest: %v\n", err)
		os.Exit(1)
	}
	if authorityKeyPath != "" {
		fmt.Printf("Wrote deployment authority private key: %s\n", authorityKeyPath)
	} else if strings.TrimSpace(*authoritySeed) == "" {
		fmt.Fprintln(os.Stderr, "Warning: deployment authority private key was not persisted; authenticated retirement issuance will remain unavailable")
	}
	fmt.Printf("Wrote genesis manifest: %s\n", *out)
	fmt.Printf("Certified deployment: pipelines=%d global_f=%d pipeline_f=%d gbc_members=%d gbc_f=%d config=%d authority=%s\n",
		*pipelines, globalBudget, pipelineBudget, committeeSize, committeeBudget, *configVersion, strings.TrimSpace(*authorityKeyID))
}

func resolveCertifiedBudget(requested, identities int, label string) (int, error) {
	if requested < 0 {
		return 0, fmt.Errorf("%s fault budget is required and must be explicitly certified by the deployment authority", label)
	}
	if identities < 3*requested+1 {
		return 0, fmt.Errorf("%s identities=%d violate certified 3f+1 budget f=%d", label, identities, requested)
	}
	return requested, nil
}

func validateKeyGenerationMode(clusterSeed, authoritySeed string, allowInsecureDeterministic bool) error {
	if allowInsecureDeterministic {
		if strings.TrimSpace(clusterSeed) == "" && strings.TrimSpace(authoritySeed) == "" {
			return errors.New("insecure deterministic test-key mode requires an explicit -seed or -authority-seed")
		}
		return nil
	}
	if strings.TrimSpace(clusterSeed) != "" || strings.TrimSpace(authoritySeed) != "" {
		return errors.New("deterministic key seeds are predictable and permitted only with -insecure-deterministic-test-keys")
	}
	return nil
}

func deriveDeploymentAuthoritySeed(explicitAuthoritySeed string) ([]byte, error) {
	seedMaterial := strings.TrimSpace(explicitAuthoritySeed)
	if seedMaterial == "" {
		seed := make([]byte, ed25519.SeedSize)
		_, err := crand.Read(seed)
		return seed, err
	}
	sum := sha256.Sum256([]byte("deployment-authority:" + seedMaterial))
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, sum[:])
	return seed, nil
}

func persistDeploymentAuthorityPrivateKey(path string, privateKey ed25519.PrivateKey) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("deployment authority private-key path is empty")
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return fmt.Errorf("deployment authority private key has size %d, want %d", len(privateKey), ed25519.PrivateKeySize)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.WriteString(hex.EncodeToString(privateKey) + "\n"); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func deriveSeed(clusterSeed string, nodeID uint64) ([]byte, error) {
	if clusterSeed == "" {
		seed := make([]byte, ed25519.SeedSize)
		_, err := crand.Read(seed)
		return seed, err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", clusterSeed, nodeID)))
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, sum[:])
	return seed, nil
}

func deriveVRFSeed(clusterSeed string, nodeID uint64) ([]byte, error) {
	if clusterSeed == "" {
		seed := make([]byte, 32)
		_, err := crand.Read(seed)
		return seed, err
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("vrf:%s:%d", clusterSeed, nodeID)))
	seed := make([]byte, 32)
	copy(seed, sum[:])
	return seed, nil
}

func deriveDomainSeed(clusterSeed string, nodeID uint64, domain types.SigningDomain, purpose string) ([]byte, error) {
	if strings.TrimSpace(clusterSeed) == "" {
		seed := make([]byte, ed25519.SeedSize)
		_, err := crand.Read(seed)
		return seed, err
	}
	material := fmt.Sprintf("consensus-key:%s:%s:%d:%d:%d:%d", purpose, clusterSeed, domain.DeploymentVersion, domain.ConfigID, domain.Epoch, domain.Lane)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", material, nodeID)))
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, sum[:])
	return seed, nil
}

func genesisVRFScalar(seed []byte) kyber.Scalar {
	return genesisVRFSuite.Scalar().Pick(genesisVRFSuite.XOF(seed))
}

func buildP2PMultiaddr(host string, port int, peerID string) (string, error) {
	trimmedHost := strings.TrimSpace(host)
	if trimmedHost == "" {
		return "", fmt.Errorf("base-host is empty")
	}
	if ip := net.ParseIP(trimmedHost); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("/ip4/%s/tcp/%d/p2p/%s", v4.String(), port, peerID), nil
		}
		return "", fmt.Errorf("ipv6 base-host is not supported yet: %s", host)
	}
	return fmt.Sprintf("/dns/%s/tcp/%d/p2p/%s", trimmedHost, port, peerID), nil
}
