package bootstrap

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func deploymentCertificateFixture(t *testing.T) (*GenesisManifest, ed25519.PrivateKey) {
	t.Helper()
	seed := sha256.Sum256([]byte("bootstrap-deployment-authority"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	ids := []uint64{1, 2, 3, 4}
	manifest := &GenesisManifest{
		Version: 1,
		Nodes: []ManifestNode{
			{ID: 1}, {ID: 2}, {ID: 3}, {ID: 4},
		},
		GBCCommittee: &GBCCommitteeManifest{
			Version:          1,
			MemberIDs:        append([]uint64(nil), ids...),
			Faults:           1,
			GenesisDigestHex: hex.EncodeToString(canonicalGBCDigest(ids, 1)),
		},
		DeploymentAuthorities: []DeploymentAuthorityManifest{{
			KeyID:        "bootstrap-authority",
			PublicKeyHex: hex.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
		}},
	}
	certificate := &DeploymentFaultCertificate{
		DeploymentVersion: 1,
		ConfigVersion:     1,
		GlobalIdentities:  append([]uint64(nil), ids...),
		GlobalBudget:      1,
		Pipelines: []PipelineFaultManifest{
			{InstanceID: 0, MemberIDs: append([]uint64(nil), ids...), Budget: FaultBudgetManifest{Value: 1, Version: 1}},
			{InstanceID: 1, MemberIDs: append([]uint64(nil), ids...), Budget: FaultBudgetManifest{Value: 1, Version: 1}},
		},
		GBCIdentities: append([]uint64(nil), ids...),
		GBCBudget:     1,
	}
	if err := SealDeploymentFaultCertificate(certificate, "bootstrap-authority", privateKey); err != nil {
		t.Fatalf("seal deployment certificate fixture: %v", err)
	}
	manifest.DeploymentFaultCertificate = certificate
	return manifest, privateKey
}

func TestBuildDeploymentFaultCertificateAcceptsSignedAuthorityInput(t *testing.T) {
	manifest, _ := deploymentCertificateFixture(t)
	certificate, err := manifest.BuildDeploymentFaultCertificate()
	if err != nil {
		t.Fatalf("valid signed deployment certificate rejected: %v", err)
	}
	if certificate.ConfigVersion != 1 || certificate.GlobalBudget != 1 || len(certificate.Pipelines) != 2 {
		t.Fatalf("verified certificate lost authority fields: %+v", certificate)
	}
}

func TestBuildDeploymentFaultCertificateRejectsWrongIssuerDigestAndSignature(t *testing.T) {
	t.Run("wrong issuer", func(t *testing.T) {
		manifest, privateKey := deploymentCertificateFixture(t)
		certificate := *manifest.DeploymentFaultCertificate
		if err := SealDeploymentFaultCertificate(&certificate, "untrusted-authority", privateKey); err != nil {
			t.Fatalf("reseal wrong-issuer fixture: %v", err)
		}
		manifest.DeploymentFaultCertificate = &certificate
		if _, err := manifest.BuildDeploymentFaultCertificate(); err == nil {
			t.Fatal("certificate from an untrusted issuer must be rejected")
		}
	})

	t.Run("tampered digest", func(t *testing.T) {
		manifest, _ := deploymentCertificateFixture(t)
		manifest.DeploymentFaultCertificate.CanonicalDigestHex = strings.Repeat("00", sha256.Size)
		if _, err := manifest.BuildDeploymentFaultCertificate(); err == nil {
			t.Fatal("tampered canonical digest must be rejected")
		}
	})

	t.Run("tampered signature", func(t *testing.T) {
		manifest, _ := deploymentCertificateFixture(t)
		signature, err := hex.DecodeString(manifest.DeploymentFaultCertificate.SignatureHex)
		if err != nil {
			t.Fatalf("decode signature fixture: %v", err)
		}
		signature[0] ^= 0xff
		manifest.DeploymentFaultCertificate.SignatureHex = hex.EncodeToString(signature)
		if _, err := manifest.BuildDeploymentFaultCertificate(); err == nil {
			t.Fatal("tampered deployment signature must be rejected")
		}
	})
}

func TestSealDeploymentFaultCertificateRejectsVersionAndIdentityMismatches(t *testing.T) {
	manifest, privateKey := deploymentCertificateFixture(t)

	wrongVersion := *manifest.DeploymentFaultCertificate
	wrongVersion.CanonicalDigestHex = ""
	wrongVersion.SignatureHex = ""
	wrongVersion.ConfigVersion = 2
	if err := SealDeploymentFaultCertificate(&wrongVersion, "bootstrap-authority", privateKey); err == nil {
		t.Fatal("pipeline budgets not bound to the certificate config version must be rejected")
	}

	duplicate := *manifest.DeploymentFaultCertificate
	duplicate.CanonicalDigestHex = ""
	duplicate.SignatureHex = ""
	duplicate.GlobalIdentities = []uint64{1, 1, 2, 3, 4}
	if err := SealDeploymentFaultCertificate(&duplicate, "bootstrap-authority", privateKey); err == nil {
		t.Fatal("duplicate global identities must be rejected")
	}

	zeroDeployment := *manifest.DeploymentFaultCertificate
	zeroDeployment.CanonicalDigestHex = ""
	zeroDeployment.SignatureHex = ""
	zeroDeployment.DeploymentVersion = 0
	if err := SealDeploymentFaultCertificate(&zeroDeployment, "bootstrap-authority", privateKey); err == nil {
		t.Fatal("zero deployment version must be rejected")
	}
}

func TestCertifiedDeploymentRejectsWeightedIdentityQuorum(t *testing.T) {
	manifest, _ := deploymentCertificateFixture(t)
	for i := range manifest.Nodes {
		manifest.Nodes[i].IsActive = true
		manifest.Nodes[i].Power = 1
	}
	if err := validateCertifiedUnitVotingPower(manifest.Nodes); err != nil {
		t.Fatalf("unit-power certified membership rejected: %v", err)
	}
	manifest.Nodes[2].Power = 10
	if err := validateCertifiedUnitVotingPower(manifest.Nodes); err == nil {
		t.Fatal("identity-count fault certificate accepted a weighted-power membership")
	}
}
