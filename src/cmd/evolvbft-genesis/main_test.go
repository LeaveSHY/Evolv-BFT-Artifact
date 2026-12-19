package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"evolvbft/evolvbft/types"
)

func TestDeriveDomainSeedBindsIdentityAndFullDomain(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 9, ConfigID: 8, Epoch: 7, Lane: 6}
	first, err := deriveDomainSeed("cluster-seed", 1, domain, "data")
	if err != nil {
		t.Fatalf("derive first seed: %v", err)
	}
	repeated, err := deriveDomainSeed("cluster-seed", 1, domain, "data")
	if err != nil {
		t.Fatalf("derive repeated seed: %v", err)
	}
	otherIdentity, err := deriveDomainSeed("cluster-seed", 2, domain, "data")
	if err != nil {
		t.Fatalf("derive other identity seed: %v", err)
	}
	otherLane, err := deriveDomainSeed("cluster-seed", 1, types.SigningDomain{DeploymentVersion: 9, ConfigID: 8, Epoch: 7, Lane: 5}, "data")
	if err != nil {
		t.Fatalf("derive other lane seed: %v", err)
	}
	if !bytes.Equal(first, repeated) {
		t.Fatal("deterministic test seed was not reproducible")
	}
	if bytes.Equal(first, otherIdentity) {
		t.Fatal("two identities derived the same domain private-key seed")
	}
	if bytes.Equal(first, otherLane) {
		t.Fatal("two signing domains derived the same private-key seed")
	}
}

func TestBuildP2PMultiaddr_IPv4(t *testing.T) {
	got, err := buildP2PMultiaddr("127.0.0.1", 8080, "12D3KooWtest")
	if err != nil {
		t.Fatalf("build p2p multiaddr: %v", err)
	}
	want := "/ip4/127.0.0.1/tcp/8080/p2p/12D3KooWtest"
	if got != want {
		t.Fatalf("unexpected multiaddr: %s", got)
	}
}

func TestBuildP2PMultiaddr_DNS(t *testing.T) {
	got, err := buildP2PMultiaddr(" localhost ", 8080, "12D3KooWtest")
	if err != nil {
		t.Fatalf("build p2p multiaddr: %v", err)
	}
	want := "/dns/localhost/tcp/8080/p2p/12D3KooWtest"
	if got != want {
		t.Fatalf("unexpected multiaddr: %s", got)
	}
}

func TestBuildP2PMultiaddr_RejectsIPv6(t *testing.T) {
	if _, err := buildP2PMultiaddr("::1", 8080, "12D3KooWtest"); err == nil {
		t.Fatalf("expected ipv6 base-host to be rejected")
	}
}

func TestBuildP2PMultiaddr_RejectsEmptyHost(t *testing.T) {
	if _, err := buildP2PMultiaddr("   ", 8080, "12D3KooWtest"); err == nil {
		t.Fatalf("expected empty base-host to be rejected")
	}
}

func TestDeploymentAuthoritySeedIsIndependentUnlessExplicitlyRequested(t *testing.T) {
	first, err := deriveDeploymentAuthoritySeed("")
	if err != nil {
		t.Fatalf("derive random deployment authority seed: %v", err)
	}
	second, err := deriveDeploymentAuthoritySeed("")
	if err != nil {
		t.Fatalf("derive second random deployment authority seed: %v", err)
	}
	if len(first) != ed25519.SeedSize || len(second) != ed25519.SeedSize {
		t.Fatalf("unexpected random authority seed sizes: %d and %d", len(first), len(second))
	}
	if bytes.Equal(first, second) {
		t.Fatal("independent random authority seeds unexpectedly match")
	}

	deterministicA, err := deriveDeploymentAuthoritySeed("explicit-test-authority")
	if err != nil {
		t.Fatalf("derive deterministic deployment authority seed: %v", err)
	}
	deterministicB, err := deriveDeploymentAuthoritySeed(" explicit-test-authority ")
	if err != nil {
		t.Fatalf("derive trimmed deterministic deployment authority seed: %v", err)
	}
	if !bytes.Equal(deterministicA, deterministicB) {
		t.Fatal("explicit deterministic authority seed is not stable")
	}
}

func TestCertifiedKeyGenerationRejectsPredictableSeeds(t *testing.T) {
	for _, testCase := range []struct {
		clusterSeed   string
		authoritySeed string
	}{
		{clusterSeed: "public-date-seed"},
		{authoritySeed: "public-authority-seed"},
		{clusterSeed: "public-date-seed", authoritySeed: "public-authority-seed"},
	} {
		if err := validateKeyGenerationMode(testCase.clusterSeed, testCase.authoritySeed, false); err == nil {
			t.Fatalf("certified key generation accepted predictable seeds: %#v", testCase)
		}
	}
	if err := validateKeyGenerationMode("", "", false); err != nil {
		t.Fatalf("crypto/rand production mode rejected: %v", err)
	}
	if err := validateKeyGenerationMode("local-test", "", true); err != nil {
		t.Fatalf("explicit test-only deterministic mode rejected: %v", err)
	}
	if err := validateKeyGenerationMode("", "", true); err == nil {
		t.Fatal("test-only deterministic mode without a seed should be rejected")
	}
}

func TestPersistDeploymentAuthorityPrivateKeyIsPrivateAndNeverOverwrites(t *testing.T) {
	seed, err := deriveDeploymentAuthoritySeed("persist-test-authority")
	if err != nil {
		t.Fatalf("derive deployment authority seed: %v", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	path := filepath.Join(t.TempDir(), "deployment-authority.key")
	if err := persistDeploymentAuthorityPrivateKey(path, privateKey); err != nil {
		t.Fatalf("persist deployment authority private key: %v", err)
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read deployment authority private key: %v", err)
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(payload)))
	if err != nil {
		t.Fatalf("decode persisted deployment authority private key: %v", err)
	}
	if !bytes.Equal(decoded, privateKey) {
		t.Fatal("persisted deployment authority private key changed")
	}
	if err := persistDeploymentAuthorityPrivateKey(path, privateKey); err == nil {
		t.Fatal("expected existing deployment authority private key to be protected from overwrite")
	}
}

func TestResolveCertifiedBudgetRequiresExplicitAuthorityInput(t *testing.T) {
	if _, err := resolveCertifiedBudget(-1, 4, "global"); err == nil {
		t.Fatal("expected omitted authority-certified budget to fail closed")
	}
	if _, err := resolveCertifiedBudget(-2, 4, "global"); err == nil {
		t.Fatal("expected negative authority-certified budget to fail closed")
	}
	budget, err := resolveCertifiedBudget(1, 4, "global")
	if err != nil {
		t.Fatalf("explicit valid budget rejected: %v", err)
	}
	if budget != 1 {
		t.Fatalf("explicit budget changed: got %d, want 1", budget)
	}
}

func TestResolveCertifiedBudgetRejectsUnsafeExplicitContract(t *testing.T) {
	if _, err := resolveCertifiedBudget(2, 4, "GBC"); err == nil {
		t.Fatal("expected 4 identities with f=2 to violate 3f+1")
	}
	if budget, err := resolveCertifiedBudget(0, 1, "GBC"); err != nil || budget != 0 {
		t.Fatalf("single-member f=0 contract rejected: budget=%d err=%v", budget, err)
	}
}
