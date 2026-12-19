package crypto

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"evolvbft/evolvbft/types"
)

func fileSignerHandoffStatement(oldDomain types.SigningDomain) types.HandoffFenceStatement {
	newDomain := oldDomain
	newDomain.ConfigID++
	newDomain.Epoch++
	digest := sha256.Sum256([]byte("file-signer/handoff-evidence"))
	return types.HandoffFenceStatement{
		TransitionVersion:        2,
		ActivationRank:           11,
		ActivationHeight:         41,
		ClosingHeight:            40,
		OldConfigID:              oldDomain.ConfigID,
		NewConfigID:              newDomain.ConfigID,
		OldDomain:                oldDomain,
		NewDomain:                newDomain,
		TransitionDigest:         append([]byte(nil), digest[:]...),
		ClosingQCDigest:          append([]byte(nil), digest[:]...),
		GBCPayloadDigest:         append([]byte(nil), digest[:]...),
		GBCCertificateDigest:     append([]byte(nil), digest[:]...),
		StateRoot:                append([]byte(nil), digest[:]...),
		SnapshotSetDigest:        append([]byte(nil), digest[:]...),
		AuthorityStateDigest:     append([]byte(nil), digest[:]...),
		TargetValidatorSetDigest: append([]byte(nil), digest[:]...),
	}
}

func fileSignerHandoffRecord(statement types.HandoffFenceStatement) types.HandoffFenceRecord {
	digest := types.HandoffFenceStatementDigest(statement)
	return types.HandoffFenceRecord{
		OldDomain:         statement.OldDomain,
		TransitionVersion: statement.TransitionVersion,
		ActivationRank:    statement.ActivationRank,
		ClosingHeight:     statement.ClosingHeight,
		StatementDigest:   append([]byte(nil), digest[:]...),
	}
}

func fileSignerPrivateKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func writeSignerBundle(t *testing.T, entries []FileConsensusSignerEntry) string {
	t.Helper()
	payload, err := json.Marshal(FileConsensusSignerBundle{FormatVersion: fileConsensusSignerBundleVersion, Signers: entries})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "consensus-signers.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileConsensusSignerProviderRequiresExactIdentityDomainAndPublicKey(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 3}
	privateKey := fileSignerPrivateKey("file-signer/exact")
	path := writeSignerBundle(t, []FileConsensusSignerEntry{{
		IdentityID:    7,
		Domain:        domain,
		PrivateKeyHex: hex.EncodeToString(privateKey),
	}})
	provider, err := NewFileConsensusSignerProvider(path)
	if err != nil {
		t.Fatal(err)
	}
	expected := privateKey.Public().(ed25519.PublicKey)
	signer, err := provider.SignerFor(7, domain, expected)
	if err != nil {
		t.Fatal(err)
	}
	if signer.IdentityID() != 7 || signer.Domain() != domain {
		t.Fatal("file signer provider returned the wrong signer")
	}
	wrongKey := fileSignerPrivateKey("file-signer/wrong").Public().(ed25519.PublicKey)
	if _, err := provider.SignerFor(7, domain, wrongKey); err == nil {
		t.Fatal("certified public-key substitution must be rejected")
	}
	staleDomain := domain
	staleDomain.ConfigID--
	staleDomain.Epoch--
	if _, err := provider.SignerFor(7, staleDomain, expected); err == nil {
		t.Fatal("stale-domain signer lookup must fail")
	}
}

func TestFileConsensusSignerProviderRejectsCrossDomainKeyReuse(t *testing.T) {
	privateKey := fileSignerPrivateKey("file-signer/reused")
	domainA := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	domainB := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 1}
	path := writeSignerBundle(t, []FileConsensusSignerEntry{
		{IdentityID: 1, Domain: domainA, PrivateKeyHex: hex.EncodeToString(privateKey)},
		{IdentityID: 1, Domain: domainB, PrivateKeyHex: hex.EncodeToString(privateKey)},
	})
	if _, err := NewFileConsensusSignerProvider(path); err == nil {
		t.Fatal("one Ed25519 key must not span signing domains")
	}
}

func TestFileConsensusSignerProviderRejectsMalformedOrTrailingBundle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad-signers.json")
	if err := os.WriteFile(path, []byte(`{"format_version":1,"signers":[]}{} `), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileConsensusSignerProvider(path); err == nil {
		t.Fatal("malformed or trailing signer bundle must fail closed")
	}
}

func TestFileConsensusSignerProviderReloadsAtomicallyProvisionedSuccessor(t *testing.T) {
	domain1 := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	domain2 := types.SigningDomain{DeploymentVersion: 1, ConfigID: 2, Epoch: 2, Lane: 0}
	key1 := fileSignerPrivateKey("file-signer/config-1")
	key2 := fileSignerPrivateKey("file-signer/config-2")
	dir := t.TempDir()
	path := filepath.Join(dir, "consensus-signers.json")
	write := func(target string, entries []FileConsensusSignerEntry) {
		payload, err := json.Marshal(FileConsensusSignerBundle{FormatVersion: fileConsensusSignerBundleVersion, Signers: entries})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, payload, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entries1 := []FileConsensusSignerEntry{{IdentityID: 7, Domain: domain1, PrivateKeyHex: hex.EncodeToString(key1)}}
	write(path, entries1)
	provider, err := NewFileConsensusSignerProvider(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.SignerFor(7, domain2, key2.Public().(ed25519.PublicKey)); err == nil {
		t.Fatal("unprovisioned successor signer unexpectedly resolved")
	}
	replacement := filepath.Join(dir, "consensus-signers.next")
	write(replacement, append(entries1, FileConsensusSignerEntry{IdentityID: 7, Domain: domain2, PrivateKeyHex: hex.EncodeToString(key2)}))
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	signer, err := provider.SignerFor(7, domain2, key2.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("atomically provisioned successor signer was not reloaded: %v", err)
	}
	if signer.Domain() != domain2 {
		t.Fatalf("resolved wrong successor domain: %+v", signer.Domain())
	}
}

func TestDurableSignerFenceIsVisibleAcrossProviders(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 7, Epoch: 7, Lane: 3}
	privateKey := fileSignerPrivateKey("file-signer/shared-fence")
	bundlePath := writeSignerBundle(t, []FileConsensusSignerEntry{{
		IdentityID:    9,
		Domain:        domain,
		PrivateKeyHex: hex.EncodeToString(privateKey),
	}})
	fencePath := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	providerA, err := NewDurableFileConsensusSignerProvider(bundlePath, fencePath)
	if err != nil {
		t.Fatal(err)
	}
	providerB, err := NewDurableFileConsensusSignerProvider(bundlePath, fencePath)
	if err != nil {
		t.Fatal(err)
	}
	expected := privateKey.Public().(ed25519.PublicKey)
	signerA, err := providerA.SignerFor(9, domain, expected)
	if err != nil {
		t.Fatal(err)
	}
	signerB, err := providerB.SignerFor(9, domain, expected)
	if err != nil {
		t.Fatal(err)
	}
	fencer, ok := signerA.(HandoffFenceSigner)
	if !ok {
		t.Fatal("durable signer does not implement the handoff fence contract")
	}
	if _, err := fencer.FenceAndSign(fileSignerHandoffStatement(domain)); err != nil {
		t.Fatalf("fence predecessor signer: %v", err)
	}
	if _, err := signerB.Sign(types.SigningPurposeVote, []byte("post-fence vote")); err == nil {
		t.Fatal("a signer resolved through another provider released an old-domain vote after the durable fence")
	}
}

func TestHandoffFenceStoreLinearizesActiveSignAndFence(t *testing.T) {
	domain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 5, Epoch: 5, Lane: 1}
	statement := fileSignerHandoffStatement(domain)
	record := fileSignerHandoffRecord(statement)
	store := NewMemoryHandoffFenceStore()
	signStarted := make(chan struct{})
	releaseSign := make(chan struct{})
	signDone := make(chan error, 1)
	go func() {
		_, err := store.SignIfUnfenced(domain, func() (types.DomainSignature, error) {
			close(signStarted)
			<-releaseSign
			return types.DomainSignature{SignerID: 9, Domain: domain, Purpose: types.SigningPurposeVote}, nil
		})
		signDone <- err
	}()
	<-signStarted
	fenceDone := make(chan error, 1)
	go func() {
		_, err := store.FenceAndSign(record, func() (types.DomainSignature, error) {
			return types.DomainSignature{SignerID: 9, Domain: domain, Purpose: types.SigningPurposeHandoffFence}, nil
		})
		fenceDone <- err
	}()
	select {
	case err := <-fenceDone:
		t.Fatalf("fence bypassed the in-flight active-sign linearization point: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseSign)
	if err := <-signDone; err != nil {
		t.Fatalf("pre-fence active signature failed: %v", err)
	}
	if err := <-fenceDone; err != nil {
		t.Fatalf("fence after active signature failed: %v", err)
	}
	if _, err := store.SignIfUnfenced(domain, func() (types.DomainSignature, error) {
		return types.DomainSignature{}, nil
	}); err == nil {
		t.Fatal("active signing remained enabled after the linearized fence")
	}
}

func TestDurableSignerRecoversTornFenceTailBeforeAppending(t *testing.T) {
	domainA := types.SigningDomain{DeploymentVersion: 1, ConfigID: 3, Epoch: 3, Lane: 0}
	domainB := types.SigningDomain{DeploymentVersion: 1, ConfigID: 8, Epoch: 8, Lane: 1}
	keyA := fileSignerPrivateKey("file-signer/torn-a")
	keyB := fileSignerPrivateKey("file-signer/torn-b")
	bundlePath := writeSignerBundle(t, []FileConsensusSignerEntry{
		{IdentityID: 4, Domain: domainA, PrivateKeyHex: hex.EncodeToString(keyA)},
		{IdentityID: 4, Domain: domainB, PrivateKeyHex: hex.EncodeToString(keyB)},
	})
	fencePath := filepath.Join(t.TempDir(), "handoff", "fence.journal")
	first, err := NewDurableFileConsensusSignerProvider(bundlePath, fencePath)
	if err != nil {
		t.Fatal(err)
	}
	signerA, err := first.SignerFor(4, domainA, keyA.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signerA.(HandoffFenceSigner).FenceAndSign(fileSignerHandoffStatement(domainA)); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(fencePath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"version":1,"sequence":2,"record":`)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := NewDurableFileConsensusSignerProvider(bundlePath, fencePath)
	if err != nil {
		t.Fatalf("reload did not truncate a torn final fence frame: %v", err)
	}
	signerB, err := second.SignerFor(4, domainB, keyB.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signerB.(HandoffFenceSigner).FenceAndSign(fileSignerHandoffStatement(domainB)); err != nil {
		t.Fatalf("append after torn-tail recovery: %v", err)
	}
	restarted, err := NewDurableFileConsensusSignerProvider(bundlePath, fencePath)
	if err != nil {
		t.Fatalf("second restart rejected the recovered journal: %v", err)
	}
	records, err := restarted.HandoffFenceStore().LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("recovered handoff fence history has %d records, want 2", len(records))
	}
}
