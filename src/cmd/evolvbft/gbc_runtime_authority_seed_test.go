package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/gbc"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

func TestRuntimeAuthoritySeedInstallationAcrossChildProcessRestart(t *testing.T) {
	if os.Getenv("EVOLVBFT_RUNTIME_AUTHORITY_SEED_CHILD") != "" {
		runRuntimeAuthoritySeedChildProcess(t)
		return
	}

	fixture := runtimeAuthoritySeedChildFixture(t)
	testDir := t.TempDir()
	statePath := filepath.Join(testDir, "gbc", "state.jsonl")
	bundlePath := filepath.Join(testDir, "authority-seeds.json")
	payload, err := json.Marshal([]gbc.CertifiedRotationAuthoritySeedV1{fixture.certified})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"install", "commit", "restart"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestRuntimeAuthoritySeedInstallationAcrossChildProcessRestart$", "-test.v")
		cmd.Env = append(os.Environ(),
			"EVOLVBFT_RUNTIME_AUTHORITY_SEED_CHILD="+mode,
			"EVOLVBFT_RUNTIME_AUTHORITY_SEED_STATE="+statePath,
			"EVOLVBFT_RUNTIME_AUTHORITY_SEED_BUNDLE="+bundlePath,
		)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child-process %s failed: %v\n%s", mode, err, output)
		}
	}
	store, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load state after child-process restart: state=%+v err=%v", state, err)
	}
	if len(state.RotationAuthoritySeeds) != 1 || len(state.CommittedEntries) != 1 {
		t.Fatalf("child-process restart changed durable prefix: seeds=%d entries=%d", len(state.RotationAuthoritySeeds), len(state.CommittedEntries))
	}
}

func runRuntimeAuthoritySeedChildProcess(t *testing.T) {
	t.Helper()
	statePath := os.Getenv("EVOLVBFT_RUNTIME_AUTHORITY_SEED_STATE")
	bundlePath := os.Getenv("EVOLVBFT_RUNTIME_AUTHORITY_SEED_BUNDLE")
	mode := os.Getenv("EVOLVBFT_RUNTIME_AUTHORITY_SEED_CHILD")
	if statePath == "" || bundlePath == "" {
		t.Fatal("runtime authority seed child is missing state or bundle path")
	}
	fixture := runtimeAuthoritySeedChildFixture(t)
	seeds, err := loadRuntimeRotationAuthoritySeeds(bundlePath)
	if err != nil {
		t.Fatalf("child %s load authority seed bundle: %v", mode, err)
	}
	if len(seeds) != 1 || !reflect.DeepEqual(seeds[0], fixture.seed) {
		t.Fatalf("child %s loaded an unexpected authority seed: %+v", mode, seeds)
	}
	store, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatalf("child %s open state store: %v", mode, err)
	}
	config := gbc.NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1,
		Committee: &fixture.committee, VerifyFunc: runtimePseudoVerifier,
	}
	node, err := gbc.NewNodeWithStateStore(config, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatalf("child %s restore node: %v", mode, err)
	}
	switch mode {
	case "install":
		if err := installRawRuntimeAuthoritySeedsForTest(node, store, seeds); err != nil {
			t.Fatalf("child install authority seed: %v", err)
		}
	case "commit":
		state, err := store.Load()
		if err != nil || state == nil {
			t.Fatalf("child commit load state: state=%+v err=%v", state, err)
		}
		state.CommittedEntries = []gbc.Entry{fixture.entry}
		state.Committees = append(state.Committees, gbc.PersistedCommittee{
			Version: fixture.nextCommittee.Version, MemberIDs: append([]uint64(nil), fixture.nextCommittee.MemberIDs...), Faults: fixture.nextCommittee.Faults,
			Quorum: fixture.nextCommittee.Quorum, GenesisDigestHex: fmt.Sprintf("%x", fixture.nextCommittee.GenesisDigest),
		})
		state.CurrentCommitteeVersion = fixture.nextCommittee.Version
		if err := store.Save(*state); err != nil {
			t.Fatalf("child commit persist rotation: %v", err)
		}
	case "restart":
		if err := installRawRuntimeAuthoritySeedsForTest(node, store, seeds); err != nil {
			t.Fatalf("child restart replay authority seed: %v", err)
		}
		state, err := store.Load()
		if err != nil || state == nil || len(state.RotationAuthoritySeeds) != 1 || len(state.CommittedEntries) != 1 {
			t.Fatalf("child restart rewrote durable state: state=%+v err=%v", state, err)
		}
	default:
		t.Fatalf("unknown runtime authority seed child mode %q", mode)
	}
}

type runtimeAuthoritySeedChildFixtureData struct {
	committee     gbc.GBCCommitteeConfig
	nextCommittee gbc.GBCCommitteeConfig
	entry         gbc.Entry
	seed          gbc.RotationAuthoritySeedV1
	certified     gbc.CertifiedRotationAuthoritySeedV1
	registry      *ebcrypto.KeyRegistry
}

func runtimeAuthoritySeedChildFixture(t *testing.T) runtimeAuthoritySeedChildFixtureData {
	t.Helper()
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := gbc.NewCommitteeConfig(committee.Version+1, committee.MemberIDs, committee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := gbc.NewCommitteeRotationRecord(committee, nextCommittee.MemberIDs, nextCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := rotation.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	entry := gbc.Entry{
		Height: 1, DeploymentVersion: 1, Epoch: 1, Type: gbc.EntryCommitteeRotation,
		Payload: payload, CommitteeVersion: committee.Version, Lane: gbc.GBCLane,
	}
	entryDigest, err := gbc.EntryDigestForDomain(entry.Height, entry.View, entry.Type, entry.Payload, types.SigningDomain{
		DeploymentVersion: 1, ConfigID: committee.Version, Epoch: 1, Lane: gbc.GBCLane,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: committee.Version, Epoch: 1, Lane: gbc.GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: nextCommittee.Version, Epoch: 1, Lane: gbc.GBCLane}
	registry := ebcrypto.NewKeyRegistry(nil)
	signers := make(map[uint64]ebcrypto.ConsensusSigner, len(committee.MemberIDs))
	for _, signerID := range committee.MemberIDs {
		keySeed := sha256.Sum256([]byte(fmt.Sprintf("runtime-child-key-%d", signerID)))
		privateKey := ed25519.NewKeyFromSeed(keySeed[:])
		if err := registry.InstallGenesis(signerID, oldDomain, privateKey.Public().(ed25519.PublicKey)); err != nil {
			t.Fatal(err)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(signerID, oldDomain, privateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		signers[signerID] = signer
	}
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.Attestations = append(entry.Attestations, gbc.Attestation{SignerID: signerID, Phase: gbc.AttestationPrepare, Signature: runtimePseudoSignature(signerID, entryDigest)})
	}
	commitDigest := runtimeCommitDigestForEntry(t, entry)
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.CommitAttestations = append(entry.CommitAttestations, gbc.Attestation{SignerID: signerID, Phase: gbc.AttestationCommit, Signature: runtimePseudoSignature(signerID, commitDigest)})
	}
	_, prefix, err := gbc.CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	digestBytes := func(label string) []byte {
		digest := sha256.Sum256([]byte(label))
		return digest[:]
	}
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion: nextCommittee.Version, OldConfigID: committee.Version, NewConfigID: nextCommittee.Version,
		OldDomain: oldDomain, NewDomain: newDomain,
		TransitionDigest: digestBytes("child-transition"), CommittedHeight: 0,
		CommittedBlockHash: digestBytes("child-block"), StateRoot: digestBytes("child-root"),
		SnapshotStart: 0, SnapshotEnd: 0, SnapshotDigest: digestBytes("child-snapshot"),
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...), TargetIdentity: committee.MemberIDs[0],
		RequestID: digestBytes("child-request"), OldMembers: append([]uint64(nil), committee.MemberIDs...), ExpectedQuorum: committee.Quorum,
	}
	query := gbc.CommitteeRotationAuthorityQuery{
		EntryDigest: entryDigest[:], EntryHeight: entry.Height, PredecessorHeight: 0,
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...), OldCommitteeVersion: committee.Version,
		NewCommitteeVersion: nextCommittee.Version, NewCommitteeDigest: append([]byte(nil), nextCommittee.GenesisDigest...), TargetIdentity: committee.MemberIDs[0],
	}
	seed, err := gbc.PrepareRotationAuthoritySeedV1(query, context)
	if err != nil {
		t.Fatal(err)
	}
	seedSigningBytes, err := gbc.RotationAuthoritySeedV1SigningBytes(seed)
	if err != nil {
		t.Fatal(err)
	}
	seedSignatures := make([]types.DomainSignature, 0, committee.Quorum)
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		signature, signErr := signers[signerID].Sign(types.SigningPurposeRotationAuthoritySeed, seedSigningBytes)
		if signErr != nil {
			t.Fatal(signErr)
		}
		seedSignatures = append(seedSignatures, signature)
	}
	certified, err := gbc.NewCertifiedRotationAuthoritySeedV1(seed, seedSignatures)
	if err != nil {
		t.Fatal(err)
	}
	runtimeSeed, err := certified.RuntimeSeed()
	if err != nil {
		t.Fatal(err)
	}
	return runtimeAuthoritySeedChildFixtureData{committee: committee, nextCommittee: nextCommittee, entry: entry, seed: runtimeSeed, certified: certified, registry: registry}
}

func TestRuntimeInstallsPreRotationAuthoritySeedsBeforeFirstRotation(t *testing.T) {
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	oldVersion := committee.Version
	newVersion := oldVersion + 1
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: oldVersion, Epoch: 1, Lane: gbc.GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: newVersion, Epoch: 1, Lane: gbc.GBCLane}
	_, prefix, err := gbc.CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	entryDigest := sha256.Sum256([]byte("runtime-seed-entry"))
	newCommitteeDigest := sha256.Sum256([]byte("runtime-seed-successor"))
	digestBytes := func(label string) []byte {
		digest := sha256.Sum256([]byte(label))
		return digest[:]
	}
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion: newVersion, OldConfigID: oldVersion, NewConfigID: newVersion,
		OldDomain: oldDomain, NewDomain: newDomain,
		TransitionDigest: digestBytes("runtime-seed-transition"),
		CommittedHeight:  0, CommittedBlockHash: digestBytes("runtime-seed-committed-block"),
		StateRoot:     digestBytes("runtime-seed-state-root"),
		SnapshotStart: 0, SnapshotEnd: 0, SnapshotDigest: digestBytes("runtime-seed-snapshot"),
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...),
		TargetIdentity:          1, RequestID: digestBytes("runtime-seed-request"),
		OldMembers: append([]uint64(nil), committee.MemberIDs...), ExpectedQuorum: committee.Quorum,
	}
	query := gbc.CommitteeRotationAuthorityQuery{
		EntryDigest: entryDigest[:], EntryHeight: 1, PredecessorHeight: 0,
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...),
		OldCommitteeVersion:     oldVersion, NewCommitteeVersion: newVersion,
		NewCommitteeDigest: newCommitteeDigest[:], TargetIdentity: 1,
	}
	seed, err := gbc.PrepareRotationAuthoritySeedV1(query, context)
	if err != nil {
		t.Fatalf("prepare seed: %v", err)
	}
	store := gbc.NewMemoryNodeStateStore()
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1, Committee: &committee,
	}, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatalf("construct runtime node: %v", err)
	}
	if err := installRawRuntimeAuthoritySeedsForTest(node, store, []gbc.RotationAuthoritySeedV1{seed}); err != nil {
		t.Fatalf("install runtime seed: %v", err)
	}
	provider := gbc.NewDurableStateSyncAuthorityProvider(store)
	resolved, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil {
		t.Fatalf("resolve installed seed: %v", err)
	}
	if !reflect.DeepEqual(resolved, context) {
		t.Fatalf("runtime seed context mismatch: got=%+v want=%+v", resolved, context)
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsMalformedBundle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	if err := os.WriteFile(path, []byte(`[{"format_version":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted a malformed authority seed bundle")
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsRawUnsignedJSON(t *testing.T) {
	seed, _ := runtimeAuthoritySeedForLoaderTest(t)
	payload, err := json.Marshal([]gbc.RotationAuthoritySeedV1{seed})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted raw unsigned rotation authority seed JSON")
	}
}

func TestRuntimeCertifiedAuthoritySeedLoaderReturnsExplicitEnvelopes(t *testing.T) {
	fixture := runtimeAuthoritySeedChildFixture(t)
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	payload, err := json.Marshal([]gbc.CertifiedRotationAuthoritySeedV1{fixture.certified})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadRuntimeCertifiedRotationAuthoritySeeds(path)
	if err != nil {
		t.Fatalf("valid certified authority bundle was rejected: %v", err)
	}
	if len(loaded) != 1 || !reflect.DeepEqual(loaded[0], fixture.certified) {
		t.Fatalf("explicit certified loader returned %+v, want %+v", loaded, []gbc.CertifiedRotationAuthoritySeedV1{fixture.certified})
	}
}

func TestRuntimeCertifiedAuthoritySeedInstallationVerifiesOldQuorum(t *testing.T) {
	fixture := runtimeAuthoritySeedChildFixture(t)
	bundlePath := filepath.Join(t.TempDir(), "authority-seeds.json")
	payload, err := json.Marshal([]gbc.CertifiedRotationAuthoritySeedV1{fixture.certified})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadRuntimeRotationAuthoritySeeds(bundlePath)
	if err != nil {
		t.Fatalf("valid certified runtime bundle was rejected: %v", err)
	}
	store := gbc.NewMemoryNodeStateStore()
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1,
		Committee: &fixture.committee, KeyRegistry: fixture.registry,
		RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider:   gbc.NewDurableStateSyncAuthorityProvider(store),
	}, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := installRuntimeRotationAuthoritySeedsWithStore(node, store, loaded); err != nil {
		t.Fatalf("valid certified runtime seed was rejected: %v", err)
	}
	state, err := store.Load()
	if err != nil || state == nil || len(state.RotationAuthoritySeeds) != 1 {
		t.Fatalf("valid certified runtime seed was not persisted: state=%+v err=%v", state, err)
	}

	rawStore := gbc.NewMemoryNodeStateStore()
	rawNode, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1,
		Committee: &fixture.committee, KeyRegistry: fixture.registry,
		RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider:   gbc.NewDurableStateSyncAuthorityProvider(rawStore),
	}, gbc.NewChannelTransportSet(1, 8)[0], rawStore)
	if err != nil {
		t.Fatal(err)
	}
	if err := installRuntimeRotationAuthoritySeedsWithStore(rawNode, rawStore, []gbc.RotationAuthoritySeedV1{fixture.certified.Seed}); err == nil {
		t.Fatal("production runtime installer accepted a raw seed without certified provenance")
	}
	rawState, err := rawStore.Load()
	if err != nil || rawState == nil || len(rawState.RotationAuthoritySeeds) != 0 {
		t.Fatalf("raw-seed rejection changed durable state: state=%+v err=%v", rawState, err)
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsEmptyDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted an empty authority seed document")
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsUnknownField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	if err := os.WriteFile(path, []byte(`[{"format_version":1,"unknown":true}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted an authority seed with an unknown JSON field")
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsDuplicateBundleBeforeInstall(t *testing.T) {
	seed, _ := runtimeAuthoritySeedForLoaderTest(t)
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	certified := certifiedRuntimeAuthoritySeedForTest(t, seed)
	payload, err := json.Marshal([]gbc.CertifiedRotationAuthoritySeedV1{certified, certified})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted duplicate authority seeds")
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsConflictingBundleBeforeInstall(t *testing.T) {
	seed, query := runtimeAuthoritySeedForLoaderTest(t)
	conflictingContext := seed.Context
	conflictingContext.StateRoot = append([]byte(nil), seed.Context.StateRoot...)
	conflictingContext.StateRoot[0] ^= 0xff
	conflicting, err := gbc.PrepareRotationAuthoritySeedV1(query, conflictingContext)
	if err != nil {
		t.Fatalf("prepare conflicting authority seed: %v", err)
	}
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	payload, err := json.Marshal([]gbc.CertifiedRotationAuthoritySeedV1{
		certifiedRuntimeAuthoritySeedForTest(t, seed),
		certifiedRuntimeAuthoritySeedForTest(t, conflicting),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted conflicting authority seeds")
	}
}

func TestRuntimeAuthoritySeedLoaderRejectsNullDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	if err := os.WriteFile(path, []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuntimeRotationAuthoritySeeds(path); err == nil {
		t.Fatal("runtime accepted a null authority seed bundle")
	}
}

func TestRuntimeAuthoritySeedLoaderAcceptsExplicitEmptyBundle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority-seeds.json")
	if err := os.WriteFile(path, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	seeds, err := loadRuntimeRotationAuthoritySeeds(path)
	if err != nil {
		t.Fatalf("explicit empty authority seed bundle was rejected: %v", err)
	}
	if len(seeds) != 0 {
		t.Fatalf("explicit empty authority seed bundle returned %d seeds", len(seeds))
	}
}

func TestRuntimeAuthoritySeedInstallationRejectsAlternativeSelectorForSameSlot(t *testing.T) {
	seed, query := runtimeAuthoritySeedForLoaderTest(t)
	alternateQuery := query
	alternateQuery.EntryDigest = digestBytesForRuntimeSeedTest("alternative-entry")
	alternate, err := gbc.PrepareRotationAuthoritySeedV1(alternateQuery, seed.Context)
	if err != nil {
		t.Fatalf("prepare same-slot alternative seed: %v", err)
	}
	store := gbc.NewMemoryNodeStateStore()
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1, Committee: &committee}, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Load()
	if err != nil || before == nil {
		t.Fatalf("load state before same-slot alternative bundle: state=%+v err=%v", before, err)
	}
	if err := installRuntimeRotationAuthoritySeedsWithStore(node, store, []gbc.RotationAuthoritySeedV1{seed, alternate}); err == nil {
		t.Fatal("runtime accepted alternative selectors for one height/target slot")
	}
	after, err := store.Load()
	if err != nil || after == nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("same-slot alternative bundle changed durable state: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestRuntimeAuthoritySeedPathIsContainedByNodeLease(t *testing.T) {
	root := filepath.Join(t.TempDir(), "node-17")
	inside := filepath.Join(root, "gbc", "authority-seeds.json")
	outside := filepath.Join(filepath.Dir(root), "authority-seeds.json")
	if err := validateDurableSafetyPath(root, inside); err != nil {
		t.Fatalf("authority seed path under node lease was rejected: %v", err)
	}
	if err := validateDurableSafetyPath(root, outside); err == nil {
		t.Fatal("authority seed path outside node lease was accepted")
	}
	if err := validateDurableSafetyPath(root, filepath.Join(root, "..", "authority-seeds.json")); err == nil {
		t.Fatal("authority seed traversal path was accepted")
	}
}

func TestRuntimeMissingAuthoritySeedFailsClosedForFirstRotationLookup(t *testing.T) {
	seed, query := runtimeAuthoritySeedForLoaderTest(t)
	missing := filepath.Join(t.TempDir(), "missing-authority-seeds.json")
	loaded, err := loadRuntimeRotationAuthoritySeeds(missing)
	if err != nil {
		t.Fatalf("missing optional authority seed file: %v", err)
	}
	if len(loaded) != 0 || seed.EntryHeight == 0 {
		t.Fatalf("missing seed file unexpectedly supplied authority: loaded=%d", len(loaded))
	}
	store := gbc.NewMemoryNodeStateStore()
	if err := store.Save(gbc.NodeState{}); err != nil {
		t.Fatal(err)
	}
	provider, err := runtimeStateSyncAuthorityProvider(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.ResolveStateSyncAuthorityContext(query); err == nil || !errors.Is(err, gbc.ErrStateSyncAuthorityUnavailable) {
		t.Fatalf("missing seed file did not fail closed at authority lookup: %v", err)
	}
}

func TestRuntimeAuthoritySeedLoaderAppendSurvivesRestart(t *testing.T) {
	seed, query := runtimeAuthoritySeedForLoaderTest(t)
	bundlePath := filepath.Join(t.TempDir(), "authority-seeds.json")
	payload, err := json.Marshal([]gbc.CertifiedRotationAuthoritySeedV1{certifiedRuntimeAuthoritySeedForTest(t, seed)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundlePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadRuntimeRotationAuthoritySeeds(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "gbc", "state.jsonl")
	store, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	node, err := gbc.NewNodeWithStateStore(gbc.NodeConfig{NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1, Committee: &committee}, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := installRawRuntimeAuthoritySeedsForTest(node, store, loaded); err != nil {
		t.Fatal(err)
	}
	restartedStore, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	provider := gbc.NewDurableStateSyncAuthorityProvider(restartedStore)
	resolved, err := provider.ResolveStateSyncAuthorityContext(query)
	if err != nil || !reflect.DeepEqual(resolved, seed.Context) {
		t.Fatalf("runtime seed was not durable across restart: err=%v context=%+v", err, resolved)
	}
}

func TestRuntimeAuthoritySeedInstallationIsIdempotentAcrossRestart(t *testing.T) {
	seed, _ := runtimeAuthoritySeedForLoaderTest(t)
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "gbc", "state.jsonl")
	store, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	config := gbc.NodeConfig{NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1, Committee: &committee}
	node, err := gbc.NewNodeWithStateStore(config, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := installRawRuntimeAuthoritySeedsForTest(node, store, []gbc.RotationAuthoritySeedV1{seed}); err != nil {
		t.Fatalf("first runtime seed installation: %v", err)
	}
	restartedStore, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := gbc.NewNodeWithStateStore(config, gbc.NewChannelTransportSet(1, 8)[0], restartedStore)
	if err != nil {
		t.Fatalf("restart runtime node: %v", err)
	}
	if err := installRawRuntimeAuthoritySeedsForTest(restarted, restartedStore, []gbc.RotationAuthoritySeedV1{seed}); err != nil {
		t.Fatalf("idempotent runtime seed installation after restart: %v", err)
	}
	state, err := restartedStore.Load()
	if err != nil || state == nil {
		t.Fatalf("load state after idempotent restart install: state=%+v err=%v", state, err)
	}
	if len(state.RotationAuthoritySeeds) != 1 {
		t.Fatalf("idempotent restart install changed seed prefix: %+v", state.RotationAuthoritySeeds)
	}
}

func TestRuntimeAuthoritySeedInstallationSkipsExactConsumedSeedAfterRotation(t *testing.T) {
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := gbc.NewCommitteeConfig(committee.Version+1, committee.MemberIDs, committee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := gbc.NewCommitteeRotationRecord(committee, nextCommittee.MemberIDs, nextCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := rotation.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	entry := gbc.Entry{Height: 1, DeploymentVersion: 1, Epoch: 1, Type: gbc.EntryCommitteeRotation, Payload: payload, CommitteeVersion: committee.Version, Lane: gbc.GBCLane}
	entryDigest, err := gbc.EntryDigestForDomain(entry.Height, entry.View, entry.Type, entry.Payload, types.SigningDomain{DeploymentVersion: 1, ConfigID: committee.Version, Epoch: 1, Lane: gbc.GBCLane})
	if err != nil {
		t.Fatal(err)
	}
	prepareDigest := entryDigest
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.Attestations = append(entry.Attestations, gbc.Attestation{SignerID: signerID, Phase: gbc.AttestationPrepare, Signature: runtimePseudoSignature(signerID, prepareDigest)})
	}
	commitDigest := runtimeCommitDigestForEntry(t, entry)
	for _, signerID := range committee.MemberIDs[:committee.Quorum] {
		entry.CommitAttestations = append(entry.CommitAttestations, gbc.Attestation{SignerID: signerID, Phase: gbc.AttestationCommit, Signature: runtimePseudoSignature(signerID, commitDigest)})
	}
	_, prefix, err := gbc.CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	digestBytes := func(label string) []byte {
		digest := sha256.Sum256([]byte(label))
		return digest[:]
	}
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion: nextCommittee.Version, OldConfigID: committee.Version, NewConfigID: nextCommittee.Version,
		OldDomain:        types.SigningDomain{DeploymentVersion: 1, ConfigID: committee.Version, Epoch: 1, Lane: gbc.GBCLane},
		NewDomain:        types.SigningDomain{DeploymentVersion: 1, ConfigID: nextCommittee.Version, Epoch: 1, Lane: gbc.GBCLane},
		TransitionDigest: digestBytes("consumed-transition"), CommittedHeight: 0,
		CommittedBlockHash: digestBytes("consumed-block"), StateRoot: digestBytes("consumed-root"),
		SnapshotStart: 0, SnapshotEnd: 0, SnapshotDigest: digestBytes("consumed-snapshot"),
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...), TargetIdentity: committee.MemberIDs[0],
		RequestID: digestBytes("consumed-request"), OldMembers: append([]uint64(nil), committee.MemberIDs...), ExpectedQuorum: committee.Quorum,
	}
	query := gbc.CommitteeRotationAuthorityQuery{
		EntryDigest: entryDigest[:], EntryHeight: entry.Height, PredecessorHeight: 0,
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...), OldCommitteeVersion: committee.Version,
		NewCommitteeVersion: nextCommittee.Version, NewCommitteeDigest: append([]byte(nil), nextCommittee.GenesisDigest...), TargetIdentity: committee.MemberIDs[0],
	}
	seed, err := gbc.PrepareRotationAuthoritySeedV1(query, context)
	if err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(t.TempDir(), "gbc", "state.jsonl")
	store, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	config := gbc.NodeConfig{NodeID: 99, Observer: true, DeploymentVersion: 1, Epoch: 1, Committee: &committee, VerifyFunc: runtimePseudoVerifier}
	node, err := gbc.NewNodeWithStateStore(config, gbc.NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	if err := installRawRuntimeAuthoritySeedsForTest(node, store, []gbc.RotationAuthoritySeedV1{seed}); err != nil {
		t.Fatalf("install pre-rotation seed: %v", err)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load pre-rotation state: state=%+v err=%v", state, err)
	}
	state.CommittedEntries = []gbc.Entry{entry}
	state.Committees = append(state.Committees, gbc.PersistedCommittee{
		Version: nextCommittee.Version, MemberIDs: append([]uint64(nil), nextCommittee.MemberIDs...), Faults: nextCommittee.Faults,
		Quorum: nextCommittee.Quorum, GenesisDigestHex: fmt.Sprintf("%x", nextCommittee.GenesisDigest),
	})
	state.CurrentCommitteeVersion = nextCommittee.Version
	if err := store.Save(*state); err != nil {
		t.Fatalf("persist consumed rotation state: %v", err)
	}
	restartedStore, err := gbc.NewFileNodeStateStore(statePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := gbc.NewNodeWithStateStore(config, gbc.NewChannelTransportSet(1, 8)[0], restartedStore)
	if err != nil {
		t.Fatalf("fresh node failed to restore committed rotation: %v", err)
	}
	if err := installRawRuntimeAuthoritySeedsForTest(restarted, restartedStore, []gbc.RotationAuthoritySeedV1{seed}); err != nil {
		t.Fatalf("retained seed after consumed rotation was not idempotent: %v", err)
	}
	state, err = restartedStore.Load()
	if err != nil || state == nil || len(state.RotationAuthoritySeeds) != 1 || len(state.CommittedEntries) != 1 {
		t.Fatalf("consumed seed install rewrote durable state: state=%+v err=%v", state, err)
	}
	unknownContext := seed.Context
	unknownContext.TargetIdentity = committee.MemberIDs[1]
	unknownContext.RequestID = digestBytes("consumed-request-unknown")
	unknownQuery := query
	unknownQuery.TargetIdentity = committee.MemberIDs[1]
	unknownSeed, err := gbc.PrepareRotationAuthoritySeedV1(unknownQuery, unknownContext)
	if err != nil {
		t.Fatal(err)
	}
	before, err := restartedStore.Load()
	if err != nil || before == nil {
		t.Fatalf("load state before unknown stale seed: state=%+v err=%v", before, err)
	}
	if err := installRuntimeRotationAuthoritySeedsWithStore(restarted, restartedStore, []gbc.RotationAuthoritySeedV1{unknownSeed}); err == nil {
		t.Fatal("runtime accepted a stale seed absent from durable state")
	}
	after, err := restartedStore.Load()
	if err != nil || after == nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("rejected unknown stale seed changed durable state: before=%+v after=%+v err=%v", before, after, err)
	}
}

func TestRuntimeConfigCarriesGBCAuthoritySeedPath(t *testing.T) {
	cfg, err := bootstrap.ParseEngineConfig([]string{"-gbc-authority-seed-path", "operator-seeds.json"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GBCAuthoritySeedPath != "operator-seeds.json" {
		t.Fatalf("authority seed path was not retained: %q", cfg.GBCAuthoritySeedPath)
	}
}

func runtimePseudoSignature(identityID uint64, digest [32]byte) []byte {
	hash := sha256.New()
	hash.Write(digest[:])
	hash.Write([]byte(fmt.Sprintf("signer-%d", identityID)))
	return hash.Sum(nil)
}

func runtimePseudoVerifier(identityID uint64, _ gbc.AttestationPhase, digest [32]byte, signature []byte) bool {
	return bytes.Equal(signature, runtimePseudoSignature(identityID, digest))
}

func runtimeCommitDigestForEntry(t *testing.T, entry gbc.Entry) [32]byte {
	t.Helper()
	prepare, err := gbc.EntryDigestForDomain(entry.Height, entry.View, entry.Type, entry.Payload, types.SigningDomain{
		DeploymentVersion: entry.DeploymentVersion, ConfigID: entry.CommitteeVersion,
		Epoch: entry.Epoch, Lane: entry.Lane,
	})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	hash.Write([]byte("evolvbft-gbc-commit-v2"))
	hash.Write(prepare[:])
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	return digest
}

func digestBytesForRuntimeSeedTest(label string) []byte {
	digest := sha256.Sum256([]byte(label))
	return digest[:]
}

// installRawRuntimeAuthoritySeedsForTest is deliberately test-only.  It keeps
// legacy selector/provider fixtures small while production startup is forced
// through the certified envelope path in gbc_runtime.go.
func installRawRuntimeAuthoritySeedsForTest(node *gbc.Node, store gbc.NodeStateStore, seeds []gbc.RotationAuthoritySeedV1) error {
	if node == nil {
		return errors.New("nil node")
	}
	if store == nil {
		return errors.New("nil state store")
	}
	for _, seed := range seeds {
		state, err := store.Load()
		if err != nil {
			return err
		}
		if state != nil {
			persisted, matchErr := runtimePersistedRotationAuthoritySeed(state.RotationAuthoritySeeds, seed)
			if matchErr != nil {
				return matchErr
			}
			if persisted {
				continue
			}
		}
		if err := node.AppendRotationAuthoritySeed(seed); err != nil {
			return err
		}
	}
	return nil
}

func certifiedRuntimeAuthoritySeedForTest(t *testing.T, seed gbc.RotationAuthoritySeedV1) gbc.CertifiedRotationAuthoritySeedV1 {
	t.Helper()
	signatures := make([]types.DomainSignature, 0, seed.Context.ExpectedQuorum)
	for _, signerID := range seed.Context.OldMembers[:seed.Context.ExpectedQuorum] {
		signatures = append(signatures, types.DomainSignature{
			SignerID:  signerID,
			Domain:    seed.Context.OldDomain,
			Purpose:   types.SigningPurposeRotationAuthoritySeed,
			Signature: make([]byte, ed25519.SignatureSize),
		})
	}
	certified, err := gbc.NewCertifiedRotationAuthoritySeedV1(seed, signatures)
	if err != nil {
		t.Fatal(err)
	}
	return certified
}

func runtimeAuthoritySeedForLoaderTest(t *testing.T) (gbc.RotationAuthoritySeedV1, gbc.CommitteeRotationAuthorityQuery) {
	t.Helper()
	committee, err := gbc.NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	oldVersion := committee.Version
	newVersion := oldVersion + 1
	oldDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: oldVersion, Epoch: 1, Lane: gbc.GBCLane}
	newDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: newVersion, Epoch: 1, Lane: gbc.GBCLane}
	_, prefix, err := gbc.CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	digestBytes := func(label string) []byte {
		digest := sha256.Sum256([]byte(label))
		return digest[:]
	}
	context := types.StateSyncAuthorityContextV2{
		TransitionVersion: newVersion, OldConfigID: oldVersion, NewConfigID: newVersion,
		OldDomain: oldDomain, NewDomain: newDomain, TransitionDigest: digestBytes("loader-transition"),
		CommittedHeight: 0, CommittedBlockHash: digestBytes("loader-committed-block"), StateRoot: digestBytes("loader-state-root"),
		SnapshotStart: 0, SnapshotEnd: 0, SnapshotDigest: digestBytes("loader-snapshot"),
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...), TargetIdentity: 1, RequestID: digestBytes("loader-request"),
		OldMembers: append([]uint64(nil), committee.MemberIDs...), ExpectedQuorum: committee.Quorum,
	}
	entryDigest := digestBytes("loader-entry")
	newCommitteeDigest := digestBytes("loader-successor")
	query := gbc.CommitteeRotationAuthorityQuery{
		EntryDigest: entryDigest, EntryHeight: 1, PredecessorHeight: 0,
		PredecessorPrefixDigest: append([]byte(nil), prefix[:]...), OldCommitteeVersion: oldVersion,
		NewCommitteeVersion: newVersion, NewCommitteeDigest: newCommitteeDigest, TargetIdentity: 1,
	}
	seed, err := gbc.PrepareRotationAuthoritySeedV1(query, context)
	if err != nil {
		t.Fatal(err)
	}
	return seed, query
}
