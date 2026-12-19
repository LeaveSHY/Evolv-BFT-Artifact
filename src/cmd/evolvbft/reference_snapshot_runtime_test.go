package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"evolvbft/evolvbft/bootstrap"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type runtimeReferenceSnapshotFixture struct {
	operator, actor              ed25519.PrivateKey
	manifest                     *bootstrap.GenesisManifest
	configurations               map[uint64][]byte
	genesisPath, applicationPath string
}

func newRuntimeReferenceSnapshotFixture(t *testing.T) runtimeReferenceSnapshotFixture {
	t.Helper()
	f := runtimeReferenceSnapshotFixture{operator: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{81}, 32)), actor: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{82}, 32)), configurations: make(map[uint64][]byte)}
	key := f.actor.Public().(ed25519.PublicKey)
	f.manifest = &bootstrap.GenesisManifest{DeploymentAuthorities: []bootstrap.DeploymentAuthorityManifest{{KeyID: "operator", PublicKeyHex: hex.EncodeToString(f.operator.Public().(ed25519.PublicKey))}}}
	for _, version := range []uint64{1, 2, 3} {
		businessDomain := version + 8 // Business and consensus coordinates are distinct.
		config := hotstuff.ReferenceConfig{Domain: businessDomain, Selector: hotstuff.ReferencePayloadDigest([]byte("all-current-v1")), Detector: []byte("byte-sum-v1"), Width: 2, Threshold: 1,
			Genesis: []hotstuff.ReferenceLineage{{Group: 1, Device: 3, Credential: 1, Generation: 1}}, Users: []hotstuff.ReferenceUserKey{{Domain: businessDomain, Group: 1, Device: 3, Credential: 1, Key: key}},
			Groups: []hotstuff.ReferenceGroupAuthority{{Group: 1, Observer: 5, Adapter: 6, ObserverKey: key, AdapterKey: key, Policy: bytes.Repeat([]byte{5}, 32)}}, RecoveryKeys: []hotstuff.ReferenceRecoveryAuthority{{Group: 1, Device: 3, Key: key}}}
		genesis := referenceApplicationGenesis{Version: 1, DeploymentVersion: 4, ConfigVersion: version, IssuerKeyID: "operator", Config: config}
		genesis.Signature = ed25519.Sign(f.operator, referenceApplicationGenesisSigningBytes(genesis))
		f.configurations[version], _ = json.Marshal(genesis)
	}
	root := t.TempDir()
	f.genesisPath, f.applicationPath = filepath.Join(root, "genesis.json"), filepath.Join(root, "business.wal")
	if err := os.WriteFile(f.genesisPath, f.configurations[1], 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f runtimeReferenceSnapshotFixture) open(t *testing.T) *hotstuff.FileDurableApplication {
	t.Helper()
	app, err := openConfiguredDurableApplication(f.applicationPath, f.genesisPath, f.manifest, 4, 1)
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func (f runtimeReferenceSnapshotFixture) effect(t *testing.T, app *hotstuff.FileDurableApplication, version, rank uint64) {
	t.Helper()
	state, err := app.ReferenceStateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	lineage := state.Current[0]
	open := hotstuff.ReferenceOpen{Subject: hotstuff.ReferenceSubject{Domain: version + 8, Group: lineage.Group, Device: lineage.Device, Generation: lineage.Generation, Credential: lineage.Credential},
		Ordinal: lineage.Ordinal, Purpose: "payload", Payload: []byte("actual business"), Selector: hotstuff.ReferencePayloadDigest([]byte("all-current-v1")), Cursor: state.Cursor, Root: state.Root, Deadline: 10}
	open.PayloadDigest = hotstuff.ReferencePayloadDigest(open.Payload)
	open.Challenge = hotstuff.ReferenceOpenChallenge(open)
	opening := hotstuff.ReferenceEntry{Version: 1, Kind: "open", Open: &open}
	value := hotstuff.ReferenceValue{Bytes: []byte{1}, PayloadDigest: open.PayloadDigest, Observer: 5}
	resolve := hotstuff.ReferenceEntry{Version: 1, Kind: "resolve", Open: &open, Value: &value}
	for index, entry := range []hotstuff.ReferenceEntry{opening, resolve} {
		signingBytes, err := hotstuff.ReferenceSigningBytes(entry)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Value != nil {
			entry.Value.Signature = ed25519.Sign(f.actor, signingBytes)
		} else {
			entry.Signature = ed25519.Sign(f.actor, signingBytes)
		}
		raw, err := hotstuff.EncodeReferenceEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		block := &types.Block{Height: rank + uint64(index), Data: raw, Hash: hotstuff.ReferencePayloadDigest(raw)}
		state, err = app.ReferenceStateSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := app.PrepareOrdered(rank+uint64(index), block, state.Root)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := app.CompareAndApply(rank+uint64(index), block, prepared); err != nil {
			t.Fatal(err)
		}
	}
}

func runtimeReferenceSnapshotBinding(version uint64) reconfig.StateSnapshot {
	return reconfig.StateSnapshot{TransitionVersion: version, OldConfigID: version, NewConfigID: version + 1, CommittedHeight: 40,
		CommittedBlockHash: bytes.Repeat([]byte{1}, 32), TransitionDigest: bytes.Repeat([]byte{2}, 32), PredecessorPrefixDigest: bytes.Repeat([]byte{3}, 32), RequestID: bytes.Repeat([]byte{4}, 32), SnapshotEnd: 40,
		OldDomain: types.SigningDomain{DeploymentVersion: 4, ConfigID: version, Epoch: version}, NewDomain: types.SigningDomain{DeploymentVersion: 4, ConfigID: version + 1, Epoch: version + 1}}
}

func runtimeReferenceSnapshotCertificate(t *testing.T, f runtimeReferenceSnapshotFixture, snapshot reconfig.StateSnapshot, app *hotstuff.FileDurableApplication) (types.StateSyncCertificate, types.StateSyncAuthorityContextV2, *ebcrypto.KeyRegistry, ebcrypto.ConsensusSignerProvider) {
	t.Helper()
	// The certified fixture is constructed in advance to exercise consumption
	// and crash ordering. This is not a proof of the distributed issuance flow.
	digest := reconfig.StateSnapshotDigest(snapshot)
	context := types.StateSyncAuthorityContextV2{TransitionVersion: snapshot.TransitionVersion, OldConfigID: snapshot.OldConfigID, NewConfigID: snapshot.NewConfigID, OldDomain: snapshot.OldDomain, NewDomain: snapshot.NewDomain,
		TransitionDigest: snapshot.TransitionDigest, CommittedHeight: snapshot.CommittedHeight, CommittedBlockHash: snapshot.CommittedBlockHash, StateRoot: snapshot.StateRoot,
		SnapshotStart: snapshot.SnapshotStart, SnapshotEnd: snapshot.SnapshotEnd, SnapshotDigest: digest[:], PredecessorPrefixDigest: snapshot.PredecessorPrefixDigest,
		TargetIdentity: 1, RequestID: snapshot.RequestID, OldMembers: []uint64{1, 2, 3, 4}, ExpectedQuorum: 3}
	statement, err := context.CanonicalStatement()
	if err != nil {
		t.Fatal(err)
	}
	keyFor := func(id uint64, domain types.SigningDomain) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(hotstuff.ReferencePayloadDigest([]byte(fmt.Sprintf("snapshot/%d/%v", id, domain))))
	}
	signerFor := func(id uint64, domain types.SigningDomain) ebcrypto.ConsensusSigner {
		signer, err := ebcrypto.NewEd25519ConsensusSigner(id, domain, keyFor(id, domain))
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	ackBytes, _ := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
	ack, err := signerFor(1, snapshot.NewDomain).Sign(types.SigningPurposeStateSyncAck, ackBytes)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := types.NewStateSyncReceiptV2(statement, ack, snapshot.StateRoot, digest[:], true)
	if err != nil {
		t.Fatal(err)
	}
	witnessBytes, _ := types.StateSyncStatementV2SigningBytes(statement)
	v2 := types.StateSyncCertificateV2{Statement: statement, Quorum: 3, TargetAcknowledgement: ack, Receipt: receipt}
	for _, id := range context.OldMembers[:3] {
		signature, err := signerFor(id, snapshot.OldDomain).Sign(types.SigningPurposeStateSync, witnessBytes)
		if err != nil {
			t.Fatal(err)
		}
		v2.Signatures = append(v2.Signatures, signature)
	}
	certificate := types.StateSyncCertificate{V2: &v2}
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{"operator": f.operator.Public().(ed25519.PublicKey)})
	for _, id := range context.OldMembers {
		if err := registry.InstallGenesis(id, snapshot.OldDomain, signerFor(id, snapshot.OldDomain).PublicKey()); err != nil {
			t.Fatal(err)
		}
	}
	certificateDigest := types.StateSyncCertificateDigest(certificate)
	key := types.EpochKeyCertificate{IdentityID: 1, PublicKey: signerFor(1, snapshot.NewDomain).PublicKey(), OldDomain: snapshot.OldDomain, NewDomain: snapshot.NewDomain,
		RecoveryNonce: bytes.Repeat([]byte{5}, 32), StateSyncDigest: certificateDigest[:], AuthorizationQCDigest: bytes.Repeat([]byte{6}, 32), GBCDigest: bytes.Repeat([]byte{7}, 32), IssuerKeyID: "operator"}
	if err := types.SignEpochKeyCertificate(&key, f.operator); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallSuccessorKeys([]types.EpochKeyCertificate{key}); err != nil {
		t.Fatal(err)
	}
	if !registry.VerifyStateSyncCertificateV2WithAuthorityContext(v2, context) {
		t.Fatal("real witness quorum and target receipt failed verification")
	}
	provider := ebcrypto.ConsensusSignerProviderFunc(func(id uint64, domain types.SigningDomain, expected ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
		state, err := app.ReferenceStateSnapshot()
		if err != nil || state.Cursor != 0 || !bytes.Equal(state.Root, snapshot.StateRoot) {
			return nil, errors.New("acknowledgement requested before actual durable business installation")
		}
		signer := signerFor(id, domain)
		if !bytes.Equal(expected, signer.PublicKey()) {
			return nil, errors.New("wrong acknowledgement key")
		}
		return signer, nil
	})
	return certificate, context, registry, provider
}

type runtimeReferenceInstallationCut struct {
	app *hotstuff.FileDurableApplication
}

func (cut runtimeReferenceInstallationCut) ValidateStateSnapshot(snapshot reconfig.StateSnapshot) error {
	return cut.app.ValidateStateSnapshot(snapshot)
}
func (cut runtimeReferenceInstallationCut) InstallStateSnapshot(snapshot reconfig.StateSnapshot) error {
	if err := cut.app.InstallStateSnapshot(snapshot); err != nil {
		return err
	}
	return errors.New("injected crash after business seed sync, before acknowledgement")
}

func TestReferenceSnapshotRuntimeAuthenticatedTransferRecoversBeforeAcknowledgement(t *testing.T) {
	f := newRuntimeReferenceSnapshotFixture(t)
	app := f.open(t)
	for version := uint64(1); version <= 2; version++ {
		f.effect(t, app, version, 2*version-1)
		parent, err := app.ReferenceStateSnapshot()
		if err != nil || len(parent.Effects) != int(version) {
			t.Fatal("real business effect missing", err)
		}
		snapshot, err := app.ExportReferenceStateSnapshot(runtimeReferenceSnapshotBinding(version), f.configurations[version+1])
		if err != nil {
			t.Fatal(err)
		}
		certificate, authority, registry, provider := runtimeReferenceSnapshotCertificate(t, f, snapshot, app)
		source, destination := t.TempDir(), t.TempDir()
		digest := reconfig.StateSnapshotDigest(snapshot)
		name, _ := reconfig.StateSnapshotFilename(digest[:])
		raw, _ := json.Marshal(snapshot)
		if err := os.WriteFile(filepath.Join(source, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		manager, err := reconfig.NewFileStateSnapshotManager(reconfig.FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: destination, SignerProvider: provider, Application: runtimeReferenceInstallationCut{app}})
		if err != nil {
			t.Fatal(err)
		}
		if err := manager.EnsureLocalSnapshot(certificate, registry); err == nil {
			t.Fatal("reference installation lacked verifier-owned context")
		}
		wrongWitness := *certificate.V2
		wrongWitness.Signatures = append([]types.DomainSignature(nil), wrongWitness.Signatures...)
		wrongWitness.Signatures[1] = wrongWitness.Signatures[0]
		if err := manager.EnsureLocalSnapshotWithAuthorityContext(types.StateSyncCertificate{V2: &wrongWitness}, registry, authority); err == nil {
			t.Fatal("duplicate witness installed reference state")
		}
		if _, err := manager.PrepareLocalSnapshotWithAuthorityContext(authority, certificate.V2.Signatures, registry); err == nil {
			t.Fatal("crash window reported a completed installation")
		}
		entries, _ := os.ReadDir(filepath.Join(destination, "receipts"))
		if len(entries) != 0 {
			t.Fatal("target receipt published before business installation returned durably")
		}
		// Reopen the actual application log and remove the source. Recovery must
		// use the exact installed bytes and must not execute another effect.
		app = f.open(t)
		if err := os.Remove(filepath.Join(source, name)); err != nil {
			t.Fatal(err)
		}
		_, _, _, provider = runtimeReferenceSnapshotCertificate(t, f, snapshot, app)
		manager, err = reconfig.NewFileStateSnapshotManager(reconfig.FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: destination, SignerProvider: provider, Application: app})
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := manager.PrepareLocalSnapshotWithAuthorityContext(authority, certificate.V2.Signatures, registry)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(prepared, certificate) {
			t.Fatal("post-install issuance changed the original authenticated statement or target receipt")
		}
		certificate = prepared
		state, err := app.ReferenceStateSnapshot()
		parent.Cursor = 0
		if err != nil || !reflect.DeepEqual(state, parent) {
			t.Fatal("authenticated recovery changed actual business seed", err)
		}
		if err := manager.EnsureLocalSnapshotWithAuthorityContext(certificate, registry, authority); err != nil {
			t.Fatal(err)
		}
		bad := authority
		bad.RequestID = bytes.Repeat([]byte{9}, 32)
		if err := manager.EnsureLocalSnapshotWithAuthorityContext(certificate, registry, bad); err == nil {
			t.Fatal("certificate selected another request context")
		}
	}
	f.effect(t, app, 3, 5)
	state, err := f.open(t).ReferenceStateSnapshot()
	if err != nil || len(state.Effects) != 3 || state.Cursor != 2 || len(state.Applied) != 6 {
		t.Fatal("three-generation signed snapshot transfer lost business history", err)
	}
}

func TestReferenceSnapshotRuntimeRejectsSelfChosenTargetConfiguration(t *testing.T) {
	f := newRuntimeReferenceSnapshotFixture(t)
	app := f.open(t)
	f.effect(t, app, 1, 1)
	snapshot, err := app.ExportReferenceStateSnapshot(runtimeReferenceSnapshotBinding(1), f.configurations[2])
	if err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(f.applicationPath)
	for _, kind := range []string{"signature", "deployment", "configuration", "policy", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			var payload hotstuff.ReferenceBusinessSnapshot
			if err := json.Unmarshal(snapshot.Payload, &payload); err != nil {
				t.Fatal(err)
			}
			var target referenceApplicationGenesis
			if err := json.Unmarshal(payload.TargetConfiguration, &target); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "signature":
				target.Signature[0] ^= 1
			case "deployment":
				target.DeploymentVersion++
			case "configuration":
				target.ConfigVersion++
			case "policy":
				target.Config.Detector = []byte("unimplemented")
			}
			if kind != "signature" && kind != "trailing" {
				target.Signature = ed25519.Sign(f.operator, referenceApplicationGenesisSigningBytes(target))
			}
			payload.TargetConfiguration, _ = json.Marshal(target)
			if kind == "trailing" {
				payload.TargetConfiguration = append(payload.TargetConfiguration, []byte(" {}")...)
			}
			bad := snapshot
			bad.Payload, _ = json.Marshal(payload)
			if err := app.InstallStateSnapshot(bad); err == nil {
				t.Fatal("self-chosen target configuration installed")
			}
			actual, _ := os.ReadFile(f.applicationPath)
			if !bytes.Equal(actual, original) {
				t.Fatal("rejected signed configuration mutated durable business")
			}
		})
	}
}
