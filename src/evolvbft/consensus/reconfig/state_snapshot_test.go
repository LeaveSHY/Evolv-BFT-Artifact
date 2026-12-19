package reconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

type stateSnapshotFixture struct {
	snapshot    StateSnapshot
	certificate types.StateSyncCertificate
	registry    *ebcrypto.KeyRegistry
	provider    ebcrypto.ConsensusSignerProvider
}

func newStateSnapshotFixture(t *testing.T) stateSnapshotFixture {
	t.Helper()
	oldDomain := coordinatorDomain(10, 0)
	newDomain := coordinatorDomain(11, 0)
	transition := Transition{Version: 2, OldConfigID: 10, NewConfigID: 11, OldMembers: []uint64{1, 2, 3, 4}, NewMembers: []uint64{1, 2, 3, 4}}
	transitionDigest := CanonicalTransitionDigest(transition)
	payload := []byte("exact committed reconfiguration snapshot")
	stateRoot := StateSnapshotRoot(payload)
	snapshot := StateSnapshot{
		TransitionVersion: transition.Version, OldConfigID: transition.OldConfigID, NewConfigID: transition.NewConfigID,
		CommittedHeight: 40, StateRoot: stateRoot[:], TransitionDigest: transitionDigest[:],
		OldDomain: oldDomain, NewDomain: newDomain, Payload: payload,
	}
	snapshotDigest := StateSnapshotDigest(snapshot)
	certificate := types.StateSyncCertificate{
		TransitionVersion: transition.Version, OldConfigID: transition.OldConfigID, NewConfigID: transition.NewConfigID,
		CommittedHeight: snapshot.CommittedHeight, StateRoot: stateRoot[:], SnapshotDigest: snapshotDigest[:],
		TransitionDigest: transitionDigest[:], TargetIdentity: 1, OldDomain: oldDomain, NewDomain: newDomain, Quorum: 3,
	}
	acknowledgementPayload, err := types.StateSyncAcknowledgementSigningBytes(types.StateSyncAcknowledgementForCertificate(certificate))
	if err != nil {
		t.Fatal(err)
	}
	acknowledgement, err := coordinatorSigner(1, newDomain).Sign(types.SigningPurposeStateSyncAck, acknowledgementPayload)
	if err != nil {
		t.Fatal(err)
	}
	certificate.TargetAcknowledgement = acknowledgement
	certificatePayload, err := types.StateSyncCertificateSigningBytes(certificate)
	if err != nil {
		t.Fatal(err)
	}
	for _, identityID := range transition.OldMembers[:certificate.Quorum] {
		signature, signErr := coordinatorSigner(identityID, oldDomain).Sign(types.SigningPurposeStateSync, certificatePayload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		certificate.Signatures = append(certificate.Signatures, signature)
	}

	authorityDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	authorityPrivate := deterministicPrivateKey("state-snapshot-authority", 0, authorityDomain)
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{coordinatorAuthorityID: authorityPrivate.Public().(ed25519.PublicKey)})
	for _, identityID := range transition.OldMembers {
		if err := registry.InstallGenesis(identityID, oldDomain, coordinatorSigner(identityID, oldDomain).PublicKey()); err != nil {
			t.Fatal(err)
		}
	}
	certificateDigest := types.StateSyncCertificateDigest(certificate)
	nonce := sha256.Sum256([]byte("state-snapshot-successor-key"))
	authorizationDigest := sha256.Sum256([]byte("state-snapshot-authorization"))
	gbcDigest := sha256.Sum256([]byte("state-snapshot-gbc"))
	epochKey := types.EpochKeyCertificate{
		IdentityID: 1, PublicKey: coordinatorSigner(1, newDomain).PublicKey(), OldDomain: oldDomain, NewDomain: newDomain,
		RecoveryNonce: nonce[:], StateSyncDigest: certificateDigest[:], AuthorizationQCDigest: authorizationDigest[:],
		GBCDigest: gbcDigest[:], IssuerKeyID: coordinatorAuthorityID,
	}
	if err := types.SignEpochKeyCertificate(&epochKey, authorityPrivate); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallSuccessorKeys([]types.EpochKeyCertificate{epochKey}); err != nil {
		t.Fatal(err)
	}
	provider := ebcrypto.ConsensusSignerProviderFunc(func(identityID uint64, domain types.SigningDomain, expectedPublicKey ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
		signer := coordinatorSigner(identityID, domain)
		if !bytes.Equal(signer.PublicKey(), expectedPublicKey) {
			t.Fatal("state snapshot signer provider received the wrong public key")
		}
		return signer, nil
	})
	return stateSnapshotFixture{snapshot: snapshot, certificate: certificate, registry: registry, provider: provider}
}

func newStateSnapshotV2Fixture(t *testing.T) stateSnapshotFixture {
	t.Helper()
	fixture := newStateSnapshotFixture(t)
	oldDomain := fixture.snapshot.OldDomain
	newDomain := fixture.snapshot.NewDomain
	transitionDigest := append([]byte(nil), fixture.snapshot.TransitionDigest...)
	committedBlockHash := sha256.Sum256([]byte("state-snapshot-v2/committed-block"))
	predecessorPrefixDigest := sha256.Sum256([]byte("state-snapshot-v2/predecessor-prefix"))
	requestID := sha256.Sum256([]byte("state-snapshot-v2/request"))
	fixture.snapshot.CommittedBlockHash = committedBlockHash[:]
	fixture.snapshot.SnapshotStart = 32
	fixture.snapshot.SnapshotEnd = fixture.snapshot.CommittedHeight
	fixture.snapshot.PredecessorPrefixDigest = predecessorPrefixDigest[:]
	fixture.snapshot.RequestID = requestID[:]
	snapshotDigest := StateSnapshotDigest(fixture.snapshot)
	statement := types.StateSyncStatementV2{
		Version:                 types.StateSyncStatementV2Version,
		TransitionVersion:       fixture.snapshot.TransitionVersion,
		OldDomain:               oldDomain,
		NewDomain:               newDomain,
		TransitionDigest:        transitionDigest,
		CommittedHeight:         fixture.snapshot.CommittedHeight,
		CommittedBlockHash:      append([]byte(nil), fixture.snapshot.CommittedBlockHash...),
		StateRoot:               append([]byte(nil), fixture.snapshot.StateRoot...),
		SnapshotDigest:          snapshotDigest[:],
		SnapshotStart:           fixture.snapshot.SnapshotStart,
		SnapshotEnd:             fixture.snapshot.SnapshotEnd,
		PredecessorPrefixDigest: append([]byte(nil), fixture.snapshot.PredecessorPrefixDigest...),
		TargetIdentity:          1,
		RequestID:               append([]byte(nil), fixture.snapshot.RequestID...),
	}
	ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
	if err != nil {
		t.Fatal(err)
	}
	acknowledgement, err := coordinatorSigner(1, newDomain).Sign(types.SigningPurposeStateSyncAck, ackPayload)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, fixture.snapshot.StateRoot, snapshotDigest[:], true)
	if err != nil {
		t.Fatal(err)
	}
	witnessPayload, err := types.StateSyncStatementV2SigningBytes(statement)
	if err != nil {
		t.Fatal(err)
	}
	var signatures []types.DomainSignature
	for _, identityID := range []uint64{1, 2, 3} {
		signature, signErr := coordinatorSigner(identityID, oldDomain).Sign(types.SigningPurposeStateSync, witnessPayload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		signatures = append(signatures, signature)
	}
	v2 := types.StateSyncCertificateV2{
		Statement:             statement,
		Quorum:                3,
		TargetAcknowledgement: acknowledgement,
		Signatures:            signatures,
		Receipt:               receipt,
	}
	fixture.certificate = types.StateSyncCertificate{V2: &v2}

	authorityDomain := types.SigningDomain{DeploymentVersion: 1, ConfigID: 1, Epoch: 1, Lane: 0}
	authorityPrivate := deterministicPrivateKey("state-snapshot-authority", 0, authorityDomain)
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{coordinatorAuthorityID: authorityPrivate.Public().(ed25519.PublicKey)})
	for _, identityID := range []uint64{1, 2, 3, 4} {
		if err := registry.InstallGenesis(identityID, oldDomain, coordinatorSigner(identityID, oldDomain).PublicKey()); err != nil {
			t.Fatal(err)
		}
	}
	certificateDigest := types.StateSyncCertificateDigest(fixture.certificate)
	nonce := sha256.Sum256([]byte("state-snapshot-v2-successor-key"))
	authorizationDigest := sha256.Sum256([]byte("state-snapshot-v2-authorization"))
	gbcDigest := sha256.Sum256([]byte("state-snapshot-v2-gbc"))
	epochKey := types.EpochKeyCertificate{
		IdentityID: 1, PublicKey: coordinatorSigner(1, newDomain).PublicKey(), OldDomain: oldDomain, NewDomain: newDomain,
		RecoveryNonce: nonce[:], StateSyncDigest: certificateDigest[:], AuthorizationQCDigest: authorizationDigest[:],
		GBCDigest: gbcDigest[:], IssuerKeyID: coordinatorAuthorityID,
	}
	if err := types.SignEpochKeyCertificate(&epochKey, authorityPrivate); err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallSuccessorKeys([]types.EpochKeyCertificate{epochKey}); err != nil {
		t.Fatal(err)
	}
	fixture.registry = registry
	return fixture
}

func writeStateSnapshotSource(t *testing.T, directory string, snapshot StateSnapshot, digest []byte) string {
	t.Helper()
	name, err := StateSnapshotFilename(digest)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileStateSnapshotManagerInstallsAndRecoversWithoutSource(t *testing.T) {
	fixture := newStateSnapshotFixture(t)
	source := t.TempDir()
	state := t.TempDir()
	sourcePath := writeStateSnapshotSource(t, source, fixture.snapshot, fixture.certificate.SnapshotDigest)
	manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider, AllowLegacyForTests: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err != nil {
		t.Fatalf("install exact state snapshot: %v", err)
	}
	if err := os.Remove(sourcePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(manager.receiptPath(fixture.certificate)); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider, AllowLegacyForTests: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err != nil {
		t.Fatalf("restart did not accept the durable exact snapshot receipt: %v", err)
	}
}

func TestFileStateSnapshotManagerRejectsWrongSnapshotAndForgedAcknowledgement(t *testing.T) {
	for name, mutate := range map[string]func(*stateSnapshotFixture){
		"wrong snapshot bytes": func(fixture *stateSnapshotFixture) {
			fixture.snapshot.Payload = []byte("different snapshot bytes")
			root := StateSnapshotRoot(fixture.snapshot.Payload)
			fixture.snapshot.StateRoot = root[:]
		},
		"forged target acknowledgement": func(fixture *stateSnapshotFixture) {
			fixture.certificate.TargetAcknowledgement.Signature[0] ^= 0xff
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newStateSnapshotFixture(t)
			mutate(&fixture)
			source := t.TempDir()
			state := t.TempDir()
			writeStateSnapshotSource(t, source, fixture.snapshot, fixture.certificate.SnapshotDigest)
			manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider, AllowLegacyForTests: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err == nil {
				t.Fatal("state snapshot manager accepted mismatched transfer/acknowledgement evidence")
			}
		})
	}
}

func TestFileStateSnapshotManagerRejectsCorruptedDurableReceipt(t *testing.T) {
	fixture := newStateSnapshotFixture(t)
	source := t.TempDir()
	state := t.TempDir()
	writeStateSnapshotSource(t, source, fixture.snapshot, fixture.certificate.SnapshotDigest)
	manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider, AllowLegacyForTests: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err != nil {
		t.Fatal(err)
	}
	receiptPath := manager.receiptPath(fixture.certificate)
	if err := os.WriteFile(receiptPath, []byte(`{"format_version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err == nil {
		t.Fatal("state snapshot manager accepted a corrupted durable receipt")
	}
}

func TestFileStateSnapshotManagerInstallsExplicitV2Receipt(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	source := t.TempDir()
	state := t.TempDir()
	v2, err := fixture.certificate.V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	sourcePath := writeStateSnapshotSource(t, source, fixture.snapshot, v2.Statement.SnapshotDigest)
	manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err != nil {
		t.Fatalf("install explicit v2 snapshot: %v", err)
	}
	if err := os.Remove(sourcePath); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err != nil {
		t.Fatalf("restart did not accept the certified v2 receipt: %v", err)
	}
}

func TestFileStateSnapshotManagerRejectsV2BindingMutations(t *testing.T) {
	for name, mutate := range map[string]func(*stateSnapshotFixture){
		"wrong committed block hash": func(fixture *stateSnapshotFixture) {
			fixture.snapshot.CommittedBlockHash[0] ^= 0xff
		},
		"wrong snapshot interval": func(fixture *stateSnapshotFixture) {
			fixture.snapshot.SnapshotStart++
		},
		"wrong predecessor prefix": func(fixture *stateSnapshotFixture) {
			fixture.snapshot.PredecessorPrefixDigest[0] ^= 0xff
		},
		"wrong request id": func(fixture *stateSnapshotFixture) {
			fixture.snapshot.RequestID[0] ^= 0xff
		},
		"recomputed root mismatch": func(fixture *stateSnapshotFixture) {
			fixture.snapshot.Payload = []byte("different v2 snapshot bytes")
			root := StateSnapshotRoot(fixture.snapshot.Payload)
			fixture.snapshot.StateRoot = root[:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newStateSnapshotV2Fixture(t)
			mutate(&fixture)
			source := t.TempDir()
			state := t.TempDir()
			v2, err := fixture.certificate.V2Certificate()
			if err != nil {
				t.Fatal(err)
			}
			writeStateSnapshotSource(t, source, fixture.snapshot, v2.Statement.SnapshotDigest)
			manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider})
			if err != nil {
				t.Fatal(err)
			}
			if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err == nil {
				t.Fatal("state snapshot manager accepted a V2 binding mutation")
			}
		})
	}
}

func TestFileStateSnapshotManagerRejectsMismatchedV2DurableReceipt(t *testing.T) {
	fixture := newStateSnapshotV2Fixture(t)
	source := t.TempDir()
	state := t.TempDir()
	v2, err := fixture.certificate.V2Certificate()
	if err != nil {
		t.Fatal(err)
	}
	writeStateSnapshotSource(t, source, fixture.snapshot, v2.Statement.SnapshotDigest)
	manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err != nil {
		t.Fatal(err)
	}
	receiptPath := manager.receiptPath(fixture.certificate)
	encoded, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt StateSnapshotReceipt
	if err := json.Unmarshal(encoded, &receipt); err != nil {
		t.Fatal(err)
	}
	receipt.V2.RecomputedStateRoot[0] ^= 0xff
	if err := os.WriteFile(receiptPath, mustJSON(t, receipt), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err == nil {
		t.Fatal("state snapshot manager accepted a mismatched V2 durable receipt")
	}
}

func TestFileStateSnapshotManagerRejectsLegacyByDefault(t *testing.T) {
	fixture := newStateSnapshotFixture(t)
	source := t.TempDir()
	state := t.TempDir()
	writeStateSnapshotSource(t, source, fixture.snapshot, fixture.certificate.SnapshotDigest)
	manager, err := NewFileStateSnapshotManager(FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: fixture.provider})
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.EnsureLocalSnapshot(fixture.certificate, fixture.registry); err == nil {
		t.Fatal("production snapshot manager accepted a legacy certificate")
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

type snapshotCountingSigner struct {
	ebcrypto.ConsensusSigner
	calls *int
}

func (s snapshotCountingSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	*s.calls++
	return s.ConsensusSigner.Sign(purpose, payload)
}

func TestFileStateSnapshotManagerRetriesVisiblePublication(t *testing.T) {
	for _, kind := range []string{"snapshots", "receipts", "state-root"} {
		t.Run(kind, func(t *testing.T) {
			fixture := newStateSnapshotV2Fixture(t)
			metadata := fixture.snapshot
			context := types.StateSyncAuthorityContextV2{
				TransitionVersion: metadata.TransitionVersion, OldConfigID: metadata.OldConfigID, NewConfigID: metadata.NewConfigID,
				OldDomain: metadata.OldDomain, NewDomain: metadata.NewDomain, TransitionDigest: metadata.TransitionDigest,
				CommittedHeight: metadata.CommittedHeight, CommittedBlockHash: metadata.CommittedBlockHash,
				StateRoot: metadata.StateRoot, SnapshotStart: metadata.SnapshotStart, SnapshotEnd: metadata.SnapshotEnd,
				SnapshotDigest: fixture.certificate.V2.Statement.SnapshotDigest, PredecessorPrefixDigest: metadata.PredecessorPrefixDigest,
				TargetIdentity: 1, RequestID: metadata.RequestID, OldMembers: []uint64{1, 2, 3, 4}, ExpectedQuorum: 3,
			}
			source, state := t.TempDir(), t.TempDir()
			writeStateSnapshotSource(t, source, fixture.snapshot, fixture.certificate.V2.Statement.SnapshotDigest)
			signs := 0
			provider := ebcrypto.ConsensusSignerProviderFunc(func(id uint64, domain types.SigningDomain, publicKey ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
				signer, err := fixture.provider.SignerFor(id, domain, publicKey)
				return snapshotCountingSigner{ConsensusSigner: signer, calls: &signs}, err
			})
			config := FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: state, SignerProvider: provider}
			manager, err := NewFileStateSnapshotManager(config)
			if err != nil {
				t.Fatal(err)
			}
			sentinel := errors.New("injected post-rename directory failure")
			failedDirectory := filepath.Join(state, kind)
			if kind == "state-root" {
				failedDirectory = state
			}
			manager.syncDirectory = func(path string) error {
				if filepath.Clean(path) == failedDirectory {
					return sentinel
				}
				return durable.SyncDirectory(path)
			}
			if err := manager.EnsureLocalSnapshotWithAuthorityContext(fixture.certificate, fixture.registry, context); !errors.Is(err, sentinel) {
				t.Fatalf("first publication failure=%v, want %v", err, sentinel)
			}
			path, _ := manager.installedSnapshotPath(fixture.certificate.V2.Statement.SnapshotDigest)
			if kind == "receipts" {
				path = manager.receiptPath(fixture.certificate)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("rename did not leave a visible file: %v", err)
			}
			beforeSigns := signs
			if err := manager.EnsureLocalSnapshotWithAuthorityContext(fixture.certificate, fixture.registry, context); !errors.Is(err, sentinel) {
				t.Fatalf("visible but unsynchronized %s bypassed retry barrier: %v", kind, err)
			}
			if signs != beforeSigns {
				t.Fatalf("failed cached durability retry generated another signature: %d -> %d", beforeSigns, signs)
			}
			// Reopen the same visible files, without assuming a process restart
			// has made their directory entries durable.
			restarted, err := NewFileStateSnapshotManager(config)
			if err != nil {
				t.Fatal(err)
			}
			var directories []string
			restarted.syncDirectory = func(path string) error {
				directories = append(directories, filepath.Clean(path))
				return durable.SyncDirectory(path)
			}
			if err := restarted.EnsureLocalSnapshotWithAuthorityContext(fixture.certificate, fixture.registry, context); err != nil {
				t.Fatalf("legal durability repair failed: %v", err)
			}
			for _, needed := range []string{filepath.Join(state, "snapshots"), filepath.Join(state, "receipts"), state} {
				found := false
				for _, called := range directories {
					found = found || called == needed
				}
				if !found {
					t.Fatalf("successful recovery omitted directory %s: %v", needed, directories)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("repair replaced the exact existing file: %v", err)
			}
			stableSigns := signs
			if err := restarted.EnsureLocalSnapshotWithAuthorityContext(fixture.certificate, fixture.registry, context); err != nil || signs != stableSigns {
				t.Fatalf("valid receipt retry re-signed or failed: signs %d -> %d, err %v", stableSigns, signs, err)
			}
			t.Logf("%s visible publication retained; failed retry refused; fresh directory repair and cached no-sign recovery passed", kind)
		})
	}
}
