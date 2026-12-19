package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/consensus/hotstuff"
	"evolvbft/evolvbft/consensus/reconfig"
	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/storage"
	"evolvbft/evolvbft/types"
)

// Business entries use their own signed domain; consensus blocks have the
// actual installed consensus domain. Both pass through the real executor.
func referenceMigrationEffectBlocks(t *testing.T, f runtimeReferenceSnapshotFixture, app *hotstuff.FileDurableApplication, domain types.SigningDomain, rank uint64) []*types.Block {
	t.Helper()
	state, err := app.ReferenceStateSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	lineage := state.Current[0]
	open := hotstuff.ReferenceOpen{Subject: hotstuff.ReferenceSubject{Domain: domain.ConfigID + 8, Group: lineage.Group, Device: lineage.Device, Generation: lineage.Generation, Credential: lineage.Credential}, Ordinal: lineage.Ordinal, Purpose: "payload", Payload: []byte("joint migration business"), Selector: hotstuff.ReferencePayloadDigest([]byte("all-current-v1")), Cursor: state.Cursor, Root: state.Root, Deadline: 10}
	open.PayloadDigest = hotstuff.ReferencePayloadDigest(open.Payload)
	open.Challenge = hotstuff.ReferenceOpenChallenge(open)
	value := hotstuff.ReferenceValue{Bytes: []byte{1}, PayloadDigest: open.PayloadDigest, Observer: 5}
	entries := []hotstuff.ReferenceEntry{{Version: 1, Kind: "open", Open: &open}, {Version: 1, Kind: "resolve", Open: &open, Value: &value}}
	var blocks []*types.Block
	for index, entry := range entries {
		signing, err := hotstuff.ReferenceSigningBytes(entry)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Value == nil {
			entry.Signature = ed25519.Sign(f.actor, signing)
		} else {
			entry.Value.Signature = ed25519.Sign(f.actor, signing)
		}
		raw, err := hotstuff.EncodeReferenceEntry(entry)
		if err != nil {
			t.Fatal(err)
		}
		block := types.NewBlock(rank+uint64(index), nil, raw, rank+uint64(index), domain.Epoch, 1, int64(rank+uint64(index)), nil, nil)
		block.DeploymentVersion, block.ConfigID, block.LaneID = domain.DeploymentVersion, domain.ConfigID, domain.Lane
		block.Hash = block.ComputeHash()
		blocks = append(blocks, block)
	}
	return blocks
}

func referenceMigrationRequest(t *testing.T, block *types.Block, old *types.ValidatorSet, leave uint64, private ed25519.PrivateKey) reconfig.ActivationRequest {
	t.Helper()
	intent := types.ReconfigData{Type: types.ReconfigLeave, NodeID: leave, PublicKey: old.Validators[leave].PublicKey, Epoch: old.Epoch, TargetEpoch: old.Epoch + 1}
	intent.Sign(private)
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	block.Data, err = json.Marshal(types.Transaction{Type: types.TxTypeReconfig, Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	block.Hash = block.ComputeHash()
	target := old.Copy()
	delete(target.Validators, leave)
	target = types.NewValidatorSet(old.Epoch+1, target.Validators)
	var oldMembers, newMembers []uint64
	for id := range old.Validators {
		oldMembers = append(oldMembers, id)
	}
	for id := range target.Validators {
		newMembers = append(newMembers, id)
	}
	sort.Slice(oldMembers, func(i, j int) bool { return oldMembers[i] < oldMembers[j] })
	sort.Slice(newMembers, func(i, j int) bool { return newMembers[i] < newMembers[j] })
	transition := &types.EpochTransition{OldEpoch: old.Epoch, NewEpoch: target.Epoch, ActivationHeight: block.Height, ActivationRank: uint64(block.Rank), QuorumSize: target.QuorumSize, ConfigHash: target.Hash(), Added: []uint64{}, Removed: []uint64{leave}}
	return reconfig.ActivationRequest{CommittedBlockHash: block.Hash, ActivationRank: uint64(block.Rank), ActivationHeight: block.Height, TransitionVersion: target.Epoch, OldConfigID: old.Epoch, NewConfigID: target.Epoch, Lanes: []uint64{0}, OldMembers: oldMembers, NewMembers: newMembers, TargetValidatorSet: target, EpochTransitions: []*types.EpochTransition{transition}}
}

// The existing fixture supplies real signed decision/bridge/handoff inputs and
// an explicit committee-validation stub. This test checks the runtime consumers
// and persistent recovery; it does not claim a real network GBC decision.
func referenceMigrationConfig(t *testing.T, fixture certifiedInstallerFixture, base reconfig.CertifiedActivationCoordinatorConfig, f runtimeReferenceSnapshotFixture, app *hotstuff.FileDurableApplication, request reconfig.ActivationRequest, oldKeys, newKeys map[uint64]ed25519.PrivateKey, source, destination string, observations ...referenceMigrationObservation) reconfig.CertifiedActivationCoordinatorConfig {
	t.Helper()
	oldDomain := types.SigningDomain{DeploymentVersion: base.DeploymentVersion, ConfigID: request.OldConfigID, Epoch: request.OldConfigID}
	newDomain := oldDomain
	newDomain.ConfigID, newDomain.Epoch = request.NewConfigID, request.NewConfigID
	tx := reconfig.Transition{Version: request.TransitionVersion, OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID, OldMembers: request.OldMembers, NewMembers: request.NewMembers}
	digest := reconfig.CanonicalTransitionDigest(tx)
	oldQuorum, newQuorum := len(request.OldMembers)-1, len(request.NewMembers)-1
	var carryOver []uint64
	for _, id := range request.OldMembers[:oldQuorum] {
		if _, retained := request.TargetValidatorSet.Validators[id]; retained {
			carryOver = append(carryOver, id)
		}
	}
	oldQC := installerDecisionCertificate(t, request.OldConfigID, request.ActivationHeight, digest[:], oldDomain, request.OldMembers[:oldQuorum], types.SigningPurposeQC, oldKeys)
	newQC := installerDecisionCertificate(t, request.NewConfigID, request.ActivationHeight, digest[:], newDomain, request.NewMembers, types.SigningPurposeBridge, newKeys)
	newQC.Quorum = newQuorum
	before, err := app.RecoverySnapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := app.ExportReferenceStateSnapshot(reconfig.StateSnapshot{TransitionVersion: request.TransitionVersion, OldConfigID: request.OldConfigID, NewConfigID: request.NewConfigID, CommittedHeight: request.ActivationHeight, CommittedBlockHash: request.CommittedBlockHash, TransitionDigest: digest[:], PredecessorPrefixDigest: before.PrefixDigest[:], RequestID: installerFixtureDigest(fmt.Sprintf("joint-request/%d", request.NewConfigID)), SnapshotEnd: request.ActivationHeight, OldDomain: oldDomain, NewDomain: newDomain}, f.configurations[request.NewConfigID])
	if err != nil {
		t.Fatal(err)
	}
	snapshotDigest := reconfig.StateSnapshotDigest(snapshot)
	name, err := reconfig.StateSnapshotFilename(snapshotDigest[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	certificates := installerStateSyncCertificates(t, tx, oldQC, newDomain, request.CommittedBlockHash, snapshot.StateRoot, snapshotDigest[:], snapshot.PredecessorPrefixDigest, snapshot.RequestID, oldKeys, newKeys, request.OldMembers[:oldQuorum])
	closing := installerDecisionCertificateDigest(oldQC)
	cut := reconfig.CertifiedLaneCut{Lane: 0, CommittedHeight: request.ActivationHeight, CommittedBlockHash: request.CommittedBlockHash, OldDomain: oldDomain, NewDomain: newDomain, ClosingCertificateDigest: closing[:], StateRoot: snapshot.StateRoot, SnapshotDigest: snapshotDigest[:], SnapshotEnd: request.ActivationHeight, PredecessorPrefixDigest: snapshot.PredecessorPrefixDigest, RequestID: snapshot.RequestID}
	budget := reconfig.CertifiedFaultBudget{Value: 1, Version: request.NewConfigID}
	state, err := fixture.ledgerAuthority.BuildSuccessorState(request, budget, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := reconfig.CanonicalMembershipTransitionBytes(request, state, []reconfig.CertifiedLaneCut{cut})
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(payload)
	gbcDigest := installerFixtureDigest(fmt.Sprintf("joint-coordination/%d", request.NewConfigID))
	anchor := reconfig.GBCCommitCertificate{DeploymentVersion: base.DeploymentVersion, Epoch: 1, CommitteeVersion: 1, MetadataHeight: request.NewConfigID - 1, EntryType: reconfig.GBCEntryTypeMembership, Payload: payload, PayloadDigest: payloadDigest[:], ConfigID: request.NewConfigID, Lane: reconfig.GBCLane, Digest: gbcDigest, Signers: []uint64{100, 101, 102}, Quorum: 3}
	keys := installerEpochKeyCertificates(t, oldDomain, newDomain, certificates, digest[:], gbcDigest, installerConsensusKeyProfiles(request.TargetValidatorSet.Validators, newKeys), newKeys, fixture.authorityPrivate)
	evidence := reconfig.ActivationEvidenceBundle{Budget: budget, AuthorityState: state, Lanes: []reconfig.LaneActivationEvidence{{Lane: 0, OldDecisionQC: oldQC, Preparation: reconfig.Preparation{StateSyncCertificates: certificates, Bridge: reconfig.BridgeCertificate{TransitionVersion: tx.Version, OldConfigID: tx.OldConfigID, NewConfigID: tx.NewConfigID, TransitionDigest: digest[:], LockDigest: oldQC.Digest, OldDecisionQC: oldQC, NewPrepareQC: newQC, CarryOverSigners: carryOver, OldQuorum: oldQuorum, NewQuorum: newQuorum}}, EpochKeyCertificates: keys}}}
	requestDigest := installerActivationRequestDigest(request)
	evidence.RequestDigest = requestDigest[:]
	config := base
	config.EvidenceProvider = reconfig.ActivationEvidenceProviderFunc(func(actual reconfig.ActivationRequest) (reconfig.ActivationEvidenceBundle, error) {
		if installerActivationRequestDigest(actual) != requestDigest {
			return reconfig.ActivationEvidenceBundle{}, errors.New("changed original joint request")
		}
		return evidence, nil
	})
	config.Anchor = reconfig.TransitionAnchorFunc(func(actual []byte, id uint64) (reconfig.GBCCommitCertificate, error) {
		if id != request.NewConfigID || !bytes.Equal(actual, payload) {
			return reconfig.GBCCommitCertificate{}, errors.New("changed original joint anchor")
		}
		return anchor, nil
	})
	config.SignerProvider = ebcrypto.ConsensusSignerProviderFunc(func(id uint64, domain types.SigningDomain, expected ed25519.PublicKey) (ebcrypto.ConsensusSigner, error) {
		private := newKeys[id]
		if domain == oldDomain {
			private = oldKeys[id]
		} else if domain != newDomain {
			return nil, errors.New("wrong joint signer domain")
		}
		if len(private) != ed25519.PrivateKeySize || !bytes.Equal(private.Public().(ed25519.PublicKey), expected) {
			return nil, errors.New("wrong joint signer identity")
		}
		signer, err := ebcrypto.NewEd25519ConsensusSigner(id, domain, private)
		if err != nil {
			return nil, err
		}
		if len(observations) > 0 && observations[0].afterSign != nil {
			return referenceMigrationObservedSigner{ConsensusSigner: signer, after: observations[0].afterSign}, nil
		}
		return signer, nil
	})
	config.HandoffAuthority = reconfig.HandoffFenceAuthorityFunc(func(statement types.HandoffFenceStatement, members []uint64, quorum int, registry *ebcrypto.KeyRegistry) (reconfig.HandoffFenceCertificate, error) {
		result := reconfig.HandoffFenceCertificate{Statement: statement, Quorum: quorum}
		for _, id := range members[:quorum] {
			signer, err := ebcrypto.NewEd25519ConsensusSigner(id, statement.OldDomain, oldKeys[id])
			if err != nil {
				return result, err
			}
			share, err := signer.FenceAndSign(statement)
			if err != nil {
				return result, err
			}
			result.Signatures = append(result.Signatures, share)
		}
		if !reconfig.VerifyHandoffFenceCertificate(registry, result, members, quorum) {
			return result, errors.New("joint handoff failed")
		}
		return result, nil
	})
	var snapshotApplication reconfig.StateSnapshotApplication = app
	if len(observations) > 0 && observations[0].application != nil {
		snapshotApplication = observations[0].application
	}
	manager, err := reconfig.NewFileStateSnapshotManager(reconfig.FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: source, StateDirectory: destination, SignerProvider: config.SignerProvider, Application: snapshotApplication})
	if err != nil {
		t.Fatal(err)
	}
	config.StateSnapshots = manager
	// Reproduce the target-side issuance with the actual installation, then
	// require equality to the input certificate later consumed by the coordinator.
	registry, err := base.RegistriesByLane[0].Clone()
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.InstallSuccessorKeys(keys); err != nil {
		t.Fatal(err)
	}
	var local types.StateSyncCertificate
	for _, certificate := range certificates {
		if certificate.V2.Statement.TargetIdentity == 1 {
			local = certificate
		}
	}
	context := types.StateSyncAuthorityContextV2{TransitionVersion: tx.Version, OldConfigID: tx.OldConfigID, NewConfigID: tx.NewConfigID, OldDomain: oldDomain, NewDomain: newDomain, TransitionDigest: digest[:], CommittedHeight: request.ActivationHeight, CommittedBlockHash: request.CommittedBlockHash, StateRoot: snapshot.StateRoot, SnapshotEnd: request.ActivationHeight, SnapshotDigest: snapshotDigest[:], PredecessorPrefixDigest: snapshot.PredecessorPrefixDigest, TargetIdentity: 1, RequestID: snapshot.RequestID, OldMembers: request.OldMembers, ExpectedQuorum: oldQuorum}
	issued, err := manager.PrepareLocalSnapshotWithAuthorityContext(context, local.V2.Signatures, registry)
	if err != nil || !reflect.DeepEqual(issued, local) {
		t.Fatalf("actual target issuance differs: %v", err)
	}
	return config
}

func TestReferenceBusinessCertifiedThreeGenerationRestart(t *testing.T) {
	for _, invalidBridge := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid-bridge-%v", invalidBridge), func(t *testing.T) {
			testReferenceBusinessCertifiedThreeGenerationRestart(t, invalidBridge)
		})
	}
}

// These observers retain the actual file application, receipt store and runtime
// installer. They only schedule calls at existing interface boundaries; none
// supplies a business result, installation permit or voting permission.
type referenceActivationCutEvents struct {
	mu     sync.Mutex
	events []string
}

func (e *referenceActivationCutEvents) add(event string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.events = append(e.events, event)
}

func (e *referenceActivationCutEvents) precedes(t *testing.T, first, second string) {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	left, right := -1, -1
	for index, event := range e.events {
		if event == first && left < 0 {
			left = index
		}
		if event == second && right < 0 {
			right = index
		}
	}
	if left < 0 || right <= left {
		t.Fatalf("missing or reversed source events %q < %q: %v", first, second, e.events)
	}
	t.Logf("source order %s < %s: %v", first, second, e.events)
}

type referenceActivationCutStore struct {
	hotstuff.ReceiptStore
	after func(hotstuff.ExecutorReceipt)
}

func (s referenceActivationCutStore) AppendReceipt(receipt hotstuff.ExecutorReceipt) error {
	if err := s.ReceiptStore.AppendReceipt(receipt); err != nil {
		return err
	}
	if s.after != nil {
		s.after(receipt)
	}
	return nil
}

type referenceActivationCutSnapshot struct {
	*hotstuff.FileDurableApplication
	after func(reconfig.StateSnapshot) error
}

type referenceMigrationObservation struct {
	application reconfig.StateSnapshotApplication
	afterSign   func(types.SigningPurpose, []byte, types.DomainSignature)
}

type referenceMigrationObservedSigner struct {
	ebcrypto.ConsensusSigner
	after func(types.SigningPurpose, []byte, types.DomainSignature)
}

func (s referenceMigrationObservedSigner) Sign(purpose types.SigningPurpose, payload []byte) (types.DomainSignature, error) {
	signature, err := s.ConsensusSigner.Sign(purpose, payload)
	if err == nil {
		s.after(purpose, append([]byte(nil), payload...), signature)
	}
	return signature, err
}

func (a referenceActivationCutSnapshot) InstallStateSnapshot(snapshot reconfig.StateSnapshot) error {
	if err := a.FileDurableApplication.InstallStateSnapshot(snapshot); err != nil {
		return err
	}
	if a.after != nil {
		return a.after(snapshot)
	}
	return nil
}

type referenceActivationCutFixture struct {
	fixture     certifiedInstallerFixture
	business    runtimeReferenceSnapshotFixture
	app         *hotstuff.FileDurableApplication
	executor    *hotstuff.Executor
	base        reconfig.CertifiedActivationCoordinatorConfig
	initial     *types.ValidatorSet
	domain      types.SigningDomain
	blocks      []*types.Block
	request     reconfig.ActivationRequest
	source      string
	destination string
	receiptPath string
	journal     *reconfig.FileCertifiedTransitionJournal
}

func newReferenceActivationCutFixture(t *testing.T, events *referenceActivationCutEvents, afterReceipt func(hotstuff.ExecutorReceipt), afterSnapshot func(reconfig.StateSnapshot) error, failure string) *referenceActivationCutFixture {
	t.Helper()
	f := &referenceActivationCutFixture{fixture: newCertifiedInstallerFixtureWithReserve(t, true, true), business: newRuntimeReferenceSnapshotFixture(t), source: t.TempDir(), destination: t.TempDir()}
	f.initial = f.fixture.engines[0].GetCurrentValidatorSet()
	f.base = f.fixture.coordinatorConfig
	f.domain = f.base.InstalledByLane[0].Domain
	for version, raw := range f.business.configurations {
		var genesis referenceApplicationGenesis
		if err := json.Unmarshal(raw, &genesis); err != nil {
			t.Fatal(err)
		}
		genesis.DeploymentVersion = f.base.DeploymentVersion
		genesis.Signature = ed25519.Sign(f.business.operator, referenceApplicationGenesisSigningBytes(genesis))
		f.business.configurations[version], _ = json.Marshal(genesis)
	}
	if err := os.WriteFile(f.business.genesisPath, f.business.configurations[1], 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	f.app, err = openConfiguredDurableApplication(f.business.applicationPath, f.business.genesisPath, f.business.manifest, f.base.DeploymentVersion, 1)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	f.receiptPath = filepath.Join(root, "executor.wal")
	store, err := hotstuff.NewFileReceiptStore(f.receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	f.base.Store, err = reconfig.NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	f.journal, err = reconfig.NewFileCertifiedTransitionJournal(filepath.Join(root, "transition.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	f.base.RequireCertifiedTransitionJournal = true
	f.base.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: f.journal}
	installation := func(block *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition) error {
		if rank != 3 || !bytes.Equal(block.Hash, f.request.CommittedBlockHash) || !bytes.Equal(target.Hash(), f.request.TargetValidatorSet.Hash()) {
			return errors.New("activation cut changed the original ordered task")
		}
		observer := referenceActivationCutSnapshot{FileDurableApplication: f.app, after: afterSnapshot}
		observation := referenceMigrationObservation{application: observer, afterSign: func(purpose types.SigningPurpose, payload []byte, signature types.DomainSignature) {
			if purpose == types.SigningPurposeStateSyncAck {
				events.add("target-ack-generated")
			}
		}}
		f.base = referenceMigrationConfig(t, f.fixture, f.base, f.business, f.app, f.request, f.fixture.oldPrivateKeys, f.fixture.newPrivateKeys, f.source, f.destination, observation)
		if failure == "fence" {
			original := f.base.HandoffAuthority
			var injected sync.Once
			f.base.HandoffAuthority = reconfig.HandoffFenceAuthorityFunc(func(statement types.HandoffFenceStatement, members []uint64, quorum int, registry *ebcrypto.KeyRegistry) (reconfig.HandoffFenceCertificate, error) {
				certificate, err := original.Certify(statement, members, quorum, registry)
				if err == nil {
					injected.Do(func() {
						events.add("old-fence")
						err = errors.New("injected interruption after real predecessor fencing")
					})
				}
				return certificate, err
			})
		}
		coordinator, err := reconfig.NewCertifiedActivationCoordinator(f.base)
		if err != nil {
			return err
		}
		return coordinator.AuthorizeAndInstall(f.request)
	}
	f.executor, err = hotstuff.NewProductionExecutor(f.initial, referenceActivationCutStore{ReceiptStore: store, after: afterReceipt}, f.app, installation)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.executor.SetReconfigAuthorizer(func(intent *types.ReconfigData) bool { return intent.Type == types.ReconfigLeave && intent.NodeID == 6 }); err != nil {
		t.Fatal(err)
	}
	f.base.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
		if err := installCertifiedClusterActivationWithPermitAndExecutor(record, contexts, permit, f.fixture.membership, f.fixture.engines, nil, "", nil, f.fixture.ledgerAuthority, recovering, f.executor); err != nil {
			return err
		}
		events.add("consumer-publish")
		if failure == "publication" {
			return errors.New("injected interruption after real consumer publication")
		}
		return nil
	})
	f.blocks = referenceMigrationEffectBlocks(t, f.business, f.app, f.domain, 1)
	trigger := types.NewBlock(3, f.blocks[1].Hash, nil, 3, f.domain.Epoch, 1, 3, nil, nil)
	trigger.DeploymentVersion, trigger.ConfigID = f.domain.DeploymentVersion, f.domain.ConfigID
	f.request = referenceMigrationRequest(t, trigger, f.initial, 6, f.fixture.oldPrivateKeys[6])
	f.blocks = append(f.blocks, trigger)
	return f
}

func referenceActivationCutAwait(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	select {
	case <-ready:
	case <-time.After(10 * time.Second):
		t.Fatal("source scheduling barrier was not reached")
	}
}

func referenceActivationCutResult(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("source call did not finish after barrier release")
		return nil
	}
}

func TestReferenceBusinessActivationCutSerialized(t *testing.T) {
	for _, queuedConfiguration := range []uint64{1, 2} {
		t.Run(fmt.Sprintf("queued-configuration-%d", queuedConfiguration), func(t *testing.T) {
			events := &referenceActivationCutEvents{}
			oldReady, oldRelease := make(chan struct{}), make(chan struct{})
			adoptReady, adoptRelease := make(chan struct{}), make(chan struct{})
			var oldOnce, adoptOnce, releaseOld, releaseAdopt sync.Once
			t.Cleanup(func() { releaseOld.Do(func() { close(oldRelease) }); releaseAdopt.Do(func() { close(adoptRelease) }) })
			f := newReferenceActivationCutFixture(t, events, func(receipt hotstuff.ExecutorReceipt) {
				if receipt.Rank == 2 && receipt.Status == hotstuff.ReceiptPrepared && !receipt.ExecutionApplied {
					oldOnce.Do(func() { close(oldReady); <-oldRelease })
				}
				if receipt.Rank == 2 && receipt.ExecutionApplied {
					events.add("old-effect-durable")
				}
				if receipt.Rank == 4 && receipt.Status == hotstuff.ReceiptPrepared {
					events.add("new-task-admitted")
				}
			}, func(snapshot reconfig.StateSnapshot) error {
				adoptOnce.Do(func() { events.add("snapshot-adopt"); close(adoptReady); <-adoptRelease })
				return nil
			}, "")
			if _, err := f.executor.ApplyOrderedBlock(f.blocks[0], 1); err != nil {
				t.Fatal(err)
			}
			oldDone, installDone := make(chan error, 1), make(chan error, 1)
			go func() { _, err := f.executor.ApplyOrderedBlock(f.blocks[1], 2); oldDone <- err }()
			referenceActivationCutAwait(t, oldReady)
			installInvoked := make(chan struct{})
			go func() {
				close(installInvoked)
				_, err := f.executor.ApplyOrderedBlock(f.blocks[2], 3)
				installDone <- err
			}()
			referenceActivationCutAwait(t, installInvoked)
			releaseOld.Do(func() { close(oldRelease) })
			referenceActivationCutAwait(t, adoptReady)
			state, err := f.app.ReferenceStateSnapshot()
			if err != nil || state.Cursor != 0 || len(state.Effects) != 1 || f.fixture.membership.GetCurrentConfig().ID != 1 {
				t.Fatal("adoption confused inherited effects with consumer publication", err)
			}
			queuedDomain := f.domain
			queuedDomain.ConfigID, queuedDomain.Epoch = queuedConfiguration, queuedConfiguration
			queued := referenceMigrationEffectBlocks(t, f.business, f.app, queuedDomain, 4)
			queuedDone, queuedInvoked := make(chan error, 1), make(chan struct{})
			go func() { close(queuedInvoked); _, err := f.executor.ApplyOrderedBlock(queued[0], 4); queuedDone <- err }()
			referenceActivationCutAwait(t, queuedInvoked)
			releaseAdopt.Do(func() { close(adoptRelease) })
			if err := referenceActivationCutResult(t, oldDone); err != nil {
				t.Fatal(err)
			}
			if err := referenceActivationCutResult(t, installDone); err != nil {
				t.Fatal(err)
			}
			queuedErr := referenceActivationCutResult(t, queuedDone)
			if queuedConfiguration == 1 {
				if !errors.Is(queuedErr, hotstuff.ErrOrderedBlockOutsideInstalledDomain) {
					t.Fatal("old queued task crossed the adopted successor", queuedErr)
				}
				queuedDomain.ConfigID, queuedDomain.Epoch = 2, 2
				queued = referenceMigrationEffectBlocks(t, f.business, f.app, queuedDomain, 4)
				if _, err := f.executor.ApplyOrderedBlock(queued[0], 4); err != nil {
					t.Fatal(err)
				}
			} else if queuedErr != nil {
				t.Fatal(queuedErr)
			}
			if _, err := f.executor.ApplyOrderedBlock(queued[1], 5); err != nil {
				t.Fatal(err)
			}
			if _, err := f.executor.ApplyOrderedBlock(queued[1], 5); err != nil {
				t.Fatal(err)
			}
			state, err = f.app.ReferenceStateSnapshot()
			if err != nil || len(state.Effects) != 2 || state.Cursor != 2 {
				t.Fatal("legitimate successor progress was lost or duplicated", err)
			}
			events.precedes(t, "old-effect-durable", "snapshot-adopt")
			events.precedes(t, "snapshot-adopt", "target-ack-generated")
			events.precedes(t, "target-ack-generated", "consumer-publish")
			events.precedes(t, "snapshot-adopt", "consumer-publish")
			events.precedes(t, "consumer-publish", "new-task-admitted")
		})
	}
}

func TestReferenceBusinessActivationCutFailureFencesEffects(t *testing.T) {
	for _, failure := range []string{"adoption", "fence", "publication"} {
		t.Run(failure, func(t *testing.T) {
			events := &referenceActivationCutEvents{}
			installs := 0
			f := newReferenceActivationCutFixture(t, events, nil, func(snapshot reconfig.StateSnapshot) error {
				installs++
				if failure == "adoption" && installs == 2 {
					return errors.New("injected interruption after adoption before old fence")
				}
				return nil
			}, failure)
			for _, block := range f.blocks[:2] {
				if _, err := f.executor.ApplyOrderedBlock(block, uint64(block.Rank)); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.executor.ApplyOrderedBlock(f.blocks[2], 3); err == nil || reconfig.Classify(err) != reconfig.RecoveryRequired || !f.executor.RecoveryFenced() {
				t.Fatal("post-effect interruption did not retain the executor fence", err)
			}
			pending, found := f.executor.ReceiptForRank(3)
			if !found || pending.Status != hotstuff.ReceiptPrepared || !pending.ExecutionApplied || len(pending.ApplicationReceiptDigest) == 0 {
				t.Fatal("interruption lost the actual application completion")
			}
			before, err := f.app.RecoverySnapshotV1()
			if err != nil {
				t.Fatal(err)
			}
			tail := referenceMigrationEffectBlocks(t, f.business, f.app, f.domain, 4)
			if _, err := f.executor.ApplyOrderedBlock(tail[0], 4); !errors.Is(err, hotstuff.ErrExecutorRecoveryFence) {
				t.Fatal("old business reopened after post-effect failure", err)
			}
			if _, err := f.executor.ApplyOrderedBlock(f.blocks[2], 3); !errors.Is(err, hotstuff.ErrExecutorRecoveryFence) {
				t.Fatal("ordinary retry bypassed authenticated recovery", err)
			}
			after, err := f.app.RecoverySnapshotV1()
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("blocked calls appended a fresh application frame", err)
			}
			reopened, err := openConfiguredDurableApplication(f.business.applicationPath, f.business.genesisPath, f.business.manifest, f.base.DeploymentVersion, 1)
			if err != nil {
				t.Fatal(err)
			}
			store, err := hotstuff.NewFileReceiptStore(f.receiptPath)
			if err != nil {
				t.Fatal(err)
			}
			restarted := hotstuff.NewExecutorWithReceiptStore(f.initial, store)
			if err := restarted.SetDurableApplication(reopened); err != nil {
				t.Fatal(err)
			}
			if !restarted.RecoveryFenced() {
				t.Fatal("restart released the unfinished original installation")
			}
			expected := hotstuff.ApplicationReceipt{FormatVersion: hotstuff.ApplicationReceiptFormatVersion, Rank: 3, BlockHeight: f.blocks[2].Height, BlockHash: f.blocks[2].Hash, Status: hotstuff.ApplicationReceiptApplied, PreStateRoot: pending.PreStateRoot, PostStateRoot: pending.PostStateRoot, ReceiptDigest: pending.ApplicationReceiptDigest}
			actual, err := reopened.Recover(expected)
			if err != nil || !bytes.Equal(actual.ReceiptDigest, pending.ApplicationReceiptDigest) {
				t.Fatal("restart did not recover the exact actual completion", err)
			}
			reloaded, err := reopened.RecoverySnapshotV1()
			if err != nil || !reflect.DeepEqual(before, reloaded) {
				t.Fatal("receipt recovery changed original application history", err)
			}
			// Resume from the actual attempt/application/executor logs. Startup
			// recovery installs consumers but must not release voting on its own.
			for _, engine := range f.fixture.engines {
				engine.FenceVoting()
			}
			f.app, f.executor = reopened, restarted
			manager, err := reconfig.NewFileStateSnapshotManager(reconfig.FileStateSnapshotManagerConfig{LocalIdentity: 1, SourceDirectory: f.source, StateDirectory: f.destination, SignerProvider: f.base.SignerProvider, Application: reopened})
			if err != nil {
				t.Fatal(err)
			}
			f.base.StateSnapshots = manager
			gate := &runtimeStartupApplicationRecoveryGate{}
			releases := 0
			f.base.UnfenceWithError = func() error { releases++; return errors.New("startup voting release is separate") }
			f.base.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
				return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, f.fixture.membership, f.fixture.engines, nil, "", nil, f.fixture.ledgerAuthority, recovering, true, restarted, gate.snapshot())
			})
			attempt, err := f.journal.LoadTransitionJournal()
			if err != nil {
				t.Fatal(err)
			}
			var originalCoordination reconfig.GBCCommitCertificate
			if err := json.Unmarshal(attempt.Record.RecoveryGBC, &originalCoordination); err != nil {
				t.Fatal(err)
			}
			vector := referenceMigrationStartupVector(t, reopened, restarted, f.blocks, f.domain, f.request.OldMembers, f.fixture.oldPrivateKeys, originalCoordination)
			vector.ActivationHistory, err = f.base.Store.(reconfig.ClusterActivationHistoryStore).LoadHistory()
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := reconfig.NewCertifiedActivationCoordinator(f.base)
			if err != nil {
				t.Fatal(err)
			}
			authority := &runtimeActivationAuthority{coordinator: coordinator, applicationRecovery: gate}
			if repaired, err := restarted.RecoverCertifiedStartupApplicationWithInstallation(vector, authority.RecoverStartupApplication); err != nil || !repaired {
				t.Fatalf("boundary recovery did not resume the original attempt: repaired=%v err=%v", repaired, err)
			}
			finished, found := restarted.ReceiptForRank(3)
			if !found || finished.Status != hotstuff.ReceiptCommitted || restarted.RecoveryFenced() || !bytes.Equal(finished.ApplicationReceiptDigest, pending.ApplicationReceiptDigest) || releases != 0 || !f.fixture.engines[0].VotingFenced() || gate.snapshot() != nil {
				t.Fatal("boundary recovery changed the original completion or voting authority")
			}
			recovered, err := reopened.RecoverySnapshotV1()
			if err != nil || !reflect.DeepEqual(reloaded, recovered) {
				t.Fatal("authenticated consumer recovery repeated an application effect", err)
			}
			if _, err := restarted.ApplyOrderedBlock(f.blocks[2], 3); err != nil {
				t.Fatal("exact original completion replay failed", err)
			}
			newDomain := coordinator.InstalledByLane()[0].Domain
			for _, block := range referenceMigrationEffectBlocks(t, f.business, reopened, newDomain, 4) {
				if _, err := restarted.ApplyOrderedBlock(block, uint64(block.Rank)); err != nil {
					t.Fatal("recovered successor cannot process a legitimate business task", err)
				}
			}
			state, err := reopened.ReferenceStateSnapshot()
			if err != nil || len(state.Effects) != 2 || state.Cursor != 2 {
				t.Fatal("forward recovery lost or duplicated actual business effects", err)
			}
			t.Logf("retained original task rank=%d config=%d failure=%s receipt=%x", pending.Rank, f.request.OldConfigID, failure, actual.ReceiptDigest)
		})
	}
}

type referenceMigrationRankCut struct {
	hotstuff.ReceiptStore
	cut bool
}

func (s *referenceMigrationRankCut) AppendReceipt(receipt hotstuff.ExecutorReceipt) error {
	if !s.cut && receipt.Rank == 6 && receipt.Status == hotstuff.ReceiptPrepared && receipt.ExecutionApplied {
		s.cut = true
		return errors.New("rank6 effect marker write cut")
	}
	return s.ReceiptStore.AppendReceipt(receipt)
}

func referenceMigrationStartupVector(t *testing.T, app *hotstuff.FileDurableApplication, executor *hotstuff.Executor, blocks []*types.Block, domain types.SigningDomain, members []uint64, keys map[uint64]ed25519.PrivateKey, certificate reconfig.GBCCommitCertificate) hotstuff.StartupRecoveryVector {
	t.Helper()
	path := filepath.Join(t.TempDir(), "orderer.wal")
	orderer, err := hotstuff.NewDurableGlobalOrdererV3(1, time.Second, path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	last := blocks[len(blocks)-1]
	for _, block := range blocks {
		rank := uint64(block.Rank)
		if err := orderer.SubmitCommitted(hotstuff.InstanceOutput{Rank: rank, InstanceID: 0, LocalHeight: block.Height, BlockHash: block.Hash, Block: block}); err != nil {
			t.Fatal(err)
		}
		delivery, err := orderer.NextDelivery(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if block == last {
			break
		}
		receipt, found := executor.ReceiptForRank(rank)
		if !found || receipt.Status != hotstuff.ReceiptCommitted {
			t.Fatal("startup prefix lost a completed executor task")
		}
		ack := delivery.AckReceipt()
		ack.ExecutorReceiptDigest, ack.Disposition = receipt.ReceiptDigest, string(receipt.Disposition)
		if err := orderer.Ack(ack); err != nil {
			t.Fatal(err)
		}
	}
	orderer, err = hotstuff.NewDurableGlobalOrdererV3(1, time.Second, path)
	if err != nil {
		t.Fatal(err)
	}
	vector := hotstuff.StartupRecoveryVector{RequireComplete: true, RequireApplication: true}
	vector.Application, err = app.RecoverySnapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	vector.ExecutorReceipts, err = executor.ExecutorReceipts()
	if err != nil {
		t.Fatal(err)
	}
	vector.Orderer, err = orderer.RecoverySnapshotWithError()
	if err != nil {
		t.Fatal(err)
	}
	vector.LanePrefixes = []storage.CommittedPrefix{{Domain: domain, Height: last.Height, Hash: last.Hash}}
	qc := types.NewQuorumCertificateForDomain(last.Hash, last.Height, domain, types.PhaseDecide)
	message, err := types.QCSigningBytesForDomain(last.Hash, last.Height, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range members[:len(members)-1] {
		qc.AddSignature(id, ebcrypto.Sign(message, keys[id]))
	}
	vector.SafetyStates = []hotstuff.ConsensusSafetyState{{FormatVersion: 1, NodeID: 1, Domain: domain, LastCommittedHeight: last.Height, HighQC: qc.Clone(), LockedQC: qc.Clone(), CommitQC: qc.Clone()}}
	vector.GBCEntries = []gbc.Entry{{Height: certificate.MetadataHeight, View: certificate.MetadataView, Type: gbc.EntryType(certificate.EntryType), CommitteeVersion: certificate.CommitteeVersion, Lane: certificate.Lane, DeploymentVersion: domain.DeploymentVersion, Epoch: certificate.Epoch, Payload: certificate.Payload}}
	height, prefix, err := gbc.CommittedPrefixDigest(vector.GBCEntries)
	if err != nil {
		t.Fatal(err)
	}
	vector.GBCPrefix = gbc.DurablePrefix{Height: height, CommitteeVersion: certificate.CommitteeVersion, Digest: prefix[:]}
	return vector
}

func testReferenceBusinessCertifiedThreeGenerationRestart(t *testing.T, invalidBridge bool) {
	fixture := newCertifiedInstallerFixtureWithReserve(t, true, true)
	initial := fixture.engines[0].GetCurrentValidatorSet()
	f := newRuntimeReferenceSnapshotFixture(t)
	// Bind the business authority to this fixture's actual deployment.
	for version, raw := range f.configurations {
		var genesis referenceApplicationGenesis
		if err := json.Unmarshal(raw, &genesis); err != nil {
			t.Fatal(err)
		}
		genesis.DeploymentVersion = fixture.coordinatorConfig.DeploymentVersion
		genesis.Signature = ed25519.Sign(f.operator, referenceApplicationGenesisSigningBytes(genesis))
		f.configurations[version], _ = json.Marshal(genesis)
	}
	if err := os.WriteFile(f.genesisPath, f.configurations[1], 0o600); err != nil {
		t.Fatal(err)
	}
	openApplication := func() *hotstuff.FileDurableApplication {
		app, err := openConfiguredDurableApplication(f.applicationPath, f.genesisPath, f.manifest, fixture.coordinatorConfig.DeploymentVersion, 1)
		if err != nil {
			t.Fatal(err)
		}
		return app
	}
	app := openApplication()
	root := t.TempDir()
	receiptPath, activationPath, migrationPath := filepath.Join(root, "executor.wal"), filepath.Join(root, "activation.jsonl"), filepath.Join(root, "migration.jsonl")
	store, err := hotstuff.NewFileReceiptStore(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	executor := hotstuff.NewExecutorWithReceiptStore(initial, &startupApplicationWriteCut{ReceiptStore: store, failAt: 23})
	if err := executor.SetDurableApplication(app); err != nil {
		t.Fatal(err)
	}
	if err := executor.SetReconfigAuthorizer(func(intent *types.ReconfigData) bool {
		return intent.Type == types.ReconfigLeave && (intent.NodeID == 6 || intent.NodeID == 5)
	}); err != nil {
		t.Fatal(err)
	}
	base := fixture.coordinatorConfig
	base.Store, err = reconfig.NewFileClusterActivationStore(activationPath)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := reconfig.NewFileCertifiedTransitionJournal(migrationPath)
	if err != nil {
		t.Fatal(err)
	}
	base.RequireCertifiedTransitionJournal = true
	base.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: journal}
	base.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
		return installCertifiedClusterActivationWithPermitAndExecutor(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, executor)
	})
	source, destination := t.TempDir(), t.TempDir()
	var blocks []*types.Block
	domain := base.InstalledByLane[0].Domain
	for _, block := range referenceMigrationEffectBlocks(t, f, app, domain, 1) {
		if _, err := executor.ApplyOrderedBlock(block, uint64(block.Rank)); err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, block)
	}
	firstBlock := types.NewBlock(3, blocks[1].Hash, nil, 3, 1, 1, 3, nil, nil)
	firstBlock.DeploymentVersion, firstBlock.ConfigID = domain.DeploymentVersion, 1
	firstRequest := referenceMigrationRequest(t, firstBlock, initial, 6, fixture.oldPrivateKeys[6])
	var firstCoordinator *reconfig.CertifiedActivationCoordinator
	var validFirstEvidence []byte
	if err := executor.SetCertifiedInstallationAuthority(func(block *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition) error {
		if rank != 3 || !bytes.Equal(block.Hash, firstBlock.Hash) || !bytes.Equal(target.Hash(), firstRequest.TargetValidatorSet.Hash()) {
			return errors.New("wrong first joint task")
		}
		base = referenceMigrationConfig(t, fixture, base, f, app, firstRequest, fixture.oldPrivateKeys, fixture.newPrivateKeys, source, destination)
		if invalidBridge {
			provider := base.EvidenceProvider
			base.EvidenceProvider = reconfig.ActivationEvidenceProviderFunc(func(request reconfig.ActivationRequest) (reconfig.ActivationEvidenceBundle, error) {
				evidence, err := provider.EvidenceFor(request)
				if err != nil {
					return evidence, err
				}
				validFirstEvidence, err = json.Marshal(evidence)
				if err != nil {
					return evidence, err
				}
				evidence.Lanes[0].Preparation.Bridge.CarryOverSigners = []uint64{6}
				return evidence, err
			})
		}
		firstCoordinator, err = reconfig.NewCertifiedActivationCoordinator(base)
		if err != nil {
			return err
		}
		installErr := firstCoordinator.AuthorizeAndInstall(firstRequest)
		if installErr != nil {
			t.Logf("original first-generation install error: %v", installErr)
		}
		return installErr
	}); err != nil {
		t.Fatal(err)
	}
	_, installErr := executor.ApplyOrderedBlock(firstBlock, 3)
	if invalidBridge {
		pending, ok := executor.ReceiptForRank(3)
		if installErr == nil || reconfig.Classify(installErr) != reconfig.RecoveryRequired || !executor.RecoveryFenced() || !ok || pending.Status != hotstuff.ReceiptPrepared || !pending.ExecutionApplied || len(pending.ApplicationReceiptDigest) == 0 || bytes.Equal(pending.PostStateRoot, pending.PreStateRoot) {
			t.Fatalf("post-effect installation rejection did not preserve its durable fence: %+v err=%v", pending, installErr)
		}
		reopened := openApplication()
		actual, err := reopened.Recover(hotstuff.ApplicationReceipt{FormatVersion: hotstuff.ApplicationReceiptFormatVersion, Rank: 3, BlockHeight: firstBlock.Height, BlockHash: firstBlock.Hash, Status: hotstuff.ApplicationReceiptApplied, PreStateRoot: pending.PreStateRoot, PostStateRoot: pending.PostStateRoot, ReceiptDigest: pending.ApplicationReceiptDigest})
		state, stateErr := reopened.ReferenceStateSnapshot()
		if err != nil || stateErr != nil || actual.Status != hotstuff.ApplicationReceiptCommitted || !bytes.Equal(actual.ReceiptDigest, pending.ApplicationReceiptDigest) || len(state.Effects) != 1 || fixture.membership.GetCurrentConfig().ID != 1 || fixture.engines[0].GetCurrentValidatorSet().Epoch != 1 {
			t.Fatal("rejected bridge lost business completion or installed membership", err, stateErr)
		}
		// Reopen the actual journals. Consumer installation and original executor
		// completion require the task-bound application recovery permit.
		validProviderCalls := 0
		base.EvidenceProvider = reconfig.ActivationEvidenceProviderFunc(func(request reconfig.ActivationRequest) (reconfig.ActivationEvidenceBundle, error) {
			validProviderCalls++
			var evidence reconfig.ActivationEvidenceBundle
			decodeErr := json.Unmarshal(validFirstEvidence, &evidence)
			return evidence, decodeErr
		})
		base.Store, err = reconfig.NewFileClusterActivationStore(activationPath)
		if err != nil {
			t.Fatal(err)
		}
		freshJournal, err := reconfig.NewFileCertifiedTransitionJournal(migrationPath)
		if err != nil {
			t.Fatal(err)
		}
		base.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: freshJournal}
		journalBefore, err := freshJournal.LoadTransitionJournal()
		if err != nil || journalBefore.State != reconfig.TransitionJournalAborted || len(journalBefore.Records) == 0 || journalBefore.Records[len(journalBefore.Records)-1].Irreversible {
			t.Fatal("refused attempt did not abort cleanly before old-domain close boundary", err)
		}
		fixture.engines[0].FenceVoting()
		app = reopened
		store, err = hotstuff.NewFileReceiptStore(receiptPath)
		if err != nil {
			t.Fatal(err)
		}
		executor = hotstuff.NewExecutorWithReceiptStore(initial, &referenceMigrationRankCut{ReceiptStore: store})
		if err := executor.SetDurableApplication(app); err != nil {
			t.Fatal(err)
		}
		if err := executor.SetReconfigAuthorizer(func(intent *types.ReconfigData) bool {
			return intent.Type == types.ReconfigLeave && (intent.NodeID == 6 || intent.NodeID == 5)
		}); err != nil {
			t.Fatal(err)
		}
		gate := &runtimeStartupApplicationRecoveryGate{}
		releases := 0
		base.UnfenceWithError = func() error { releases++; return errors.New("startup voting remains fenced") }
		base.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
			return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, true, executor, gate.snapshot())
		})
		restartedCoordinator, err := reconfig.NewCertifiedActivationCoordinator(base)
		if err != nil {
			t.Fatal(err)
		}
		var originalCoordination reconfig.GBCCommitCertificate
		if err := json.Unmarshal(journalBefore.Record.RecoveryGBC, &originalCoordination); err != nil {
			t.Fatal(err)
		}
		startupVector := referenceMigrationStartupVector(t, app, executor, append(blocks, firstBlock), domain, firstRequest.OldMembers, fixture.oldPrivateKeys, originalCoordination)
		authority := &runtimeActivationAuthority{coordinator: restartedCoordinator, applicationRecovery: gate}
		if repaired, err := executor.RecoverCertifiedStartupApplicationWithInstallation(startupVector, authority.RecoverStartupApplication); err != nil || !repaired {
			t.Fatalf("original rejected installation recovery: repaired=%v err=%v", repaired, err)
		}
		if err := restartedCoordinator.RecoverConsumers(); err != nil || !restartedCoordinator.IsFenced() || validProviderCalls != 1 || releases != 0 || !fixture.engines[0].VotingFenced() || gate.snapshot() != nil {
			t.Fatal("authenticated retry changed voting authority or original material", err)
		}
		journalAfter, err := freshJournal.LoadTransitionJournal()
		if err != nil || journalAfter.State != reconfig.TransitionJournalInstalled {
			t.Fatalf("clean recovery did not install journal: state=%v err=%v", journalAfter.State, err)
		}
		if bytes.Equal(journalBefore.TailDigest, journalAfter.TailDigest) {
			t.Fatal("clean recovery did not advance journal tail")
		}
		lastRecord := journalAfter.Records[len(journalAfter.Records)-1]
		firstRecord := journalBefore.Records[len(journalBefore.Records)-1]
		if lastRecord.Generation <= firstRecord.Generation || lastRecord.RetryGeneration <= firstRecord.RetryGeneration {
			t.Fatalf("clean recovery did not advance generations: before=(gen=%d retry=%d) after=(gen=%d retry=%d)", firstRecord.Generation, firstRecord.RetryGeneration, lastRecord.Generation, lastRecord.RetryGeneration)
		}
		if fixture.membership.GetCurrentConfig().ID != 2 || fixture.engines[0].GetCurrentValidatorSet().Epoch != 2 {
			t.Fatalf("clean recovery did not advance membership: config=%d epoch=%d", fixture.membership.GetCurrentConfig().ID, fixture.engines[0].GetCurrentValidatorSet().Epoch)
		}
		finished, ok := executor.ReceiptForRank(3)
		after, err := app.ReferenceStateSnapshot()
		if !ok || finished.Status != hotstuff.ReceiptCommitted || executor.RecoveryFenced() || !bytes.Equal(finished.ApplicationReceiptDigest, pending.ApplicationReceiptDigest) || err != nil || !reflect.DeepEqual(after, state) {
			t.Fatal("retry repeated a business effect or failed to finish the original task", err)
		}
		firstCoordinator, installErr = restartedCoordinator, nil
	}
	if installErr != nil {
		t.Fatal(installErr)
	}
	blocks = append(blocks, firstBlock)
	first, ok := executor.ReceiptForRank(3)
	if !ok || first.Status != hotstuff.ReceiptCommitted || len(executor.GetCurrentValidatorSet().Validators) != 6 {
		t.Fatal("first real membership install failed")
	}
	history, err := firstCoordinator.DurableActivationHistory()
	if err != nil || len(history) != 1 {
		t.Fatal("first persistent activation absent", err)
	}
	parent, err := app.ReferenceStateSnapshot()
	if err != nil || len(parent.Effects) != 1 || parent.Cursor != 0 {
		t.Fatal("first seed lost the real business effect", err)
	}
	domain = history[0].Lanes[0].Installed.Domain
	for _, block := range referenceMigrationEffectBlocks(t, f, app, domain, 4) {
		if _, err := executor.ApplyOrderedBlock(block, uint64(block.Rank)); err != nil {
			t.Fatal(err)
		}
		blocks = append(blocks, block)
	}
	last := types.NewBlock(6, blocks[4].Hash, nil, 6, 2, 1, 6, nil, nil)
	last.DeploymentVersion, last.ConfigID = domain.DeploymentVersion, 2
	request := referenceMigrationRequest(t, last, executor.GetCurrentValidatorSet(), 5, fixture.oldPrivateKeys[5])
	registry, err := ebcrypto.RestoreKeyRegistry(history[0].Lanes[0].RegistrySnapshot, base.AuthorityKeys)
	if err != nil {
		t.Fatal(err)
	}
	base.InstalledByLane = map[uint64]reconfig.InstalledConfiguration{0: history[0].Lanes[0].Installed}
	base.RegistriesByLane = map[uint64]*ebcrypto.KeyRegistry{0: registry}
	newKeys := make(map[uint64]ed25519.PrivateKey)
	for _, id := range request.NewMembers {
		_, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		newKeys[id] = private
	}
	if err := executor.SetCertifiedInstallationAuthority(func(block *types.Block, rank uint64, target *types.ValidatorSet, transitions []*types.EpochTransition) error {
		if rank != 6 || !bytes.Equal(block.Hash, last.Hash) || !bytes.Equal(target.Hash(), request.TargetValidatorSet.Hash()) {
			return errors.New("wrong second joint task")
		}
		config := referenceMigrationConfig(t, fixture, base, f, app, request, fixture.newPrivateKeys, newKeys, source, destination)
		config.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
			return installCertifiedClusterActivationWithPermitAndExecutor(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, executor)
		})
		coordinator, err := reconfig.NewCertifiedActivationCoordinator(config)
		if err != nil {
			return err
		}
		return coordinator.AuthorizeAndInstall(request)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := executor.ApplyOrderedBlock(last, 6); err == nil {
		t.Fatal("effect marker failure was not reached")
	}
	blocks = append(blocks, last)
	before, err := app.ReferenceStateSnapshot()
	if err != nil || len(before.Effects) != 2 {
		t.Fatal("second real effect absent at crash", err)
	}
	fixture.engines[0].FenceVoting()
	app = openApplication()
	store, err = hotstuff.NewFileReceiptStore(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	executor = hotstuff.NewExecutorWithReceiptStore(initial, store)
	if err := executor.SetDurableApplication(app); err != nil {
		t.Fatal(err)
	}
	if !executor.RecoveryFenced() {
		t.Fatal("pending task was released before authenticated recovery")
	}
	base.Store, err = reconfig.NewFileClusterActivationStore(activationPath)
	if err != nil {
		t.Fatal(err)
	}
	journal, err = reconfig.NewFileCertifiedTransitionJournal(migrationPath)
	if err != nil {
		t.Fatal(err)
	}
	base.TransitionJournalsByLane = map[uint64]reconfig.CertifiedTransitionJournal{0: journal}
	base = referenceMigrationConfig(t, fixture, base, f, app, request, fixture.newPrivateKeys, newKeys, source, destination)
	gate := &runtimeStartupApplicationRecoveryGate{}
	releases := 0
	base.UnfenceWithError = func() error { releases++; return errors.New("startup is fenced") }
	base.CertifiedInstaller = reconfig.CertifiedClusterActivationInstallerFunc(func(record reconfig.ClusterActivationRecord, contexts map[uint64]reconfig.LaneSecurityContext, permit reconfig.CertifiedInstallPermit, recovering bool) error {
		return installCertifiedClusterActivationWithRecoveryPermit(record, contexts, permit, fixture.membership, fixture.engines, nil, "", nil, fixture.ledgerAuthority, recovering, true, executor, gate.snapshot())
	})
	coordinator, err := reconfig.NewCertifiedActivationCoordinator(base)
	if err != nil {
		t.Fatal(err)
	}
	authority := &runtimeActivationAuthority{coordinator: coordinator, applicationRecovery: gate}
	ordererPath := filepath.Join(root, "orderer.wal")
	orderer, err := hotstuff.NewDurableGlobalOrdererV3(1, time.Second, ordererPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, block := range blocks {
		rank := uint64(block.Rank)
		if err := orderer.SubmitCommitted(hotstuff.InstanceOutput{Rank: rank, InstanceID: 0, LocalHeight: block.Height, BlockHash: block.Hash, Block: block}); err != nil {
			t.Fatal(err)
		}
		delivery, err := orderer.NextDelivery(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rank == 6 {
			break
		}
		ack := delivery.AckReceipt()
		receipt, _ := executor.ReceiptForRank(rank)
		ack.ExecutorReceiptDigest = receipt.ReceiptDigest
		ack.Disposition = string(receipt.Disposition)
		if rank == 3 {
			delivery.CutRank = rank
			if err := orderer.BeginActivationFence(delivery); err != nil {
				t.Fatal(err)
			}
			ack.ActivationRecordDigest = history[0].RecordDigest
			cuts, err := reconfig.LaneCutsDigest([]reconfig.CertifiedLaneCut{history[0].Lanes[0].Cut})
			if err != nil {
				t.Fatal(err)
			}
			ack.LaneCutDigest = cuts[:]
			ack.GBCCommitDigest = history[0].GBC.Digest
			ack.TransitionDigest = history[0].GBC.PayloadDigest
		}
		if err := orderer.Ack(ack); err != nil {
			t.Fatal(err)
		}
	}
	orderer, err = hotstuff.NewDurableGlobalOrdererV3(1, time.Second, ordererPath)
	if err != nil {
		t.Fatal(err)
	}
	vector := hotstuff.StartupRecoveryVector{RequireComplete: true, RequireApplication: true, ActivationHistory: history}
	vector.Application, err = app.RecoverySnapshotV1()
	if err != nil {
		t.Fatal(err)
	}
	vector.ExecutorReceipts, err = executor.ExecutorReceipts()
	if err != nil {
		t.Fatal(err)
	}
	vector.Orderer, err = orderer.RecoverySnapshotWithError()
	if err != nil {
		t.Fatal(err)
	}
	vector.LanePrefixes = []storage.CommittedPrefix{{Domain: domain, Height: 6, Hash: last.Hash}}
	qc := types.NewQuorumCertificateForDomain(last.Hash, 6, domain, types.PhaseDecide)
	message, err := types.QCSigningBytesForDomain(last.Hash, 6, domain)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range request.OldMembers[:len(request.OldMembers)-1] {
		qc.AddSignature(id, ebcrypto.Sign(message, fixture.newPrivateKeys[id]))
	}
	vector.SafetyStates = []hotstuff.ConsensusSafetyState{{FormatVersion: 1, NodeID: 1, Domain: domain, LastCommittedHeight: 6, HighQC: qc.Clone(), LockedQC: qc.Clone(), CommitQC: qc.Clone()}}
	certificate := history[0].GBC
	entry := gbc.Entry{Height: certificate.MetadataHeight, View: certificate.MetadataView, Type: gbc.EntryType(certificate.EntryType), CommitteeVersion: certificate.CommitteeVersion, Lane: certificate.Lane, DeploymentVersion: domain.DeploymentVersion, Epoch: certificate.Epoch, Payload: certificate.Payload}
	vector.GBCEntries = []gbc.Entry{entry}
	height, prefix, err := gbc.CommittedPrefixDigest(vector.GBCEntries)
	if err != nil {
		t.Fatal(err)
	}
	vector.GBCPrefix = gbc.DurablePrefix{Height: height, CommitteeVersion: entry.CommitteeVersion, Digest: prefix[:]}
	if repaired, err := executor.RecoverCertifiedStartupApplicationWithInstallation(vector, authority.RecoverStartupApplication); err != nil || !repaired {
		t.Fatalf("joint authenticated startup: repaired=%v err=%v", repaired, err)
	}
	if fixture.membership.GetCurrentConfig().ID != 3 || len(fixture.membership.GetCurrentConfig().Validators) != 5 || executor.GetCurrentValidatorSet().Epoch != 3 || fixture.engines[0].GetCurrentValidatorSet().Epoch != 3 || releases != 0 || !coordinator.IsFenced() || !fixture.engines[0].VotingFenced() || gate.snapshot() != nil {
		t.Fatal("joint recovery changed completion/membership/voting authority")
	}
	after, err := app.ReferenceStateSnapshot()
	before.Cursor = 0
	if err != nil || !reflect.DeepEqual(after, before) {
		t.Fatal("third-generation seed repeated or lost an actual effect", err)
	}
	finished, ok := executor.ReceiptForRank(6)
	retained, _ := executor.ReceiptForRank(3)
	if !ok || finished.Status != hotstuff.ReceiptCommitted || !bytes.Equal(finished.BlockHash, last.Hash) || !bytes.Equal(retained.ReceiptDigest, first.ReceiptDigest) {
		t.Fatal("original completions changed")
	}
	domain = coordinator.InstalledByLane()[0].Domain
	for _, block := range referenceMigrationEffectBlocks(t, f, app, domain, 7) {
		if _, err := executor.ApplyOrderedBlock(block, uint64(block.Rank)); err != nil {
			t.Fatal(err)
		}
	}
	after, err = app.ReferenceStateSnapshot()
	if err != nil || len(after.Effects) != 3 {
		t.Fatal("third generation did not extend actual business history", err)
	}
	app = openApplication()
	store, err = hotstuff.NewFileReceiptStore(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	check := hotstuff.NewExecutorWithReceiptStore(initial, store)
	if err := check.SetDurableApplication(app); err != nil {
		t.Fatal(err)
	}
	state, err := app.ReferenceStateSnapshot()
	reopened, _ := check.ReceiptForRank(6)
	if err != nil || !reflect.DeepEqual(state, after) || !bytes.Equal(reopened.ReceiptDigest, finished.ReceiptDigest) {
		t.Fatal("reopening the business/executor logs changed the completed task", err)
	}
	cluster, err := reconfig.NewFileClusterActivationStore(activationPath)
	if err != nil {
		t.Fatal(err)
	}
	history, err = cluster.LoadHistory()
	if err != nil || len(history) != 2 {
		t.Fatal("three-generation activation history did not survive", err)
	}
	keysAgain, err := ebcrypto.RestoreKeyRegistry(history[1].Lanes[0].RegistrySnapshot, base.AuthorityKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, activation := range history {
		certificate := activation.Lanes[0].Certificate.OldDecisionQC
		for _, id := range activation.Request.OldMembers {
			if keysAgain.CanVote(id, certificate.Domain) {
				t.Fatal("restart revived an old voting key")
			}
		}
		if !keysAgain.VerifyHistoricalQuorum(certificate.Domain, certificate.Purpose, certificate.Digest, certificate.Signatures, certificate.Quorum) {
			t.Fatal("restart lost the original authenticated history")
		}
	}
	if _, err := reconfig.NewFileCertifiedTransitionJournal(migrationPath); err != nil {
		t.Fatal(err)
	}
}
