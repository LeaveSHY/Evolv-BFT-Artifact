package reconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

type cutAttemptJournal struct {
	CertifiedTransitionJournal
	state  TransitionJournalState
	shares bool
	cut    bool
}

func (j *cutAttemptJournal) AppendTransitionState(tail []byte, next TransitionStateRecord) error {
	if !j.cut && next.State == j.state && (next.State != TransitionJournalHandoffStarted || (len(next.RecoveryHandoff) != 0) == j.shares) {
		j.cut = true
		return errors.New("injected attempt journal cut")
	}
	return j.CertifiedTransitionJournal.AppendTransitionState(tail, next)
}

type cutAttemptStore struct{ ClusterActivationStore }

func (s cutAttemptStore) CompareAndInstall(uint64, ClusterActivationRecord) error {
	return errors.New("injected activation record cut")
}

// Every restart uses new file handles and the original predecessor registries.
// These tests establish coordinator recovery, not full business-effect recovery.
func TestAuthenticatedAttemptFileRestartAtEachWrite(t *testing.T) {
	cases := []struct {
		name   string
		state  TransitionJournalState
		shares bool
	}{
		{"pending", TransitionJournalPending, false},
		{"anchored", TransitionJournalAnchored, false},
		{"close-start", TransitionJournalHandoffStarted, false},
		{"close-shares", TransitionJournalHandoffStarted, true},
		{"prepared", TransitionJournalPrepared, false},
		{"installed", TransitionJournalInstalled, false},
	}
	for _, scenario := range cases {
		for _, lane := range []uint64{0, 1} {
			t.Run(fmt.Sprintf("%s/lane%d", scenario.name, lane), func(t *testing.T) {
				fixture := newCoordinatorFixture(t)
				root := t.TempDir()
				storePath := filepath.Join(root, "activation.jsonl")
				store, err := NewFileClusterActivationStore(storePath)
				if err != nil {
					t.Fatal(err)
				}
				config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
				cut := &cutAttemptJournal{CertifiedTransitionJournal: config.TransitionJournalsByLane[lane], state: scenario.state, shares: scenario.shares}
				config.TransitionJournalsByLane[lane] = cut
				first, err := NewCertifiedActivationCoordinator(config)
				if err != nil {
					t.Fatal(err)
				}
				if err := first.AuthorizeAndInstall(fixture.request); err == nil || !cut.cut || !first.IsFenced() {
					t.Fatalf("write cut was not fenced: %v cut=%v", err, cut.cut)
				}
				before := make(map[uint64]TransitionJournalSnapshot)
				for lane, journal := range config.TransitionJournalsByLane {
					snapshot, err := journal.LoadTransitionJournal()
					if err != nil {
						t.Fatal(err)
					}
					before[lane] = snapshot
				}
				// A cut before the first Pending frame leaves no attempt to recover.
				if scenario.state == TransitionJournalPending && lane == 0 {
					if before[0].Present || before[1].Present {
						t.Fatal("first write cut published an attempt")
					}
					return
				}
				reopened, err := NewFileClusterActivationStore(storePath)
				if err != nil {
					t.Fatal(err)
				}
				releases := 0
				recoveringInstalls := 0
				secondConfig := w3CoordinatorJournalConfig(t, fixture, reopened, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
					if !recovering {
						return errors.New("restart used live install permit")
					}
					recoveringInstalls++
					return activateCoordinatorContexts(record, contexts, true)
				}), root)
				secondConfig.Unfence = func() { releases++ }
				secondConfig.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
					return ActivationEvidenceBundle{}, errors.New("original provider is unavailable")
				})
				saved, _, err := savedAttemptGBC(transitionJournalVector{records: func() map[uint64]TransitionStateRecord {
					out := make(map[uint64]TransitionStateRecord)
					for lane, snapshot := range before {
						if snapshot.Record != nil {
							out[lane] = *snapshot.Record
						}
					}
					return out
				}()})
				if err != nil {
					t.Fatal(err)
				}
				if len(saved.Digest) != 0 {
					secondConfig.Anchor = TransitionAnchorFunc(func([]byte, uint64) (GBCCommitCertificate, error) {
						return GBCCommitCertificate{}, errors.New("saved anchor must not be recommitted")
					})
				}
				baseHandoff := secondConfig.HandoffAuthority
				secondConfig.HandoffAuthority = HandoffFenceAuthorityFunc(func(statement types.HandoffFenceStatement, members []uint64, quorum int, registry *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
					if snapshot := before[statement.OldDomain.Lane]; snapshot.Record != nil && len(snapshot.Record.RecoveryHandoff) != 0 {
						return HandoffFenceCertificate{}, errors.New("saved handoff must not be recollected")
					}
					return baseHandoff.Certify(statement, members, quorum, registry)
				})
				second, err := NewCertifiedActivationCoordinator(secondConfig)
				if err != nil {
					t.Fatal(err)
				}
				if err := second.RecoverConsumers(); err != nil {
					t.Fatalf("authenticated restart: %v", err)
				}
				if !second.IsFenced() || releases != 0 || recoveringInstalls != 1 {
					t.Fatalf("restart authority/install: fenced=%v releases=%d installs=%d", second.IsFenced(), releases, recoveringInstalls)
				}
				durable, err := reopened.Load()
				if err != nil || durable == nil || activationRequestDigest(durable.Request) != activationRequestDigest(fixture.request) {
					t.Fatalf("original request lost: %v", err)
				}
				for lane, journal := range secondConfig.TransitionJournalsByLane {
					snapshot, err := journal.LoadTransitionJournal()
					if err != nil {
						t.Fatal(err)
					}
					if snapshot.State != TransitionJournalInstalled || snapshot.Record == nil || snapshot.Record.FormatVersion != transitionJournalRecoveryFormatVersion {
						t.Fatalf("lane %d was not fully installed", lane)
					}
					if previous := before[lane].Record; previous != nil {
						for _, pair := range [][2][]byte{{previous.RecoveryMaterial, snapshot.Record.RecoveryMaterial}, {previous.RecoveryGBC, snapshot.Record.RecoveryGBC}, {previous.RecoveryHandoff, snapshot.Record.RecoveryHandoff}} {
							if len(pair[0]) != 0 && !bytes.Equal(pair[0], pair[1]) {
								t.Fatal("restart replaced original bytes")
							}
						}
					}
					installed := second.installedByLane[lane]
					if installed.ID != fixture.request.NewConfigID || installed.Version != fixture.request.TransitionVersion {
						t.Fatal("wrong installed configuration")
					}
					for _, identity := range fixture.request.OldMembers {
						if second.registriesByLane[lane].State(identity, fixture.installed[lane].Domain) == types.KeyStateInstalledVoting {
							t.Fatal("old voting key revived")
						}
					}
				}
				if err := second.RecoverConsumers(); err != nil {
					t.Fatalf("repeat recovery: %v", err)
				}
				if releases != 0 {
					t.Fatal("repeat recovery released voting")
				}
			})
		}
	}
}

func TestAuthenticatedAttemptRestartWithoutActivationRecord(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	root := t.TempDir()
	path := filepath.Join(root, "activation.jsonl")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	config := w3CoordinatorJournalConfig(t, fixture, cutAttemptStore{store}, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	first, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err == nil || !first.IsFenced() {
		t.Fatalf("cluster-record cut: %v", err)
	}
	if record, err := store.Load(); err != nil || record != nil {
		t.Fatal("cut unexpectedly wrote activation")
	}
	reopened, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	secondConfig := w3CoordinatorJournalConfig(t, fixture, reopened, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	secondConfig.Anchor = TransitionAnchorFunc(func([]byte, uint64) (GBCCommitCertificate, error) {
		return GBCCommitCertificate{}, errors.New("anchor unavailable")
	})
	secondConfig.HandoffAuthority = HandoffFenceAuthorityFunc(func(types.HandoffFenceStatement, []uint64, int, *ebcrypto.KeyRegistry) (HandoffFenceCertificate, error) {
		return HandoffFenceCertificate{}, errors.New("signers unavailable")
	})
	second, err := NewCertifiedActivationCoordinator(secondConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.RecoverConsumers(); err != nil {
		t.Fatalf("saved certificates did not recover: %v", err)
	}
	if !second.IsFenced() {
		t.Fatal("recovery released voting authority")
	}
}

func TestIncompleteAttemptRequiresEntireLaneVector(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	c, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, NewMemoryClusterActivationStore(), ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.originalAttemptBytes(fixture.request, fixture.evidence)
	if err != nil {
		t.Fatal(err)
	}
	vector := transitionJournalVector{present: true, records: map[uint64]TransitionStateRecord{0: {State: TransitionJournalInstalled, RecoveryMaterial: raw}}}
	material, _, err := incompleteAttempt(vector)
	if err != nil || material == nil {
		t.Fatal("partial installed vector was treated as complete")
	}
}

func TestAuthenticatedAttemptRejectsMaterialAndCertificateSubstitution(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), t.TempDir())
	c, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatal(err)
	}
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatal("missing activation record")
	}
	snapshot, err := config.TransitionJournalsByLane[0].LoadTransitionJournal()
	if err != nil {
		t.Fatal(err)
	}
	certificate := transitionJournalCertificateOfRecord(*snapshot.Record)
	for _, name := range []string{"raw-bytes", "coordination-bytes", "handoff-bytes", "original-request", "original-synchronization"} {
		t.Run(name, func(t *testing.T) {
			changed := cloneTransitionJournalCertificate(certificate)
			switch name {
			case "raw-bytes":
				changed.RecoveryMaterial[0] ^= 1
			case "coordination-bytes":
				changed.RecoveryGBC[0] ^= 1
			case "handoff-bytes":
				changed.RecoveryHandoff[0] ^= 1
			default:
				material, err := decodeTransitionAttempt(changed.RecoveryMaterial)
				if err != nil {
					t.Fatal(err)
				}
				if name == "original-request" {
					material.Request.ActivationRank++
					digest := activationRequestDigest(material.Request)
					material.Evidence.RequestDigest = digest[:]
				} else {
					material.Evidence.Lanes[0].Preparation.StateSyncCertificates = nil
				}
				changed.RecoveryMaterial, err = json.Marshal(material)
				if err != nil {
					t.Fatal(err)
				}
				digest := sha256.Sum256(changed.RecoveryMaterial)
				changed.EvidenceDigest = digest[:]
			}
			if name == "original-request" || name == "original-synchronization" {
				if err := validateAttemptForActivation(*record, record.Lanes[0], transitionJournalRecordOf(TransitionJournalInstalled, changed)); err == nil {
					t.Fatal("changed original material authenticated the installation")
				}
			} else if _, err := normalizeTransitionJournalCertificate(changed); err == nil {
				t.Fatal("substituted original bytes were accepted")
			}
		})
	}
	// Format v2 must retain its durable close boundary and original certificates.
	previous := *snapshot.Record
	for _, state := range []TransitionJournalState{TransitionJournalPending, TransitionJournalAnchored, TransitionJournalAborted} {
		next := cloneTransitionJournalRecord(previous)
		next.State = state
		next.Irreversible = recoverableJournalIrreversible(state)
		if err := validateRecoverableJournalProgression(previous, next); err == nil {
			t.Fatal("installed attempt rolled back")
		}
	}
}

func TestAuthenticatedAttemptLaterGenerationPartialVector(t *testing.T) {
	firstFixture := newCoordinatorFixture(t)
	root := t.TempDir()
	path := filepath.Join(root, "activation.jsonl")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	firstConfig := w3CoordinatorJournalConfig(t, firstFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	first, err := NewCertifiedActivationCoordinator(firstConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(firstFixture.request); err != nil {
		t.Fatal(err)
	}
	laterFixture := newSuccessorCoordinatorFixture(t, first, firstFixture)
	laterConfig := w3CoordinatorJournalConfig(t, laterFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	laterConfig.TransitionJournalsByLane[1] = &cutAttemptJournal{CertifiedTransitionJournal: laterConfig.TransitionJournalsByLane[1], state: TransitionJournalPending}
	later, err := NewCertifiedActivationCoordinator(laterConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := later.AuthorizeAndInstall(laterFixture.request); err == nil || !later.IsFenced() {
		t.Fatalf("later partial vector did not fence: %v", err)
	}
	reopened, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	config := w3CoordinatorJournalConfig(t, firstFixture, reopened, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	oldValidator, newValidator := firstConfig.AuthorityValidator, laterConfig.AuthorityValidator
	config.AuthorityValidator = ActivationAuthorityStateValidatorFunc(func(request ActivationRequest, budget CertifiedFaultBudget, retirements []types.IdentityRetirementCertificate, state []byte) error {
		if request.TransitionVersion == firstFixture.request.TransitionVersion {
			return oldValidator.ValidateAuthorityState(request, budget, retirements, state)
		}
		return newValidator.ValidateAuthorityState(request, budget, retirements, state)
	})
	config.Anchor = laterConfig.Anchor
	config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
		return ActivationEvidenceBundle{}, errors.New("provider unavailable")
	})
	restarted, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.RecoverConsumers(); err != nil {
		t.Fatalf("later partial vector recovery: %v", err)
	}
	if !restarted.IsFenced() {
		t.Fatal("later recovery released voting")
	}
	history, err := reopened.LoadHistory()
	if err != nil || len(history) != 2 {
		t.Fatalf("later recovery did not preserve both records: %v", err)
	}
	for lane, journal := range config.TransitionJournalsByLane {
		snapshot, err := journal.LoadTransitionJournal()
		if err != nil || snapshot.State != TransitionJournalInstalled || snapshot.Record.Transition.Version != laterFixture.request.TransitionVersion {
			t.Fatalf("lane %d later state failed: %v", lane, err)
		}
		if restarted.installedByLane[lane].ID != laterFixture.request.NewConfigID {
			t.Fatal("later successor lost")
		}
	}
}
