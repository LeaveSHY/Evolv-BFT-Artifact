package reconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"evolvbft/evolvbft/types"
)

type cutRetryPendingJournal struct {
	CertifiedTransitionJournal
	cut bool
}

func (j *cutRetryPendingJournal) AppendTransitionState(tail []byte, next TransitionStateRecord) error {
	if !j.cut && next.State == TransitionJournalPending && next.RetryGeneration != 0 {
		j.cut = true
		return errors.New("injected retry Pending write failure")
	}
	return j.CertifiedTransitionJournal.AppendTransitionState(tail, next)
}

func retryEvidenceCopy(t *testing.T, original ActivationEvidenceBundle) ActivationEvidenceBundle {
	t.Helper()
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	var out ActivationEvidenceBundle
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func retryJournalSnapshots(t *testing.T, config CertifiedActivationCoordinatorConfig) map[uint64]TransitionJournalSnapshot {
	t.Helper()
	result := make(map[uint64]TransitionJournalSnapshot)
	for lane, journal := range config.TransitionJournalsByLane {
		snapshot, err := journal.LoadTransitionJournal()
		if err != nil {
			t.Fatal(err)
		}
		result[lane] = snapshot
	}
	return result
}

func TestAuthenticatedRetryCompletesOriginalAcrossFileCuts(t *testing.T) {
	for _, scenario := range []string{"complete-abort", "partial-abort", "partial-retry", "invalid-prepare", "invalid-lock"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newCoordinatorFixture(t)
			root := t.TempDir()
			storePath := filepath.Join(root, "activation.jsonl")
			store, err := NewFileClusterActivationStore(storePath)
			if err != nil {
				t.Fatal(err)
			}
			config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
			config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
				evidence := retryEvidenceCopy(t, fixture.evidence)
				switch scenario {
				case "invalid-prepare":
					evidence.Lanes[0].Preparation.Bridge.NewPrepareQC.Digest[0] ^= 1
				case "invalid-lock":
					evidence.Lanes[0].Preparation.Bridge.LockDigest = []byte("invalid claimed lock")
				default:
					evidence.Lanes[0].Preparation.Bridge.CarryOverSigners = []uint64{99}
				}
				return evidence, nil
			})
			if scenario == "partial-abort" {
				config.TransitionJournalsByLane[1] = &cutAttemptJournal{CertifiedTransitionJournal: config.TransitionJournalsByLane[1], state: TransitionJournalAborted}
			}
			first, err := NewCertifiedActivationCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			installErr := first.AuthorizeAndInstall(fixture.request)
			if installErr == nil || !first.IsFenced() {
				t.Fatal("invalid original material was installed")
			}
			before := retryJournalSnapshots(t, config)
			if scenario == "partial-abort" {
				if Classify(installErr) != RecoveryRequired || before[0].State != TransitionJournalAborted || before[1].State != TransitionJournalAnchored {
					t.Fatalf("partial abort was not propagated: %v states=%v/%v", installErr, before[0].State, before[1].State)
				}
			} else if before[0].State != TransitionJournalAborted || before[1].State != TransitionJournalAborted {
				t.Fatal("pre-close refusal did not finish the original abort")
			}
			providerCalls, releases, installs := 0, 0, 0
			reopen := func() CertifiedActivationCoordinatorConfig {
				store, err := NewFileClusterActivationStore(storePath)
				if err != nil {
					t.Fatal(err)
				}
				cfg := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(func(record ClusterActivationRecord, contexts map[uint64]LaneSecurityContext, recovering bool) error {
					if !recovering {
						return errors.New("authenticated retry used a live install permit")
					}
					installs++
					return activateCoordinatorContexts(record, contexts, true)
				}), root)
				cfg.Unfence = func() { releases++ }
				cfg.EvidenceProvider = ActivationEvidenceProviderFunc(func(actual ActivationRequest) (ActivationEvidenceBundle, error) {
					providerCalls++
					if activationRequestDigest(actual) != activationRequestDigest(fixture.request) {
						return ActivationEvidenceBundle{}, errors.New("retry changed the original request")
					}
					for _, snapshot := range retryJournalSnapshots(t, cfg) {
						if snapshot.State != TransitionJournalAborted {
							return ActivationEvidenceBundle{}, errors.New("new evidence read before every abort was durable")
						}
					}
					return retryEvidenceCopy(t, fixture.evidence), nil
				})
				cfg.Anchor = TransitionAnchorFunc(func([]byte, uint64) (GBCCommitCertificate, error) {
					return GBCCommitCertificate{}, errors.New("retry must retain the original coordination decision")
				})
				return cfg
			}
			secondConfig := reopen()
			if scenario == "partial-retry" {
				secondConfig.TransitionJournalsByLane[1] = &cutRetryPendingJournal{CertifiedTransitionJournal: secondConfig.TransitionJournalsByLane[1]}
			}
			second, err := NewCertifiedActivationCoordinator(secondConfig)
			if err != nil {
				t.Fatal(err)
			}
			err = second.RecoverConsumers()
			if scenario == "partial-retry" {
				if err == nil || installs != 0 || releases != 0 || providerCalls != 1 {
					t.Fatal("partial retry write was not retained", err)
				}
				partial := retryJournalSnapshots(t, secondConfig)
				if partial[0].Record.Generation != before[0].Record.Generation+1 || partial[1].State != TransitionJournalAborted {
					t.Fatal("partial retry replaced or skipped a generation")
				}
				secondConfig = reopen()
				secondConfig.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
					return ActivationEvidenceBundle{}, errors.New("durable retry material must be reused")
				})
				second, err = NewCertifiedActivationCoordinator(secondConfig)
				if err != nil {
					t.Fatal(err)
				}
				err = second.RecoverConsumers()
			}
			if err != nil || !second.IsFenced() || installs != 1 || releases != 0 || providerCalls != 1 {
				t.Fatalf("retry did not complete original consumers: %v installs=%d releases=%d reads=%d", err, installs, releases, providerCalls)
			}
			durable, err := secondConfig.Store.Load()
			if err != nil || durable == nil || activationRequestDigest(durable.Request) != activationRequestDigest(fixture.request) {
				t.Fatal("retry replaced the original request or coordination certificate", err)
			}
			actualGBC, originalGBC := gbcCommitCertificateDigest(durable.GBC), gbcCommitCertificateDigest(fixture.gbcCertificate)
			if !bytes.Equal(actualGBC[:], originalGBC[:]) {
				t.Fatal("retry replaced the original coordination certificate")
			}
			for lane, snapshot := range retryJournalSnapshots(t, secondConfig) {
				if snapshot.State != TransitionJournalInstalled || snapshot.Record.Generation != before[lane].Record.Generation+1 || snapshot.Record.RetryGeneration != before[lane].Record.RetryGeneration+1 {
					t.Fatal("retry did not install the exact next generation")
				}
				if !bytes.Equal(snapshot.Record.RecoveryGBC, before[lane].Record.RecoveryGBC) {
					t.Fatal("retry changed original coordination bytes")
				}
				retained := false
				for _, record := range snapshot.Records {
					if record.Generation == before[lane].Record.Generation && record.State == TransitionJournalAborted {
						retained = bytes.Equal(record.RecoveryMaterial, before[lane].Record.RecoveryMaterial)
					}
				}
				if !retained {
					t.Fatal("original rejected material was overwritten")
				}
			}
			if err := second.RecoverConsumers(); err != nil || releases != 0 || providerCalls != 1 {
				t.Fatal("repeat recovery changed authority or reread new evidence", err)
			}
		})
	}
}

func TestAuthenticatedRetryRejectsChangedCertifiedValues(t *testing.T) {
	for _, scenario := range []string{"task", "snapshot", "prepare-value", "authority"} {
		t.Run(scenario, func(t *testing.T) {
			fixture := newCoordinatorFixture(t)
			root := t.TempDir()
			store, err := NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
			config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
				evidence := retryEvidenceCopy(t, fixture.evidence)
				evidence.Lanes[0].Preparation.Bridge.CarryOverSigners = []uint64{99}
				return evidence, nil
			})
			first, err := NewCertifiedActivationCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := first.AuthorizeAndInstall(fixture.request); err == nil {
				t.Fatal("invalid bridge accepted")
			}
			before := retryJournalSnapshots(t, config)
			config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
				evidence := retryEvidenceCopy(t, fixture.evidence)
				switch scenario {
				case "task":
					evidence.RequestDigest[0] ^= 1
				case "snapshot":
					for i := range evidence.Lanes[0].Preparation.StateSyncCertificates {
						evidence.Lanes[0].Preparation.StateSyncCertificates[i].V2.Statement.StateRoot[0] ^= 1
					}
				case "prepare-value":
					evidence.Lanes[0].Preparation.Bridge.NewPrepareQC.Digest[0] ^= 1
				case "authority":
					evidence.AuthorityState = []byte(`{"config_version":11,"validated":false}`)
				}
				return evidence, nil
			})
			second, err := NewCertifiedActivationCoordinator(config)
			if err != nil {
				t.Fatal(err)
			}
			if err := second.RecoverConsumers(); err == nil || !second.IsFenced() {
				t.Fatal("changed retry value accepted")
			}
			for lane, snapshot := range retryJournalSnapshots(t, config) {
				if !bytes.Equal(snapshot.TailDigest, before[lane].TailDigest) {
					t.Fatal("changed retry evidence was published")
				}
			}
		})
	}
}

func TestAuthenticatedRetryCannotAbortAfterClose(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	root := t.TempDir()
	store, err := NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	config := w3CoordinatorJournalConfig(t, fixture, cutAttemptStore{store}, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	first, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("activation write cut was not observed")
	}
	before := retryJournalSnapshots(t, config)
	reads := 0
	config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
		reads++
		return retryEvidenceCopy(t, fixture.evidence), nil
	})
	config.AuthorityValidator = ActivationAuthorityStateValidatorFunc(func(ActivationRequest, CertifiedFaultBudget, []types.IdentityRetirementCertificate, []byte) error {
		return errors.New("injected authority rejection after close")
	})
	second, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.RecoverConsumers(); err == nil || !second.IsFenced() || reads != 0 {
		t.Fatal("closed attempt was replaced or released")
	}
	for lane, snapshot := range retryJournalSnapshots(t, config) {
		if !bytes.Equal(snapshot.TailDigest, before[lane].TailDigest) || !snapshot.Record.Irreversible {
			t.Fatal("closed attempt was aborted")
		}
	}
}

func TestAuthenticatedRetryJournalRetainsPublishedCoordination(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	root := t.TempDir()
	store, err := NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
		evidence := retryEvidenceCopy(t, fixture.evidence)
		evidence.Lanes[0].Preparation.Bridge.CarryOverSigners = []uint64{99}
		return evidence, nil
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("invalid material was installed")
	}
	before := retryJournalSnapshots(t, config)
	for lane, snapshot := range before {
		material, err := decodeTransitionAttempt(snapshot.Record.RecoveryMaterial)
		if err != nil {
			t.Fatal(err)
		}
		material.Evidence = retryEvidenceCopy(t, fixture.evidence)
		raw, err := json.Marshal(material)
		if err != nil {
			t.Fatal(err)
		}
		byLane, err := attemptEvidenceByLane(material)
		if err != nil {
			t.Fatal(err)
		}
		certificate := attemptJournalCertificate(fixture.request, fixture.installed[lane], snapshot.Record.Transition,
			byLane[lane].Preparation.Bridge.NewPrepareQC.Domain, raw, snapshot.Record.Generation+1, snapshot.Record.RetryGeneration+1)
		var replacement GBCCommitCertificate
		if err := json.Unmarshal(snapshot.Record.RecoveryGBC, &replacement); err != nil || len(replacement.Signers) < 2 {
			t.Fatal("fixture lacks its published coordination certificate", err)
		}
		// Reordering the signer list preserves the canonical certificate digest
		// but changes the published object. A retry retains its exact bytes.
		replacement.Signers[0], replacement.Signers[1] = replacement.Signers[1], replacement.Signers[0]
		if err := saveAttemptGBC(&certificate, replacement); err != nil {
			t.Fatal(err)
		}
		if err := config.TransitionJournalsByLane[lane].AppendTransitionState(snapshot.TailDigest, transitionJournalRecordOf(TransitionJournalPending, certificate)); !errors.Is(err, ErrTransitionJournalConflict) {
			t.Fatalf("journal replaced a published coordination object: %v", err)
		}
	}
	for lane, snapshot := range retryJournalSnapshots(t, config) {
		if !bytes.Equal(snapshot.TailDigest, before[lane].TailDigest) {
			t.Fatal("rejected replacement advanced a durable journal")
		}
	}
}

func TestAuthenticatedRetryRejectsChangedOriginalRequestBeforeRead(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	root := t.TempDir()
	store, err := NewFileClusterActivationStore(filepath.Join(root, "activation.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	config := w3CoordinatorJournalConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts), root)
	config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
		evidence := retryEvidenceCopy(t, fixture.evidence)
		evidence.Lanes[0].Preparation.Bridge.CarryOverSigners = []uint64{99}
		return evidence, nil
	})
	coordinator, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AuthorizeAndInstall(fixture.request); err == nil {
		t.Fatal("invalid material was installed")
	}
	before := retryJournalSnapshots(t, config)
	reads := 0
	config.EvidenceProvider = ActivationEvidenceProviderFunc(func(ActivationRequest) (ActivationEvidenceBundle, error) {
		reads++
		return retryEvidenceCopy(t, fixture.evidence), nil
	})
	restarted, err := NewCertifiedActivationCoordinator(config)
	if err != nil {
		t.Fatal(err)
	}
	changed := cloneActivationRequest(fixture.request)
	changed.CommittedBlockHash[0] ^= 1
	if err := restarted.AuthorizeAndInstallForRecovery(changed); err == nil || reads != 0 || !restarted.IsFenced() {
		t.Fatal("changed original task reached material acquisition", err)
	}
	for lane, snapshot := range retryJournalSnapshots(t, config) {
		if !bytes.Equal(snapshot.TailDigest, before[lane].TailDigest) {
			t.Fatal("changed original task advanced a durable journal")
		}
	}
}
