package reconfig

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func configureDurableTestManager(t *testing.T, store ActivationStore) *ActivationManager {
	t.Helper()
	manager, err := NewDurableActivationManager(baseInstalledConfiguration(), store)
	if err != nil {
		t.Fatal(err)
	}
	configured := newConfiguredActivationManager(manager.Installed())
	manager.gbcValidator = configured.gbcValidator
	manager.stateSyncValidator = configured.stateSyncValidator
	manager.decisionValidator = configured.decisionValidator
	manager.handoffValidator = configured.handoffValidator
	return manager
}

func driveValidActivation(t *testing.T, manager *ActivationManager) ActivationCertificate {
	t.Helper()
	tx := validTransition()
	certificate := validActivationCertificate()
	if err := manager.Begin(tx); err != nil {
		t.Fatalf("begin durable transition: %v", err)
	}
	if err := manager.Anchor(tx.Version, certificate.GBC); err != nil {
		t.Fatalf("anchor durable transition: %v", err)
	}
	if err := manager.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: certificate.Bridge}); err != nil {
		t.Fatalf("prepare durable transition: %v", err)
	}
	if err := manager.Activate(tx.Version, certificate); err != nil {
		t.Fatalf("activate durable transition: %v", err)
	}
	return certificate
}

func TestDurableActivationRestoresSuccessorAndRejectsConflict(t *testing.T) {
	store := NewMemoryActivationStore()
	manager := configureDurableTestManager(t, store)
	certificate := driveValidActivation(t, manager)
	record, err := store.Load()
	if err != nil || record == nil {
		t.Fatalf("load durable activation record: record=%v err=%v", record, err)
	}
	if record.Installed.Version != certificate.TransitionVersion || record.Installed.ID != certificate.NewConfigID {
		t.Fatalf("durable record does not name the installed successor: %+v", record)
	}

	restarted, err := NewDurableActivationManager(baseInstalledConfiguration(), store)
	if err != nil {
		t.Fatalf("restart activation manager: %v", err)
	}
	if installed := restarted.Installed(); installed.Version != certificate.TransitionVersion || installed.ID != certificate.NewConfigID || installed.Domain != certificate.Bridge.NewPrepareQC.Domain {
		t.Fatalf("restart returned to an old voting view: %+v", installed)
	}
	if err := restarted.Activate(certificate.TransitionVersion, certificate); err != nil {
		t.Fatalf("same durable activation should be idempotent: %v", err)
	}
	conflicting := certificate
	conflicting.GBC.Digest = []byte("conflicting-gbc-digest")
	if err := restarted.Activate(conflicting.TransitionVersion, conflicting); err == nil {
		t.Fatal("restart accepted a conflicting successor at an installed version")
	}
}

func TestDurableActivationRejectsSameVersionWithDifferentSigningDomain(t *testing.T) {
	store := NewMemoryActivationStore()
	manager := configureDurableTestManager(t, store)
	driveValidActivation(t, manager)
	conflictingBootstrap := manager.Installed()
	conflictingBootstrap.Domain.Epoch++
	if _, err := NewDurableActivationManager(conflictingBootstrap, store); err == nil {
		t.Fatal("restart accepted the durable version under a different signing domain")
	}
}

type rejectingActivationStore struct{}

func (rejectingActivationStore) Load() (*ActivationRecord, error) { return nil, nil }
func (rejectingActivationStore) CompareAndInstall(uint64, ActivationRecord) error {
	return errors.New("injected fsync failure")
}

func TestActivationDoesNotPublishVotingViewBeforeDurableInstall(t *testing.T) {
	manager := configureDurableTestManager(t, rejectingActivationStore{})
	tx := validTransition()
	certificate := validActivationCertificate()
	if err := manager.Begin(tx); err != nil {
		t.Fatal(err)
	}
	if err := manager.Anchor(tx.Version, certificate.GBC); err != nil {
		t.Fatal(err)
	}
	if err := manager.Prepare(tx.Version, Preparation{StateSyncCertificates: validStateSyncCertificates(tx), Bridge: certificate.Bridge}); err != nil {
		t.Fatal(err)
	}
	if err := manager.Activate(tx.Version, certificate); err == nil {
		t.Fatal("activation succeeded despite a durable compare-and-install failure")
	}
	if installed := manager.Installed(); installed.Version != baseInstalledConfiguration().Version || manager.IsVoting(11) || !manager.IsVoting(4) {
		t.Fatalf("failed durable write exposed the successor voting view: %+v", installed)
	}
}

func TestFileActivationStoreIgnoresTornFinalFrame(t *testing.T) {
	path := filepath.Join(t.TempDir(), "activation.journal")
	store, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	manager := configureDurableTestManager(t, store)
	certificate := driveValidActivation(t, manager)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"sequence":2,"record":`)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := NewDurableActivationManager(baseInstalledConfiguration(), reloaded)
	if err != nil {
		t.Fatalf("restart from journal with torn tail: %v", err)
	}
	if installed := restarted.Installed(); installed.Version != certificate.TransitionVersion || installed.ID != certificate.NewConfigID {
		t.Fatalf("torn tail hid the last fsync-complete activation: %+v", installed)
	}
	record, err := reloaded.Load()
	if err != nil || record == nil {
		t.Fatalf("load recovered activation record: record=%v err=%v", record, err)
	}
	next := cloneActivationRecord(*record)
	next.TransitionVersion++
	next.OldConfigID = record.NewConfigID
	next.NewConfigID++
	next.GBCHeight++
	next.KeyDomain.ConfigID = next.NewConfigID
	next.KeyDomain.Epoch = next.NewConfigID
	next.Installed.Version = next.TransitionVersion
	next.Installed.ID = next.NewConfigID
	next.Installed.Domain = next.KeyDomain
	if err := reloaded.CompareAndInstall(record.Installed.Version, next); err != nil {
		t.Fatalf("append after torn-tail recovery: %v", err)
	}
	reopened, err := NewFileActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	latest, err := reopened.Load()
	if err != nil || latest == nil || latest.TransitionVersion != next.TransitionVersion {
		t.Fatalf("second restart lost the post-recovery append: record=%v err=%v", latest, err)
	}
}
