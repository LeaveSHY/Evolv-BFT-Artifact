package reconfig

import (
	"bytes"
	"path/filepath"
	"testing"
)

type rankBoundActivationDigestProvider interface {
	DurableActivationDigestsFor(rank uint64, blockHash []byte) (ActivationAckDigests, error)
}

func TestDurableActivationDigestsForOlderActivationDoesNotReturnLatestRecord(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	store, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatalf("install first activation: %v", err)
	}
	firstRecord, err := store.Load()
	if err != nil || firstRecord == nil {
		t.Fatalf("load first activation: record=%v err=%v", firstRecord, err)
	}

	secondFixture := newSuccessorCoordinatorFixture(t, first, fixture)
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatalf("install second activation: %v", err)
	}
	latestRecord, err := store.Load()
	if err != nil || latestRecord == nil {
		t.Fatalf("load latest activation: record=%v err=%v", latestRecord, err)
	}
	if bytes.Equal(firstRecord.RecordDigest, latestRecord.RecordDigest) {
		t.Fatal("fixture did not create two distinct activation records")
	}

	provider, ok := any(first).(rankBoundActivationDigestProvider)
	if !ok {
		t.Fatal("coordinator must expose rank/hash-bound durable activation digests")
	}
	digests, err := provider.DurableActivationDigestsFor(firstRecord.Request.ActivationRank, firstRecord.Request.CommittedBlockHash)
	if err != nil {
		t.Fatalf("lookup first activation digests: %v", err)
	}
	if !bytes.Equal(digests.ActivationRecordDigest, firstRecord.RecordDigest) {
		t.Fatalf("rank-bound record digest=%x, want first record %x (latest is %x)", digests.ActivationRecordDigest, firstRecord.RecordDigest, latestRecord.RecordDigest)
	}
	wantCuts := make([]CertifiedLaneCut, 0, len(firstRecord.Lanes))
	for _, lane := range firstRecord.Lanes {
		wantCuts = append(wantCuts, lane.Cut)
	}
	wantCutDigest, err := LaneCutsDigest(wantCuts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(digests.LaneCutDigest, wantCutDigest[:]) || !bytes.Equal(digests.GBCCommitDigest, firstRecord.GBC.Digest) || !bytes.Equal(digests.TransitionDigest, firstRecord.GBC.PayloadDigest) {
		t.Fatalf("rank-bound ACK digests=%+v, want lane-cut=%x GBC=%x transition=%x", digests, wantCutDigest, firstRecord.GBC.Digest, firstRecord.GBC.PayloadDigest)
	}
}

func TestFileClusterActivationStoreRejectsStaleWriterAcrossHandles(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	path := filepath.Join(t.TempDir(), "activation", "cluster.journal")
	writer, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, fixture, writer, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.AuthorizeAndInstall(fixture.request); err != nil {
		t.Fatalf("install first activation: %v", err)
	}

	staleWriter, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := staleWriter.Load(); err != nil {
		t.Fatalf("prime stale writer cache: %v", err)
	}

	secondFixture := newSuccessorCoordinatorFixture(t, first, fixture)
	second, err := NewCertifiedActivationCoordinator(coordinatorConfig(t, secondFixture, writer, ClusterActivationInstallerFunc(activateCoordinatorContexts)))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.AuthorizeAndInstall(secondFixture.request); err != nil {
		t.Fatalf("install second activation: %v", err)
	}
	history, err := writer.LoadHistory()
	if err != nil || len(history) != 2 {
		t.Fatalf("load two committed activation frames: len=%d err=%v", len(history), err)
	}

	conflict := cloneClusterActivationRecord(history[1])
	conflict.GBC.TargetCommitteeVersion++
	gbcDigest := gbcCommitCertificateDigest(conflict.GBC)
	for laneIndex := range conflict.Lanes {
		statement := &conflict.Lanes[laneIndex].Certificate.HandoffFence.Statement
		statement.GBCCertificateDigest = append([]byte(nil), gbcDigest[:]...)
		activationDigest := activationCertificateDigest(conflict.Lanes[laneIndex].Certificate)
		conflict.Lanes[laneIndex].ActivationDigest = append([]byte(nil), activationDigest[:]...)
	}
	finalizeClusterActivationRecord(&conflict)
	if err := conflict.Validate(); err != nil {
		t.Fatalf("build valid competing transition: %v", err)
	}
	if err := staleWriter.CompareAndInstall(history[0].Request.TransitionVersion, conflict); err == nil {
		t.Fatal("stale writer appended a transition after another handle advanced the journal")
	}
	reopened, err := NewFileClusterActivationStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if history, err := reopened.LoadHistory(); err != nil || len(history) != 2 {
		t.Fatalf("stale writer corrupted activation history: len=%d err=%v", len(history), err)
	}
}

func TestNewCertifiedActivationCoordinatorRejectsLegacyInstallerBypass(t *testing.T) {
	fixture := newCoordinatorFixture(t)
	store := NewMemoryClusterActivationStore()
	config := coordinatorConfig(t, fixture, store, ClusterActivationInstallerFunc(activateCoordinatorContexts))
	config.CertifiedInstaller = nil
	config.RequireCertifiedInstaller = false
	config.Installer = ClusterActivationInstallerFunc(activateCoordinatorContexts)
	if _, err := NewCertifiedActivationCoordinator(config); err == nil {
		t.Fatal("coordinator accepted a legacy installer without a certified installation authority")
	}
}

func TestUnsafeTestInstallPermitFailsClosed(t *testing.T) {
	record := ClusterActivationRecord{RecordDigest: sha256Digest("g1b-unsafe-permit")}
	permit := NewUnsafeTestInstallPermit(record, false)
	if permit != nil {
		t.Fatal("unsafe test permit constructor returned a usable certified capability")
	}
	if err := ValidateCertifiedInstallPermit(permit, record, false); err == nil {
		t.Fatal("unsafe test permit bypassed certified permit validation")
	}
}
