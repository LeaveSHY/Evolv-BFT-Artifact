package hotstuff

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"evolvbft/evolvbft/consensus/reconfig"
)

func durableStartupReady(t *testing.T) (StartupRecoveryVector, StartupDecisionRecordV1, *FileStartupDecisionStore) {
	t.Helper()
	vector := strictStartupVector(t)
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready || decision.RecoveredAck != nil {
		t.Fatalf("valid vector did not produce a plain ready decision: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV1(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup-decision.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(record); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded == nil {
		t.Fatal("durable startup decision did not reload")
	}
	if err := VerifyStartupReleasePermit(reloaded, vector); err != nil {
		t.Fatalf("durable startup decision is not a permit: %v", err)
	}
	return vector, *reloaded, store
}

func TestStartupDecisionRejectsUnknownFrameField(t *testing.T) {
	vector, record, store := durableStartupReady(t)
	_ = vector
	if record.Disposition != StartupDecisionReady {
		t.Fatalf("expected a ready fixture, got %q", record.Disposition)
	}
	payload, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(payload), "\n")
	line = strings.TrimSuffix(line, "}") + `,"attacker_unknown":1}`
	if err := os.WriteFile(store.Path(), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileStartupDecisionStore(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Load(); err == nil {
		t.Fatal("startup decision journal accepted an unknown frame field")
	}
}

func TestStartupDecisionReadyRequiresDurableReload(t *testing.T) {
	vector := strictStartupVector(t)
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		t.Fatalf("valid startup vector fenced: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV1(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(t.TempDir() + "/startup-decision.wal")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(record); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded == nil || reloaded.Disposition != StartupDecisionReady {
		t.Fatalf("durable ready record did not reload: %+v", reloaded)
	}
	if err := VerifyStartupReleasePermit(reloaded, vector); err != nil {
		t.Fatalf("durable ready record is not a release permit: %v", err)
	}
}

func TestStartupDecisionCandidateCannotAuthorizeBeforeAppend(t *testing.T) {
	vector := strictStartupVector(t)
	decision := ReconcileCertifiedStartup(vector)
	record, err := NewStartupDecisionRecordV1(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyStartupReleasePermit(&record, vector); !errors.Is(err, ErrStartupDecisionNotDurable) {
		t.Fatalf("in-memory ready candidate was accepted: %v", err)
	}
}

func TestStartupDecisionRecoveredAckMustBeDurableBeforePermit(t *testing.T) {
	vector := strictStartupVector(t)
	hash := bytes.Repeat([]byte{0x61}, 32)
	receipt := startupReceipt(1, hash)
	delivery := newOrderedDelivery(1, hash, InstanceOutput{Rank: 1, BlockHash: hash})
	delivery.Receipt.ExecutorReceiptDigest = append([]byte(nil), receipt.ReceiptDigest...)
	delivery.Receipt.Disposition = string(receipt.Disposition)
	decision := ReconcileCertifiedStartup(StartupRecoveryVector{
		ExecutorReceipts: []ExecutorReceipt{receipt},
		Orderer:          GlobalOrdererRecoverySnapshot{InitialRank: 1, NextRank: 1, InFlight: &delivery},
	})
	if !decision.Ready || decision.RecoveredAck == nil {
		t.Fatalf("expected in-memory recovered ACK cut: %+v", decision)
	}
	if _, err := NewStartupDecisionRecordV1(vector, decision); err == nil {
		t.Fatal("recovered ACK was treated as durable without an ACK append")
	}
}

func TestStartupDecisionAnyDurableVectorMutationInvalidatesPermit(t *testing.T) {
	vector, record, _ := durableStartupReady(t)
	cases := []struct {
		name   string
		mutate func(*StartupRecoveryVector)
	}{
		{name: "lane-prefix", mutate: func(v *StartupRecoveryVector) {
			v.LanePrefixes[0].Hash = bytes.Repeat([]byte{0x71}, 32)
			v.LanePrefixes[0].Height = 1
		}},
		{name: "gbc-prefix", mutate: func(v *StartupRecoveryVector) {
			v.GBCPrefix.Height = 1
			v.GBCPrefix.CommitteeVersion = 1
			v.GBCPrefix.Digest = bytes.Repeat([]byte{0x72}, 32)
		}},
		{name: "safety-state", mutate: func(v *StartupRecoveryVector) {
			v.SafetyStates[0].FormatVersion++
		}},
		{name: "activation-history", mutate: func(v *StartupRecoveryVector) {
			v.ActivationHistory = append(v.ActivationHistory, reconfig.ClusterActivationRecord{})
		}},
		{name: "executor-prefix", mutate: func(v *StartupRecoveryVector) {
			v.ExecutorReceipts = append(v.ExecutorReceipts, startupReceipt(1, bytes.Repeat([]byte{0x73}, 32)))
		}},
		{name: "orderer-prefix", mutate: func(v *StartupRecoveryVector) {
			v.Orderer.NextRank++
		}},
		{name: "dynamic-lane-count", mutate: func(v *StartupRecoveryVector) {
			v.Orderer.NumInstances = 2
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mutated := g3cCloneStartupVector(vector)
			tc.mutate(&mutated)
			if err := VerifyStartupReleasePermit(&record, mutated); err == nil {
				t.Fatal("old ready permit survived durable vector mutation")
			}
		})
	}
}

func TestStartupDecisionV2BindsApplicationPrefixDigest(t *testing.T) {
	vector := strictStartupVector(t)
	applicationSnapshot := ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		PrefixDigest:  emptyApplicationPrefixDigest(),
	}
	application, err := ApplicationRecoverySnapshotV1FromSnapshot(applicationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	vector.Application = application
	vector.RequireApplication = true
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		t.Fatalf("valid application-bound startup vector was fenced: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV2(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(record.ApplicationPrefixDigest, application.PrefixDigest[:]) {
		t.Fatalf("V2 record application digest=%x, want %x", record.ApplicationPrefixDigest, application.PrefixDigest)
	}
	store, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup-decision.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AppendV2(record); err != nil {
		t.Fatal(err)
	}
	if err := store.AppendV2(record); !errors.Is(err, ErrStartupDecisionDuplicate) {
		t.Fatalf("re-appending the same V2 candidate error=%v, want %v", err, ErrStartupDecisionDuplicate)
	}
	latestV2, err := store.LoadLatest()
	if err != nil {
		t.Fatal(err)
	}
	if latestV2 == nil || latestV2.Sequence != 1 {
		t.Fatalf("V2 latest record has sequence=%v, want 1", latestV2)
	}
	if err := VerifyStartupReleasePermitV2(*latestV2, vector); err != nil {
		t.Fatalf("typed V2 startup permit is not valid: %v", err)
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded == nil {
		t.Fatal("application-bound startup decision did not reload")
	}
	if err := VerifyStartupReleasePermit(reloaded, vector); err != nil {
		t.Fatalf("application-bound startup decision is not a permit: %v", err)
	}

	mutated := vector
	mutated.Application.PrefixDigest[0] ^= 0xff
	if err := VerifyStartupReleasePermit(reloaded, mutated); err == nil {
		t.Fatal("startup permit survived application prefix substitution")
	}
}

func TestStartupDecisionV2IsDistinctFromV1(t *testing.T) {
	typeName := reflect.TypeOf(StartupDecisionRecordV2{}).Name()
	if typeName != "StartupDecisionRecordV2" {
		t.Fatalf("StartupDecisionRecordV2 resolves to %q; production V2 must be a distinct Go type", typeName)
	}
}

func TestStartupDecisionV2RejectsApplicationExecutorAndOrdererSubstitution(t *testing.T) {
	hash := bytes.Repeat([]byte{0x84}, 32)
	applicationReceipt := ApplicationReceipt{
		FormatVersion: ApplicationReceiptFormatVersion,
		Rank:          1,
		BlockHeight:   1,
		BlockHash:     append([]byte(nil), hash...),
		Status:        ApplicationReceiptCommitted,
		PreStateRoot:  []byte("pre"),
		PostStateRoot: []byte("post"),
	}.WithDigest()
	executorReceipt := ExecutorReceipt{
		FormatVersion:            ExecutorReceiptFormatVersion,
		Rank:                     1,
		BlockHeight:              1,
		BlockHash:                append([]byte(nil), hash...),
		Status:                   ReceiptCommitted,
		Disposition:              ReceiptDispositionCommitted,
		PreStateRoot:             []byte("pre"),
		PostStateRoot:            []byte("post"),
		ApplicationReceiptDigest: append([]byte(nil), applicationReceipt.ReceiptDigest...),
	}.WithDigest()
	applicationSnapshot := ApplicationRecoverySnapshot{
		FormatVersion: applicationRecoverySnapshotFormatVersion,
		Sequence:      1,
		Receipts:      []ApplicationReceipt{applicationReceipt},
	}
	applicationSnapshot.PrefixDigest = ComputeApplicationRecoveryPrefixDigest(applicationSnapshot)
	application, err := ApplicationRecoverySnapshotV1FromSnapshot(applicationSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	vector := strictStartupVector(t)
	vector.Application = application
	vector.RequireApplication = true
	vector.ExecutorReceipts = []ExecutorReceipt{executorReceipt}
	vector.Orderer.NextRank = 2
	vector.Orderer.AckedPrefix = []OrderedAckReceipt{g3bAckForReceipt(executorReceipt)}
	decision := ReconcileCertifiedStartup(vector)
	if !decision.Ready {
		t.Fatalf("valid application/executor/orderer vector was fenced: %+v", decision)
	}
	record, err := NewStartupDecisionRecordV2(vector, decision)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup-decision.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AppendV2(record); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded == nil {
		t.Fatal("application/executor/orderer startup decision did not reload")
	}
	if err := VerifyStartupReleasePermit(reloaded, vector); err != nil {
		t.Fatalf("valid application/executor/orderer startup permit was rejected: %v", err)
	}

	cloneVector := func() StartupRecoveryVector {
		clone := g3cCloneStartupVector(vector)
		clone.Application = cloneApplicationRecoverySnapshotV1(vector.Application)
		clone.ExecutorReceipts = make([]ExecutorReceipt, len(vector.ExecutorReceipts))
		for i, receipt := range vector.ExecutorReceipts {
			clone.ExecutorReceipts[i] = cloneExecutorReceipt(receipt)
		}
		return clone
	}
	cases := []struct {
		name   string
		mutate func(*StartupRecoveryVector)
	}{
		{name: "application-prefix", mutate: func(candidate *StartupRecoveryVector) {
			candidate.Application.PrefixDigest[0] ^= 0xff
		}},
		{name: "executor-application-digest", mutate: func(candidate *StartupRecoveryVector) {
			candidate.ExecutorReceipts[0].ApplicationReceiptDigest[0] ^= 0xff
			candidate.ExecutorReceipts[0].ReceiptDigest = ComputeExecutorReceiptDigest(candidate.ExecutorReceipts[0])
		}},
		{name: "orderer-executor-digest", mutate: func(candidate *StartupRecoveryVector) {
			candidate.Orderer.AckedPrefix[0].ExecutorReceiptDigest[0] ^= 0xff
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			candidate := cloneVector()
			tc.mutate(&candidate)
			if err := VerifyStartupReleasePermit(reloaded, candidate); err == nil {
				t.Fatalf("startup permit survived %s substitution", tc.name)
			}
		})
	}

	recordSubstitution := *reloaded
	recordSubstitution.ApplicationPrefixDigest = append([]byte(nil), reloaded.ApplicationPrefixDigest...)
	recordSubstitution.ApplicationPrefixDigest[0] ^= 0xff
	recordSubstitution.RecordDigest = ComputeStartupDecisionRecordDigest(recordSubstitution)
	if err := VerifyStartupReleasePermit(recordSubstitution, vector); err == nil {
		t.Fatal("startup permit accepted a substituted application digest in the durable record")
	}
}

func TestStartupDecisionStoreRejectsDuplicateAndConflictingRecords(t *testing.T) {
	vector, record, store := durableStartupReady(t)
	if err := store.Append(record); !errors.Is(err, ErrStartupDecisionDuplicate) {
		t.Fatalf("duplicate startup record error=%v, want %v", err, ErrStartupDecisionDuplicate)
	}
	conflict := record
	conflict.InstalledRank++
	conflict.RecordDigest = ComputeStartupDecisionRecordDigest(conflict)
	if err := store.Append(conflict); !errors.Is(err, ErrStartupDecisionConflict) {
		t.Fatalf("conflicting startup record error=%v, want %v", err, ErrStartupDecisionConflict)
	}
	if err := store.VerifyReleasePermit(vector); err != nil {
		t.Fatalf("conflict attempt damaged durable ready record: %v", err)
	}
}

func TestStartupDecisionStaleLoadedPermitRejectedAfterNewerFence(t *testing.T) {
	vector, _, handleA := durableStartupReady(t)
	loadedByA, err := handleA.Load()
	if err != nil {
		t.Fatal(err)
	}
	if loadedByA == nil {
		t.Fatal("handle A did not load the ready record")
	}

	handleB, err := NewFileStartupDecisionStore(handleA.Path())
	if err != nil {
		t.Fatal(err)
	}
	fencedVector := g3cCloneStartupVector(vector)
	fencedVector.LanePrefixes[0].Height = 1
	fencedVector.LanePrefixes[0].Hash = bytes.Repeat([]byte{0x91}, 32)
	fencedDecision := ReconcileCertifiedStartup(fencedVector)
	if fencedDecision.Ready || fencedDecision.FenceCode == "" {
		t.Fatalf("mutated vector did not produce a fence: %+v", fencedDecision)
	}
	fencedRecord, err := NewStartupDecisionRecordV1(fencedVector, fencedDecision)
	if err != nil {
		t.Fatal(err)
	}
	if err := handleB.Append(fencedRecord); err != nil {
		t.Fatalf("handle B could not append newer fence: %v", err)
	}

	if err := VerifyStartupReleasePermit(loadedByA, vector); !errors.Is(err, ErrStartupDecisionNotDurable) {
		t.Fatalf("stale handle A permit error=%v, want %v after handle B appended a newer fence", err, ErrStartupDecisionNotDurable)
	}
}

func TestStartupDecisionFenceAllowsFreshRepairedReadyAttempt(t *testing.T) {
	fencedVector := strictStartupVector(t)
	fencedVector.LanePrefixes[0].Height = 1
	fencedVector.LanePrefixes[0].Hash = bytes.Repeat([]byte{0x81}, 32)
	decision := ReconcileCertifiedStartup(fencedVector)
	if decision.Ready || decision.FenceCode == "" {
		t.Fatalf("invalid vector did not fence: %+v", decision)
	}
	fenced, err := NewStartupDecisionRecordV1(fencedVector, decision)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup-decision.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(fenced); err != nil {
		t.Fatal(err)
	}
	durableFenced, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if durableFenced == nil {
		t.Fatal("fenced startup decision did not reload")
	}
	readyVector := strictStartupVector(t)
	readyDecision := ReconcileCertifiedStartup(readyVector)
	ready, err := NewStartupDecisionRecordV1(readyVector, readyDecision)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(fenced.VectorDigest, ready.VectorDigest) {
		t.Fatal("repaired startup attempt reused the fenced vector digest")
	}
	if err := store.Append(ready); err != nil {
		t.Fatalf("fresh repaired startup attempt was blocked by prior fence: %v", err)
	}
	latest, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.Disposition != StartupDecisionReady {
		t.Fatalf("fresh repaired attempt did not become the latest ready record: %+v", latest)
	}
	if err := VerifyStartupReleasePermit(latest, readyVector); err != nil {
		t.Fatalf("fresh repaired attempt is not a release permit: %v", err)
	}
	t.Logf("old fenced record provenance: durable=%v store=%p sequence=%d disposition=%s", durableFenced.durable, durableFenced.durableStore, durableFenced.durableSequence, durableFenced.Disposition)
	if err := VerifyStartupReleasePermit(durableFenced, readyVector); !errors.Is(err, ErrStartupDecisionFenced) {
		t.Fatalf("old fenced record authorized the repaired vector: %v", err)
	}
	if err := VerifyStartupReleasePermit(latest, fencedVector); err == nil {
		t.Fatal("latest repaired permit was reusable with the old fenced vector")
	}
}

func TestStartupDecisionFenceRejectsReadyWithoutFreshVector(t *testing.T) {
	vector := strictStartupVector(t)
	fenced, err := NewStartupDecisionRecordV1(vector, StartupRecoveryDecision{
		FenceCode: "operator-fence",
		Cause:     errors.New("operator fence"),
	})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewFileStartupDecisionStore(filepath.Join(t.TempDir(), "startup-decision.wal"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(fenced); err != nil {
		t.Fatal(err)
	}
	readyDecision := ReconcileCertifiedStartup(vector)
	ready, err := NewStartupDecisionRecordV1(vector, readyDecision)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fenced.VectorDigest, ready.VectorDigest) {
		t.Fatal("same-vector retry unexpectedly changed the startup attempt digest")
	}
	if err := store.Append(ready); !errors.Is(err, ErrStartupDecisionConflict) {
		t.Fatalf("same-vector fenced-to-ready append error=%v, want %v", err, ErrStartupDecisionConflict)
	}
	latest, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if latest == nil || latest.Disposition != StartupDecisionFenced {
		t.Fatalf("same-vector ready candidate changed durable fence: %+v", latest)
	}
}

func TestStartupDecisionTornTailIsDiscardedBeforeReload(t *testing.T) {
	vector, record, store := durableStartupReady(t)
	file, err := os.OpenFile(store.Path(), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte(`{"sequence":99,"record":`)); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewFileStartupDecisionStore(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := restarted.Load()
	if err != nil {
		t.Fatal(err)
	}
	if reloaded == nil || !bytes.Equal(reloaded.RecordDigest, record.RecordDigest) {
		t.Fatalf("torn-tail recovery lost prior decision: %+v", reloaded)
	}
	if err := VerifyStartupReleasePermit(reloaded, vector); err != nil {
		t.Fatalf("reloaded post-tail record is not a permit: %v", err)
	}
	contents, err := os.ReadFile(store.Path())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(contents, []byte(`"sequence":99`)) {
		t.Fatal("torn tail was not durably truncated")
	}
}
