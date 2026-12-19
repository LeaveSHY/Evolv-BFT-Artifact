package gbc

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"

	"evolvbft/evolvbft/types"
)

func durableCurrentCommitteeStateForTest(t *testing.T, fixture *g1ARotationFixture) NodeState {
	t.Helper()
	persisted, err := persistedCommitteeFromConfig(fixture.oldCommittee)
	if err != nil {
		t.Fatal(err)
	}
	return NodeState{
		FormatVersion:           gbcNodeStateFormatVersion,
		NodeID:                  fixture.oldCommittee.MemberIDs[0],
		DeploymentVersion:       fixture.oldDomain.DeploymentVersion,
		Epoch:                   fixture.oldDomain.Epoch,
		CurrentCommitteeVersion: fixture.oldCommittee.Version,
		Committees:              []PersistedCommittee{persisted},
	}
}

func certifiedRotationAuthoritySeedForTest(t *testing.T, fixture *g1ARotationFixture, target uint64, signerIDs ...uint64) CertifiedRotationAuthoritySeedV1 {
	t.Helper()
	seed, err := PrepareRotationAuthoritySeedV1(rotationAuthoritySeedQueryForTest(fixture, target), fixture.contexts[target])
	if err != nil {
		t.Fatal(err)
	}
	payload, err := RotationAuthoritySeedV1SigningBytes(seed)
	if err != nil {
		t.Fatal(err)
	}
	signatures := make([]types.DomainSignature, 0, len(signerIDs))
	for _, signerID := range signerIDs {
		signature, signErr := fixture.oldSigners[signerID].Sign(types.SigningPurposeRotationAuthoritySeed, payload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		signatures = append(signatures, signature)
	}
	return CertifiedRotationAuthoritySeedV1{Seed: seed, Signatures: signatures}
}

func TestVerifyAndAppendCertifiedRotationAuthoritySeedV1BindsFieldsAndQuorum(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	target := fixture.nextCommittee.MemberIDs[0]
	certified := certifiedRotationAuthoritySeedForTest(t, fixture, target, 0, 1, 2)
	store := NewMemoryNodeStateStore()
	if err := store.Save(durableCurrentCommitteeStateForTest(t, fixture)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(store, fixture.registry, certified); err != nil {
		t.Fatalf("valid certified seed was rejected: %v", err)
	}
	state, err := store.Load()
	if err != nil || state == nil || len(state.RotationAuthoritySeeds) != 1 {
		t.Fatalf("valid certified seed was not appended: state=%+v err=%v", state, err)
	}

	mutations := []struct {
		name   string
		mutate func(*CertifiedRotationAuthoritySeedV1)
	}{
		{name: "purpose", mutate: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Signatures[0].Purpose = types.SigningPurposeStateSync
		}},
		{name: "old-domain", mutate: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Signatures[0].Domain = fixture.newDomain
		}},
		{name: "selector", mutate: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Seed.EntryHeight++
		}},
		{name: "context-digest", mutate: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Seed.ContextDigestHex = string(bytes.Repeat([]byte("0"), len(candidate.Seed.ContextDigestHex)))
		}},
		{name: "seed-digest", mutate: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Seed.SeedDigestHex = string(bytes.Repeat([]byte("f"), len(candidate.Seed.SeedDigestHex)))
		}},
	}
	for _, mutation := range mutations {
		mutation := mutation
		t.Run(mutation.name, func(t *testing.T) {
			candidate := certifiedRotationAuthoritySeedForTest(t, fixture, target, 0, 1, 2)
			mutation.mutate(&candidate)
			candidateStore := NewMemoryNodeStateStore()
			if err := candidateStore.Save(durableCurrentCommitteeStateForTest(t, fixture)); err != nil {
				t.Fatal(err)
			}
			if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(candidateStore, fixture.registry, candidate); err == nil {
				t.Fatal("mutated certified seed was accepted")
			}
			state, loadErr := candidateStore.Load()
			if loadErr != nil || state == nil || len(state.RotationAuthoritySeeds) != 0 {
				t.Fatalf("rejected certified seed changed durable state: state=%+v err=%v", state, loadErr)
			}
		})
	}

	for _, test := range []struct {
		name  string
		setup func(*CertifiedRotationAuthoritySeedV1)
	}{
		{name: "duplicate", setup: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Signatures = append(candidate.Signatures, candidate.Signatures[0])
		}},
		{name: "outsider", setup: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Signatures[0].SignerID = 99
		}},
		{name: "below-quorum", setup: func(candidate *CertifiedRotationAuthoritySeedV1) {
			candidate.Signatures = candidate.Signatures[:candidate.Seed.Context.ExpectedQuorum-1]
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := certifiedRotationAuthoritySeedForTest(t, fixture, target, 0, 1, 2)
			test.setup(&candidate)
			candidateStore := NewMemoryNodeStateStore()
			if err := candidateStore.Save(durableCurrentCommitteeStateForTest(t, fixture)); err != nil {
				t.Fatal(err)
			}
			if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(candidateStore, fixture.registry, candidate); err == nil {
				t.Fatal("invalid signer set was accepted")
			}
		})
	}
}

func TestVerifyAndAppendCertifiedRotationAuthoritySeedV1RejectsCandidateCommitteeContext(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	store := NewMemoryNodeStateStore()
	node, err := NewNodeWithStateStore(NodeConfig{
		NodeID: fixture.oldCommittee.MemberIDs[0], Observer: false,
		DeploymentVersion: fixture.oldDomain.DeploymentVersion, Epoch: fixture.oldDomain.Epoch,
		Committee: &fixture.oldCommittee, ConsensusSigner: fixture.oldSigners[0],
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(len(fixture.oldCommittee.MemberIDs), 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	beforeState, err := store.Load()
	if err != nil || beforeState == nil {
		t.Fatalf("load initial durable state: %v", err)
	}
	beforeRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	target := fixture.nextCommittee.MemberIDs[0]
	context := cloneStateSyncAuthorityContext(fixture.contexts[target])
	context.OldMembers = []uint64{fixture.oldCommittee.MemberIDs[0]}
	context.ExpectedQuorum = 1
	seed, err := PrepareRotationAuthoritySeedV1(rotationAuthoritySeedQueryForTest(fixture, target), context)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := RotationAuthoritySeedV1SigningBytes(seed)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := fixture.oldSigners[0].Sign(types.SigningPurposeRotationAuthoritySeed, payload)
	if err != nil {
		t.Fatal(err)
	}
	certified := CertifiedRotationAuthoritySeedV1{Seed: seed, Signatures: []types.DomainSignature{signature}}

	if err := node.VerifyAndAppendCertifiedRotationAuthoritySeedV1(certified); err == nil {
		t.Fatal("certified seed with a candidate-supplied committee context was accepted")
	}
	// The exported store-level helper must not become a production bypass when
	// it is handed the same initialized durable NodeState.
	if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(store, fixture.registry, certified); err == nil {
		t.Fatal("store-level certified seed helper accepted a candidate-supplied committee context")
	}
	afterState, err := store.Load()
	if err != nil || afterState == nil {
		t.Fatalf("load durable state after rejection: %v", err)
	}
	if !reflect.DeepEqual(beforeState, afterState) {
		t.Fatalf("rejected seed changed durable seed, committee, prefix, or locks: before=%+v after=%+v", beforeState, afterState)
	}
	afterRegistry, err := fixture.registry.Snapshot()
	if err != nil || !reflect.DeepEqual(beforeRegistry, afterRegistry) {
		t.Fatalf("rejected seed changed key registry: before=%+v after=%+v err=%v", beforeRegistry, afterRegistry, err)
	}
}

func TestVerifyAndAppendCertifiedRotationAuthoritySeedV1RejectsCompromisedOrFencedOldKeys(t *testing.T) {
	for _, mode := range []string{"compromised", "fenced"} {
		mode := mode
		t.Run(mode, func(t *testing.T) {
			fixture := newG1ARotationFixture(t)
			target := fixture.nextCommittee.MemberIDs[0]
			certified := certifiedRotationAuthoritySeedForTest(t, fixture, target, 0, 1, 2)

			switch mode {
			case "compromised":
				if err := fixture.registry.MarkCompromised(0, fixture.oldDomain); err != nil {
					t.Fatalf("mark old-domain signer compromised: %v", err)
				}
			case "fenced":
				if err := fixture.registry.InstallSuccessorKeys(fixture.record.EpochKeyCertificates); err != nil {
					t.Fatalf("stage successor keys: %v", err)
				}
				if err := fixture.registry.ActivateSuccessorDomain(fixture.oldDomain, fixture.newDomain, fixture.nextCommittee.MemberIDs); err != nil {
					t.Fatalf("fence old domain: %v", err)
				}
				for _, identityID := range fixture.oldCommittee.MemberIDs {
					if state := fixture.registry.State(identityID, fixture.oldDomain); state != types.KeyStateHistoricalOnly {
						t.Fatalf("old-domain identity %d is in state %s after activation", identityID, state)
					}
				}
			}

			beforeRegistry, err := fixture.registry.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			store := NewMemoryNodeStateStore()
			if err := store.Save(durableCurrentCommitteeStateForTest(t, fixture)); err != nil {
				t.Fatal(err)
			}
			if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(store, fixture.registry, certified); err == nil {
				t.Fatalf("live verifier accepted a %s old-domain signer", mode)
			}
			state, err := store.Load()
			if err != nil || state == nil || len(state.RotationAuthoritySeeds) != 0 {
				t.Fatalf("rejected %s seed changed durable state: state=%+v err=%v", mode, state, err)
			}
			afterRegistry, err := fixture.registry.Snapshot()
			if err != nil || !reflect.DeepEqual(beforeRegistry, afterRegistry) {
				t.Fatalf("rejected %s seed changed registry: before=%+v after=%+v err=%v", mode, beforeRegistry, afterRegistry, err)
			}
		})
	}
}

func TestCertifiedRotationAuthoritySeedV1ConflictsAndHistoricalVerificationDoNotMutate(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	target := fixture.nextCommittee.MemberIDs[0]
	certified := certifiedRotationAuthoritySeedForTest(t, fixture, target, 0, 1, 2)
	store := NewMemoryNodeStateStore()
	if err := store.Save(durableCurrentCommitteeStateForTest(t, fixture)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(store, fixture.registry, certified); err != nil {
		t.Fatal(err)
	}
	beforeRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	beforeState, err := store.Load()
	if err != nil || beforeState == nil {
		t.Fatalf("load state before conflict: %v", err)
	}

	conflictingContext := cloneStateSyncAuthorityContext(fixture.contexts[target])
	conflictingContext.StateRoot = digestBytes("certified-seed-conflict")
	conflictingSeed, err := PrepareRotationAuthoritySeedV1(rotationAuthoritySeedQueryForTest(fixture, target), conflictingContext)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := RotationAuthoritySeedV1SigningBytes(conflictingSeed)
	if err != nil {
		t.Fatal(err)
	}
	conflictingSignatures := make([]types.DomainSignature, 0, fixture.oldCommittee.Quorum)
	for signerID := uint64(0); signerID < uint64(fixture.oldCommittee.Quorum); signerID++ {
		signature, signErr := fixture.oldSigners[signerID].Sign(types.SigningPurposeRotationAuthoritySeed, payload)
		if signErr != nil {
			t.Fatal(signErr)
		}
		conflictingSignatures = append(conflictingSignatures, signature)
	}
	conflicting := CertifiedRotationAuthoritySeedV1{Seed: conflictingSeed, Signatures: conflictingSignatures}
	if err := VerifyAndAppendCertifiedRotationAuthoritySeedV1(store, fixture.registry, conflicting); err == nil {
		t.Fatal("conflicting certified seed was accepted")
	}
	afterState, err := store.Load()
	if err != nil || afterState == nil || !reflect.DeepEqual(beforeState, afterState) {
		t.Fatalf("conflicting certified seed changed durable state: before=%+v after=%+v err=%v", beforeState, afterState, err)
	}
	afterRegistry, err := fixture.registry.Snapshot()
	if err != nil || !reflect.DeepEqual(beforeRegistry, afterRegistry) {
		t.Fatalf("conflicting certified seed changed registry: before=%+v after=%+v err=%v", beforeRegistry, afterRegistry, err)
	}

	if err := VerifyHistoricalCertifiedRotationAuthoritySeedV1(store, fixture.registry, certified); err != nil {
		t.Fatalf("persisted certified seed failed historical verification: %v", err)
	}
	if err := VerifyHistoricalCertifiedRotationAuthoritySeedV1(store, fixture.registry, conflicting); err == nil {
		t.Fatal("historical verifier accepted an unpersisted conflicting seed")
	}
}

func TestDecodeCertifiedRotationAuthoritySeedV1RejectsUnsignedOrRawJSON(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	seed := certifiedRotationAuthoritySeedForTest(t, fixture, fixture.nextCommittee.MemberIDs[0], 0, 1, 2).Seed
	rawJSON, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCertifiedRotationAuthoritySeedV1(rawJSON); err == nil {
		t.Fatal("raw unsigned operator JSON was accepted as a certified seed")
	}
	unsignedJSON, err := json.Marshal(CertifiedRotationAuthoritySeedV1{Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCertifiedRotationAuthoritySeedV1(unsignedJSON); err == nil {
		t.Fatal("unsigned certified seed JSON was accepted")
	}
}

func TestCertifiedRotationAuthoritySeedV1SigningBytesAreCanonical(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	certified := certifiedRotationAuthoritySeedForTest(t, fixture, fixture.nextCommittee.MemberIDs[0], 0, 1, 2)
	left, err := CertifiedRotationAuthoritySeedV1SigningBytes(certified)
	if err != nil {
		t.Fatal(err)
	}
	right, err := CertifiedRotationAuthoritySeedV1SigningBytes(certified)
	if err != nil || !bytes.Equal(left, right) {
		t.Fatalf("canonical signing bytes are not stable: err=%v", err)
	}
	if _, err := certified.Seed.Context.CanonicalStatement(); err != nil {
		t.Fatal(err)
	}
}
