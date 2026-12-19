package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	ebcrypto "evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
)

// TestG1ARejectsCommittedBlockHashSubstitution is intentionally written
// against the pre-G1-A implementation.  Every cryptographic object is
// regenerated after changing only the committed block hash, so the old
// context-free staging path accepts the internally consistent candidate.  A
// durable authority provider must still reject it before touching the registry
// or publishing the rotation.
func TestG1ARejectsCommittedBlockHashSubstitution(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	mutated := fixture.mutatedEntry(t, func(statement *types.StateSyncStatementV2) {
		statement.CommittedBlockHash = digestBytes("g1a-substituted-committed-block")
	})
	baseDigest := digestForEntry(fixture.entry)
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		if !bytes.Equal(query.EntryDigest, baseDigest[:]) {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("durable authority has no matching entry digest")
		}
		return fixture.contexts[query.TargetIdentity], nil
	})
	transports := NewChannelTransportSet(1, 8)
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, transports[0], nil)
	if err != nil {
		t.Fatal(err)
	}

	node.mu.Lock()
	err = node.applyCommittedEntryLocked(mutated)
	node.mu.Unlock()
	if err == nil {
		t.Fatal("context-free GBC staging accepted a self-consistent substituted committed block hash")
	}
	if node.log.Height() != 1 || node.committee.Version != fixture.oldCommittee.Version || len(node.signedDigests) != 0 {
		t.Fatalf("rejected rotation changed GBC state: err=%v height=%d committee=%d signed=%d", err, node.log.Height(), node.committee.Version, len(node.signedDigests))
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if state := fixture.registry.State(identityID, fixture.newDomain); state != types.KeyStateUnknown {
			t.Fatalf("rejected rotation staged successor key for identity %d: %s", identityID, state)
		}
	}
}

// TestG1AAcceptsAuthoritativeTransitionDigestDistinctFromCommitteeDigest
// keeps the transition digest in its reconfiguration domain.  It is not the
// successor GBC committee membership digest, even when both are carried by
// the same certified rotation entry.
func TestG1AAcceptsAuthoritativeTransitionDigestDistinctFromCommitteeDigest(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	transitionDigest := digestBytes("g1a-independent-transition")
	if bytes.Equal(transitionDigest, fixture.nextCommittee.GenesisDigest) {
		t.Fatal("test transition digest unexpectedly equals the successor committee digest")
	}
	entry := fixture.mutatedEntry(t, func(statement *types.StateSyncStatementV2) {
		statement.TransitionDigest = append([]byte(nil), transitionDigest...)
	})
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
		}
		context = cloneStateSyncAuthorityContext(context)
		context.TransitionDigest = append([]byte(nil), transitionDigest...)
		return context, nil
	})
	transports := NewChannelTransportSet(1, 8)
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, transports[0], nil)
	if err != nil {
		t.Fatal(err)
	}

	node.mu.Lock()
	err = node.applyCommittedEntryLocked(entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("authoritative transition digest was conflated with committee digest: %v", err)
	}
	if node.log.Height() != 2 || node.committee == nil || node.committee.Version != fixture.nextCommittee.Version {
		t.Fatalf("valid independent transition did not publish successor: height=%d committee=%+v", node.log.Height(), node.committee)
	}
}

func TestG1AStoresAuthorityRecordsWithCertifiedRotation(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	entryDigest := digestForEntry(fixture.entry)
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		if query.EntryHeight != fixture.entry.Height || !bytes.Equal(query.EntryDigest, entryDigest[:]) || query.OldCommitteeVersion != fixture.oldCommittee.Version || query.NewCommitteeVersion != fixture.nextCommittee.Version || !bytes.Equal(query.NewCommitteeDigest, fixture.nextCommittee.GenesisDigest) {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unexpected durable authority selector")
		}
		return cloneStateSyncAuthorityContext(fixture.contexts[query.TargetIdentity]), nil
	})
	store := NewMemoryNodeStateStore()
	transports := NewChannelTransportSet(1, 8)
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, transports[0], store)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("valid authority-bound rotation was rejected: %v", err)
	}
	if node.log.Height() != 2 || node.committee == nil || node.committee.Version != fixture.nextCommittee.Version {
		t.Fatalf("valid rotation did not publish the successor: height=%d committee=%+v", node.log.Height(), node.committee)
	}
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state == nil || len(state.RotationAuthorityRecords) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("durable rotation omitted authority records: %+v", state)
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if fixture.registry.State(identityID, fixture.newDomain) != types.KeyStateInstalledVoting {
			t.Fatalf("successor identity %d was not activated", identityID)
		}
	}
}

func TestG1ARejectsStateSyncAuthoritySubstitutions(t *testing.T) {
	tests := []struct {
		name              string
		mutateStatement   func(*types.StateSyncStatementV2)
		mutateCertificate func(*g1ARotationFixture, *types.StateSyncCertificateV2) error
		mutateRecord      func(*CommitteeRotationRecord)
		rawRecord         bool
	}{
		{
			name: "committed-block-hash",
			mutateStatement: func(statement *types.StateSyncStatementV2) {
				statement.CommittedBlockHash = digestBytes("g1a-substituted-block-hash")
			},
		},
		{
			name: "state-root",
			mutateStatement: func(statement *types.StateSyncStatementV2) {
				statement.StateRoot = digestBytes("g1a-substituted-state-root")
			},
		},
		{
			name: "snapshot-range",
			mutateStatement: func(statement *types.StateSyncStatementV2) {
				statement.SnapshotStart = 1
				statement.SnapshotEnd = 2
			},
		},
		{
			name: "snapshot-digest",
			mutateStatement: func(statement *types.StateSyncStatementV2) {
				statement.SnapshotDigest = digestBytes("g1a-substituted-snapshot")
			},
		},
		{
			name: "predecessor-prefix",
			mutateStatement: func(statement *types.StateSyncStatementV2) {
				statement.PredecessorPrefixDigest = digestBytes("g1a-substituted-prefix")
			},
			mutateRecord: func(record *CommitteeRotationRecord) {
				record.PredecessorPrefixDigestHex = hex.EncodeToString(digestBytes("g1a-substituted-prefix"))
			},
		},
		{
			name: "request-id",
			mutateStatement: func(statement *types.StateSyncStatementV2) {
				statement.RequestID = digestBytes("g1a-substituted-request")
			},
		},
		{
			name: "quorum",
			mutateCertificate: func(fixture *g1ARotationFixture, certificate *types.StateSyncCertificateV2) error {
				certificate.Quorum++
				signerID := uint64(certificate.Quorum - 1)
				// The fixture's old committee has one additional valid member, so
				// this remains a cryptographically self-consistent certificate.
				witnessPayload, err := types.StateSyncStatementV2SigningBytes(certificate.Statement)
				if err != nil {
					return err
				}
				signature, err := fixture.oldSigners[signerID].Sign(types.SigningPurposeStateSync, witnessPayload)
				if err != nil {
					return err
				}
				certificate.Signatures = append(certificate.Signatures, signature)
				return nil
			},
		},
		{
			name: "statement-version",
			mutateCertificate: func(_ *g1ARotationFixture, certificate *types.StateSyncCertificateV2) error {
				certificate.Statement.StatementVersion = types.StateSyncStatementV2Version + 1
				return nil
			},
			rawRecord: true,
		},
		{
			name: "receipt-format",
			mutateCertificate: func(_ *g1ARotationFixture, certificate *types.StateSyncCertificateV2) error {
				certificate.Receipt.FormatVersion = 1
				return nil
			},
			rawRecord: true,
		},
		{
			name: "receipt-statement-digest",
			mutateCertificate: func(_ *g1ARotationFixture, certificate *types.StateSyncCertificateV2) error {
				certificate.Receipt.StatementDigest = digestBytes("g1a-substituted-receipt-statement")
				receiptDigest := types.StateSyncReceiptV2Digest(certificate.Receipt)
				certificate.Receipt.ReceiptDigest = append([]byte(nil), receiptDigest[:]...)
				return nil
			},
			rawRecord: true,
		},
		{
			name: "receipt-digest",
			mutateCertificate: func(_ *g1ARotationFixture, certificate *types.StateSyncCertificateV2) error {
				certificate.Receipt.ReceiptDigest = append([]byte(nil), certificate.Receipt.ReceiptDigest...)
				certificate.Receipt.ReceiptDigest[0] ^= 1
				return nil
			},
			rawRecord: true,
		},
		{
			name: "target-acknowledgement",
			mutateCertificate: func(_ *g1ARotationFixture, certificate *types.StateSyncCertificateV2) error {
				certificate.TargetAcknowledgement.Signature = append([]byte(nil), certificate.TargetAcknowledgement.Signature...)
				certificate.TargetAcknowledgement.Signature[0] ^= 1
				certificate.Receipt.TargetAcknowledgement.Signature = append([]byte(nil), certificate.TargetAcknowledgement.Signature...)
				receiptDigest := types.StateSyncReceiptV2Digest(certificate.Receipt)
				certificate.Receipt.ReceiptDigest = append([]byte(nil), receiptDigest[:]...)
				return nil
			},
			// The shape remains valid; the final authority-aware verifier must
			// reject the forged successor-domain signature after staging only on
			// the clone.
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			fixture := newG1ARotationFixture(t)
			provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
				context, ok := fixture.contexts[query.TargetIdentity]
				if !ok {
					return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
				}
				return cloneStateSyncAuthorityContext(context), nil
			})
			transports := NewChannelTransportSet(1, 8)
			node, err := newNode(NodeConfig{
				NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
				Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
				KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
				StateSyncAuthorityProvider: provider,
			}, transports[0], nil)
			if err != nil {
				t.Fatal(err)
			}
			beforeRegistry, err := fixture.registry.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			beforeHeight := node.log.Height()
			beforePrefixHeight, beforePrefixDigest, err := node.log.CommittedPrefix()
			if err != nil {
				t.Fatal(err)
			}
			beforeCommitteeVersion := node.committee.Version

			var mutated Entry
			if test.mutateCertificate != nil {
				mutated = fixture.mutatedCertificateEntry(t, test.mutateCertificate, test.rawRecord)
			} else {
				mutated = fixture.mutatedEntryWith(t, test.mutateStatement, test.mutateRecord, test.rawRecord)
			}
			node.mu.Lock()
			err = node.applyCommittedEntryLocked(mutated)
			node.mu.Unlock()
			if err == nil {
				t.Fatal("authority substitution was accepted")
			}
			afterRegistry, snapshotErr := fixture.registry.Snapshot()
			if snapshotErr != nil {
				t.Fatal(snapshotErr)
			}
			if !reflect.DeepEqual(beforeRegistry, afterRegistry) {
				t.Fatalf("rejected substitution mutated key registry: %v", err)
			}
			afterPrefixHeight, afterPrefixDigest, prefixErr := node.log.CommittedPrefix()
			if prefixErr != nil {
				t.Fatal(prefixErr)
			}
			if node.log.Height() != beforeHeight || beforePrefixHeight != afterPrefixHeight || beforePrefixDigest != afterPrefixDigest ||
				node.committee.Version != beforeCommitteeVersion || len(node.signedDigests) != 0 || len(node.pending) != 0 || len(node.rotationAuthorityRecords) != 0 {
				t.Fatalf("rejected substitution changed GBC state: err=%v height=%d/%d prefix=%d/%d committee=%d/%d signed=%d pending=%d authority=%d", err, beforeHeight, node.log.Height(), beforePrefixHeight, afterPrefixHeight, beforeCommitteeVersion, node.committee.Version, len(node.signedDigests), len(node.pending), len(node.rotationAuthorityRecords))
			}
		})
	}
}

func TestG1ARejectsUnboundAuthorityContextFields(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*types.StateSyncAuthorityContextV2)
	}{
		{
			name: "transition-version",
			mutate: func(context *types.StateSyncAuthorityContextV2) {
				context.TransitionVersion++
			},
		},
		{
			name: "domain",
			mutate: func(context *types.StateSyncAuthorityContextV2) {
				context.NewDomain.Epoch++
			},
		},
		{
			name: "member-set",
			mutate: func(context *types.StateSyncAuthorityContextV2) {
				context.OldMembers = []uint64{0, 1, 2, 4}
			},
		},
		{
			name: "expected-quorum",
			mutate: func(context *types.StateSyncAuthorityContextV2) {
				context.ExpectedQuorum++
			},
		},
	}

	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			fixture := newG1ARotationFixture(t)
			provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
				context, ok := fixture.contexts[query.TargetIdentity]
				if !ok {
					return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
				}
				context = cloneStateSyncAuthorityContext(context)
				test.mutate(&context)
				return context, nil
			})
			transports := NewChannelTransportSet(1, 8)
			node, err := newNode(NodeConfig{
				NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
				Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
				KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
				StateSyncAuthorityProvider: provider,
			}, transports[0], nil)
			if err != nil {
				t.Fatal(err)
			}
			beforeRegistry, err := fixture.registry.Snapshot()
			if err != nil {
				t.Fatal(err)
			}
			node.mu.Lock()
			err = node.applyCommittedEntryLocked(fixture.entry)
			node.mu.Unlock()
			if err == nil {
				t.Fatal("unbound authority context was accepted")
			}
			afterRegistry, snapshotErr := fixture.registry.Snapshot()
			if snapshotErr != nil {
				t.Fatal(snapshotErr)
			}
			if !reflect.DeepEqual(beforeRegistry, afterRegistry) || node.log.Height() != 1 || node.committee.Version != fixture.oldCommittee.Version || len(node.signedDigests) != 0 {
				t.Fatalf("rejected authority context changed GBC state: err=%v height=%d committee=%d signed=%d", err, node.log.Height(), node.committee.Version, len(node.signedDigests))
			}
		})
	}
}

func TestG1ARejectsCertifiedRotationWithoutAuthorityProvider(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	transports := NewChannelTransportSet(1, 8)
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
	}, transports[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	before, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err == nil {
		t.Fatal("certified rotation without an authority provider was accepted")
	}
	after, snapshotErr := fixture.registry.Snapshot()
	if snapshotErr != nil {
		t.Fatal(snapshotErr)
	}
	if !reflect.DeepEqual(before, after) || node.log.Height() != 1 || len(node.signedDigests) != 0 {
		t.Fatalf("missing authority provider changed state: err=%v height=%d signed=%d", err, node.log.Height(), len(node.signedDigests))
	}
}

func TestG1ARejectsInvalidPrepareCertificateBeforeAnyMutation(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	mutated := fixture.mutatedEntry(t, func(statement *types.StateSyncStatementV2) {
		statement.CommittedBlockHash = digestBytes("g1a-prepare-cert-substituted-block")
	})
	authorityQueried := make(chan struct{}, 1)
	authorityRelease := make(chan struct{})
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		select {
		case authorityQueried <- struct{}{}:
		default:
		}
		<-authorityRelease
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	store := NewMemoryNodeStateStore()
	transports := NewChannelTransportSet(2, 8)
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, transports[1], store)
	if err != nil {
		t.Fatal(err)
	}
	node.Start()
	defer func() {
		select {
		case <-authorityRelease:
		default:
			close(authorityRelease)
		}
		node.Stop()
	}()

	beforeRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	beforeDurable, err := store.Load()
	if err != nil || beforeDurable == nil {
		t.Fatalf("load initial durable state: %v", err)
	}
	node.mu.Lock()
	beforeHeight := node.log.Height()
	beforePrefixHeight, beforePrefixDigest, err := node.log.CommittedPrefix()
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	beforeCommittee := cloneCommitteeConfig(*node.committee)
	beforeSigned := make(map[voteRecordKey][32]byte, len(node.signedDigests))
	for key, digest := range node.signedDigests {
		beforeSigned[key] = digest
	}
	beforeHighestPrepared := cloneEntryPointer(node.highestPrepared)
	beforePreparedEvidence := make(map[[32]byte]Entry, len(node.preparedEvidence))
	for digest, entry := range node.preparedEvidence {
		beforePreparedEvidence[digest] = cloneEntry(entry)
	}
	beforePending := make(map[uint64]*pendingEntry, len(node.pending))
	for height, pending := range node.pending {
		beforePending[height] = pending
	}
	node.mu.Unlock()

	if err := transports[0].Send(1, Message{
		Type: MsgPrepareCert, SenderID: fixture.oldCommittee.MemberIDs[0], Prepared: &mutated,
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-authorityQueried:
	case <-time.After(time.Second):
		t.Fatal("network PrepareCert was not dispatched to the authority validator")
	}
	close(authorityRelease)
	node.Stop()

	afterRegistry, err := fixture.registry.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	afterDurable, err := store.Load()
	if err != nil || afterDurable == nil {
		t.Fatalf("load rejected durable state: %v", err)
	}
	node.mu.Lock()
	afterPrefixHeight, afterPrefixDigest, err := node.log.CommittedPrefix()
	if err != nil {
		node.mu.Unlock()
		t.Fatal(err)
	}
	stateUnchanged := node.log.Height() == beforeHeight &&
		beforePrefixHeight == afterPrefixHeight && bytes.Equal(beforePrefixDigest[:], afterPrefixDigest[:]) &&
		reflect.DeepEqual(beforeCommittee, *node.committee) &&
		reflect.DeepEqual(beforeSigned, node.signedDigests) &&
		reflect.DeepEqual(beforeHighestPrepared, node.highestPrepared) &&
		reflect.DeepEqual(beforePreparedEvidence, node.preparedEvidence) &&
		reflect.DeepEqual(beforePending, node.pending)
	node.mu.Unlock()
	if !reflect.DeepEqual(beforeRegistry, afterRegistry) {
		t.Fatal("invalid PrepareCert mutated the live key registry")
	}
	if !stateUnchanged {
		t.Fatal("invalid PrepareCert mutated GBC locks, evidence, pending state, or committed prefix")
	}
	if !reflect.DeepEqual(beforeDurable, afterDurable) {
		t.Fatal("invalid PrepareCert mutated the durable snapshot")
	}
}

type g1ATypedNilAuthorityProvider struct{}

func (*g1ATypedNilAuthorityProvider) ResolveStateSyncAuthorityContext(CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
	return types.StateSyncAuthorityContextV2{}, errors.New("typed-nil authority provider must not be called")
}

func TestG1ARejectsCertifiedRotationWithTypedNilAuthorityProvider(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	var typedNil *g1ATypedNilAuthorityProvider
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: typedNil,
	}, NewChannelTransportSet(1, 8)[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err == nil {
		t.Fatal("certified rotation with a typed-nil authority provider was accepted")
	}
	if !strings.Contains(err.Error(), "state-sync authority provider") {
		t.Fatalf("typed-nil provider produced unrelated error: %v", err)
	}
}

func TestG1AReplaysDurableAuthorityRecordsHistorically(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	initialRegistry, err := fixture.registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	store := NewMemoryNodeStateStore()
	transports := NewChannelTransportSet(1, 8)
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, transports[0], store)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("valid authority-bound rotation was rejected: %v", err)
	}
	state, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if state == nil || len(state.RotationAuthorityRecords) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("durable authority records are incomplete: %+v", state)
	}

	restarted, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: initialRegistry, RequireCertifiedKeyLifecycle: true,
		// No provider is supplied: historical replay must use the durable
		// verifier-owned record rather than reconstructing authority from the
		// candidate certificate.
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatalf("historical replay without live authority provider failed: %v", err)
	}
	committee, ok := restarted.CommitteeConfig()
	if !ok || committee.Version != fixture.nextCommittee.Version {
		t.Fatalf("historical replay did not install successor committee: %+v", committee)
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if initialRegistry.State(identityID, fixture.newDomain) != types.KeyStateInstalledVoting {
			t.Fatalf("historical replay did not restore successor identity %d", identityID)
		}
	}
}

func TestG1AFileStateStorePersistsAuthorityDeltaAndReplays(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	initialRegistry, err := fixture.registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	storePath := filepath.Join(t.TempDir(), "gbc-state.wal")
	store, err := NewFileNodeStateStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatalf("valid authority-bound rotation was rejected by file store: %v", err)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load file-backed rotation state: %v", err)
	}
	if len(state.RotationAuthorityRecords) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("file-backed state omitted authority records: %+v", state)
	}
	journal, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatal(err)
	}
	frames := bytes.Split(bytes.TrimSpace(journal), []byte{'\n'})
	if len(frames) < 2 {
		t.Fatalf("authority rotation was not persisted as a checkpoint plus delta: %d frame(s)", len(frames))
	}
	var delta stateFrame
	if err := json.Unmarshal(frames[1], &delta); err != nil {
		t.Fatalf("decode authority delta: %v", err)
	}
	if delta.Kind != stateFrameDelta || delta.Delta == nil || len(delta.Delta.AppendRotationAuthorities) != len(fixture.nextCommittee.MemberIDs) {
		t.Fatalf("authority records were not carried by the durable delta: %+v", delta)
	}

	restartedStore, err := NewFileNodeStateStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	restarted, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: initialRegistry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(1, 8)[0], restartedStore)
	if err != nil {
		t.Fatalf("historical replay from file-backed authority delta failed: %v", err)
	}
	committee, ok := restarted.CommitteeConfig()
	if !ok || committee.Version != fixture.nextCommittee.Version {
		t.Fatalf("file-backed replay did not install successor committee: %+v", committee)
	}
	for _, identityID := range fixture.nextCommittee.MemberIDs {
		if initialRegistry.State(identityID, fixture.newDomain) != types.KeyStateInstalledVoting {
			t.Fatalf("file-backed replay did not restore successor identity %d", identityID)
		}
	}
}

func TestG1ARejectsTamperedDurableAuthorityRecord(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	initialRegistry, err := fixture.registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	store := NewMemoryNodeStateStore()
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load durable state: %v", err)
	}
	state.RotationAuthorityRecords[0].Context.StateRoot = digestBytes("g1a-tampered-durable-root")
	if err := store.Save(*state); err != nil {
		t.Fatal(err)
	}
	if _, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry:                  initialRegistry,
		RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(1, 8)[0], store); err == nil {
		t.Fatal("tampered durable authority record was accepted")
	}
}

func TestG1ARejectsOrphanDurableAuthorityRecord(t *testing.T) {
	fixture := newG1ARotationFixture(t)
	initialRegistry, err := fixture.registry.Clone()
	if err != nil {
		t.Fatal(err)
	}
	provider := CommitteeRotationStateSyncAuthorityProviderFunc(func(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
		context, ok := fixture.contexts[query.TargetIdentity]
		if !ok {
			return types.StateSyncAuthorityContextV2{}, fmt.Errorf("unknown target %d", query.TargetIdentity)
		}
		return cloneStateSyncAuthorityContext(context), nil
	})
	store := NewMemoryNodeStateStore()
	node, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: fixture.registry, RequireCertifiedKeyLifecycle: true,
		StateSyncAuthorityProvider: provider,
	}, NewChannelTransportSet(1, 8)[0], store)
	if err != nil {
		t.Fatal(err)
	}
	node.mu.Lock()
	err = node.applyCommittedEntryLocked(fixture.entry)
	node.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.Load()
	if err != nil || state == nil {
		t.Fatalf("load durable state: %v", err)
	}
	state.CommittedEntries = nil
	if err := store.Save(*state); err != nil {
		t.Fatal(err)
	}
	if _, err := newNode(NodeConfig{
		NodeID: 99, Observer: true, DeploymentVersion: fixture.oldDomain.DeploymentVersion,
		Epoch: fixture.oldDomain.Epoch, Committee: &fixture.oldCommittee,
		KeyRegistry: initialRegistry, RequireCertifiedKeyLifecycle: true,
	}, NewChannelTransportSet(1, 8)[0], store); err == nil {
		t.Fatal("orphan durable authority record was accepted")
	}
}

type g1ARotationFixture struct {
	oldCommittee     GBCCommitteeConfig
	nextCommittee    GBCCommitteeConfig
	oldDomain        types.SigningDomain
	newDomain        types.SigningDomain
	registry         *ebcrypto.KeyRegistry
	oldSigners       map[uint64]ebcrypto.ConsensusSigner
	newSigners       map[uint64]ebcrypto.ConsensusSigner
	newPublicKeys    map[uint64]ed25519.PublicKey
	authorityPrivate ed25519.PrivateKey
	record           CommitteeRotationRecord
	entry            Entry
	contexts         map[uint64]types.StateSyncAuthorityContextV2
}

func newG1ARotationFixture(t *testing.T) *g1ARotationFixture {
	t.Helper()
	oldCommittee, err := NewGenesisCommitteeConfig([]uint64{0, 1, 2, 3}, 1)
	if err != nil {
		t.Fatal(err)
	}
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldDomain := types.SigningDomain{DeploymentVersion: 71, ConfigID: oldCommittee.Version, Epoch: 8, Lane: GBCLane}
	registry := ebcrypto.NewKeyRegistry(map[string]ed25519.PublicKey{"deployment-ca": authorityPublic})
	oldSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(oldCommittee.MemberIDs))
	oldPublicKeys := make(map[uint64][]byte, len(oldCommittee.MemberIDs))
	for _, identityID := range oldCommittee.MemberIDs {
		publicKey, privateKey, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		if err := registry.InstallGenesis(identityID, oldDomain, publicKey); err != nil {
			t.Fatal(err)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, oldDomain, privateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		oldSigners[identityID] = signer
		oldPublicKeys[identityID] = append([]byte(nil), publicKey...)
	}
	if err := oldCommittee.SetPublicKeys(oldPublicKeys); err != nil {
		t.Fatal(err)
	}
	nextCommittee, err := NewCommitteeConfig(oldCommittee.Version+1, oldCommittee.MemberIDs, oldCommittee.Faults, nil)
	if err != nil {
		t.Fatal(err)
	}
	newDomain := types.SigningDomain{DeploymentVersion: oldDomain.DeploymentVersion, ConfigID: nextCommittee.Version, Epoch: oldDomain.Epoch, Lane: GBCLane}
	newSigners := make(map[uint64]ebcrypto.ConsensusSigner, len(nextCommittee.MemberIDs))
	newPublicKeys := make(map[uint64]ed25519.PublicKey, len(nextCommittee.MemberIDs))
	for _, identityID := range nextCommittee.MemberIDs {
		publicKey, privateKey, keyErr := ed25519.GenerateKey(rand.Reader)
		if keyErr != nil {
			t.Fatal(keyErr)
		}
		signer, signerErr := ebcrypto.NewEd25519ConsensusSigner(identityID, newDomain, privateKey)
		if signerErr != nil {
			t.Fatal(signerErr)
		}
		newSigners[identityID] = signer
		newPublicKeys[identityID] = publicKey
	}
	_, predecessorPrefix, err := CommittedPrefixDigest(nil)
	if err != nil {
		t.Fatal(err)
	}
	stateRoot := digestBytes("g1a-state-root")
	snapshotDigest := digestBytes("g1a-snapshot")
	blockHash := digestBytes("g1a-committed-block")
	transitionDigest := append([]byte(nil), nextCommittee.GenesisDigest...)
	qcDigest := digestBytes("g1a-authorization-qc")
	gbcDigest := digestBytes("g1a-gbc-anchor")
	epochKeys := make([]types.EpochKeyCertificate, 0, len(nextCommittee.MemberIDs))
	stateSyncCertificates := make([]types.StateSyncCertificate, 0, len(nextCommittee.MemberIDs))
	contexts := make(map[uint64]types.StateSyncAuthorityContextV2, len(nextCommittee.MemberIDs))
	for _, identityID := range nextCommittee.MemberIDs {
		requestID := digestBytes(fmt.Sprintf("g1a-request-%d", identityID))
		statement := types.StateSyncStatementV2{
			Version: types.StateSyncStatementV2Version, TransitionVersion: nextCommittee.Version,
			OldDomain: oldDomain, NewDomain: newDomain, TransitionDigest: transitionDigest,
			CommittedHeight: 0, CommittedBlockHash: append([]byte(nil), blockHash...), StateRoot: append([]byte(nil), stateRoot...),
			SnapshotDigest: append([]byte(nil), snapshotDigest...), SnapshotStart: 0, SnapshotEnd: 0,
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefix[:]...), TargetIdentity: identityID, RequestID: requestID,
		}
		ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(statement)
		if err != nil {
			t.Fatal(err)
		}
		acknowledgement, err := newSigners[identityID].Sign(types.SigningPurposeStateSyncAck, ackPayload)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := types.NewStateSyncReceiptV2(statement, acknowledgement, stateRoot, snapshotDigest, true)
		if err != nil {
			t.Fatal(err)
		}
		witnessPayload, err := types.StateSyncStatementV2SigningBytes(statement)
		if err != nil {
			t.Fatal(err)
		}
		witnesses := make([]types.DomainSignature, 0, oldCommittee.Quorum)
		for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
			signature, signErr := oldSigners[signerID].Sign(types.SigningPurposeStateSync, witnessPayload)
			if signErr != nil {
				t.Fatal(signErr)
			}
			witnesses = append(witnesses, signature)
		}
		certificate := types.StateSyncCertificate{V2: &types.StateSyncCertificateV2{
			Statement: statement, Quorum: oldCommittee.Quorum, TargetAcknowledgement: acknowledgement,
			Signatures: witnesses, Receipt: receipt,
		}}
		stateSyncCertificates = append(stateSyncCertificates, certificate)
		stateSyncDigest := types.StateSyncCertificateDigest(certificate)
		epochKey := types.EpochKeyCertificate{
			IdentityID: identityID, PublicKey: newPublicKeys[identityID], OldDomain: oldDomain, NewDomain: newDomain,
			RecoveryNonce: digestBytes(fmt.Sprintf("g1a-nonce-%d", identityID))[:16], StateSyncDigest: stateSyncDigest[:],
			AuthorizationQCDigest: qcDigest, GBCDigest: gbcDigest, IssuerKeyID: "deployment-ca",
		}
		if err := types.SignEpochKeyCertificate(&epochKey, authorityPrivate); err != nil {
			t.Fatal(err)
		}
		epochKeys = append(epochKeys, epochKey)
		contexts[identityID] = types.StateSyncAuthorityContextV2{
			TransitionVersion: nextCommittee.Version, OldConfigID: oldCommittee.Version, NewConfigID: nextCommittee.Version,
			OldDomain: oldDomain, NewDomain: newDomain, TransitionDigest: append([]byte(nil), transitionDigest...),
			CommittedHeight: 0, CommittedBlockHash: append([]byte(nil), blockHash...), StateRoot: append([]byte(nil), stateRoot...),
			SnapshotStart: 0, SnapshotEnd: 0, SnapshotDigest: append([]byte(nil), snapshotDigest...),
			PredecessorPrefixDigest: append([]byte(nil), predecessorPrefix[:]...), TargetIdentity: identityID, RequestID: append([]byte(nil), requestID...),
			OldMembers: append([]uint64(nil), oldCommittee.MemberIDs...), ExpectedQuorum: oldCommittee.Quorum,
		}
	}
	record, err := NewCertifiedCommitteeRotationRecord(oldCommittee, nextCommittee.MemberIDs, nextCommittee.Faults, newPublicKeys, 0, predecessorPrefix[:], epochKeys, nil, stateSyncCertificates)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Height: 1, View: 0, DeploymentVersion: oldDomain.DeploymentVersion, Epoch: oldDomain.Epoch,
		Type: EntryCommitteeRotation, Payload: payload, CommitteeVersion: oldCommittee.Version, Lane: GBCLane}
	prepareDigest := digestForEntry(entry)
	for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
		signature, err := oldSigners[signerID].Sign(types.SigningPurposeGBCPrepare, prepareDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	commitDigest := commitDigestForEntry(entry)
	for signerID := uint64(0); signerID < uint64(oldCommittee.Quorum); signerID++ {
		signature, err := oldSigners[signerID].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: signature.Signature})
	}
	return &g1ARotationFixture{oldCommittee: oldCommittee, nextCommittee: nextCommittee, oldDomain: oldDomain, newDomain: newDomain,
		registry: registry, oldSigners: oldSigners, newSigners: newSigners, newPublicKeys: newPublicKeys,
		authorityPrivate: authorityPrivate, record: record, entry: entry, contexts: contexts}
}

func (f *g1ARotationFixture) mutatedEntry(t *testing.T, mutate func(*types.StateSyncStatementV2)) Entry {
	return f.mutatedEntryWith(t, mutate, nil, false)
}

func (f *g1ARotationFixture) mutatedEntryWith(t *testing.T, mutate func(*types.StateSyncStatementV2), mutateRecord func(*CommitteeRotationRecord), rawRecord bool) Entry {
	t.Helper()
	mutatedRecord := f.record
	mutatedRecord.StateSyncCertificates = append([]types.StateSyncCertificate(nil), f.record.StateSyncCertificates...)
	mutatedRecord.EpochKeyCertificates = append([]types.EpochKeyCertificate(nil), f.record.EpochKeyCertificates...)
	for index, certificate := range mutatedRecord.StateSyncCertificates {
		v2, err := certificate.V2Certificate()
		if err != nil {
			t.Fatal(err)
		}
		mutate(&v2.Statement)
		ackPayload, err := types.StateSyncStatementV2AcknowledgementSigningBytes(v2.Statement)
		if err != nil {
			t.Fatal(err)
		}
		acknowledgement, err := f.newSigners[uint64(index)].Sign(types.SigningPurposeStateSyncAck, ackPayload)
		if err != nil {
			t.Fatal(err)
		}
		v2.TargetAcknowledgement = acknowledgement
		v2.Receipt, err = types.NewStateSyncReceiptV2(v2.Statement, acknowledgement, v2.Statement.StateRoot, v2.Statement.SnapshotDigest, true)
		if err != nil {
			t.Fatal(err)
		}
		witnessPayload, err := types.StateSyncStatementV2SigningBytes(v2.Statement)
		if err != nil {
			t.Fatal(err)
		}
		v2.Signatures = nil
		for signerID := uint64(0); signerID < uint64(f.oldCommittee.Quorum); signerID++ {
			signature, signErr := f.oldSigners[signerID].Sign(types.SigningPurposeStateSync, witnessPayload)
			if signErr != nil {
				t.Fatal(signErr)
			}
			v2.Signatures = append(v2.Signatures, signature)
		}
		mutatedCertificate := types.StateSyncCertificate{V2: &v2}
		mutatedRecord.StateSyncCertificates[index] = mutatedCertificate
		stateSyncDigest := types.StateSyncCertificateDigest(mutatedCertificate)
		epochKey := mutatedRecord.EpochKeyCertificates[index]
		epochKey.StateSyncDigest = append([]byte(nil), stateSyncDigest[:]...)
		if err := types.SignEpochKeyCertificate(&epochKey, f.authorityPrivate); err != nil {
			t.Fatal(err)
		}
		mutatedRecord.EpochKeyCertificates[index] = epochKey
	}
	if mutateRecord != nil {
		mutateRecord(&mutatedRecord)
	}
	return f.entryForRotationRecord(t, mutatedRecord, rawRecord)
}

func (f *g1ARotationFixture) mutatedCertificateEntry(t *testing.T, mutate func(*g1ARotationFixture, *types.StateSyncCertificateV2) error, rawRecord bool) Entry {
	t.Helper()
	mutatedRecord := f.record
	mutatedRecord.StateSyncCertificates = append([]types.StateSyncCertificate(nil), f.record.StateSyncCertificates...)
	mutatedRecord.EpochKeyCertificates = append([]types.EpochKeyCertificate(nil), f.record.EpochKeyCertificates...)
	for index, certificate := range mutatedRecord.StateSyncCertificates {
		v2, err := certificate.V2Certificate()
		if err != nil {
			t.Fatal(err)
		}
		v2 = cloneG1AStateSyncCertificateV2(t, v2)
		if err := mutate(f, &v2); err != nil {
			t.Fatal(err)
		}
		mutatedCertificate := types.StateSyncCertificate{V2: &v2}
		mutatedRecord.StateSyncCertificates[index] = mutatedCertificate
		stateSyncDigest := types.StateSyncCertificateDigest(mutatedCertificate)
		epochKey := mutatedRecord.EpochKeyCertificates[index]
		epochKey.StateSyncDigest = append([]byte(nil), stateSyncDigest[:]...)
		if err := types.SignEpochKeyCertificate(&epochKey, f.authorityPrivate); err != nil {
			t.Fatal(err)
		}
		mutatedRecord.EpochKeyCertificates[index] = epochKey
	}
	return f.entryForRotationRecord(t, mutatedRecord, rawRecord)
}

func cloneG1AStateSyncCertificateV2(t *testing.T, certificate types.StateSyncCertificateV2) types.StateSyncCertificateV2 {
	t.Helper()
	encoded, err := json.Marshal(certificate)
	if err != nil {
		t.Fatal(err)
	}
	var clone types.StateSyncCertificateV2
	if err := json.Unmarshal(encoded, &clone); err != nil {
		t.Fatal(err)
	}
	return clone
}

func (f *g1ARotationFixture) entryForRotationRecord(t *testing.T, record CommitteeRotationRecord, rawRecord bool) Entry {
	t.Helper()
	var payload []byte
	var err error
	if rawRecord {
		payload, err = json.Marshal(record)
	} else {
		payload, err = record.Marshal()
	}
	if err != nil {
		t.Fatal(err)
	}
	entry := Entry{Height: f.entry.Height, View: f.entry.View, DeploymentVersion: f.entry.DeploymentVersion, Epoch: f.entry.Epoch,
		Type: EntryCommitteeRotation, Payload: payload, CommitteeVersion: f.entry.CommitteeVersion, Lane: f.entry.Lane}
	prepareDigest := digestForEntry(entry)
	for signerID := uint64(0); signerID < uint64(f.oldCommittee.Quorum); signerID++ {
		signature, err := f.oldSigners[signerID].Sign(types.SigningPurposeGBCPrepare, prepareDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.Attestations = append(entry.Attestations, Attestation{SignerID: signerID, Phase: AttestationPrepare, Signature: signature.Signature})
	}
	commitDigest := commitDigestForEntry(entry)
	for signerID := uint64(0); signerID < uint64(f.oldCommittee.Quorum); signerID++ {
		signature, err := f.oldSigners[signerID].Sign(types.SigningPurposeGBCCommit, commitDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		entry.CommitAttestations = append(entry.CommitAttestations, Attestation{SignerID: signerID, Phase: AttestationCommit, Signature: signature.Signature})
	}
	return entry
}

func digestBytes(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}
