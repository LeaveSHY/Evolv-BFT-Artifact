package gbc

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"evolvbft/evolvbft/crypto"
	"evolvbft/evolvbft/types"
	"evolvbft/internal/durable"
)

// ═══════════════════════════════════════════════════════════════════════════════
// GBC Node: Distributed GBC Protocol
//
// Implements the replicated append-only log protocol among m instance primaries
// as described in Section III-C. The protocol for each entry:
//
//   1. Propose:  The round-robin proposer creates an entry and broadcasts it.
//   2. Attest:   Each honest primary verifies the entry and sends an attestation.
//   3. Commit:   Once the configured n-f attestations are collected, the entry
//                is committed (2f+1 only for the minimum n=3f+1 committee)
//                and broadcast to all (G4 satisfied).
//
// Consistency properties:
//   G1: Append-only integrity (height monotonicity enforced by local Log)
//   G2: Honest-primary common prefix (single proposer per height, quorum commit)
//   G3: Bounded retrieval delay (sync protocol after GST)
//   G4: the configured committee quorum on every committed entry
// ═══════════════════════════════════════════════════════════════════════════════

// NodeConfig configures a GBC Node.
type NodeConfig struct {
	NodeID     uint64   // this primary's validator ID
	NumMembers int      // independent GBC committee size (m_GBC)
	MemberIDs  []uint64 // ordered validator IDs of GBC committee members
	// Observer permits a non-committee deployment node to maintain a
	// verified read-only GBC replica. Observers never propose or attest;
	// they only consume quorum-certified entries for activation checks.
	Observer                     bool
	DeploymentVersion            uint64
	ConsensusSigner              crypto.ConsensusSigner
	SuccessorSignerProvider      crypto.ConsensusSignerProvider
	KeyRegistry                  *crypto.KeyRegistry
	RequireCertifiedKeyLifecycle bool
	StateSyncAuthorityProvider   CommitteeRotationStateSyncAuthorityProvider
	PrivateKey                   ed25519.PrivateKey // experiment-only compatibility key
	PublicKeys                   map[uint64]ed25519.PublicKey
	SignFunc                     func(digest [32]byte) []byte
	VerifyFunc                   AttestationVerifier
	Committee                    *GBCCommitteeConfig
	Epoch                        uint64
	ViewChangeTimeout            time.Duration
	OnViewChange                 func(*types.TimeoutCertificate)
	SyncMaxEntries               int
	SyncMaxBytes                 int
	SyncRequestsPerSecond        int
	SyncRequestTimeout           time.Duration
	// Both options are absent in the default production assembly.
	OriginalEvidenceRoot string
	MigrationRules       MigrationControlRules
}

// CommitteeRotationAuthorityQuery selects one durable authority record for a
// certified committee rotation.  It deliberately contains no candidate
// certificate fields beyond the immutable entry/rotation selector: the
// provider must resolve the complete state-sync context from durable
// transition/commit authority rather than from the certificate under test.
type CommitteeRotationAuthorityQuery struct {
	EntryDigest             []byte
	EntryHeight             uint64
	PredecessorHeight       uint64
	PredecessorPrefixDigest []byte
	OldCommitteeVersion     uint64
	NewCommitteeVersion     uint64
	NewCommitteeDigest      []byte
	TargetIdentity          uint64
}

// CommitteeRotationStateSyncAuthorityProvider reconstructs the verifier-owned
// StateSync V2 context for one target from durable transition/commit authority.
// Implementations must not derive expected fields from the candidate
// certificate supplied to a GBC verifier.
type CommitteeRotationStateSyncAuthorityProvider interface {
	ResolveStateSyncAuthorityContext(CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error)
}

// CommitteeRotationStateSyncAuthorityProviderFunc adapts a function to the
// production authority-provider interface.
type CommitteeRotationStateSyncAuthorityProviderFunc func(CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error)

func (f CommitteeRotationStateSyncAuthorityProviderFunc) ResolveStateSyncAuthorityContext(query CommitteeRotationAuthorityQuery) (types.StateSyncAuthorityContextV2, error) {
	if f == nil {
		return types.StateSyncAuthorityContextV2{}, errors.New("gbc: state-sync authority provider is unavailable")
	}
	return f(query)
}

var errNotProposer = errors.New("gbc: not proposer")
var errProposalPending = errors.New("gbc: proposal already pending")

// IsNotProposer reports whether an error means this node is not the GBC proposer
// for the current height. Callers should wait for the proposer broadcast instead
// of falling back to uncertified publication.
func IsNotProposer(err error) bool {
	return errors.Is(err, errNotProposer)
}

// defaultSignFunc produces a deterministic pseudo-signature for testing.
func defaultSignFunc(nodeID uint64) func([32]byte) []byte {
	return func(digest [32]byte) []byte {
		return pseudoSignature(nodeID, digest)
	}
}

func pseudoSignature(nodeID uint64, digest [32]byte) []byte {
	h := sha256.New()
	h.Write(digest[:])
	h.Write([]byte(fmt.Sprintf("signer-%d", nodeID)))
	return h.Sum(nil)
}

// defaultVerifyFunc verifies the deterministic pseudo-signature used by tests.
func defaultVerifyFunc(signerID uint64, _ AttestationPhase, digest [32]byte, sig []byte) bool {
	return bytes.Equal(sig, pseudoSignature(signerID, digest))
}

func ed25519SignFunc(privateKey ed25519.PrivateKey) func([32]byte) []byte {
	return func(digest [32]byte) []byte {
		if len(privateKey) != ed25519.PrivateKeySize {
			return nil
		}
		return ed25519.Sign(privateKey, digest[:])
	}
}

func ed25519VerifyFunc(publicKeys map[uint64]ed25519.PublicKey) AttestationVerifier {
	return func(signerID uint64, _ AttestationPhase, digest [32]byte, sig []byte) bool {
		pub, ok := publicKeys[signerID]
		if !ok || len(pub) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(pub, digest[:], sig)
	}
}

func gbcSigningPurpose(phase AttestationPhase) types.SigningPurpose {
	if phase == AttestationCommit {
		return types.SigningPurposeGBCCommit
	}
	return types.SigningPurposeGBCPrepare
}

func gbcSigningDomain(cfg NodeConfig) types.SigningDomain {
	return types.SigningDomain{
		DeploymentVersion: cfg.DeploymentVersion,
		ConfigID:          committeeVersion(cfg),
		Epoch:             cfg.Epoch,
		Lane:              committeeLane(cfg),
	}
}

func certifiedAttestationVerifier(registry *crypto.KeyRegistry, domain types.SigningDomain) AttestationVerifier {
	return func(signerID uint64, phase AttestationPhase, digest [32]byte, sig []byte) bool {
		if registry == nil {
			return false
		}
		purpose := gbcSigningPurpose(phase)
		return registry.VerifyHistorical(domain, purpose, digest[:], types.DomainSignature{
			SignerID:  signerID,
			Domain:    domain,
			Purpose:   purpose,
			Signature: append([]byte(nil), sig...),
		})
	}
}

// Node is a single independent GBC committee member.
// It maintains a local Log and communicates with peers via Transport.
type Node struct {
	mu                       sync.Mutex
	config                   NodeConfig
	log                      *Log
	transport                Transport
	committee                *GBCCommitteeConfig
	committeeHistory         []GBCCommitteeConfig
	viewChange               *CommitteeViewChangeManager
	currentView              uint64
	viewChangeFrozen         bool
	viewTimer                *time.Timer
	viewTimerToken           *viewTimeoutToken
	stateStore               NodeStateStore
	rotationAuthoritySeeds   []RotationAuthoritySeedV1
	rotationAuthorityRecords []RotationAuthorityRecordV1
	pendingHistoricalPrefix  *PendingHistoricalPrefixV1
	signedDigests            map[voteRecordKey][32]byte
	timeoutVotes             []DurableTimeoutVote
	highestPrepared          *Entry
	originalEntrySelection   *Entry
	highestTC                *types.TimeoutCertificate
	preparedEvidence         map[[32]byte]Entry
	persistenceErr           error
	pendingSuccessorSigner   crypto.ConsensusSigner
	started                  bool
	pendingSync              map[string]pendingSyncRequest
	pendingSyncByPeer        map[uint64]string
	syncRateByRequester      map[uint64]syncRateWindow

	// Pending proposals awaiting quorum attestations
	pending            map[uint64]*pendingEntry // height → pending
	orphanAttestations map[uint64]map[uint64]Attestation

	// Committed entry callback (optional)
	onCommit func(Entry)
	// Historical replay callback (optional). Historical entries are already
	// committed under a predecessor committee and must not be exposed through
	// the live commit path.
	onHistoricalReplay func(HistoricalReplayNotice)
	// adoptLogFrom is a package-private fault-injection hook used by GBC tests
	// to exercise the post-durability publication failure boundary. Production
	// nodes leave it nil and use Log.adoptFrom directly.
	adoptLogFrom func(*Log) error

	// Running state
	stopCh                  chan struct{}
	wg                      sync.WaitGroup
	originalEvidence        *durable.EvidenceJournal
	originalEvidenceBinding []byte
}

// viewTimeoutToken binds one local timer arm to its voting context. A distinct
// object also invalidates a replaced timer at the same view and log height.
type viewTimeoutToken struct {
	view           uint64
	metadataHeight uint64
	domain         types.SigningDomain
}

// HistoricalReplayNotice describes one already-committed predecessor entry
// replayed while a node catches up to an installed successor boundary. It is
// intentionally data-only: consumers receive no activation or coordinator
// capability through this notification.
type HistoricalReplayNotice struct {
	Entry                       Entry
	PrefixHeight                uint64
	PrefixDigest                []byte
	PredecessorCommitteeVersion uint64
	SuccessorCommitteeVersion   uint64
}

type pendingEntry struct {
	entry              Entry
	attestations       map[uint64]Attestation // prepare votes: signerID → attestation
	commitAttestations map[uint64]Attestation // commit votes: signerID → attestation
	prepared           bool
	committed          chan Entry
}

type voteRecordKey struct {
	Height uint64
	View   uint64
	Phase  AttestationPhase
}

// NewNode creates a GBC node. Call Start() to begin processing messages.
func NewNode(cfg NodeConfig, transport Transport) *Node {
	node, err := newNode(cfg, transport, nil)
	if err != nil {
		// The compatibility constructor has no durable input and therefore can
		// fail only on an internal invariant. Production callers use
		// NewNodeWithStateStore and receive the error explicitly.
		panic(err)
	}
	return node
}

// NewNodeWithStateStore creates an authority-bearing GBC node whose signed
// heights, committed prefix, committee binding, and current view survive a
// process restart. Production runtime must use a durable store.
func NewNodeWithStateStore(cfg NodeConfig, transport Transport, store NodeStateStore) (*Node, error) {
	if store == nil {
		return nil, errors.New("gbc: production node requires a durable state store")
	}
	// A file-backed (or other non-test) certified node must be constructed with
	// an independent authority provider.  The provider is the only source of
	// the expected StateSync V2 tuple; deriving it from a candidate certificate
	// would turn certificate substitution into an authority upgrade.  The
	// explicit in-memory store is reserved for finite protocol fixtures, where
	// callers may exercise historical/non-rotation paths without a live
	// authority.
	certifiedLifecycle := cfg.RequireCertifiedKeyLifecycle || cfg.ConsensusSigner != nil || cfg.KeyRegistry != nil
	if certifiedLifecycle && isNilStateSyncAuthorityProvider(cfg.StateSyncAuthorityProvider) && !isFiniteTestNodeStateStore(store) {
		return nil, errors.New("gbc: certified production node requires a state-sync authority provider")
	}
	return newNode(cfg, transport, store)
}

// finiteTestNodeStateStore is deliberately private: only the in-memory store
// shipped with this package may opt out of the production authority boundary.
// A caller-provided durable implementation cannot claim the test exemption.
type finiteTestNodeStateStore interface {
	finiteTestNodeStateStore()
}

func isFiniteTestNodeStateStore(store NodeStateStore) bool {
	_, ok := store.(finiteTestNodeStateStore)
	return ok
}

func newNode(cfg NodeConfig, transport Transport, store NodeStateStore) (*Node, error) {
	if cfg.Committee != nil {
		committeeCopy := *cfg.Committee
		committeeCopy.MemberIDs = append([]uint64(nil), cfg.Committee.MemberIDs...)
		committeeCopy.GenesisDigest = append([]byte(nil), cfg.Committee.GenesisDigest...)
		if len(cfg.Committee.PublicKeys) > 0 {
			committeeCopy.PublicKeys = make(map[uint64][]byte, len(cfg.Committee.PublicKeys))
			for id, pub := range cfg.Committee.PublicKeys {
				committeeCopy.PublicKeys[id] = append([]byte(nil), pub...)
			}
		}
		if err := committeeCopy.Validate(); err != nil {
			return nil, fmt.Errorf("gbc: invalid explicit committee: %w", err)
		}
		cfg.Committee = &committeeCopy
		cfg.MemberIDs = append([]uint64(nil), committeeCopy.MemberIDs...)
		cfg.NumMembers = len(committeeCopy.MemberIDs)
	}
	if cfg.SyncMaxEntries <= 0 {
		cfg.SyncMaxEntries = 128
	}
	if cfg.SyncMaxBytes <= 0 {
		cfg.SyncMaxBytes = 1 << 20
	}
	if cfg.SyncRequestsPerSecond <= 0 {
		cfg.SyncRequestsPerSecond = 16
	}
	if cfg.SyncRequestTimeout <= 0 {
		cfg.SyncRequestTimeout = 2 * time.Second
	}
	cfg.MemberIDs = normalizeMemberIDs(cfg.MemberIDs, cfg.NumMembers)
	cfg.NumMembers = len(cfg.MemberIDs)
	certifiedLifecycle := cfg.RequireCertifiedKeyLifecycle || cfg.ConsensusSigner != nil || cfg.KeyRegistry != nil
	if certifiedLifecycle {
		domain := gbcSigningDomain(cfg)
		if err := domain.Validate(); err != nil {
			return nil, fmt.Errorf("gbc: invalid certified signing domain: %w", err)
		}
		if cfg.KeyRegistry == nil {
			return nil, errors.New("gbc: certified key lifecycle requires a key registry")
		}
		if !cfg.Observer && cfg.ConsensusSigner == nil {
			return nil, errors.New("gbc: voting committee member requires a consensus signer")
		}
		if cfg.ConsensusSigner != nil {
			registeredKey, _, registered := cfg.KeyRegistry.ResolvePublicKey(cfg.NodeID, domain)
			if cfg.ConsensusSigner.IdentityID() != cfg.NodeID || !cfg.ConsensusSigner.Domain().Equal(domain) || !cfg.KeyRegistry.CanVote(cfg.NodeID, domain) || !registered || !bytes.Equal(registeredKey, cfg.ConsensusSigner.PublicKey()) {
				return nil, errors.New("gbc: signer is not installed for the certified GBC domain")
			}
		}
		cfg.VerifyFunc = certifiedAttestationVerifier(cfg.KeyRegistry, domain)
	}
	if cfg.SignFunc == nil {
		if len(cfg.PrivateKey) == ed25519.PrivateKeySize {
			cfg.SignFunc = ed25519SignFunc(cfg.PrivateKey)
		} else {
			cfg.SignFunc = defaultSignFunc(cfg.NodeID)
		}
	}
	if cfg.VerifyFunc == nil {
		if len(cfg.PublicKeys) > 0 {
			cfg.VerifyFunc = ed25519VerifyFunc(cfg.PublicKeys)
		} else {
			cfg.VerifyFunc = defaultVerifyFunc
		}
	}
	var log *Log
	if cfg.Committee != nil {
		log = NewLogWithCommitteeConfig(*cfg.Committee)
	} else {
		log = NewLogWithCommittee(cfg.NumMembers, cfg.MemberIDs)
	}
	log.SetVerifier(cfg.VerifyFunc)
	n := &Node{
		config:              cfg,
		log:                 log,
		transport:           transport,
		committee:           cfg.Committee,
		stateStore:          store,
		signedDigests:       make(map[voteRecordKey][32]byte),
		preparedEvidence:    make(map[[32]byte]Entry),
		pending:             make(map[uint64]*pendingEntry),
		orphanAttestations:  make(map[uint64]map[uint64]Attestation),
		pendingSync:         make(map[string]pendingSyncRequest),
		pendingSyncByPeer:   make(map[uint64]string),
		syncRateByRequester: make(map[uint64]syncRateWindow),
		stopCh:              make(chan struct{}),
	}
	if cfg.Committee != nil {
		n.committeeHistory = []GBCCommitteeConfig{cloneCommitteeConfig(*cfg.Committee)}
	}
	if cfg.OriginalEvidenceRoot != "" {
		if store == nil || cfg.Committee == nil || cfg.ConsensusSigner == nil || cfg.KeyRegistry == nil {
			return nil, errors.New("gbc: original history requires durable certified construction")
		}
		rules, ok := cfg.MigrationRules.(*OriginalMigrationControlRulesV3)
		if !ok {
			return nil, errors.New("gbc: original history requires fixed migration origin")
		}
		context, err := rules.originalContext(cfg)
		if err != nil {
			return nil, err
		}
		origin, _ := json.Marshal(struct {
			Version   uint64
			Node      uint64
			Domain    types.SigningDomain
			Committee GBCCommitteeConfig
			Context   []byte
		}{3, cfg.NodeID, gbcSigningDomain(cfg), *cfg.Committee, context})
		journal, err := durable.OpenEvidenceJournal(cfg.OriginalEvidenceRoot, origin)
		if err != nil {
			return nil, err
		}
		n.originalEvidence = journal
		digest := sha256.Sum256(origin)
		n.originalEvidenceBinding = bytes.Clone(digest[:])
	}
	if err := n.restoreOrInitializeState(); err != nil {
		return nil, err
	}
	n.rebuildViewChangeManagerLocked()
	return n, nil
}

func normalizeMemberIDs(memberIDs []uint64, numMembers int) []uint64 {
	if len(memberIDs) > 0 {
		return append([]uint64(nil), memberIDs...)
	}
	if numMembers < 0 {
		numMembers = 0
	}
	members := make([]uint64, numMembers)
	for i := range members {
		members[i] = uint64(i)
	}
	return members
}

func committeeVersion(cfg NodeConfig) uint64 {
	if cfg.Committee == nil {
		return 0
	}
	return cfg.Committee.Version
}

func committeeLane(cfg NodeConfig) uint64 {
	if cfg.Committee == nil {
		return 0
	}
	return GBCLane
}

func (n *Node) validCommitteeEntry(entry Entry) bool {
	if n.committee == nil {
		return true
	}
	if entry.CommitteeVersion != n.committee.Version || entry.Lane != GBCLane {
		return false
	}
	if n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		return entry.DeploymentVersion == n.config.DeploymentVersion && entry.Epoch == n.config.Epoch
	}
	return true
}

func (n *Node) signAttestation(phase AttestationPhase, digest [32]byte) ([]byte, error) {
	if n.config.ConsensusSigner != nil || n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		domain := gbcSigningDomain(n.config)
		if n.config.ConsensusSigner == nil || n.config.KeyRegistry == nil || !n.config.KeyRegistry.CanVote(n.config.NodeID, domain) {
			return nil, errors.New("gbc: certified signer is unavailable or fenced")
		}
		sign := func() ([]byte, error) {
			domainSignature, err := n.config.ConsensusSigner.Sign(gbcSigningPurpose(phase), digest[:])
			if err != nil {
				return nil, err
			}
			if domainSignature.SignerID != n.config.NodeID || !domainSignature.Domain.Equal(domain) || domainSignature.Purpose != gbcSigningPurpose(phase) {
				return nil, errors.New("gbc: signer returned mismatched signature metadata")
			}
			return domainSignature.Signature, nil
		}
		var signature []byte
		var err error
		if n.originalEvidence != nil {
			key, _ := json.Marshal(struct {
				Node   uint64
				Domain types.SigningDomain
				Phase  AttestationPhase
				Digest [32]byte
			}{n.config.NodeID, domain, phase, digest})
			signature, err = n.originalEvidence.SignOnce("attestation", key, sign)
		} else {
			signature, err = sign()
		}
		if err != nil {
			return nil, err
		}
		if err := n.retainOriginalAttestation(phase, digest, signature); err != nil {
			return nil, err
		}
		return append([]byte(nil), signature...), nil
	}
	if n.config.SignFunc == nil {
		return nil, errors.New("gbc: experiment signing function is unavailable")
	}
	return n.config.SignFunc(digest), nil
}

func (n *Node) verifyVotingAttestation(entry Entry, att Attestation, phase AttestationPhase) bool {
	if att.Phase == AttestationLegacy {
		att.Phase = AttestationPrepare
	}
	if att.Phase != phase || !n.validCommitteeEntry(entry) {
		return false
	}
	digest := digestForEntry(entry)
	if phase == AttestationCommit {
		digest = commitDigestForEntry(entry)
	}
	if n.config.KeyRegistry != nil {
		domain := gbcSigningDomain(n.config)
		purpose := gbcSigningPurpose(phase)
		return n.config.KeyRegistry.VerifyVoting(domain, purpose, digest[:], types.DomainSignature{
			SignerID:  att.SignerID,
			Domain:    domain,
			Purpose:   purpose,
			Signature: append([]byte(nil), att.Signature...),
		})
	}
	return n.config.VerifyFunc != nil && n.config.VerifyFunc(att.SignerID, phase, digest, att.Signature)
}

func (n *Node) proposerForHeight(height uint64) uint64 {
	if n.config.NumMembers == 0 || len(n.config.MemberIDs) == 0 {
		return 0
	}
	// Reduce each coordinate before adding. NumMembers is a positive int,
	// so the two residues fit in uint64 even when height+view would wrap.
	members := uint64(n.config.NumMembers)
	idx := (height%members + n.currentView%members) % members
	return n.config.MemberIDs[idx]
}

// OnCommit registers a callback invoked when an entry achieves quorum commit.
func (n *Node) OnCommit(fn func(Entry)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onCommit = fn
}

// OnHistoricalReplay registers a callback for entries replayed from an
// already-committed predecessor history during successor catch-up. The
// callback is dispatched after the sync transaction releases the node lock.
func (n *Node) OnHistoricalReplay(fn func(HistoricalReplayNotice)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.onHistoricalReplay = fn
}

// Log returns a live read-only view of the local log.  The view deliberately
// keeps the historical *Log type for compatibility with read-side callers,
// but all exported mutators fail closed on it; only the Node-owned log is
// writable.  Reads delegate to the current log image, so a synchronized batch
// remains visible without handing callers a mutable pointer or a stale copy.
func (n *Node) Log() *Log {
	if n == nil {
		return nil
	}
	n.mu.Lock()
	log := n.log
	n.mu.Unlock()
	if log == nil {
		return nil
	}
	return &Log{backing: log, readOnly: true}
}

// Start begins the message processing loop in a background goroutine.
func (n *Node) Start() {
	n.mu.Lock()
	if n.persistenceErr != nil || n.started {
		n.mu.Unlock()
		return
	}
	n.started = true
	viewChange := n.viewChange
	if n.config.ViewChangeTimeout > 0 && viewChange != nil {
		n.resetViewTimerLocked()
	}
	n.mu.Unlock()
	if viewChange != nil {
		viewChange.Start()
	}
	// A process may have crashed after durably fencing a timeout view but
	// before its wire broadcast. Reconstruct and retransmit that exact vote
	// once at startup so the committee can still form a TC without signing a
	// second value.
	n.retransmitDurableTimeoutVote()
	n.wg.Add(1)
	go n.processLoop()
}

// Stop shuts down the node's message processing.
func (n *Node) Stop() {
	select {
	case <-n.stopCh:
		return
	default:
		close(n.stopCh)
	}
	n.mu.Lock()
	n.started = false
	n.viewTimerToken = nil
	if n.viewTimer != nil {
		n.viewTimer.Stop()
		n.viewTimer = nil
	}
	n.mu.Unlock()
	if n.viewChange != nil {
		n.viewChange.Stop()
	}
	n.transport.Close()
	n.wg.Wait()
}

func (n *Node) Propose(entryType EntryType, payload []byte) (uint64, error) {
	height, _, err := n.propose(entryType, payload)
	return height, err
}

// ProposeCommitteeRotation submits a successor committee record through the
// currently installed GBC. The successor is installed only after the old
// committee forms a quorum certificate over this exact payload.
func (n *Node) ProposeCommitteeRotation(memberIDs []uint64, faults int, publicKeys map[uint64]ed25519.PublicKey, timeout time.Duration) (uint64, Entry, error) {
	if n == nil {
		return 0, Entry{}, errors.New("gbc: nil node")
	}
	n.mu.Lock()
	if n.committee == nil {
		n.mu.Unlock()
		return 0, Entry{}, errors.New("gbc: no installed committee")
	}
	old := cloneCommitteeConfig(*n.committee)
	certifiedLifecycle := n.config.RequireCertifiedKeyLifecycle || n.config.KeyRegistry != nil || n.config.ConsensusSigner != nil
	n.mu.Unlock()
	if certifiedLifecycle {
		return 0, Entry{}, errors.New("gbc: certified runtime requires ProposeCertifiedCommitteeRotation")
	}
	record, err := NewCommitteeRotationRecord(old, memberIDs, faults, publicKeys)
	if err != nil {
		return 0, Entry{}, err
	}
	payload, err := record.Marshal()
	if err != nil {
		return 0, Entry{}, err
	}
	return n.ProposeAndWait(EntryCommitteeRotation, payload, timeout)
}

// ProposeCertifiedCommitteeRotation submits a self-contained successor key,
// state-sync, and recovery bundle. Every recipient re-verifies the bundle
// before it installs the new committee; raw public keys alone cannot downgrade
// a certified runtime to the legacy verifier.
func (n *Node) ProposeCertifiedCommitteeRotation(
	memberIDs []uint64,
	faults int,
	publicKeys map[uint64]ed25519.PublicKey,
	epochKeys []types.EpochKeyCertificate,
	recoveries []types.RecoveryCertificate,
	stateSync []types.StateSyncCertificate,
	timeout time.Duration,
) (uint64, Entry, error) {
	if n == nil {
		return 0, Entry{}, errors.New("gbc: nil node")
	}
	n.mu.Lock()
	if n.committee == nil || n.config.KeyRegistry == nil || !n.config.RequireCertifiedKeyLifecycle {
		n.mu.Unlock()
		return 0, Entry{}, errors.New("gbc: certified committee/key lifecycle is unavailable")
	}
	old := cloneCommitteeConfig(*n.committee)
	predecessorHeight, predecessorPrefixDigest, prefixErr := n.log.CommittedPrefix()
	n.mu.Unlock()
	if prefixErr != nil {
		return 0, Entry{}, prefixErr
	}
	record, err := NewCertifiedCommitteeRotationRecord(old, memberIDs, faults, publicKeys, predecessorHeight, predecessorPrefixDigest[:], epochKeys, recoveries, stateSync)
	if err != nil {
		return 0, Entry{}, err
	}
	payload, err := record.Marshal()
	if err != nil {
		return 0, Entry{}, err
	}
	return n.ProposeAndWait(EntryCommitteeRotation, payload, timeout)
}

// IsCommitteeMember reports whether this node is allowed to propose and
// attest in the installed GBC committee. A non-member observer may still
// receive and verify committed entries.
func (n *Node) IsCommitteeMember() bool {
	if n == nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.isCommitteeMemberLocked()
}

func (n *Node) isCommitteeMemberLocked() bool {
	if n.config.Observer {
		return false
	}
	for _, id := range n.config.MemberIDs {
		if id == n.config.NodeID {
			return true
		}
	}
	return false
}

// votingFrozenLocked reports whether this node may create or contribute to a
// live GBC vote. A pending historical hand-off is a stronger barrier than a
// normal view-change freeze: the successor committee is installed for
// verification, but its live voting height is not yet backed by the complete
// predecessor prefix.
func (n *Node) votingFrozenLocked() bool {
	return n.viewChangeFrozen || n.pendingHistoricalPrefix != nil
}

// CommitteeConfig returns a deep copy of the currently installed independent
// GBC committee.
func (n *Node) CommitteeConfig() (GBCCommitteeConfig, bool) {
	if n == nil {
		return GBCCommitteeConfig{}, false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.committee == nil {
		return GBCCommitteeConfig{}, false
	}
	return cloneCommitteeConfig(*n.committee), true
}

// ValidCommitCertificate verifies a certificate against the currently
// installed committee or one of its predecessor committees.  Activation may
// race with a certified committee rotation: a certificate committed before
// the rotation remains valid for its historical committee, while a
// count-only or genesis-captured validator must never authorize a later
// transition.  The node owns the committee history, so callers cannot retain
// a stale genesis verifier accidentally.
func (n *Node) ValidCommitCertificate(cert GBCCommitCertificate) bool {
	if n == nil {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.committee != nil && n.committee.ValidCertificate(cert) {
		return true
	}
	for index := len(n.committeeHistory) - 1; index >= 0; index-- {
		if n.committeeHistory[index].ValidCertificate(cert) {
			return true
		}
	}
	return false
}

// ProposeAndWait creates a new entry and waits until it obtains a G4 quorum
// commit. This is the authoritative API for callers that must implement
// commit-then-apply semantics.
func (n *Node) ProposeAndWait(entryType EntryType, payload []byte, timeout time.Duration) (uint64, Entry, error) {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		height, committed, err := n.propose(entryType, payload)
		if errors.Is(err, errProposalPending) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if err != nil {
			return 0, Entry{}, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return height, Entry{}, fmt.Errorf("gbc: quorum commit timeout at height %d", height)
		}
		select {
		case entry := <-committed:
			return height, entry, nil
		case <-time.After(remaining):
			return height, Entry{}, fmt.Errorf("gbc: quorum commit timeout at height %d", height)
		}
	}
}

// AwaitCommitted waits for a quorum-committed entry with the exact type and
// payload. It is the non-proposer half of the membership-anchor protocol:
// observers never manufacture a local metadata entry and never use a
// deterministic orderer as a safety fallback.
func (n *Node) AwaitCommitted(entryType EntryType, payload []byte, timeout time.Duration) (uint64, Entry, error) {
	if n == nil {
		return 0, Entry{}, errors.New("gbc: nil node")
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		for _, entry := range n.Log().Entries() {
			if entry.Type != entryType || !bytes.Equal(entry.Payload, payload) {
				continue
			}
			if err := n.Log().VerifyEntry(entry, true); err != nil {
				continue
			}
			return entry.Height, entry, nil
		}
		if time.Now().After(deadline) {
			return 0, Entry{}, fmt.Errorf("gbc: committed %s entry not observed before timeout", entryType)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ProposeOrAwaitMembership implements the single independent GBC authority
// for a membership transition. The current proposer submits exactly one
// EntryMembership; every other committee member or observer waits for that
// same committed payload. The returned certificate is generated from the
// committed log and therefore carries the committee quorum and payload digest.
func (n *Node) ProposeOrAwaitMembership(payload []byte, targetConfigID uint64, timeout time.Duration) (GBCCommitCertificate, error) {
	if n == nil {
		return GBCCommitCertificate{}, errors.New("gbc: nil node")
	}
	n.mu.Lock()
	height := n.log.Height()
	proposer := n.proposerForHeight(height)
	isMember := n.isCommitteeMemberLocked()
	nodeID := n.config.NodeID
	n.mu.Unlock()
	var committed Entry
	var err error
	if isMember && proposer == nodeID {
		_, committed, err = n.ProposeAndWait(EntryMembership, payload, timeout)
		if err != nil {
			// A concurrent proposer/view-change may have committed the same value;
			// waiting for the exact payload is safe and idempotent.
			_, committed, err = n.AwaitCommitted(EntryMembership, payload, timeout)
		}
	} else {
		_, committed, err = n.AwaitCommitted(EntryMembership, payload, timeout)
	}
	if err != nil {
		return GBCCommitCertificate{}, err
	}
	certificate, err := n.Log().CommitCertificate(committed.Height, targetConfigID)
	if err != nil {
		return GBCCommitCertificate{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	if len(certificate.PayloadDigest) != sha256.Size || !bytes.Equal(certificate.PayloadDigest, payloadDigest[:]) {
		return GBCCommitCertificate{}, errors.New("gbc: membership certificate payload digest mismatch")
	}
	return certificate, nil
}

// Propose creates a new entry and broadcasts it to all primaries.
// Only the current proposer (round-robin by canonical committee order) should call this.
// Returns the proposed height.
func (n *Node) propose(entryType EntryType, payload []byte) (uint64, <-chan Entry, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	height := n.log.Height()
	if n.persistenceErr != nil {
		return 0, nil, n.persistenceErr
	}
	if n.config.NumMembers == 0 {
		return 0, nil, fmt.Errorf("gbc: no members configured")
	}
	if n.votingFrozenLocked() {
		return 0, nil, fmt.Errorf("gbc: proposal frozen until the pending entry is committed or synchronized")
	}
	// Observer status is an authority boundary, not merely a proposer
	// scheduling outcome.  Reject before constructing/signing any entry so a
	// malformed observer configuration can never acquire voting power.
	if !n.isCommitteeMemberLocked() {
		return 0, nil, fmt.Errorf("%w: node %d is outside the voting GBC committee", errNotProposer, n.config.NodeID)
	}

	// Verify this node is the proposer for this height
	proposer := n.proposerForHeight(height)
	if proposer != n.config.NodeID {
		return 0, nil, fmt.Errorf("%w: node %d is not proposer for height %d (proposer=%d)", errNotProposer,
			n.config.NodeID, height, proposer)
	}
	if _, exists := n.pending[height]; exists {
		return height, nil, fmt.Errorf("%w at height %d", errProposalPending, height)
	}

	entry := Entry{
		Height:            height,
		View:              n.currentView,
		DeploymentVersion: n.config.DeploymentVersion,
		Epoch:             n.config.Epoch,
		Type:              entryType,
		Payload:           append([]byte(nil), payload...),
		CommitteeVersion:  committeeVersion(n.config),
		Lane:              committeeLane(n.config),
	}
	if err := n.validateProposalSemanticsLocked(entry); err != nil {
		return 0, nil, fmt.Errorf("gbc: reject locally proposed entry: %w", err)
	}
	if err := n.retainOriginalControl("proposal", entry); err != nil {
		return 0, nil, err
	}
	if n.highestPrepared != nil && n.highestPrepared.Height == height {
		if n.highestPrepared.Type != entry.Type || !bytes.Equal(n.highestPrepared.Payload, entry.Payload) {
			return 0, nil, fmt.Errorf("gbc: new view must repropose the highest prepared value at height %d", height)
		}
	}

	// Self-prepare. The view-bound lock is durable before the signature leaves
	// the process.
	digest := digestForEntry(entry)
	if err := n.recordSignedDigestLocked(voteRecordKey{Height: height, View: entry.View, Phase: AttestationPrepare}, digest); err != nil {
		return 0, nil, err
	}
	selfSignature, err := n.signAttestation(AttestationPrepare, digest)
	if err != nil {
		return 0, nil, err
	}
	selfAtt := Attestation{
		SignerID:  n.config.NodeID,
		Phase:     AttestationPrepare,
		Signature: selfSignature,
	}
	entry.Attestations = []Attestation{selfAtt}

	// Track the proposal separately from the committed log. Only a quorum
	// certificate may advance Log.Height or become visible to activation.
	pe := &pendingEntry{
		entry:              entry,
		attestations:       map[uint64]Attestation{n.config.NodeID: selfAtt},
		commitAttestations: make(map[uint64]Attestation),
		committed:          make(chan Entry, 1),
	}
	n.pending[height] = pe

	// Broadcast proposal
	if err := n.transport.Broadcast(Message{
		Type:        MsgPropose,
		SenderID:    n.config.NodeID,
		Entry:       entry,
		TimeoutCert: cloneTimeoutCertificate(n.highestTC),
		Prepared:    cloneEntryPointer(n.highestPrepared),
	}); err != nil {
		n.viewChangeFrozen = true
		return 0, nil, fmt.Errorf("gbc: broadcast propose failed: %w", err)
	}

	// Check if the self prepare reaches quorum (m=1 case). Finality still
	// requires the phase-separated commit vote.
	if n.checkAndPrepare(pe, height) {
		return height, pe.committed, nil
	}

	return height, pe.committed, nil
}

// processLoop handles incoming messages until stopped.
func (n *Node) processLoop() {
	defer n.wg.Done()
	for {
		select {
		case <-n.stopCh:
			return
		default:
		}

		msg, err := n.transport.Receive()
		if err != nil {
			select {
			case <-n.stopCh:
				return
			default:
				continue
			}
		}

		switch msg.Type {
		case MsgPropose:
			n.handlePropose(msg)
		case MsgAttest:
			n.handleAttest(msg)
		case MsgCommitted:
			n.handleCommitted(msg)
		case MsgSyncReq:
			n.handleSyncReq(msg)
		case MsgSyncResp:
			n.handleSyncResp(msg)
		case MsgTimeoutVote:
			n.handleTimeoutVoteMessage(msg)
		case MsgNewView:
			n.handleNewView(msg)
		case MsgPrepareCert:
			n.handlePrepareCertificate(msg)
		case MsgCommitVote:
			n.handleCommitVote(msg)
		}
	}
}

// CurrentView returns the locally installed GBC view.  View zero is the
// genesis view; a later view is accepted only with a committee-bound timeout
// certificate.
func (n *Node) CurrentView() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.currentView
}

// ViewChangeFrozen reports whether an uncommitted entry is preventing the
// node from accepting a new GBC proposal.  This conservative barrier avoids
// allowing a timeout certificate to turn a partially published entry into a
// second voting history.
func (n *Node) ViewChangeFrozen() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.votingFrozenLocked()
}

func (n *Node) resetViewTimerLocked() {
	if n.viewTimer != nil {
		n.viewTimer.Stop()
		n.viewTimer = nil
	}
	n.viewTimerToken = nil
	if n.config.ViewChangeTimeout <= 0 || n.viewChange == nil || n.votingFrozenLocked() {
		return
	}
	token := &viewTimeoutToken{
		view: n.currentView, metadataHeight: n.log.Height(), domain: gbcSigningDomain(n.config),
	}
	n.viewTimerToken = token
	n.viewTimer = time.AfterFunc(n.config.ViewChangeTimeout, func() { n.emitTimeoutVoteForTimer(token) })
}

func (n *Node) emitTimeoutVote() {
	n.emitTimeoutVoteForTimer(nil)
}

func (n *Node) emitTimeoutVoteForTimer(token *viewTimeoutToken) {
	select {
	case <-n.stopCh:
		return
	default:
	}

	n.mu.Lock()
	// Stop may have closed the channel while this callback waited for the lock.
	select {
	case <-n.stopCh:
		n.mu.Unlock()
		return
	default:
	}
	if token != nil && (token != n.viewTimerToken || token.view != n.currentView ||
		token.metadataHeight != n.log.Height() || !token.domain.Equal(gbcSigningDomain(n.config))) {
		n.mu.Unlock()
		return
	}
	if n.committee == nil || n.viewChange == nil || n.persistenceErr != nil || !n.isCommitteeMemberLocked() || n.votingFrozenLocked() {
		n.mu.Unlock()
		return
	}
	view := n.currentView
	metadataHeight := n.log.Height()
	tv := &types.TimeoutVote{
		View:              view,
		DeploymentVersion: n.config.DeploymentVersion,
		Epoch:             n.config.Epoch,
		ConfigID:          n.committee.Version,
		Lane:              GBCLane,
		VoterID:           n.config.NodeID,
		MetadataHeight:    metadataHeight,
	}
	prepared := cloneEntryPointer(n.highestPrepared)
	if prepared != nil && prepared.Height == metadataHeight {
		digest := digestForEntry(*prepared)
		tv.PreparedHeight = prepared.Height
		tv.PreparedView = prepared.View
		tv.PreparedDigest = append([]byte(nil), digest[:]...)
		n.preparedEvidence[digest] = cloneEntry(*prepared)
	} else {
		prepared = nil
	}
	// A timeout is a liveness signal, not permission to install a new view.
	// Persist the local barrier before releasing the signature.  This closes
	// the crash window in which a restarted replica could re-enter the timed
	// out view and sign a conflicting prepare/commit.
	if err := n.recordTimeoutVoteLocked(tv, prepared); err != nil {
		n.mu.Unlock()
		return
	}
	tv.Signature = n.signTimeoutVote(tv)
	if len(tv.Signature) == 0 {
		// Keep the durable freeze barrier even if the signer is temporarily
		// unavailable; a later restart/provider recovery can complete and
		// retransmit it without allowing a conflicting vote.
		n.mu.Unlock()
		return
	}
	if err := n.persistTimeoutSignatureLocked(tv); err != nil {
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()

	n.handleTimeoutVote(tv)
	if err := n.transport.Broadcast(Message{Type: MsgTimeoutVote, SenderID: tv.VoterID, TimeoutVote: tv, Prepared: prepared}); err != nil {
		return
	}
}

func (n *Node) signTimeoutVote(tv *types.TimeoutVote) []byte {
	if tv == nil {
		return nil
	}
	domain := types.SigningDomain{DeploymentVersion: tv.DeploymentVersion, ConfigID: tv.ConfigID, Epoch: tv.Epoch, Lane: tv.Lane}
	if domain.DeploymentVersion == 0 && n.config.ConsensusSigner == nil && n.config.KeyRegistry == nil && !n.config.RequireCertifiedKeyLifecycle {
		domain.DeploymentVersion = 1
	}
	bytesToSign, err := types.GBCTimeoutSigningBytesForDomain(tv.MetadataHeight, tv.View, domain, tv.PreparedHeight, tv.PreparedView, tv.PreparedDigest)
	if err != nil {
		return nil
	}
	if n.config.ConsensusSigner != nil || n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		if n.config.ConsensusSigner == nil || n.config.KeyRegistry == nil || !n.config.KeyRegistry.CanVote(n.config.NodeID, domain) || !n.config.ConsensusSigner.Domain().Equal(domain) {
			return nil
		}
		sign := func() ([]byte, error) {
			domainSignature, signErr := n.config.ConsensusSigner.Sign(types.SigningPurposeTimeout, bytesToSign)
			if signErr != nil {
				return nil, signErr
			}
			if domainSignature.SignerID != n.config.NodeID || !domainSignature.Domain.Equal(domain) || domainSignature.Purpose != types.SigningPurposeTimeout {
				return nil, errors.New("gbc: timeout signer returned mismatched metadata")
			}
			return bytes.Clone(domainSignature.Signature), nil
		}
		if n.originalEvidence == nil {
			signature, _ := sign()
			return signature
		}
		key, _ := json.Marshal(struct {
			Node    uint64
			Domain  types.SigningDomain
			Purpose types.SigningPurpose
			Payload []byte
		}{n.config.NodeID, domain, types.SigningPurposeTimeout, bytesToSign})
		signature, err := n.originalEvidence.SignOnce("timeout", key, sign)
		if err != nil {
			n.persistenceErr = err
			return nil
		}
		if err := n.retainOriginalControl("timeout-signature", struct {
			Node      uint64
			Domain    types.SigningDomain
			Payload   []byte
			Signature []byte
		}{n.config.NodeID, domain, bytesToSign, signature}); err != nil {
			return nil
		}
		return signature
	}
	if len(n.config.PrivateKey) == ed25519.PrivateKeySize {
		return ed25519.Sign(n.config.PrivateKey, bytesToSign)
	}
	digest := sha256.Sum256(bytesToSign)
	return pseudoSignature(n.config.NodeID, digest)
}

// retransmitDurableTimeoutVote repairs the crash window between the durable
// timeout barrier and its network broadcast. It runs only for a record at the
// current metadata height/view; older records are retained for safety auditing
// but cannot authorize a new TC. If the signature was not yet persisted, the
// deterministic signing input is reconstructed and the signature is persisted
// before any local aggregation or wire transmission occurs.
func (n *Node) retransmitDurableTimeoutVote() {
	if n == nil {
		return
	}
	n.mu.Lock()
	if n.persistenceErr != nil || n.log == nil || n.transport == nil || !n.isCommitteeMemberLocked() || n.pendingHistoricalPrefix != nil {
		n.mu.Unlock()
		return
	}
	height := n.log.Height()
	view := n.currentView
	var durable *DurableTimeoutVote
	for index := range n.timeoutVotes {
		record := n.timeoutVotes[index]
		if record.Height == height && record.View == view && record.Lane == GBCLane && record.ConfigID == committeeVersion(n.config) {
			copyRecord := record
			durable = &copyRecord
			break
		}
	}
	if durable == nil {
		n.mu.Unlock()
		return
	}
	vote := &types.TimeoutVote{
		View:              durable.View,
		DeploymentVersion: durable.DeploymentVersion,
		Epoch:             durable.Epoch,
		ConfigID:          durable.ConfigID,
		Lane:              durable.Lane,
		VoterID:           n.config.NodeID,
		MetadataHeight:    durable.Height,
	}
	var prepared *Entry
	if durable.PreparedDigestHex != "" {
		digestBytes, err := hex.DecodeString(durable.PreparedDigestHex)
		if err != nil || len(digestBytes) != sha256.Size {
			n.persistenceErr = fmt.Errorf("gbc: durable timeout prepared digest is invalid at height %d view %d", durable.Height, durable.View)
			n.mu.Unlock()
			return
		}
		var digest [32]byte
		copy(digest[:], digestBytes)
		if evidence, ok := n.preparedEvidence[digest]; ok {
			copyEvidence := cloneEntry(evidence)
			prepared = &copyEvidence
		} else if n.highestPrepared != nil && digestForEntry(*n.highestPrepared) == digest {
			prepared = cloneEntryPointer(n.highestPrepared)
		}
		if prepared == nil || prepared.Height != durable.PreparedHeight || prepared.View != durable.PreparedView {
			n.persistenceErr = fmt.Errorf("gbc: durable timeout lacks prepared evidence at height %d view %d", durable.Height, durable.View)
			n.mu.Unlock()
			return
		}
		vote.PreparedHeight = durable.PreparedHeight
		vote.PreparedView = durable.PreparedView
		vote.PreparedDigest = append([]byte(nil), digestBytes...)
	}
	if durable.SignatureHex != "" {
		signature, err := hex.DecodeString(durable.SignatureHex)
		if err != nil || len(signature) == 0 {
			n.persistenceErr = fmt.Errorf("gbc: durable timeout signature is invalid at height %d view %d", durable.Height, durable.View)
			n.mu.Unlock()
			return
		}
		vote.Signature = append([]byte(nil), signature...)
	} else {
		vote.Signature = n.signTimeoutVote(vote)
		if len(vote.Signature) == 0 {
			n.mu.Unlock()
			return
		}
		if err := n.persistTimeoutSignatureLocked(vote); err != nil {
			n.mu.Unlock()
			return
		}
	}
	n.mu.Unlock()

	if !n.verifyTimeoutVote(vote) {
		n.mu.Lock()
		if n.persistenceErr == nil {
			n.persistenceErr = fmt.Errorf("gbc: durable timeout signature failed verification at height %d view %d", vote.MetadataHeight, vote.View)
		}
		n.mu.Unlock()
		return
	}
	if prepared != nil {
		n.mu.Lock()
		n.preparedEvidence[digestForEntry(*prepared)] = cloneEntry(*prepared)
		n.mu.Unlock()
	}
	n.handleTimeoutVote(vote)
	_ = n.transport.Broadcast(Message{Type: MsgTimeoutVote, SenderID: n.config.NodeID, TimeoutVote: vote, Prepared: prepared})
}

func (n *Node) verifyTimeoutVote(tv *types.TimeoutVote) bool {
	if tv == nil {
		return false
	}
	n.mu.Lock()
	if n.committee == nil {
		n.mu.Unlock()
		return false
	}
	committee := cloneCommitteeConfig(*n.committee)
	epoch := n.config.Epoch
	metadataHeight := n.log.Height()
	publicKeys := make(map[uint64]ed25519.PublicKey, len(n.config.PublicKeys))
	for id, key := range n.config.PublicKeys {
		publicKeys[id] = append(ed25519.PublicKey(nil), key...)
	}
	n.mu.Unlock()
	if tv.MetadataHeight == 0 || tv.MetadataHeight != metadataHeight || tv.Lane != GBCLane || tv.ConfigID != committee.Version || tv.Epoch != epoch {
		return false
	}
	if n.config.KeyRegistry != nil || n.config.RequireCertifiedKeyLifecycle {
		if tv.DeploymentVersion != n.config.DeploymentVersion {
			return false
		}
	}
	if len(tv.PreparedDigest) != 0 && len(tv.PreparedDigest) != sha256.Size {
		return false
	}
	if len(tv.PreparedDigest) == 0 {
		if tv.PreparedHeight != 0 || tv.PreparedView != 0 {
			return false
		}
	} else if tv.PreparedHeight != tv.MetadataHeight || tv.PreparedView > tv.View {
		return false
	}
	isMember := false
	for _, id := range committee.MemberIDs {
		if id == tv.VoterID {
			isMember = true
			break
		}
	}
	if !isMember {
		return false
	}
	domain := types.SigningDomain{DeploymentVersion: tv.DeploymentVersion, ConfigID: tv.ConfigID, Epoch: tv.Epoch, Lane: tv.Lane}
	if tv.DeploymentVersion == 0 {
		domain.DeploymentVersion = 1
	}
	bytesToSign, err := types.GBCTimeoutSigningBytesForDomain(tv.MetadataHeight, tv.View, domain, tv.PreparedHeight, tv.PreparedView, tv.PreparedDigest)
	if err != nil {
		return false
	}
	if n.config.KeyRegistry != nil {
		return n.config.KeyRegistry.VerifyVoting(domain, types.SigningPurposeTimeout, bytesToSign, types.DomainSignature{
			SignerID:  tv.VoterID,
			Domain:    domain,
			Purpose:   types.SigningPurposeTimeout,
			Signature: append([]byte(nil), tv.Signature...),
		})
	}
	if len(publicKeys) > 0 {
		pub, ok := publicKeys[tv.VoterID]
		return ok && ed25519.Verify(pub, bytesToSign, tv.Signature)
	}
	digest := sha256.Sum256(bytesToSign)
	return bytes.Equal(tv.Signature, pseudoSignature(tv.VoterID, digest))
}

func (n *Node) handleTimeoutVoteMessage(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	n.mu.Lock()
	if n.pendingHistoricalPrefix != nil {
		n.mu.Unlock()
		return
	}
	n.mu.Unlock()
	tv := msg.TimeoutVote
	if tv == nil || msg.SenderID != tv.VoterID || !n.verifyTimeoutVote(tv) {
		return
	}
	if len(tv.PreparedDigest) > 0 {
		if msg.Prepared == nil || msg.Prepared.Height != tv.PreparedHeight || msg.Prepared.View != tv.PreparedView {
			return
		}
		if err := n.log.VerifyPreparedEntry(*msg.Prepared); err != nil {
			return
		}
		digest := digestForEntry(*msg.Prepared)
		if !bytes.Equal(digest[:], tv.PreparedDigest) {
			return
		}
		n.mu.Lock()
		n.preparedEvidence[digest] = cloneEntry(*msg.Prepared)
		n.mu.Unlock()
	} else if msg.Prepared != nil {
		return
	}
	n.handleTimeoutVote(tv)
}

func (n *Node) handleTimeoutVote(tv *types.TimeoutVote) {
	if tv == nil {
		return
	}
	n.mu.Lock()
	if n.pendingHistoricalPrefix != nil {
		n.mu.Unlock()
		return
	}
	manager := n.viewChange
	currentView := n.currentView
	n.mu.Unlock()
	if manager == nil || tv.View != currentView {
		return
	}
	manager.HandleTimeoutVote(tv)
}

func (n *Node) handleLocalTimeoutCertificate(tc *types.TimeoutCertificate) {
	if tc == nil {
		return
	}
	prepared := n.preparedEvidenceForTC(tc)
	n.installNewView(tc, prepared, true)
}

func (n *Node) handleNewView(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	n.installNewView(msg.TimeoutCert, msg.Prepared, false)
}

func (n *Node) installNewView(tc *types.TimeoutCertificate, prepared *Entry, broadcast bool) {
	if n.viewChange == nil || tc == nil {
		return
	}
	if tc.MetadataHeight == 0 || tc.MetadataHeight != n.log.Height() {
		return
	}
	nextView := tc.View + 1
	if !n.viewChange.AcceptNewView(tc, nextView) {
		return
	}
	selected, ok := n.validatePreparedSelection(tc, prepared)
	if !ok {
		return
	}

	n.mu.Lock()
	if n.pendingHistoricalPrefix != nil {
		n.mu.Unlock()
		return
	}
	if nextView <= n.currentView {
		n.mu.Unlock()
		return
	}
	// NewView selection may not erase a locally durable prepared/commit lock.
	// Nodes can learn the certificate asynchronously (mixed local views), but
	// a valid higher-view TC must carry the same value whenever this replica
	// has already recorded it.  Otherwise a restart/timeout schedule could
	// clear the lock and authorize a conflicting successor.
	if local := n.highestPrepared; local != nil && local.Height == n.log.Height() {
		if !n.originalPreparedCarryAllowed(local, selected) {
			n.mu.Unlock()
			return
		}
	}
	for _, timeout := range n.timeoutVotes {
		if timeout.Height != n.log.Height() || timeout.View != tc.View {
			continue
		}
		// A timeout without a local prepared claim may still learn a higher
		// prepared value from another committee member's TC.  Only a durable
		// local claim constrains selection here; the local highestPrepared check
		// above protects that lock from being erased.
		if timeout.PreparedDigestHex == "" {
			continue
		}
		if selected == nil {
			n.mu.Unlock()
			return
		}
		claimedDigest := mustDecodeDigest(timeout.PreparedDigestHex)
		if len(claimedDigest) != sha256.Size {
			n.mu.Unlock()
			return
		}
		var claimKey [sha256.Size]byte
		copy(claimKey[:], claimedDigest)
		claimed, exists := n.preparedEvidence[claimKey]
		if !exists && n.highestPrepared != nil && digestForEntry(*n.highestPrepared) == claimKey {
			claimed = cloneEntry(*n.highestPrepared)
			exists = true
		}
		if !exists || claimed.Height != timeout.PreparedHeight || claimed.View != timeout.PreparedView ||
			!n.originalPreparedCarryAllowed(&claimed, selected) {
			n.mu.Unlock()
			return
		}
	}
	if err := n.retainOriginalControl("view-entry", struct {
		Source      uint64
		Certificate *types.TimeoutCertificate
		Selected    *Entry
	}{n.currentView, tc, selected}); err != nil {
		n.mu.Unlock()
		return
	}
	n.currentView = nextView
	n.highestTC = cloneTimeoutCertificate(tc)
	if n.originalEvidence != nil {
		n.originalEntrySelection = cloneEntryPointer(selected)
	}
	n.highestPrepared = cloneEntryPointer(selected)
	if selected != nil {
		digest := digestForEntry(*selected)
		n.preparedEvidence[digest] = cloneEntry(*selected)
	}
	n.pending = make(map[uint64]*pendingEntry)
	n.orphanAttestations = make(map[uint64]map[uint64]Attestation)
	n.viewChangeFrozen = false
	if err := n.persistStateLocked(); err != nil {
		n.mu.Unlock()
		return
	}
	n.resetViewTimerLocked()
	callback := n.config.OnViewChange
	n.mu.Unlock()
	if broadcast {
		_ = n.transport.Broadcast(Message{Type: MsgNewView, SenderID: n.config.NodeID, TimeoutCert: cloneTimeoutCertificate(tc), Prepared: cloneEntryPointer(selected)})
	}
	if callback != nil {
		callback(cloneTimeoutCertificate(tc))
	}
	if selected != nil && n.IsProposer() {
		_, _, _ = n.propose(selected.Type, selected.Payload)
	}
}

func samePreparedValue(left, right *Entry) bool {
	if left == nil || right == nil {
		return left == right
	}
	// View is deliberately excluded: a safe view change re-proposes the same
	// logical value under a fresh, view-bound certificate. Callers separately
	// enforce monotonic view numbers so X@v may advance to X@(v+1), but can
	// neither downgrade nor switch to Y.
	return left.Height == right.Height &&
		left.DeploymentVersion == right.DeploymentVersion && left.Epoch == right.Epoch &&
		left.Type == right.Type && left.CommitteeVersion == right.CommitteeVersion &&
		left.Lane == right.Lane && bytes.Equal(left.Payload, right.Payload)
}

func (n *Node) preparedEvidenceForTC(tc *types.TimeoutCertificate) *Entry {
	digest, _, _, hasPrepared, ok := highestPreparedClaim(tc)
	if !ok || !hasPrepared {
		return nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	var key [32]byte
	copy(key[:], digest)
	entry, exists := n.preparedEvidence[key]
	if !exists {
		return nil
	}
	copyEntry := cloneEntry(entry)
	return &copyEntry
}

func (n *Node) validatePreparedSelection(tc *types.TimeoutCertificate, prepared *Entry) (*Entry, bool) {
	digest, height, view, hasPrepared, ok := highestPreparedClaim(tc)
	if !ok {
		return nil, false
	}
	if !hasPrepared {
		return nil, prepared == nil
	}
	if prepared == nil || prepared.Height != height || prepared.View != view {
		return nil, false
	}
	if err := n.log.VerifyPreparedEntry(*prepared); err != nil {
		return nil, false
	}
	computed := digestForEntry(*prepared)
	if !bytes.Equal(computed[:], digest) || prepared.Height != n.log.Height() {
		return nil, false
	}
	copyEntry := cloneEntry(*prepared)
	copyEntry.CommitAttestations = nil
	return &copyEntry, true
}

func highestPreparedClaim(tc *types.TimeoutCertificate) ([]byte, uint64, uint64, bool, bool) {
	if tc == nil || len(tc.TimeoutVotes) == 0 {
		return nil, 0, 0, false, false
	}
	var selectedDigest []byte
	var selectedHeight uint64
	var selectedView uint64
	for _, vote := range tc.TimeoutVotes {
		if len(vote.PreparedDigest) == 0 {
			continue
		}
		if len(vote.PreparedDigest) != sha256.Size || vote.PreparedHeight == 0 || vote.PreparedView > vote.View {
			return nil, 0, 0, false, false
		}
		if selectedDigest == nil || vote.PreparedView > selectedView {
			selectedDigest = append([]byte(nil), vote.PreparedDigest...)
			selectedHeight = vote.PreparedHeight
			selectedView = vote.PreparedView
			continue
		}
		if vote.PreparedView == selectedView && (vote.PreparedHeight != selectedHeight || !bytes.Equal(vote.PreparedDigest, selectedDigest)) {
			return nil, 0, 0, false, false
		}
	}
	if selectedDigest == nil {
		return nil, 0, 0, false, true
	}
	return selectedDigest, selectedHeight, selectedView, true, true
}

func cloneTimeoutCertificate(tc *types.TimeoutCertificate) *types.TimeoutCertificate {
	if tc == nil {
		return nil
	}
	copyTC := *tc
	copyTC.HighestQC = tc.HighestQC.Clone()
	copyTC.Signatures = make(map[uint64][]byte, len(tc.Signatures))
	for id, sig := range tc.Signatures {
		copyTC.Signatures[id] = append([]byte(nil), sig...)
	}
	copyTC.TimeoutVotes = make(map[uint64]types.TimeoutVote, len(tc.TimeoutVotes))
	for id, vote := range tc.TimeoutVotes {
		vote.PreparedDigest = append([]byte(nil), vote.PreparedDigest...)
		vote.Signature = append([]byte(nil), vote.Signature...)
		copyTC.TimeoutVotes[id] = vote
	}
	return &copyTC
}

func cloneEntryPointer(entry *Entry) *Entry {
	if entry == nil {
		return nil
	}
	copyEntry := cloneEntry(*entry)
	return &copyEntry
}

// handlePropose processes a proposal from the proposer for this height.
func (n *Node) handlePropose(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	if msg.Entry.View > n.CurrentView() && msg.TimeoutCert != nil {
		n.installNewView(msg.TimeoutCert, msg.Prepared, false)
	}
	n.mu.Lock()
	var syncMessage Message
	var sendSync bool
	defer func() {
		n.mu.Unlock()
		if sendSync {
			_ = n.transport.Send(msg.SenderID, syncMessage)
		}
	}()
	if n.viewChangeFrozen {
		return
	}
	// A non-committee observer is deliberately read-only. It can catch up
	// from committed broadcasts, but it must never contribute a signature.
	if !n.isCommitteeMemberLocked() {
		return
	}

	entry := msg.Entry
	if !n.validCommitteeEntry(entry) {
		return
	}
	if entry.View != n.currentView {
		return
	}
	if n.highestPrepared != nil && n.highestPrepared.Height == entry.Height && (n.highestPrepared.Type != entry.Type || !bytes.Equal(n.highestPrepared.Payload, entry.Payload)) {
		return
	}

	// Verify proposer is correct for this height
	expectedProposer := n.proposerForHeight(entry.Height)
	if msg.SenderID != expectedProposer {
		return // wrong proposer, ignore
	}
	if !n.hasValidProposerAttestation(entry, msg.SenderID) {
		return
	}
	if err := n.log.VerifyEntry(entry, false); err != nil {
		return
	}

	// Verify height matches our expectation (may need sync if behind)
	localHeight := n.log.Height()
	if entry.Height < localHeight {
		return // already have this entry
	}
	if entry.Height > localHeight {
		// We're behind; request sync
		syncMessage, sendSync = n.buildSyncRequestLocked(msg.SenderID, entry.Height-1)
		return
	}
	if n.pendingHistoricalPrefix != nil {
		// The successor may request the missing predecessor prefix while it is
		// behind, but it must not cast a live vote at its first local height
		// until that prefix and the exact rotation boundary are committed.
		return
	}
	if err := n.validateProposalSemanticsLocked(entry); err != nil {
		return
	}
	if err := n.retainOriginalControl("accepted-proposal", entry); err != nil {
		return
	}

	if existing, ok := n.pending[entry.Height]; ok {
		if digestForEntry(existing.entry) != digestForEntry(entry) {
			return
		}
		return
	}

	// Persist the no-double-vote lock before emitting this node's signature.
	digest := digestForEntry(entry)
	if err := n.recordSignedDigestLocked(voteRecordKey{Height: entry.Height, View: entry.View, Phase: AttestationPrepare}, digest); err != nil {
		return
	}

	cleanEntry := Entry{
		Height:            entry.Height,
		View:              entry.View,
		DeploymentVersion: entry.DeploymentVersion,
		Epoch:             entry.Epoch,
		Type:              entry.Type,
		Payload:           append([]byte(nil), entry.Payload...),
		CommitteeVersion:  entry.CommitteeVersion,
		Lane:              entry.Lane,
	}
	// Every recipient tracks the same pending value and gossips its vote. This
	// avoids making the proposer the sole holder of a quorum certificate.
	pe := &pendingEntry{
		entry:              cleanEntry,
		attestations:       make(map[uint64]Attestation),
		commitAttestations: make(map[uint64]Attestation),
		committed:          make(chan Entry, 1),
	}
	for _, proposalAttestation := range entry.Attestations {
		pe.attestations[proposalAttestation.SignerID] = proposalAttestation
	}
	for signerID, orphan := range n.orphanAttestations[entry.Height] {
		candidate := cloneEntry(cleanEntry)
		candidate.Attestations = []Attestation{orphan}
		if n.verifyVotingAttestation(candidate, orphan, AttestationPrepare) {
			pe.attestations[signerID] = orphan
		}
	}
	localSignature, err := n.signAttestation(AttestationPrepare, digest)
	if err != nil {
		return
	}
	att := Attestation{
		SignerID:  n.config.NodeID,
		Phase:     AttestationPrepare,
		Signature: localSignature,
	}
	pe.attestations[n.config.NodeID] = att
	n.pending[entry.Height] = pe
	// Transfer the early-input bucket only after its verified votes have a
	// retained pending owner. A signer error must leave the inputs available
	// for the exact reserved proposal retry. n.mu covers copying and transfer.
	delete(n.orphanAttestations, entry.Height)

	// Broadcast attestations so any honest recipient can assemble and
	// disseminate the quorum-certified entry if the proposer crashes.
	_ = n.transport.Broadcast(Message{
		Type:     MsgAttest,
		SenderID: n.config.NodeID,
		Entry: Entry{
			Height:            entry.Height,
			View:              entry.View,
			DeploymentVersion: entry.DeploymentVersion,
			Epoch:             entry.Epoch,
			CommitteeVersion:  entry.CommitteeVersion,
			Lane:              entry.Lane,
		},
		Attestation: att,
	})
	n.checkAndPrepare(pe, entry.Height)
}

// handleAttest processes an attestation from a peer for a pending proposal.
func (n *Node) handleAttest(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.votingFrozenLocked() {
		return
	}

	height := msg.Entry.Height
	pe, ok := n.pending[height]
	if !ok {
		if height == n.log.Height() && msg.Entry.View == n.currentView && msg.SenderID == msg.Attestation.SignerID && msg.Attestation.Phase == AttestationPrepare && n.isCommitteeIdentity(msg.Attestation.SignerID) {
			if _, exists := n.orphanAttestations[height]; !exists {
				n.orphanAttestations[height] = make(map[uint64]Attestation)
			}
			if len(n.orphanAttestations[height]) < n.config.NumMembers {
				n.orphanAttestations[height][msg.Attestation.SignerID] = msg.Attestation
			}
		}
		return
	}
	if msg.Entry.View != pe.entry.View || msg.Entry.DeploymentVersion != pe.entry.DeploymentVersion || msg.Entry.Epoch != pe.entry.Epoch || msg.Entry.CommitteeVersion != pe.entry.CommitteeVersion || msg.Entry.Lane != pe.entry.Lane || msg.Attestation.Phase != AttestationPrepare {
		return
	}

	if msg.SenderID != msg.Attestation.SignerID {
		return
	}
	// Verify both signature and committee identity against the pending value.
	attestedEntry := cloneEntry(pe.entry)
	attestedEntry.Attestations = []Attestation{msg.Attestation}
	if !n.verifyVotingAttestation(attestedEntry, msg.Attestation, AttestationPrepare) {
		return // invalid signature
	}
	if err := n.retainOriginalControl("prepare-vote", struct {
		Entry Entry
		Share Attestation
	}{pe.entry, msg.Attestation}); err != nil {
		return
	}

	// Collect attestation (dedup by signer)
	if _, exists := pe.attestations[msg.Attestation.SignerID]; exists {
		return
	}
	pe.attestations[msg.Attestation.SignerID] = msg.Attestation

	// Check quorum
	n.checkAndPrepare(pe, height)
}

// handleCommitted processes a committed entry broadcast (with quorum attestations).
func (n *Node) handleCommitted(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	n.mu.Lock()
	var syncMessage Message
	var sendSync bool
	defer func() {
		n.mu.Unlock()
		if sendSync {
			_ = n.transport.Send(msg.SenderID, syncMessage)
		}
	}()
	// A successor installed before its predecessor prefix is recovered is
	// verification-only.  Even a valid current-domain certificate must not
	// advance or publish the successor log while this boundary is pending.
	if n.pendingHistoricalPrefix != nil {
		return
	}
	// A quorum-valid certificate is not sufficient provenance for a committed
	// broadcast: only an installed GBC committee member may relay it.  Check
	// the authenticated sender before any validation, sync request, or durable
	// publication so an authenticated outsider cannot advance this replica.
	if !n.isCommitteeIdentity(msg.SenderID) {
		return
	}

	entry := msg.Entry
	if !n.validCommitteeEntry(entry) {
		return
	}
	localHeight := n.log.Height()

	if entry.Height < localHeight {
		// A committed height is immutable. Ignore an identical replay and reject
		// any conflicting history rather than merging attestations into it.
		if existing, ok := n.log.Retrieve(entry.Height); ok && sameEntry(existing, entry) {
			return
		}
		return
	}

	if entry.Height > localHeight {
		// We're behind; request sync
		syncMessage, sendSync = n.buildSyncRequestLocked(msg.SenderID, entry.Height)
		return
	}

	if err := n.log.VerifyEntry(entry, true); err != nil {
		return
	}

	if err := n.applyCommittedEntryLocked(entry); err != nil {
		return
	}

	// Fire commit callback
	if n.onCommit != nil {
		n.onCommit(entry)
	}

	// Clean up pending if we were tracking
	delete(n.pending, entry.Height)
	delete(n.orphanAttestations, entry.Height)
	if len(n.pending) == 0 {
		n.viewChangeFrozen = false
		n.resetViewTimerLocked()
	}
}

// checkAndPrepare turns a prepare quorum into durable lock evidence and emits
// this replica's phase-separated commit vote. Must be called with n.mu held.
func (n *Node) checkAndPrepare(pe *pendingEntry, height uint64) bool {
	if !n.isCommitteeMemberLocked() {
		return false
	}
	if n.pendingHistoricalPrefix != nil {
		return false
	}
	needed := n.log.Quorum()
	if len(pe.attestations) < needed {
		return false
	}
	// A prepared certificate survives a signer-wrapper error. It does not
	// imply that this replica obtained and retained its own commit share.
	if pe.prepared {
		if _, signed := pe.commitAttestations[n.config.NodeID]; signed {
			return false
		}
		if n.votingFrozenLocked() || pe.entry.Height != n.log.Height() || pe.entry.View != n.currentView || !n.validCommitteeEntry(pe.entry) {
			return false
		}
		if err := n.validateProposalSemanticsLocked(pe.entry); err != nil {
			return false
		}
		if n.highestPrepared == nil || !sameEntry(*n.highestPrepared, pe.entry) {
			return false
		}
		key := voteRecordKey{Height: pe.entry.Height, View: pe.entry.View, Phase: AttestationCommit}
		reserved, exists := n.signedDigests[key]
		if !exists || reserved != commitDigestForEntry(pe.entry) {
			return false
		}
	}
	prepared := Entry{
		Height:            pe.entry.Height,
		View:              pe.entry.View,
		DeploymentVersion: pe.entry.DeploymentVersion,
		Epoch:             pe.entry.Epoch,
		Type:              pe.entry.Type,
		Payload:           append([]byte(nil), pe.entry.Payload...),
		CommitteeVersion:  pe.entry.CommitteeVersion,
		Lane:              pe.entry.Lane,
	}
	for _, att := range pe.attestations {
		prepared.Attestations = append(prepared.Attestations, att)
	}
	if err := n.log.VerifyPreparedEntry(prepared); err != nil {
		return false
	}
	commitDigest := commitDigestForEntry(prepared)
	if err := n.recordPreparedCommitLockLocked(prepared); err != nil {
		return false
	}
	pe.prepared = true
	pe.entry.Attestations = copyAttestations(prepared.Attestations)
	commitSignature, err := n.signAttestation(AttestationCommit, commitDigest)
	if err != nil {
		return false
	}
	commitVote := Attestation{SignerID: n.config.NodeID, Phase: AttestationCommit, Signature: commitSignature}
	pe.commitAttestations[n.config.NodeID] = commitVote
	_ = n.transport.Broadcast(Message{
		Type:     MsgPrepareCert,
		SenderID: n.config.NodeID,
		Prepared: &prepared,
	})
	_ = n.transport.Broadcast(Message{Type: MsgCommitVote, SenderID: n.config.NodeID, Entry: prepared, Attestation: commitVote})
	return n.checkAndCommit(pe, height)
}

func (n *Node) handlePrepareCertificate(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	if msg.Prepared == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.votingFrozenLocked() {
		return
	}
	prepared := cloneEntry(*msg.Prepared)
	if !n.isCommitteeIdentity(msg.SenderID) || prepared.Height != n.log.Height() || prepared.View != n.currentView || !n.validCommitteeEntry(prepared) || n.log.VerifyPreparedEntry(prepared) != nil {
		return
	}
	// A PrepareCert can arrive without the original proposal.  Validate the
	// complete rotation authority before creating any local pending entry or
	// durable prepare/commit lock; rejected authority must be side-effect free.
	if err := n.validateProposalSemanticsLocked(prepared); err != nil {
		return
	}
	if !n.isCommitteeMemberLocked() {
		return
	}

	// A replica may miss the original proposal (for example, when the
	// proposer crashes immediately after distributing the prepare quorum) and
	// still receive the quorum-certified PrepareCert.  The certificate itself
	// is sufficient to reconstruct the pending value: accepting it is safe only
	// after the local prepare lock is recorded, so a later conflicting proposal
	// cannot obtain this replica's signature.
	prepareDigest := digestForEntry(prepared)
	pe, ok := n.pending[prepared.Height]
	if ok {
		if digestForEntry(pe.entry) != prepareDigest {
			return
		}
	} else {
		if err := n.recordSignedDigestLocked(voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationPrepare}, prepareDigest); err != nil {
			return
		}
		cleanEntry := Entry{
			Height:            prepared.Height,
			View:              prepared.View,
			DeploymentVersion: prepared.DeploymentVersion,
			Epoch:             prepared.Epoch,
			Type:              prepared.Type,
			Payload:           append([]byte(nil), prepared.Payload...),
			CommitteeVersion:  prepared.CommitteeVersion,
			Lane:              prepared.Lane,
		}
		pe = &pendingEntry{
			entry:              cleanEntry,
			attestations:       make(map[uint64]Attestation, len(prepared.Attestations)),
			commitAttestations: make(map[uint64]Attestation),
			committed:          make(chan Entry, 1),
		}
		for _, att := range prepared.Attestations {
			pe.attestations[att.SignerID] = att
		}
		n.pending[prepared.Height] = pe
	}
	if pe.prepared {
		if _, signed := pe.commitAttestations[n.config.NodeID]; signed {
			return
		}
		if n.highestPrepared == nil || !sameEntry(*n.highestPrepared, prepared) {
			return
		}
		key := voteRecordKey{Height: prepared.Height, View: prepared.View, Phase: AttestationCommit}
		reserved, exists := n.signedDigests[key]
		if !exists || reserved != commitDigestForEntry(prepared) {
			return
		}
	}
	commitDigest := commitDigestForEntry(prepared)
	if err := n.recordPreparedCommitLockLocked(prepared); err != nil {
		return
	}
	pe.prepared = true
	pe.entry.Attestations = copyAttestations(prepared.Attestations)
	commitSignature, err := n.signAttestation(AttestationCommit, commitDigest)
	if err != nil {
		return
	}
	commitVote := Attestation{SignerID: n.config.NodeID, Phase: AttestationCommit, Signature: commitSignature}
	pe.commitAttestations[n.config.NodeID] = commitVote
	_ = n.transport.Broadcast(Message{Type: MsgCommitVote, SenderID: n.config.NodeID, Entry: prepared, Attestation: commitVote})
	n.checkAndCommit(pe, prepared.Height)
}

func (n *Node) handleCommitVote(msg Message) {
	if _, ok := requireAuthenticatedRemotePeer(msg); !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	// A pending historical hand-off freezes every live vote phase.  In
	// particular, a prepared in-memory proposal must not accumulate late commit
	// votes that could later be replayed after the predecessor boundary clears.
	if n.pendingHistoricalPrefix != nil {
		return
	}
	pe, ok := n.pending[msg.Entry.Height]
	if !ok || msg.SenderID != msg.Attestation.SignerID || msg.Attestation.Phase != AttestationCommit || msg.Entry.View != pe.entry.View || msg.Entry.DeploymentVersion != pe.entry.DeploymentVersion || msg.Entry.Epoch != pe.entry.Epoch || msg.Entry.CommitteeVersion != pe.entry.CommitteeVersion || msg.Entry.Lane != pe.entry.Lane {
		return
	}
	if n.votingFrozenLocked() && !pe.prepared {
		return
	}
	candidate := cloneEntry(pe.entry)
	candidate.CommitAttestations = []Attestation{msg.Attestation}
	if !n.isCommitteeIdentity(msg.Attestation.SignerID) || !n.verifyVotingAttestation(candidate, msg.Attestation, AttestationCommit) {
		return
	}
	if _, duplicate := pe.commitAttestations[msg.Attestation.SignerID]; duplicate {
		return
	}
	pe.commitAttestations[msg.Attestation.SignerID] = msg.Attestation
	if pe.prepared {
		n.checkAndCommit(pe, msg.Entry.Height)
	}
}

// checkAndCommit publishes only after a second quorum has committed the
// prepared value. Must be called with n.mu held.
func (n *Node) checkAndCommit(pe *pendingEntry, height uint64) bool {
	if n.pendingHistoricalPrefix != nil {
		return false
	}
	needed := n.log.Quorum()
	if !pe.prepared || len(pe.commitAttestations) < needed {
		return false
	}
	committed := cloneEntry(pe.entry)
	committed.Attestations = copyAttestations(pe.entry.Attestations)
	for _, att := range pe.commitAttestations {
		committed.CommitAttestations = append(committed.CommitAttestations, att)
	}
	if err := n.log.VerifyEntry(committed, true); err != nil || n.applyCommittedEntryLocked(committed) != nil {
		return false
	}
	_ = n.transport.Broadcast(Message{Type: MsgCommitted, SenderID: n.config.NodeID, Entry: committed})

	// Fire commit callback
	if n.onCommit != nil {
		n.onCommit(committed)
	}
	if pe.committed != nil {
		select {
		case pe.committed <- committed:
		default:
		}
	}

	// Clean up
	delete(n.pending, height)
	delete(n.orphanAttestations, height)
	if len(n.pending) == 0 {
		n.viewChangeFrozen = false
		n.resetViewTimerLocked()
	}
	return true
}

func (n *Node) hasValidProposerAttestation(entry Entry, proposerID uint64) bool {
	for _, att := range entry.Attestations {
		if att.SignerID != proposerID || (att.Phase != AttestationLegacy && att.Phase != AttestationPrepare) {
			continue
		}
		if n.verifyVotingAttestation(entry, att, AttestationPrepare) {
			return true
		}
	}
	return false
}

func (n *Node) isCommitteeIdentity(id uint64) bool {
	for _, memberID := range n.config.MemberIDs {
		if id == memberID {
			return true
		}
	}
	return false
}

// IsProposer returns true if this node is the proposer for the current height.
// The comparison must use the canonical committee identity at that index;
// taking height modulo NumMembers and comparing it directly with NodeID is
// incorrect for committees whose IDs are non-contiguous or do not start at 0.
func (n *Node) IsProposer() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	height := n.log.Height()
	return n.proposerForHeight(height) == n.config.NodeID
}

// Height returns the next expected height from this node's local log.
func (n *Node) Height() uint64 {
	return n.log.Height()
}
