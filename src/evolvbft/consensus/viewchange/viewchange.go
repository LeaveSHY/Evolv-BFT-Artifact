// Copyright 2024 Evolv-BFT Project
// Licensed under Apache License 2.0

package viewchange

import (
	"fmt"
	"sync"
	"time"

	"evolvbft/evolvbft/types"
)

var logger = struct {
	Info  func(format string, args ...interface{})
	Error func(format string, args ...interface{})
}{
	Info:  func(format string, args ...interface{}) { fmt.Printf(format+"\n", args...) },
	Error: func(format string, args ...interface{}) { fmt.Printf("ERROR: "+format+"\n", args...) },
}

// tcCollector aggregates timeout votes for a single view.
type tcCollector struct {
	view              uint64
	deploymentVersion uint64
	epoch             uint64
	configID          uint64
	lane              uint64
	metadataHeight    uint64
	highestQC         *types.QuorumCertificate
	voters            map[uint64][]byte // voterID -> signature
	timeoutVotes      map[uint64]types.TimeoutVote
	votingPower       uint64
	done              bool
}

// ViewChangeManager manages view changes and TC (Timeout Certificate) aggregation.
// When a node's view timer expires, it broadcasts a TimeoutVote. This manager
// collects the configured quorum of timeout votes and forms a TimeoutCertificate,
// which enables the next leader to propose safely without the previous view's QC.
type ViewChangeManager struct {
	mu sync.RWMutex

	nodeID        uint64
	quorumFn      func() uint64 // Returns the current quorum voting power.
	votingPowerFn func(uint64) uint64

	// TC collectors indexed by view
	collectors map[uint64]*tcCollector

	// Highest TC formed
	highestTC *types.TimeoutCertificate

	// Timer
	viewChangeTimeout time.Duration
	timer             *time.Timer

	// Callbacks
	onTCFormed func(tc *types.TimeoutCertificate) // Called when a TC is formed

	isRunning bool
}

// VCM is shorthand
type VCM = ViewChangeManager

// NewViewChangeManager creates a new view change manager.
// quorumFn returns the current committee-specific quorum (for example n-f for
// an explicitly configured GBC committee).
func NewViewChangeManager(nodeID uint64, timeout time.Duration, quorumFn func() uint64) *VCM {
	return NewWeightedViewChangeManager(nodeID, timeout, quorumFn, func(uint64) uint64 { return 1 })
}

// NewWeightedViewChangeManager creates a TC collector whose quorum and signer
// contributions use the same voting-power unit.  Unit-weight GBC committees
// use NewViewChangeManager; weighted HotStuff validator sets use this
// constructor so a quorum such as power 6/8 is not incorrectly compared with
// a raw identity count.
func NewWeightedViewChangeManager(nodeID uint64, timeout time.Duration, quorumFn func() uint64, votingPowerFn func(uint64) uint64) *VCM {
	return &VCM{
		nodeID:            nodeID,
		quorumFn:          quorumFn,
		votingPowerFn:     votingPowerFn,
		collectors:        make(map[uint64]*tcCollector),
		viewChangeTimeout: timeout,
		isRunning:         false,
	}
}

// Start starts the view change manager.
func (v *VCM) Start() {
	v.mu.Lock()
	v.isRunning = true
	v.mu.Unlock()
	logger.Info("ViewChangeManager started for node %d, timeout: %v", v.nodeID, v.viewChangeTimeout)
}

// Stop stops the view change manager.
func (v *VCM) Stop() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.isRunning = false
	if v.timer != nil {
		v.timer.Stop()
	}
}

// OnTCFormed sets the callback invoked when a TimeoutCertificate is formed.
func (v *VCM) OnTCFormed(callback func(tc *types.TimeoutCertificate)) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.onTCFormed = callback
}

// HandleTimeoutVote processes an incoming timeout vote and attempts to form a TC.
// Returns the formed TC if quorum is reached, nil otherwise.
func (v *VCM) HandleTimeoutVote(tv *types.TimeoutVote) *types.TimeoutCertificate {
	if tv == nil {
		return nil
	}

	var callback func(*types.TimeoutCertificate)
	formed := func() *types.TimeoutCertificate {
		v.mu.Lock()
		defer v.mu.Unlock()

		collector, exists := v.collectors[tv.View]
		if !exists {
			collector = &tcCollector{
				view:              tv.View,
				deploymentVersion: tv.DeploymentVersion,
				epoch:             tv.Epoch,
				configID:          tv.ConfigID,
				lane:              tv.Lane,
				metadataHeight:    tv.MetadataHeight,
				voters:            make(map[uint64][]byte),
				timeoutVotes:      make(map[uint64]types.TimeoutVote),
			}
			v.collectors[tv.View] = collector
		}

		if collector.done {
			return nil
		}
		if collector.deploymentVersion != tv.DeploymentVersion || collector.epoch != tv.Epoch || collector.configID != tv.ConfigID || collector.lane != tv.Lane || collector.metadataHeight != tv.MetadataHeight {
			return nil
		}

		// Deduplicate
		if _, voted := collector.voters[tv.VoterID]; voted {
			return nil
		}
		if v.votingPowerFn == nil {
			return nil
		}
		votingPower := v.votingPowerFn(tv.VoterID)
		if votingPower == 0 || collector.votingPower+votingPower < collector.votingPower {
			return nil
		}

		collector.voters[tv.VoterID] = append([]byte(nil), tv.Signature...)
		collector.votingPower += votingPower
		copyVote := *tv
		copyVote.PreparedDigest = append([]byte(nil), tv.PreparedDigest...)
		copyVote.Signature = append([]byte(nil), tv.Signature...)
		collector.timeoutVotes[tv.VoterID] = copyVote

		// Track the highest QC among all timeout voters
		if tv.HighestQC != nil {
			if collector.highestQC == nil || tv.HighestQC.View > collector.highestQC.View {
				collector.highestQC = tv.HighestQC
			}
		}

		// Check if we have quorum
		if v.quorumFn == nil {
			return nil
		}
		quorum := v.quorumFn()
		if quorum == 0 || collector.votingPower < quorum {
			return nil
		}

		// Form TC
		tc := &types.TimeoutCertificate{
			View:              tv.View,
			DeploymentVersion: tv.DeploymentVersion,
			Epoch:             tv.Epoch,
			ConfigID:          tv.ConfigID,
			Lane:              tv.Lane,
			MetadataHeight:    tv.MetadataHeight,
			HighestQC:         collector.highestQC,
			Signatures:        make(map[uint64][]byte, len(collector.voters)),
			TimeoutVotes:      make(map[uint64]types.TimeoutVote, len(collector.timeoutVotes)),
			NumVoters:         len(collector.voters),
		}
		for id, sig := range collector.voters {
			tc.Signatures[id] = append([]byte(nil), sig...)
			vote := collector.timeoutVotes[id]
			vote.PreparedDigest = append([]byte(nil), vote.PreparedDigest...)
			vote.Signature = append([]byte(nil), vote.Signature...)
			tc.TimeoutVotes[id] = vote
		}
		collector.done = true

		// Update highest TC
		if v.highestTC == nil || tc.View > v.highestTC.View {
			v.highestTC = tc
		}

		logger.Info("TC formed for View %d with %d voters", tc.View, tc.NumVoters)

		// Copy the callback while protected, but invoke it only after releasing
		// the collector mutex.  The GBC callback acquires the Node mutex, while
		// committee replacement may stop this manager under that Node mutex;
		// calling back here would invert those locks and deadlock a late commit
		// against the quorum-forming timeout vote.
		callback = v.onTCFormed

		return tc
	}()
	if formed != nil && callback != nil {
		callback(formed)
	}
	return formed
}

// GetHighestTC returns the highest timeout certificate formed.
func (v *VCM) GetHighestTC() *types.TimeoutCertificate {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.highestTC
}

// GCCollectors removes stale collectors for views older than threshold.
func (v *VCM) GCCollectors(threshold uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for view := range v.collectors {
		if view < threshold {
			delete(v.collectors, view)
		}
	}
}

// ResetForInstalledDomain discards every partial timeout certificate from the
// predecessor signing domain. The Engine calls this while its installation
// barrier is held, before successor voting is unfenced.
func (v *VCM) ResetForInstalledDomain() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.collectors = make(map[uint64]*tcCollector)
	v.highestTC = nil
	if v.timer != nil {
		v.timer.Stop()
		v.timer = nil
	}
}

// Legacy API note:
// The repository previously exposed OnNewView/UpdateHighestExecuted/
// ResetViewChangeTimer for a pre-HotStuff compatibility path in node.go.
// Those hooks have been retired from active use. The authoritative runtime now
// advances views via TC formation and the HotStuff pacemaker. Do not reintroduce
// silent compatibility shims here; stale call sites should be migrated to the
// TC-driven path instead.
