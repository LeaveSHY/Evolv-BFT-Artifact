package integration_test

import (
	"math/rand"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/integration"
	"evolvbft/evolvbft/trust"
)

// TestE2E_1000Node_ClosedLoop injects synthetic observations for ten groups
// of 100 identities, including latency spikes for some honest participants.
// The fixture has no signing committee. Trust scores can trigger proposals,
// but the pipeline must refuse to apply them without a quorum.
func TestE2E_1000Node_ClosedLoop(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 1000-node simulation in short mode")
	}

	const (
		numInstances      = 10
		replicasPerInst   = 100
		totalNodes        = numInstances * replicasPerInst
		byzantineFraction = 0.30
		byzantinePerInst  = int(replicasPerInst * byzantineFraction) // 30
		numEpochs         = 100

		spikeStart     = 40 // first epoch with latency spikes
		spikeDuration  = 15 // epochs with latency spikes
		faultThreshold = 0.5
	)

	rng := rand.New(rand.NewSource(42))

	// Setup GBC
	gbcLog := gbc.NewLogWithMembers(numInstances)
	orderer := gbc.NewOrderer(gbcLog, numInstances)

	var globalOrderCount int
	orderer.OnGlobalOrder(func(epoch uint64, ordered []gbc.InstanceCommit) {
		globalOrderCount++
	})

	// Load optional classifier weights, otherwise use the fixed test vector.
	fallbackWeights := trust.ClassifierWeights{
		W: [5]float64{2.0, 3.0, 1.5, 1.0, 0.5},
		B: -1.0,
	}
	weights, loadErr := trust.LoadClassifierOrFallback(
		"testdata/trust_weights.json", fallbackWeights)
	if loadErr != nil {
		t.Logf("trust loader: using hand-tuned fallback (%v)", loadErr)
	} else {
		t.Logf("trust loader: using supplied weights W=%v B=%v",
			weights.W, weights.B)
	}
	trustEst := trust.NewCombinedEstimator(trust.BayesianConfig{
		WindowSize:   8,
		MinSamples:   2,
		MaxLatencyMs: 500,
		Weights:      weights,
	}, 0.3, 0.7)

	// Setup pipeline
	pipeCfg := integration.PipelineConfig{
		NumInstances:      numInstances,
		NumAgents:         totalNodes,
		FaultThreshold:    faultThreshold,
		ReconfigCooldown:  time.Millisecond,
		SafetyMarginDelta: 1,
	}
	pipeline := integration.NewPipeline(pipeCfg, gbcLog, trustEst)

	// Initialize instances with agents
	instances := make([]integration.InstanceHandle, numInstances)
	for i := 0; i < numInstances; i++ {
		agents := make([]uint64, replicasPerInst)
		for j := 0; j < replicasPerInst; j++ {
			agents[j] = uint64(i*replicasPerInst + j)
		}
		instances[i] = integration.InstanceHandle{
			InstanceID:     uint64(i),
			ValidatorCount: replicasPerInst,
			// The initial budget covers the injected faulty identities.
			// With a one-validator margin, at least 92 must remain per group.
			FaultTolerance: byzantinePerInst,
			Agents:         agents,
		}
	}
	pipeline.SetInstances(instances)
	pipeline.SetOrderer(orderer)

	// Track metrics
	var (
		totalEvictions    int
		totalSafetyMasked int
		proposedEvictions int
		spikeEpochs       int
	)

	pipeline.OnReconfigDecision(func(instanceID uint64, evict []uint64, admit []uint64) {
		totalEvictions += len(evict)
	})

	// Designate Byzantine nodes: first byzantinePerInst nodes in each instance
	isByzantine := func(nodeID uint64) bool {
		localIdx := nodeID % replicasPerInst
		return localIdx < uint64(byzantinePerInst)
	}

	// Count each identity at most once, even when its score stays high.
	flaggedFaulty := make(map[uint64]bool)
	flaggedHonest := make(map[uint64]bool)
	pipeline.OnTrustUpdate(func(_ uint64, scores map[uint64]float64) {
		for id, score := range scores {
			if score >= faultThreshold {
				if isByzantine(id) {
					flaggedFaulty[id] = true
				} else {
					flaggedHonest[id] = true
				}
			}
		}
	})

	for epoch := uint64(0); epoch < numEpochs; epoch++ {
		// Vary latency and timeouts for a subset of honest identities.
		duringSpike := epoch >= spikeStart && epoch < spikeStart+spikeDuration
		if duringSpike {
			spikeEpochs++
		}

		// Generate per-agent metrics for this epoch
		agentMetrics := make(map[uint64]trust.EpochEvent)
		for nodeID := uint64(0); nodeID < totalNodes; nodeID++ {
			if isByzantine(nodeID) {
				// Byzantine behavior: timeouts, equivocations, high latency
				agentMetrics[nodeID] = trust.EpochEvent{
					Timeouts:      1 + rng.Intn(3),         // 1-3 timeouts
					Equivocations: rng.Intn(2),             // 0-1 equivocations
					ViewChanges:   rng.Intn(2),             // 0-1 view changes
					LatencyMs:     300 + rng.Float64()*200, // 300-500ms
				}
			} else if duringSpike && rng.Float64() < 0.3 {
				// Honest identity affected by a latency spike
				agentMetrics[nodeID] = trust.EpochEvent{
					Timeouts:      rng.Intn(2), // 0-1 timeouts
					Equivocations: 0,
					ViewChanges:   rng.Intn(2),
					LatencyMs:     200 + rng.Float64()*150, // 200-350ms
				}
			} else {
				// Healthy honest node
				agentMetrics[nodeID] = trust.EpochEvent{
					Timeouts:      0,
					Equivocations: 0,
					ViewChanges:   0,
					LatencyMs:     20 + rng.Float64()*30, // 20-50ms
				}
			}
		}

		// Run pipeline epoch (closed loop)
		stats, err := pipeline.ProcessEpoch(epoch, agentMetrics)
		if err != nil {
			t.Fatalf("epoch %d: ProcessEpoch failed: %v", epoch, err)
		}

		totalSafetyMasked += stats.SafetyMasked
		proposedEvictions += stats.ReconfigActions

		// Simulate GBC ordering (all instances commit)
		for i := 0; i < numInstances; i++ {
			localHeight := epoch + 1
			commit := gbc.InstanceCommit{
				InstanceID:  uint64(i),
				LocalHeight: localHeight,
				Rank:        localHeight*uint64(numInstances) + uint64(i),
				Epoch:       epoch,
				BlockHash:   []byte{byte(epoch), byte(i)},
			}
			if err := orderer.SubmitCommit(commit); err != nil {
				t.Fatalf("epoch %d instance %d: %v", epoch, i, err)
			}
		}
	}

	t.Logf("In-process simulation: %d identities, %d epochs, %d with latency spikes", totalNodes, numEpochs, spikeEpochs)
	t.Logf("Distinct identities above threshold: %d/%d faulty, %d/%d honest", len(flaggedFaulty), numInstances*byzantinePerInst, len(flaggedHonest), totalNodes-numInstances*byzantinePerInst)
	t.Logf("Evictions across epochs: %d proposed, %d masked, %d applied", proposedEvictions, totalSafetyMasked, totalEvictions)
	t.Logf("Ordered epochs: %d/%d", globalOrderCount, numEpochs)

	if globalOrderCount != numEpochs {
		t.Fatalf("ordered %d of %d epochs", globalOrderCount, numEpochs)
	}
	if len(flaggedFaulty) == 0 || proposedEvictions == 0 {
		t.Fatal("expected faulty identities above threshold and at least one eviction proposal")
	}
	if totalEvictions != 0 {
		t.Fatalf("%d evictions were applied without a committee quorum", totalEvictions)
	}
}

// TestE2E_1000Node_OrderingWithLatencyVariation feeds synthetic honest
// observations and verifies that each set of ten commits produces one order.
func TestE2E_1000Node_OrderingWithLatencyVariation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping ordering simulation in short mode")
	}

	const (
		numInstances    = 10
		replicasPerInst = 100
		totalNodes      = numInstances * replicasPerInst
		numEpochs       = 50
	)

	rng := rand.New(rand.NewSource(137))

	gbcLog := gbc.NewLogWithMembers(numInstances)
	orderer := gbc.NewOrderer(gbcLog, numInstances)

	var orderCount int
	orderer.OnGlobalOrder(func(epoch uint64, ordered []gbc.InstanceCommit) {
		orderCount++
	})

	churnFallback := trust.ClassifierWeights{
		W: [5]float64{2.0, 3.0, 1.5, 1.0, 0.5},
		B: -1.0,
	}
	churnWeights, churnLoadErr := trust.LoadClassifierOrFallback(
		"testdata/trust_weights.json", churnFallback)
	if churnLoadErr != nil {
		t.Logf("trust loader: using hand-tuned fallback (%v)", churnLoadErr)
	}
	trustEst := trust.NewCombinedEstimator(trust.BayesianConfig{
		WindowSize: 8, MinSamples: 2, MaxLatencyMs: 500,
		Weights: churnWeights,
	}, 0.3, 0.7)

	pipeline := integration.NewPipeline(integration.PipelineConfig{
		NumInstances: numInstances, NumAgents: totalNodes,
		FaultThreshold: 0.5, ReconfigCooldown: time.Millisecond, SafetyMarginDelta: 1,
	}, gbcLog, trustEst)

	instances := make([]integration.InstanceHandle, numInstances)
	for i := 0; i < numInstances; i++ {
		agents := make([]uint64, replicasPerInst)
		for j := 0; j < replicasPerInst; j++ {
			agents[j] = uint64(i*replicasPerInst + j)
		}
		instances[i] = integration.InstanceHandle{
			InstanceID: uint64(i), ValidatorCount: replicasPerInst,
			FaultTolerance: (replicasPerInst - 1) / 3, Agents: agents,
		}
	}
	pipeline.SetInstances(instances)

	for epoch := uint64(0); epoch < numEpochs; epoch++ {
		// All honest, varying latency
		metrics := make(map[uint64]trust.EpochEvent)
		for nodeID := uint64(0); nodeID < totalNodes; nodeID++ {
			metrics[nodeID] = trust.EpochEvent{
				Timeouts: 0, Equivocations: 0, ViewChanges: 0,
				LatencyMs: 20 + rng.Float64()*30,
			}
		}

		if _, err := pipeline.ProcessEpoch(epoch, metrics); err != nil {
			t.Fatalf("epoch %d: %v", epoch, err)
		}

		// Submit commits
		for i := 0; i < numInstances; i++ {
			localHeight := epoch + 1
			if err := orderer.SubmitCommit(gbc.InstanceCommit{
				InstanceID: uint64(i), LocalHeight: localHeight,
				Rank: localHeight*uint64(numInstances) + uint64(i), Epoch: epoch,
				BlockHash: []byte{byte(epoch), byte(i)},
			}); err != nil {
				t.Fatalf("epoch %d instance %d: %v", epoch, i, err)
			}
		}
	}
	if orderCount != numEpochs {
		t.Fatalf("ordered %d of %d epochs", orderCount, numEpochs)
	}
	t.Logf("Ordered epochs with varying latency: %d/%d", orderCount, numEpochs)
}
