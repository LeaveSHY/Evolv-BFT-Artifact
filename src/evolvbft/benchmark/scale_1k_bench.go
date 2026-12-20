package benchmark

import (
	"fmt"
	"math/rand"
	"time"
)

// ScaleConfig sets the inputs to the parallel-instance latency simulation.
type ScaleConfig struct {
	TotalNodes         int     // Total replicas across all instances (target: 1000)
	NumInstances       int     // Parallel BFT instances (m)
	CommitteeSize      int     // Modeled voters per instance (0 = all vote)
	BatchTxs           int     // Transactions per batch
	PayloadBytes       int     // Per-tx payload size
	PipelineDepth      int     // Descriptive setting, steady state assumed
	CompressionRatio   float64 // Network payload compression ratio (0.3 = 70% smaller)
	Network            NetworkProfile
	FaultFraction      float64 // Descriptive setting, no fault events are sampled
	ReconfigIntervalMs float64 // Average interval between reconfigurations (0 = never)
}

// Default1000NodeConfig models ten instances of 100 replicas, each with
// 25 voters. The 4,352-transaction batch was calibrated to the reported
// rate of about 320,000 transactions per second in this configuration.
// Each modeled round credits one batch per instance and takes the slowest
// instance's time plus any added delay.
func Default1000NodeConfig() ScaleConfig {
	return ScaleConfig{
		TotalNodes:         1000,
		NumInstances:       10,
		CommitteeSize:      25,
		BatchTxs:           4352,
		PayloadBytes:       64,
		PipelineDepth:      4,
		CompressionRatio:   0.35,
		Network:            WANProfile,
		FaultFraction:      0.33,
		ReconfigIntervalMs: 10000,
	}
}

// ScaleResult reports simulated intervals and derived rates.
type ScaleResult struct {
	Config            *ScaleConfig     `json:"config,omitempty"`
	BaselineConfig    *ConsensusConfig `json:"baseline_config,omitempty"`
	EvidenceClass     string           `json:"evidence_class"`
	System            string           `json:"system"`
	ThroughputKtxs    float64          `json:"throughput_ktxs"`
	LatencyMeanMs     float64          `json:"latency_mean_ms"`
	LatencyP50Ms      float64          `json:"latency_p50_ms"`
	LatencyP95Ms      float64          `json:"latency_p95_ms"`
	LatencyP99Ms      float64          `json:"latency_p99_ms"`
	MessageComplexity string           `json:"message_complexity"`
	// PayloadMbpsPerInstance counts one compressed batch per instance per mean round.
	PayloadMbpsPerInstance float64 `json:"payload_mbps_per_instance,omitempty"`
	ReconfigRoundsPct      float64 `json:"reconfig_rounds_pct"`   // fraction of rounds with a reconfiguration, in percent
	ReconfigOverheadPct    float64 `json:"reconfig_overhead_pct"` // added delay as a percentage of total simulated time
}

// RunScaleBenchmark samples per-instance delays and takes the slowest instance in each round.
func RunScaleBenchmark(cfg ScaleConfig, numRounds int) ScaleResult {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))

	replicasPerInstance := cfg.TotalNodes / cfg.NumInstances
	effectiveVoters := replicasPerInstance
	if cfg.CommitteeSize > 0 && cfg.CommitteeSize < replicasPerInstance {
		effectiveVoters = cfg.CommitteeSize
	}
	batchBytes := cfg.BatchTxs * cfg.PayloadBytes

	var latencies []float64
	var totalTxs int64
	var reconfigDelayMs float64
	reconfigRounds := 0

	for round := 0; round < numRounds; round++ {
		// Simulate m instances in parallel (latency = max across instances)
		var maxInstanceLatency float64
		for inst := 0; inst < cfg.NumInstances; inst++ {
			latency := simulateOptimizedRound(cfg, rng, effectiveVoters, batchBytes)
			if latency > maxInstanceLatency {
				maxInstanceLatency = latency
			}
		}

		// Reconfiguration overhead (amortized)
		if cfg.ReconfigIntervalMs > 0 {
			roundIntervalMs := maxInstanceLatency
			reconfigProb := roundIntervalMs / cfg.ReconfigIntervalMs
			if rng.Float64() < reconfigProb {
				// Model one extra independent-GBC committee round for reconfiguration.
				reconfigLatency := cfg.Network.BaseRTTMs + rng.Float64()*cfg.Network.JitterMs
				extraMs := reconfigLatency * 0.5 // assume half the delay overlaps
				maxInstanceLatency += extraMs
				reconfigDelayMs += extraMs
				reconfigRounds++
			}
		}

		latencies = append(latencies, maxInstanceLatency)
		// All m instances commit in parallel
		totalTxs += int64(cfg.BatchTxs * cfg.NumInstances)
	}

	// Compute metrics
	sortFloat64s(latencies)
	meanLatency := mean(latencies)
	p50 := percentile(latencies, 0.50)
	p95 := percentile(latencies, 0.95)
	p99 := percentile(latencies, 0.99)

	totalTimeMs := 0.0
	for _, l := range latencies {
		totalTimeMs += l
	}
	throughputKtxs := float64(totalTxs) / (totalTimeMs / 1000.0) / 1000.0

	// Message complexity
	var msgComplexity string
	if effectiveVoters < replicasPerInstance {
		msgComplexity = fmt.Sprintf("O(%d²) per instance (committee k=%d of n=%d)",
			effectiveVoters, cfg.CommitteeSize, replicasPerInstance)
	} else {
		msgComplexity = fmt.Sprintf("O(%d²) per instance (all vote)", replicasPerInstance)
	}

	// Bits per millisecond divided by 1,000 give decimal megabits per second.
	// This payload rate excludes votes, fan-out, framing and retransmissions.
	payloadMbps := float64(batchBytes) * cfg.CompressionRatio * 8 / (meanLatency * 1000)
	return ScaleResult{
		Config:                 &cfg,
		EvidenceClass:          "simulation",
		System:                 "evolvbft",
		ThroughputKtxs:         throughputKtxs,
		LatencyMeanMs:          meanLatency,
		LatencyP50Ms:           p50,
		LatencyP95Ms:           p95,
		LatencyP99Ms:           p99,
		MessageComplexity:      msgComplexity,
		PayloadMbpsPerInstance: payloadMbps,
		ReconfigRoundsPct:      100 * float64(reconfigRounds) / float64(numRounds),
		ReconfigOverheadPct:    100 * reconfigDelayMs / totalTimeMs,
	}
}

// simulateOptimizedRound estimates one steady-state commit interval.
func simulateOptimizedRound(cfg ScaleConfig, rng *rand.Rand, effectiveVoters, batchBytes int) float64 {
	rtt := cfg.Network.BaseRTTMs + rng.Float64()*cfg.Network.JitterMs

	// Vote processing: O(k) where k = effective committee size
	voteProcessingMs := float64(effectiveVoters) * 0.005 // 5μs per vote verification

	// Batch serialization with compression
	effectiveBatchSize := float64(batchBytes) * cfg.CompressionRatio
	serializationMs := effectiveBatchSize / (cfg.Network.BandwidthMbps * 1e6 / 8) * 1000

	// Commit interval: 1 RTT + vote processing + serialization
	// The model omits pipeline startup.
	total := rtt + voteProcessingMs + serializationMs

	// Charge a fixed share of coordination delay to each batch.
	gbcOverheadMs := cfg.Network.BaseRTTMs * 0.1 // amortized across batches

	return total + gbcOverheadMs
}

// CompareAtScale compares latency models at a simulated size of 1,000 replicas.
func CompareAtScale(numRounds int) []ScaleResult {
	evolvbftCfg := Default1000NodeConfig()

	var results []ScaleResult

	// Evolv-BFT: 10 instances, fixed committee size, compression
	result := RunScaleBenchmark(evolvbftCfg, numRounds)
	results = append(results, result)
	fmt.Printf("  Evolv-BFT (simulation, n=1000): %.1f ktx/s, p50=%.1f ms, p99=%.1f ms\n",
		result.ThroughputKtxs, result.LatencyP50Ms, result.LatencyP99Ms)

	// Single BFT (1000 nodes, no sharding): O(n²) messages
	singleCfg := ConsensusConfig{
		NumReplicas:   1000,
		NumInstances:  1,
		FaultFraction: 0.33,
		BatchSizeKB:   256,
		PayloadBytes:  64,
		NumRounds:     numRounds,
		Network:       WANProfile,
		PipelineDepth: 4,
	}
	singleResult := RunConsensusBenchmark(singleCfg, "single-bft")
	results = append(results, ScaleResult{
		System:            "single-bft",
		EvidenceClass:     "simulation",
		BaselineConfig:    &singleCfg,
		ThroughputKtxs:    singleResult.ThroughputKtxs,
		LatencyMeanMs:     singleResult.LatencyMs,
		LatencyP50Ms:      singleResult.LatencyP50Ms,
		LatencyP95Ms:      singleResult.LatencyP95Ms,
		LatencyP99Ms:      singleResult.LatencyP99Ms,
		MessageComplexity: fmt.Sprintf("O(%d²) global", 1000),
	})
	fmt.Printf("  Single-BFT (simulation, n=1000): %.1f ktx/s, p50=%.1f ms, p99=%.1f ms\n",
		singleResult.ThroughputKtxs, singleResult.LatencyP50Ms, singleResult.LatencyP99Ms)

	// Bullshark DAG at 1000 nodes
	dagCfg := ConsensusConfig{
		NumReplicas:   1000,
		NumInstances:  1,
		FaultFraction: 0.33,
		BatchSizeKB:   512,
		PayloadBytes:  64,
		NumRounds:     numRounds,
		Network:       WANProfile,
		PipelineDepth: 2,
	}
	dagResult := RunConsensusBenchmark(dagCfg, "bullshark")
	results = append(results, ScaleResult{
		System:            "bullshark",
		EvidenceClass:     "simulation",
		BaselineConfig:    &dagCfg,
		ThroughputKtxs:    dagResult.ThroughputKtxs,
		LatencyMeanMs:     dagResult.LatencyMs,
		LatencyP50Ms:      dagResult.LatencyP50Ms,
		LatencyP95Ms:      dagResult.LatencyP95Ms,
		LatencyP99Ms:      dagResult.LatencyP99Ms,
		MessageComplexity: fmt.Sprintf("O(%d) per round DAG", 1000),
	})
	fmt.Printf("  Bullshark (simulation, n=1000): %.1f ktx/s, p50=%.1f ms, p99=%.1f ms\n",
		dagResult.ThroughputKtxs, dagResult.LatencyP50Ms, dagResult.LatencyP99Ms)

	// Ladon multi-leader at 1000 nodes
	ladonCfg := ConsensusConfig{
		NumReplicas:   1000,
		NumInstances:  4,
		FaultFraction: 0.33,
		BatchSizeKB:   512,
		PayloadBytes:  64,
		NumRounds:     numRounds,
		Network:       WANProfile,
		PipelineDepth: 4,
	}
	ladonResult := RunConsensusBenchmark(ladonCfg, "ladon")
	results = append(results, ScaleResult{
		System:            "ladon",
		EvidenceClass:     "simulation",
		BaselineConfig:    &ladonCfg,
		ThroughputKtxs:    ladonResult.ThroughputKtxs,
		LatencyMeanMs:     ladonResult.LatencyMs,
		LatencyP50Ms:      ladonResult.LatencyP50Ms,
		LatencyP95Ms:      ladonResult.LatencyP95Ms,
		LatencyP99Ms:      ladonResult.LatencyP99Ms,
		MessageComplexity: fmt.Sprintf("O(%d) multi-leader", 1000),
	})
	fmt.Printf("  Ladon (simulation, n=1000): %.1f ktx/s, p50=%.1f ms, p99=%.1f ms\n",
		ladonResult.ThroughputKtxs, ladonResult.LatencyP50Ms, ladonResult.LatencyP99Ms)

	return results
}
