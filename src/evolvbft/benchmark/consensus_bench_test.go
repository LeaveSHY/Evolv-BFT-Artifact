package benchmark

import (
	"testing"
)

func TestConsensusBenchmark_WANScaling(t *testing.T) {
	replicaCounts := []int{100, 200, 400, 600, 800, 1000}
	t.Logf("=== WAN scaling simulation (m=4 instances) ===")
	results := RunScalingSuite(WANProfile, replicaCounts, 4, 50)

	for _, r := range results {
		t.Logf("%-12s n=%4d: %7.1f ktx/s, latency=%.1f ms (p50=%.1f, p99=%.1f)",
			r.System, r.Config.NumReplicas, r.ThroughputKtxs, r.LatencyMs, r.LatencyP50Ms, r.LatencyP99Ms)
	}

	// Check the expected ratio for these simulation parameters.
	for _, n := range replicaCounts {
		var evolvbftThroughput, singleThroughput float64
		for _, r := range results {
			if r.Config.NumReplicas == n && r.System == "evolvbft" {
				evolvbftThroughput = r.ThroughputKtxs
			}
			if r.Config.NumReplicas == n && r.System == "single-bft" {
				singleThroughput = r.ThroughputKtxs
			}
		}
		if singleThroughput > 0 {
			ratio := evolvbftThroughput / singleThroughput
			t.Logf("n=%d: Evolv-BFT/Single-BFT throughput ratio = %.2fx", n, ratio)
			if ratio < 1.5 {
				t.Errorf("n=%d: expected a simulated ratio of at least 1.5x over single-BFT, got %.2fx", n, ratio)
			}
		}
	}
}

func TestConsensusBenchmark_LANScaling(t *testing.T) {
	replicaCounts := []int{100, 200, 400, 600, 800, 1000}
	t.Logf("=== LAN scaling simulation (m=4 instances) ===")
	results := RunScalingSuite(LANProfile, replicaCounts, 4, 50)

	for _, r := range results {
		t.Logf("%-12s n=%4d: %7.1f ktx/s, latency=%.2f ms (p50=%.2f, p99=%.2f)",
			r.System, r.Config.NumReplicas, r.ThroughputKtxs, r.LatencyMs, r.LatencyP50Ms, r.LatencyP99Ms)
	}

	// Check the modeled latency for this parameter set.
	for _, r := range results {
		if r.System == "evolvbft" && r.Config.NumReplicas == 1000 {
			if r.LatencyMs > 1000 {
				t.Errorf("simulated Evolv-BFT LAN latency at n=1000 should be sub-second, got %.1f ms", r.LatencyMs)
			}
		}
	}
}

func TestReconfigBenchmark(t *testing.T) {
	batchSizes := []int{5, 10, 15, 20, 25, 30}
	t.Logf("=== Reconfiguration simulation ===")
	results := RunReconfigBenchmark(WANProfile, batchSizes, 100)

	for _, r := range results {
		t.Logf("%-12s batch=%2d: %.1f ± %.1f ktx/s (min=%.1f, max=%.1f)",
			r.System, r.BatchSize, r.MeanThroughput, r.StdThroughput, r.MinThroughput, r.MaxThroughput)
	}
}

func TestConsensusBenchmark_EvolvBFTConcurrentInstances(t *testing.T) {
	cfg := ConsensusConfig{
		NumReplicas:   40,
		NumInstances:  4,
		FaultFraction: 0.25,
		BatchSizeKB:   1,
		PayloadBytes:  64,
		NumRounds:     8,
		Network:       LANProfile,
		PipelineDepth: 4,
	}

	got := RunConsensusBenchmark(cfg, "evolvbft")
	wantTxs := int64((cfg.BatchSizeKB * 1024 / cfg.PayloadBytes) * cfg.NumInstances * cfg.NumRounds)
	if got.TotalTxs != wantTxs {
		t.Fatalf("TotalTxs = %d, want %d", got.TotalTxs, wantTxs)
	}
	if got.LatencyMs <= 0 || got.LatencyP50Ms <= 0 || got.LatencyP99Ms <= 0 {
		t.Fatalf("concurrent simulation produced invalid latency metrics: %+v", got)
	}
}

func TestScaleSimulationUnitsAndReconfiguration(t *testing.T) {
	cfg := Default1000NodeConfig()
	cfg.Network = NetworkProfile{BaseRTTMs: 10, BandwidthMbps: 100}
	cfg.BatchTxs, cfg.PayloadBytes, cfg.CompressionRatio = 1000, 250, 0.5
	cfg.ReconfigIntervalMs = 0
	steady := RunScaleBenchmark(cfg, 4)
	// 1 Mbit of compressed payload per instance. Without jitter the interval
	// is 10 ms propagation + 0.125 ms voting + 10 ms serialization + 1 ms coordination.
	if steady.EvidenceClass != "simulation" || steady.LatencyMeanMs != 21.125 ||
		steady.PayloadMbpsPerInstance != 1000.0/21.125 || steady.ReconfigRoundsPct != 0 || steady.ReconfigOverheadPct != 0 {
		t.Fatalf("steady state: %+v", steady)
	}
	cfg.ReconfigIntervalMs = 1 // every round incurs another 5 ms
	busy := RunScaleBenchmark(cfg, 4)
	if busy.ReconfigRoundsPct != 100 || busy.ReconfigOverheadPct != 500.0/26.125 ||
		busy.LatencyMeanMs != 26.125 || busy.PayloadMbpsPerInstance != 1000.0/26.125 {
		t.Fatalf("reconfiguration: %+v", busy)
	}
}
