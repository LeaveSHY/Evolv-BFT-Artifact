package main

import (
	"fmt"
	"os"
	"time"

	"evolvbft/evolvbft/benchmark"
)

func main() {
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println("  Evolv-BFT scale model (up to 1,000 logical replicas)")
	fmt.Println("  Default calibration target: 320,000 tx/s with 4,352 transactions per instance and 10 instances.")
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println()

	numRounds := 500

	// Run 1000-node comparison
	fmt.Println("[1/3] Comparing latency models at n=1000...")
	start := time.Now()
	results := benchmark.CompareAtScale(numRounds)
	fmt.Printf("      Completed in %s\n\n", time.Since(start))

	// Run scaling sweep (100 → 1000 nodes)
	fmt.Println("[2/3] Running scaling sweep (100→1000 nodes)...")
	nodeCounts := []int{100, 200, 400, 600, 800, 1000}
	var scalingResults []benchmark.ScaleResult
	for _, n := range nodeCounts {
		cfg := benchmark.Default1000NodeConfig()
		cfg.TotalNodes = n
		cfg.NumInstances = n / 100
		if cfg.NumInstances < 1 {
			cfg.NumInstances = 1
		}
		result := benchmark.RunScaleBenchmark(cfg, numRounds)
		scalingResults = append(scalingResults, result)
		fmt.Printf("      n=%4d (m=%2d): %8.1f ktx/s, p50=%5.1f ms, p99=%5.1f ms\n",
			n, cfg.NumInstances, result.ThroughputKtxs, result.LatencyP50Ms, result.LatencyP99Ms)
	}
	fmt.Println()

	// Run committee size sensitivity
	fmt.Println("[3/3] Running committee size sensitivity...")
	committeeSizes := []int{0, 10, 15, 20, 25, 33, 50}
	var vrfResults []benchmark.ScaleResult
	for _, k := range committeeSizes {
		cfg := benchmark.Default1000NodeConfig()
		cfg.CommitteeSize = k
		result := benchmark.RunScaleBenchmark(cfg, numRounds)
		vrfResults = append(vrfResults, result)
		label := fmt.Sprintf("k=%d", k)
		if k == 0 {
			label = "k=all(100)"
		}
		fmt.Printf("      %s: %8.1f ktx/s, p50=%5.1f ms, p99=%5.1f ms, msg=%s\n",
			label, result.ThroughputKtxs, result.LatencyP50Ms, result.LatencyP99Ms, result.MessageComplexity)
	}
	fmt.Println()

	// Summary
	fmt.Println("═══════════════════════════════════════════════════════════════")
	fmt.Println("  MODELED RATES AND ROUND INTERVALS")
	fmt.Println("═══════════════════════════════════════════════════════════════")
	if len(results) > 0 {
		evolvbft := results[0]
		fmt.Printf("  Evolv-BFT@1000: %.0f ktx/s | p50=%.1fms p99=%.1fms | reconfig_overhead=%.1f%%\n",
			evolvbft.ThroughputKtxs, evolvbft.LatencyP50Ms, evolvbft.LatencyP99Ms, evolvbft.ReconfigOverheadPct)
		fmt.Printf("  Messages:     %s\n", evolvbft.MessageComplexity)
		fmt.Printf("  Compressed payload per instance: %.2f Mbps\n", evolvbft.PayloadMbpsPerInstance)
		fmt.Printf("  Rounds with reconfiguration: %.1f%%\n", evolvbft.ReconfigRoundsPct)
	}
	fmt.Println()

	// Save results
	allResults := map[string]interface{}{
		"evidence_class":                   "simulation",
		"workload":                         "One batch of 4,352 transactions per instance per round for Evolv-BFT.",
		"calibration":                      "The default batch size was calibrated to the reported rate of about 320,000 tx/s at 1,000 logical replicas and 10 instances.",
		"interval":                         "Slowest modeled instance per round for Evolv-BFT, including modeled reconfiguration delay.",
		"reconfig_overhead_pct_definition": "Percentage of total modeled time added by reconfiguration.",
		"comparison":                       results,
		"scaling":                          scalingResults,
		"vrf_sensitivity":                  vrfResults,
		"config":                           benchmark.Default1000NodeConfig(),
		"rounds":                           numRounds,
		"timestamp":                        time.Now().Format(time.RFC3339),
	}
	outPath := "benchmark_1k_results.json"
	if err := benchmark.SaveResults(outPath, allResults); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to save model results: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  Results saved to %s\n", outPath)
}
