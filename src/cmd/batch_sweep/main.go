package main

import (
	"evolvbft/evolvbft/benchmark"
	"fmt"
)

func main() {
	// Historical calibration reference for the simulated 99th percentile: about 163 ms.
	fmt.Println("Simulation: reconfiguration intervals (batch=4352, p99 reference about 163 ms)")
	for _, reconfigMs := range []float64{0, 8000, 10000, 12000, 15000, 20000} {
		cfg := benchmark.Default1000NodeConfig()
		cfg.BatchTxs = 4352
		cfg.ReconfigIntervalMs = reconfigMs
		result := benchmark.RunScaleBenchmark(cfg, 2000)
		fmt.Printf("  reconfig=%5.0fms: %.1f ktx/s, p50=%.1f ms, p99=%.1f ms, reconfig_rounds=%.1f%%\n",
			reconfigMs, result.ThroughputKtxs, result.LatencyP50Ms, result.LatencyP99Ms, result.ReconfigRoundsPct)
	}
}
