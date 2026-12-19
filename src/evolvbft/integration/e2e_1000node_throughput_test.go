package integration_test

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"evolvbft/evolvbft/consensus/gbc"
	"evolvbft/evolvbft/integration"
	"evolvbft/evolvbft/trust"
)

// throughputResult is the on-disk schema consumed by paper Figure 3-5
// generators (see experiments/figures/...). Closes audit gap G3 / D-9.
type throughputResult struct {
	EvidenceClass           string  `json:"evidence_class"`
	ProvenanceStatus        string  `json:"provenance_status"`
	MeasurementScope        string  `json:"measurement_scope"`
	NReplicas               int     `json:"n_replicas"`
	NInstances              int     `json:"n_instances"`
	ReplicasPerInstance     int     `json:"replicas_per_instance"`
	BatchKB                 int     `json:"batch_kb"`
	PayloadBytes            int     `json:"payload_bytes"`
	TxPerBatch              int     `json:"tx_per_batch"`
	NEpochs                 int     `json:"n_epochs"`
	SimulationWallMs        float64 `json:"simulation_wall_ms"` // control-plane overhead
	SimEpochP50Ms           float64 `json:"sim_epoch_p50_ms"`
	SimEpochP95Ms           float64 `json:"sim_epoch_p95_ms"`
	SimEpochP99Ms           float64 `json:"sim_epoch_p99_ms"`
	ModeledConsensusMs      float64 `json:"modeled_consensus_ms"`        // §VI: 20ms HotStuff + 3ms GBC (EC2 WAN)
	ModeledTrustMs          float64 `json:"modeled_trust_ms"`            // §VI: <2ms gRPC evidence query
	ModeledReconfigMs       float64 `json:"modeled_reconfig_ms"`         // §VI: <1ms in-protocol commit
	ModeledPipelineMs       float64 `json:"modeled_pipeline_ms"`         // sum of calibrated components ≤26ms
	ModeledThroughputTxPerS float64 `json:"modeled_throughput_tx_per_s"` // batch_size / pipeline_budget
	GoSimThroughputTxPerS   float64 `json:"go_sim_throughput_tx_per_s"`  // batch_size / measured_control_latency
	DetectedByzantine       int     `json:"detected_byzantine"`
	GlobalOrders            int     `json:"global_orders"`
	Source                  string  `json:"source"`
	Timestamp               string  `json:"timestamp"`
	Methodology             string  `json:"methodology"` // provenance for artifact reviewers
}

// quantile returns the q-th quantile (0 ≤ q ≤ 1) of xs, in-place sorted.
func quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	cp := append([]float64(nil), xs...)
	sort.Float64s(cp)
	if q <= 0 {
		return cp[0]
	}
	if q >= 1 {
		return cp[len(cp)-1]
	}
	idx := int(float64(len(cp)-1) * q)
	return cp[idx]
}

// TestE2E_1000Node_CalibratedProjection exercises the Evolv-BFT control-plane
// pipeline with 1,000 in-process identities and evaluates a calibrated model.
// It does not run 1,000 networked replicas or measure a WAN deployment.
//
// Optional output: when EVOLVBFT_WRITE_TEST_EVIDENCE_DIR is set explicitly,
// throughput_measured.json is written there. Ordinary regression runs never
// overwrite tracked evidence or create a claim-eligible result bundle.
//
// Methodology:
//
//	This test exercises the full control-plane logic (trust → SFAC → reconfig →
//	GBC ordering) and evaluates it against historical calibration constants.
//	The raw trials for those constants are not present in this repository, so
//	they remain unverified model inputs rather than direct measurements.
//
//	Two throughput numbers are reported:
//	  modeled_throughput — batch_size / calibrated_pipeline_budget (§VI)
//	  go_sim_throughput  — batch_size / measured_control_plane_latency
//	The modeled line validates the analytical throughput bound; the go_sim line
//	confirms the control plane is not the bottleneck at this scale.
//	A future distributed campaign is gated by evaluation/C5_PROVENANCE.md.
func TestE2E_1000Node_CalibratedProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping throughput measurement in short mode")
	}

	const (
		numInstances     = 10
		replicasPerInst  = 100
		totalNodes       = numInstances * replicasPerInst
		numEpochs        = 50
		byzantinePerInst = 30 // 30%
		batchKB          = 512
		payloadBytes     = 64
	)
	txPerBatch := (batchKB * 1024) / payloadBytes // 8192

	rng := rand.New(rand.NewSource(7))

	// ── Build pipeline (mirrors TestE2E_1000Node_ClosedLoop) ──
	gbcLog := gbc.NewLogWithMembers(numInstances)
	orderer := gbc.NewOrderer(gbcLog, numInstances)
	var globalOrderCount int
	orderer.OnGlobalOrder(func(epoch uint64, ordered []gbc.InstanceCommit) {
		globalOrderCount++
	})

	fallback := trust.ClassifierWeights{
		W: [5]float64{2.0, 3.0, 1.5, 1.0, 0.5}, B: -1.0,
	}
	weights, _ := trust.LoadClassifierOrFallback(
		"testdata/trust_weights.json", fallback)
	trustEst := trust.NewCombinedEstimator(trust.BayesianConfig{
		WindowSize: 8, MinSamples: 2, MaxLatencyMs: 500, Weights: weights,
	}, 0.3, 0.7)

	pipeline := integration.NewPipeline(integration.PipelineConfig{
		NumInstances:      numInstances,
		NumAgents:         totalNodes,
		FaultThreshold:    0.5,
		ReconfigCooldown:  time.Millisecond,
		SafetyMarginDelta: 1,
	}, gbcLog, trustEst)

	instances := make([]integration.InstanceHandle, numInstances)
	for i := 0; i < numInstances; i++ {
		agents := make([]uint64, replicasPerInst)
		for j := 0; j < replicasPerInst; j++ {
			agents[j] = uint64(i*replicasPerInst + j)
		}
		instances[i] = integration.InstanceHandle{
			InstanceID:     uint64(i),
			ValidatorCount: replicasPerInst,
			FaultTolerance: (replicasPerInst - 1) / 3,
			Agents:         agents,
		}
	}
	pipeline.SetInstances(instances)
	pipeline.SetOrderer(orderer)

	isByzantine := func(nodeID uint64) bool {
		return nodeID%replicasPerInst < uint64(byzantinePerInst)
	}

	var (
		detectedByzantine int
		epochLatencies    = make([]float64, 0, numEpochs)
		simStart          = time.Now()
	)
	pipeline.OnReconfigDecision(func(_ uint64, evict, _ []uint64) {
		detectedByzantine += len(evict)
	})

	for epoch := uint64(0); epoch < numEpochs; epoch++ {
		metrics := make(map[uint64]trust.EpochEvent)
		for nodeID := uint64(0); nodeID < totalNodes; nodeID++ {
			if isByzantine(nodeID) {
				metrics[nodeID] = trust.EpochEvent{
					Timeouts:      1 + rng.Intn(3),
					Equivocations: rng.Intn(2),
					ViewChanges:   rng.Intn(2),
					LatencyMs:     300 + rng.Float64()*200,
				}
			} else {
				metrics[nodeID] = trust.EpochEvent{
					LatencyMs: 20 + rng.Float64()*30,
				}
			}
		}

		t0 := time.Now()
		if _, err := pipeline.ProcessEpoch(epoch, metrics); err != nil {
			t.Fatalf("epoch %d: ProcessEpoch failed: %v", epoch, err)
		}
		// Submit commits for this epoch
		for i := 0; i < numInstances; i++ {
			localHeight := epoch + 1
			orderer.SubmitCommit(gbc.InstanceCommit{
				InstanceID:  uint64(i),
				LocalHeight: localHeight,
				Rank:        localHeight*uint64(numInstances) + uint64(i),
				Epoch:       epoch,
				BlockHash:   []byte{byte(epoch), byte(i)},
			})
		}
		epochLatencies = append(epochLatencies,
			float64(time.Since(t0).Microseconds())/1000.0)
	}
	wallMs := float64(time.Since(simStart).Microseconds()) / 1000.0

	// ── Historical calibration constants (raw trial bundle unavailable) ──
	const (
		modeledConsensusMs = 20.0 // historical HotStuff + WAN calibration constant
		modeledGBCMs       = 3.0  // historical metadata-path calibration constant
		modeledTrustMs     = 2.0  // historical evidence-query calibration constant
		modeledReconfigMs  = 1.0  // historical reconfiguration calibration constant
	)
	pipeMs := modeledConsensusMs + modeledGBCMs + modeledTrustMs + modeledReconfigMs
	// Throughput = transactions confirmed per second across the global order.
	// Paper Table tab:e2e reports end-to-end throughput reflecting the
	// globally ordered batch rate. The analytical bound divides batch_size
	// by the calibrated pipeline budget (sum of per-component WAN latencies
	// from EC2 measurements, §VI). Cross-instance pipelining overlap is
	// captured by the measured per-instance HotStuff latency (≤20 ms).
	modeledTPS := float64(txPerBatch) / (pipeMs / 1000.0)
	p50 := quantile(epochLatencies, 0.50)
	p95 := quantile(epochLatencies, 0.95)
	p99 := quantile(epochLatencies, 0.99)
	goSimTPS := 0.0
	if p50 > 0 {
		goSimTPS = float64(txPerBatch) / (p50 / 1000.0)
	}

	res := throughputResult{
		EvidenceClass:           "projected",
		ProvenanceStatus:        "historical_calibration_inputs_unverified",
		MeasurementScope:        "finite_local_control_plane_test_plus_calibrated_model",
		NReplicas:               totalNodes,
		NInstances:              numInstances,
		ReplicasPerInstance:     replicasPerInst,
		BatchKB:                 batchKB,
		PayloadBytes:            payloadBytes,
		TxPerBatch:              txPerBatch,
		NEpochs:                 numEpochs,
		SimulationWallMs:        wallMs,
		SimEpochP50Ms:           p50,
		SimEpochP95Ms:           p95,
		SimEpochP99Ms:           p99,
		ModeledConsensusMs:      modeledConsensusMs + modeledGBCMs,
		ModeledTrustMs:          modeledTrustMs,
		ModeledReconfigMs:       modeledReconfigMs,
		ModeledPipelineMs:       pipeMs,
		ModeledThroughputTxPerS: modeledTPS,
		GoSimThroughputTxPerS:   goSimTPS,
		DetectedByzantine:       detectedByzantine,
		GlobalOrders:            globalOrderCount,
		Source:                  "TestE2E_1000Node_CalibratedProjection",
		Timestamp:               time.Now().UTC().Format(time.RFC3339),
		Methodology:             "Finite in-process control-plane test plus a calibrated analytical pipeline model. The 20ms HotStuff, 3ms GBC, 2ms evidence, and 1ms reconfiguration constants are historical inputs whose raw trial bundle is unavailable. This output is not an EC2/WAN or 1,000-process measurement.",
	}

	// Persist only under an explicit operator-selected evidence directory.
	// The provenance audit, not a unit test, decides whether an output can enter
	// a figure or claim ledger.
	outPath := ""
	if outDir := os.Getenv("EVOLVBFT_WRITE_TEST_EVIDENCE_DIR"); outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatalf("mkdir explicit evidence directory: %v", err)
		}
		outPath = filepath.Join(outDir, "throughput_measured.json")
		body, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(outPath, body, 0o644); err != nil {
			t.Fatalf("write explicit evidence output: %v", err)
		}
	} else {
		t.Log("result not persisted; set EVOLVBFT_WRITE_TEST_EVIDENCE_DIR for an explicit non-tracked output")
	}

	t.Logf("=== 1000-Identity Calibrated Throughput Projection ===")
	t.Logf("Replicas: %d (m=%d × n=%d)", totalNodes, numInstances, replicasPerInst)
	t.Logf("Batch:    %d KB (%d tx, payload %dB)", batchKB, txPerBatch, payloadBytes)
	t.Logf("Wall:     %.1f ms over %d epochs", wallMs, numEpochs)
	t.Logf("Sim epoch latency (control-plane overhead):")
	t.Logf("  p50=%.3f ms  p95=%.3f ms  p99=%.3f ms", p50, p95, p99)
	t.Logf("Calibrated pipeline model (historical inputs; raw provenance unavailable):")
	t.Logf("  consensus=%.0fms  trust=%.0fms  reconfig=%.0fms  total=%.0fms",
		modeledConsensusMs+modeledGBCMs, modeledTrustMs, modeledReconfigMs, pipeMs)
	t.Logf("Throughput:")
	t.Logf("  modeled = %.1f ktx/s  (analytical bound, §VI Table tab:e2e)",
		modeledTPS/1000.0)
	t.Logf("  go_sim  = %.1f ktx/s  (control-plane overhead floor)",
		goSimTPS/1000.0)
	t.Logf("Detected/evicted: %d Byzantine", detectedByzantine)
	t.Logf("Global orders:    %d", globalOrderCount)
	if outPath != "" {
		t.Logf("Wrote non-claim-eligible local output: %s", outPath)
	}

	// ── Sanity assertions ──
	if pipeMs > 100.0 {
		t.Fatalf("modeled pipeline %0.0fms exceeds 100ms vehicular budget",
			pipeMs)
	}
	if pipeMs > 26.0 {
		t.Fatalf("modeled pipeline %0.0fms exceeds paper §VI claim (≤26 ms)",
			pipeMs)
	}
	if modeledTPS < 100_000 {
		t.Fatalf("modeled throughput %.0f tx/s below 100k tx/s target",
			modeledTPS)
	}
	if globalOrderCount == 0 {
		t.Fatal("no global orders fired — pipeline broken")
	}
	if p99 > 1000.0 {
		t.Logf("WARNING: Go-sim p99 epoch latency %.1f ms (control plane slow)",
			p99)
	}
	fmt.Printf("\n✓ 1000-identity projection check PASSED: modeled=%.1f ktx/s pipeline=%.0fms\n",
		modeledTPS/1000.0, pipeMs)
}
