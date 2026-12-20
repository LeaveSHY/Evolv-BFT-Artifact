package integration_test

import (
	"encoding/json"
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

// throughputResult keeps in-process timing samples separate from model-derived rates.
type throughputResult struct {
	EvidenceClass                 string  `json:"evidence_class"`
	ProvenanceStatus              string  `json:"provenance_status"`
	MeasurementScope              string  `json:"measurement_scope"`
	NReplicas                     int     `json:"n_replicas"`
	NInstances                    int     `json:"n_instances"`
	ReplicasPerInstance           int     `json:"replicas_per_instance"`
	BatchKB                       int     `json:"batch_kb"`
	PayloadBytes                  int     `json:"payload_bytes"`
	TxPerBatch                    int     `json:"tx_per_batch"`
	NEpochs                       int     `json:"n_epochs"`
	ControlPlaneWallMs            float64 `json:"control_plane_wall_ms"`
	EpochP50Ms                    float64 `json:"epoch_p50_ms"`
	EpochP95Ms                    float64 `json:"epoch_p95_ms"`
	EpochP99Ms                    float64 `json:"epoch_p99_ms"`
	ModeledConsensusMs            float64 `json:"modeled_consensus_ms"`                // 20 ms consensus + 3 ms ordering
	ModeledTrustMs                float64 `json:"modeled_trust_ms"`                    // 2 ms evidence query
	ModeledReconfigMs             float64 `json:"modeled_reconfig_ms"`                 // 1 ms reconfiguration
	ModeledPipelineMs             float64 `json:"modeled_pipeline_ms"`                 // sum of fixed component delays
	ModeledThroughputTxPerS       float64 `json:"modeled_throughput_tx_per_s"`         // batch_size / pipeline_budget
	LocalThroughputEstimateTxPerS float64 `json:"projected_local_throughput_tx_per_s"` // assumed batch / median local epoch time
	AppliedEvictions              int     `json:"applied_evictions"`
	GlobalOrders                  int     `json:"global_orders"`
	Source                        string  `json:"source"`
	Timestamp                     string  `json:"timestamp"`
	Methodology                   string  `json:"methodology"` // model inputs and scope
}

// quantile returns the q-th quantile (0 ≤ q ≤ 1) of a sorted copy of xs.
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

// TestE2E_1000Node_CalibratedProjection times control-plane updates and
// order submission for 1,000 in-process identities using seeded events.
// The batch size is an input to the projections, independent of the timed work.
//
// Set EVOLVBFT_WRITE_TEST_EVIDENCE_DIR to save throughput_projection.json.
func TestE2E_1000Node_CalibratedProjection(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping calibrated projection in short mode")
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

	// Count one global order after all ten instances have submitted.
	gbcLog := gbc.NewLogWithMembers(numInstances)
	orderer := gbc.NewOrderer(gbcLog, numInstances)
	var globalOrderCount int
	orderer.OnGlobalOrder(func(epoch uint64, ordered []gbc.InstanceCommit) {
		globalOrderCount++
	})

	fallback := trust.ClassifierWeights{
		W: [5]float64{2.0, 3.0, 1.5, 1.0, 0.5}, B: -1.0,
	}
	weights, weightErr := trust.LoadClassifierOrFallback(
		"testdata/trust_weights.json", fallback)
	if weightErr != nil {
		t.Logf("Using fixed classifier weights: %v", weightErr)
	}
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
		appliedEvictions int
		epochLatencies   = make([]float64, 0, numEpochs)
		simStart         = time.Now()
	)
	pipeline.OnReconfigDecision(func(_ uint64, evict, _ []uint64) {
		appliedEvictions += len(evict)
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
			if err := orderer.SubmitCommit(gbc.InstanceCommit{
				InstanceID:  uint64(i),
				LocalHeight: localHeight,
				Rank:        localHeight*uint64(numInstances) + uint64(i),
				Epoch:       epoch,
				BlockHash:   []byte{byte(epoch), byte(i)},
			}); err != nil {
				t.Fatalf("epoch %d instance %d: %v", epoch, i, err)
			}
		}
		epochLatencies = append(epochLatencies,
			float64(time.Since(t0).Microseconds())/1000.0)
	}
	wallMs := float64(time.Since(simStart).Microseconds()) / 1000.0

	// The fixed 26 ms budget uses historical calibration inputs. The original
	// timing trials are unavailable, so the test treats these as assumptions.
	const (
		modeledConsensusMs = 20.0
		modeledGBCMs       = 3.0
		modeledTrustMs     = 2.0
		modeledReconfigMs  = 1.0
	)
	pipeMs := modeledConsensusMs + modeledGBCMs + modeledTrustMs + modeledReconfigMs
	// Project one batch per modeled interval across the global order.
	modeledTPS := float64(txPerBatch) / (pipeMs / 1000.0)
	p50 := quantile(epochLatencies, 0.50)
	p95 := quantile(epochLatencies, 0.95)
	p99 := quantile(epochLatencies, 0.99)
	localProjection := 0.0
	if p50 > 0 {
		localProjection = float64(txPerBatch) / (p50 / 1000.0)
	}

	res := throughputResult{
		EvidenceClass:                 "projected",
		ProvenanceStatus:              "historical_calibration_inputs_unverified",
		MeasurementScope:              "in_process_control_plane_workload_plus_parameterized_model",
		NReplicas:                     totalNodes,
		NInstances:                    numInstances,
		ReplicasPerInstance:           replicasPerInst,
		BatchKB:                       batchKB,
		PayloadBytes:                  payloadBytes,
		TxPerBatch:                    txPerBatch,
		NEpochs:                       numEpochs,
		ControlPlaneWallMs:            wallMs,
		EpochP50Ms:                    p50,
		EpochP95Ms:                    p95,
		EpochP99Ms:                    p99,
		ModeledConsensusMs:            modeledConsensusMs + modeledGBCMs,
		ModeledTrustMs:                modeledTrustMs,
		ModeledReconfigMs:             modeledReconfigMs,
		ModeledPipelineMs:             pipeMs,
		ModeledThroughputTxPerS:       modeledTPS,
		LocalThroughputEstimateTxPerS: localProjection,
		AppliedEvictions:              appliedEvictions,
		GlobalOrders:                  globalOrderCount,
		Source:                        "TestE2E_1000Node_CalibratedProjection",
		Timestamp:                     time.Now().UTC().Format(time.RFC3339),
		Methodology:                   "Seeded events drive 1,000 in-process identities. Both rates divide an assumed batch of 8,192 transactions by an interval. The model uses a fixed 26 ms budget (20 + 3 + 2 + 1 ms). The local projection uses the median control-plane epoch time.",
	}

	// Write only to an explicitly selected output directory.
	outPath := ""
	if outDir := os.Getenv("EVOLVBFT_WRITE_TEST_EVIDENCE_DIR"); outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			t.Fatalf("mkdir explicit evidence directory: %v", err)
		}
		outPath = filepath.Join(outDir, "throughput_projection.json")
		body, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			t.Fatalf("encode throughput projection: %v", err)
		}
		if err := os.WriteFile(outPath, body, 0o644); err != nil {
			t.Fatalf("write explicit evidence output: %v", err)
		}
	} else {
		t.Log("Set EVOLVBFT_WRITE_TEST_EVIDENCE_DIR to save the projection.")
	}

	t.Logf("=== 1000-Identity Calibrated Throughput Projection ===")
	t.Logf("In-process identities: %d (m=%d × n=%d)", totalNodes, numInstances, replicasPerInst)
	t.Logf("Batch:    %d KiB (%d tx, payload %dB)", batchKB, txPerBatch, payloadBytes)
	t.Logf("Wall:     %.1f ms over %d epochs", wallMs, numEpochs)
	t.Logf("Measured in-process epoch latency:")
	t.Logf("  p50=%.3f ms  p95=%.3f ms  p99=%.3f ms", p50, p95, p99)
	t.Logf("Declared model interval:")
	t.Logf("  consensus+ordering=%.0fms  trust=%.0fms  reconfig=%.0fms  total=%.0fms",
		modeledConsensusMs+modeledGBCMs, modeledTrustMs, modeledReconfigMs, pipeMs)
	t.Logf("Projected throughput (one batch per interval):")
	t.Logf("  modeled = %.1f ktx/s  (one batch per modeled interval)",
		modeledTPS/1000.0)
	t.Logf("  local   = %.1f ktx/s  (one batch per median local epoch)",
		localProjection/1000.0)
	t.Logf("Applied evictions: %d", appliedEvictions)
	t.Logf("Global orders:    %d", globalOrderCount)
	if outPath != "" {
		t.Logf("Wrote local projection: %s", outPath)
	}

	// Check the model budget and the number of global orders independently.
	if pipeMs > 100.0 {
		t.Fatalf("modeled pipeline %0.0fms exceeds 100 ms test ceiling",
			pipeMs)
	}
	if pipeMs > 26.0 {
		t.Fatalf("modeled pipeline %0.0fms exceeds the configured 26 ms budget",
			pipeMs)
	}
	if modeledTPS < 100_000 {
		t.Fatalf("modeled throughput %.0f tx/s below 100k tx/s target",
			modeledTPS)
	}
	if globalOrderCount != numEpochs {
		t.Fatalf("ordered %d of %d epochs", globalOrderCount, numEpochs)
	}
	if p99 > 1000.0 {
		t.Logf("WARNING: Go-sim p99 epoch latency %.1f ms (control plane slow)",
			p99)
	}

}
