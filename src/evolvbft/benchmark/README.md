# Performance entry points

[↩ Prototype](../../../README.md#run-the-prototype) · [📄 Paper results](../../../README.md#results-reported-in-the-paper)

The root README is the entry point for the Evolv-BFT prototype, protocol checks and TLA+ models. This directory contains optional Go performance entry points and their output schemas. They are separate from the default prototype command.

| Entry point | Source | Output |
| --- | --- | --- |
| Scale performance command | [`scale_1k_bench.go`](scale_1k_bench.go) | `benchmark_1k_results.json` |
| Control-plane integration test | [`e2e_1000node_throughput_test.go`](../integration/e2e_1000node_throughput_test.go) | `throughput_projection.json` when `EVOLVBFT_WRITE_TEST_EVIDENCE_DIR` is set |

The paper results and their measurement settings are stated in the root README under [Results reported in the paper](../../../README.md#results-reported-in-the-paper).
