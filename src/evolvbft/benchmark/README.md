# Local performance tools

[↩ Prototype](../../../README.md#run-the-prototype) · [📄 Paper results](../../../README.md#results-reported-in-the-paper)

The scale simulator estimates throughput from modeled round times. The control-plane test measures local processing time and uses it to project throughput. Both run on one machine.

| Tool | Inputs and calculation | Output |
| --- | --- | --- |
| [Scale simulator](scale_1k_bench.go#L28) | Each of ten pipelines has 100 logical replicas, including 25 voters. Each round credits one batch per pipeline. Its duration is the slowest pipeline's simulated delay plus any reconfiguration delay. | `benchmark_1k_results.json` · [`simulation`](../../cmd/evolvbft-bench1k/main.go#L78) |
| [Control-plane test](../integration/e2e_1000node_throughput_test.go#L68) | The test times 50 epochs of local control-plane operations. It divides an assumed batch of 8,192 transactions by either a fixed 26 ms interval or the median measured epoch time. | `throughput_projection.json` · [`projected`](../integration/e2e_1000node_throughput_test.go#L202) |

The simulator uses a default batch of 4,352 transactions per pipeline, calibrated to the throughput reported in the paper. The control-plane test writes its results when `EVOLVBFT_WRITE_TEST_EVIDENCE_DIR` points to an output directory.
