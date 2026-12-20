# Local performance estimates

[↩ Prototype](../../../README.md#run-the-prototype) · [📄 Paper results](../../../README.md#results-reported-in-the-paper)

| Tool | Calculation | Output |
| --- | --- | --- |
| [`evolvbft-bench1k`](../../cmd/evolvbft-bench1k/) | The [latency model](scale_1k_bench.go#L62) uses the slowest parallel instance plus any reconfiguration delay as the round time. The [default configuration](scale_1k_bench.go#L28) specifies the batch size and its calibration target. | `benchmark_1k_results.json` |
| [Control-plane test](../integration/e2e_1000node_throughput_test.go#L68) | The test times control updates and ordering for 1,000 identities in one process. It estimates throughput from an assumed batch size and either the median local epoch time or fixed component delays. | `throughput_projection.json` when `EVOLVBFT_WRITE_TEST_EVIDENCE_DIR` is set |
