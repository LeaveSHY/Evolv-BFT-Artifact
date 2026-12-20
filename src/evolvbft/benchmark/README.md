# Local performance tools

These optional tools run on one machine. They compute estimates from simulated delays or local timings. Neither tool runs the [Amazon EC2 benchmark](../../../README.md#results-reported-in-the-paper).

| Tool | What it does |
| --- | --- |
| [Scale simulator](scale_1k_bench.go#L28) | Simulates ten pipelines with 100 logical replicas each. The slowest pipeline and any reconfiguration delay determine the round time. The default batch size of 4,352 transactions per pipeline was calibrated to the paper's reported throughput. |
| [Control-plane test](../integration/e2e_1000node_throughput_test.go#L68) | Times 50 epochs of control-plane operations in one process. It projects throughput by dividing 8,192 transactions by either a fixed 26 ms interval or the median local epoch time. |

The [scale command](../../cmd/evolvbft-bench1k/main.go#L78) labels its output as `simulation`. The [control-plane test](../integration/e2e_1000node_throughput_test.go#L202) labels its throughput estimates as `projected`. Only the local operation times come from the test clock.
