# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[🚀 Run](#run-the-prototype) · [🧭 Notation](#notation-and-code) · [🧪 Tests](#build-and-test) · [🔍 Model checking](#bounded-model-checking) · [📂 Repository](#repository-structure)

Evolv-BFT is a self-evolving Byzantine fault-tolerant (BFT) protocol for multi-agent collaboration. This repository includes a **four-node Go demo**, protocol tests and eight TLA+ models.

- Its **Multi-Pipeline Agreement (MPA)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **Dynamic Membership Reconfiguration (DMR)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **Self-Evolving Adaptation (SEA)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

## 🚀 Run the prototype

Install **Go 1.25+** and **Python 3.10+**. Run this command from the repository root.

```sh
python3 deploy/run_local_cluster.py
```

On Windows, use `python deploy/run_local_cluster.py`. The first build may download Go modules. The [runner](deploy/run_local_cluster.py) uses the Python standard library.

The runner starts **four nodes with two pipelines** and fixed membership. It submits transactions and checks the first complete round. The nodes use deterministic test keys and listen only on `127.0.0.1` (ports 8080–8083 and 9000–9003).

**Expected output**

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

Each block must contain a submitted transaction. On each node, the runner matches the ordering record to the executor and application receipts. It then compares the block hashes, receipt digests and matching transaction counts across all four nodes.

**Inspect the run** in `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json`.

| Field | What to look for |
| --- | --- |
| `confirmed_round` | Pipeline 0 at rank 2, then pipeline 1 at rank 3. Each entry includes `block_hash`, `receipt_digest` and `transactions`. |
| `artifacts.node_logs` | One log path per node. Use `error_detail` and `artifacts.stderr` to diagnose a failed run. |

The runner stops the nodes on exit and returns a nonzero status on failure. Use `--keep` to inspect a successful cluster, `--check-secs 60` for longer connection and confirmation deadlines, or `--base-port 18080 --http-base 19000` if the default ports are busy.

## 🧭 Notation and code

The code calls a pipeline an `instance` or `lane`. The demo starts at height 1 with two pipelines, so the first two ranks are $2 \times 1 + 0 = 2$ and $2 \times 1 + 1 = 3$.

| Paper notation | Meaning | Implementation |
| --- | --- | --- |
| $K$, $j$, $h$ | Pipeline count, zero-based pipeline index and local block height | [`ExpectedGlobalRank`](src/evolvbft/types/rank_authority.go#L18) takes `localHeight`, `instanceID` and `numInstances` in that order. |
| $r = Kh + j$ | Global position of a block | The [orderer](src/evolvbft/consensus/hotstuff/orderer.go#L639) checks each block's rank and delivers blocks in order. |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$ | The demo configures four equal-weight validators per pipeline and a fault bound of one. [`NewValidatorSet`](src/evolvbft/types/types.go#L1046) requires more than two thirds of the voting power, giving a quorum of three. |
| $o_t$, $u_t$ | Observation and raw suggestion at step $t$ | [`Controller.Tick`](src/evolvbft/adaptive/controller.go#L289) passes the candidate through governance and guardrails before the optional [membership checks](src/evolvbft/adaptive/safety.go#L157). |
| $\nu_t$, $z_t$ | Policy version and scores after exploration | The [additive policy](src/evolvbft/adaptive/additive_policy_v1.go) computes feature contributions. `MapPositiveParameterV1` takes a score after exploration. |
| $S_t$ | Protocol state at epoch $t$ | The implementation represents it across [`InstalledConfiguration`](src/evolvbft/consensus/reconfig/activation.go#L468), the [global orderer](src/evolvbft/consensus/hotstuff/orderer.go#L639) and adaptive records such as [`Observation`](src/evolvbft/adaptive/types.go#L32). |
| $\widetilde a_t$, $a_t$ | Policy suggestion and governed action | [`Controller.Tick`](src/evolvbft/adaptive/controller.go#L289) applies governance, guardrails and the [safety filter](src/evolvbft/adaptive/safety.go#L157) before an action is applied. |
| $\kappa_t$, $\mathcal V_t$, $\mathcal L_t$ | Configuration, validator set and authorized leaders | [`InstalledConfiguration`](src/evolvbft/consensus/reconfig/activation.go#L468) and the [activation coordinator](src/evolvbft/consensus/reconfig/coordinator.go) carry configuration evidence and membership transitions. |
| $H_t$, $R_t$ | Ordered prefix and durable execution feedback | The [global orderer](src/evolvbft/consensus/hotstuff/orderer.go#L639) emits ordered blocks, while [effect receipts](src/evolvbft/adaptive/effects_v1.go#L75) record applied adaptation effects. |

## 🧪 Build and test

To build the node separately and run the short Go test suite, start at the repository root.

```sh
cd src
go build -o ../build/ ./cmd/evolvbft
go test ./... -short -count=1
```

### Focused checks

- [MPA rejects invalid rank coordinates](src/evolvbft/types/rank_authority_test.go#L8)
- [DMR keeps voting disabled during recovery](src/evolvbft/consensus/reconfig/coordinator_test.go#L795)
- [SEA replays a policy score and its feature contributions](src/evolvbft/adaptive/additive_policy_v1_test.go#L19)
- [Trust estimates cannot lower the certified fault budget](src/evolvbft/adaptive/safety_hardening_test.go#L9)

Run the corresponding commands from `src/`.

```sh
go test ./evolvbft/types -run '^TestGlobalRankAuthorityValidatesBijectionAndBounds$' -count=1
go test ./evolvbft/consensus/reconfig -run '^TestCertifiedActivationCoordinatorRecoveryCompletionKeepsReleaseFenced$' -count=1
go test ./evolvbft/adaptive -run '^TestAdditiveV1PaperExampleAndExactReplay$' -count=1
go test ./evolvbft/adaptive -run '^TestTrustEstimateCannotLowerCertifiedFaultBudget$' -count=1
```

### 📈 Interpreting performance results

| Tool | Inputs and output |
| --- | --- |
| [Scale simulator](src/evolvbft/benchmark/scale_1k_bench.go) | Reports modeled throughput from explicit batch and latency inputs. The default case uses 4,352 transactions, 1,000 replicas and ten pipelines. It does not start a 1,000-replica network. |
| [Control-plane test](src/evolvbft/integration/e2e_1000node_throughput_test.go) | Measures in-process control-plane timing for 1,000 identities. It reports projections from one documented batch and either a fixed 26 ms model budget or the measured median local epoch time. |

### Evidence map

- 🚀 **Local run** starts four processes on loopback and checks ordered blocks, execution receipts and application receipts.
- 🧪 **Go tests** exercise protocol components, recovery paths and safety checks in process.
- 🔍 **TLA+ checks** explore the eight bounded models and classify each case as positive, negative or witness.
- 📈 **Performance tools** report model outputs or local control-plane projections. Their output is separate from a distributed 1,000-node network measurement.

## 🔍 Bounded model checking

The [eight TLA+ models](tla/) correspond to the bounded checks in the supplementary material. Install Java and download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). From the repository root, replace the example path with the path to the downloaded file.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

The final line should read `36/36 cases matched their expected outcomes.` The [reference results](tla/results.csv) include 13 positive checks, 19 negative controls and 4 reachability witnesses. See the [model guide](tla/README.md#read-the-results) for the expected counterexamples and [model bounds](tla/README.md#model-scope).

## 📂 Repository structure

| Path | Contents |
| --- | --- |
| [`src/cmd/evolvbft/`](src/cmd/evolvbft/) | Node startup, transaction submission and runtime integration |
| [`src/cmd/evolvbft-genesis/`](src/cmd/evolvbft-genesis/) | Initial membership, identities and pipeline configuration |
| [`src/evolvbft/consensus/hotstuff/`](src/evolvbft/consensus/hotstuff/) | MPA proposals, voting, global ordering and execution receipts |
| [`src/evolvbft/consensus/reconfig/`](src/evolvbft/consensus/reconfig/) | DMR handover, configuration activation and recovery |
| [`src/evolvbft/adaptive/`](src/evolvbft/adaptive/) | SEA observations, policy decisions, safety checks and feedback |
| [`src/evolvbft/benchmark/`](src/evolvbft/benchmark/) | Latency and throughput simulations |
| [`src/evolvbft/integration/`](src/evolvbft/integration/) | Control-plane scenarios and in-process tests |
| [`deploy/`](deploy/) | Local cluster runner and configuration generator |
| [`tla/`](tla/) | Bounded protocol models, configurations, runner and checked results |
