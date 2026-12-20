# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[📄 Results](#results-reported-in-the-paper) · [🚀 Run](#run-the-prototype) · [🧭 Notation](#notation-and-code) · [🧪 Tests](#build-and-test) · [🔍 Model checking](#bounded-model-checking) · [📊 Performance tools](#performance-tools) · [📂 Repository](#repository-structure)

Evolv-BFT is a self-evolving Byzantine fault-tolerant (BFT) protocol for multi-agent collaboration. This repository provides the Go consensus prototype, [protocol tests](#build-and-test) and [eight bounded TLA+ models](tla/README.md).

- Its **Multi-Pipeline Agreement (MPA)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **Dynamic Membership Reconfiguration (DMR)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **Self-Evolving Adaptation (SEA)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

## Results reported in the paper

> TLA+ formal verification and theoretical analysis prove that Evolv-BFT preserves safety and liveness.
>
> On Amazon EC2 with 1,000 nodes, Evolv-BFT achieves 320 ktx/s, exceeding 3.1× and 4.5× the throughput of Ladon (EuroSys 2025) and Bullshark (CCS 2022), while sustaining consensus under 33% membership changes.
>
> On V2X-Sim, an autonomous-driving multi-agent collaboration platform, our Evolv-BFT-based Proactive Defense (EPD) framework restores performance (`mAP@0.5`) from 2.3% to the benign ceiling of 82.4%.

The wide-area benchmark reached **318.1 ktx/s** (about **320,000 transactions per second**) with 1,000 validators and ten pipelines. A separate trial tested **33% membership replacement** with 100 validators and four pipelines.

## Run the prototype

Install **Go 1.25+** and **Python 3.10+**. Run the following command from the repository root. On Windows, use `python` in place of `python3` throughout this guide.

```sh
python3 deploy/run_local_cluster.py
```

By default, the [local runner](deploy/run_local_cluster.py) builds the Go executable and starts **four nodes with two pipelines** on one machine. The nodes use fixed membership and deterministic test keys. They listen only on `127.0.0.1` (ports 8080–8083 and 9000–9003). The first build may download Go modules.

**Expected output**

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

The runner [checks the first complete round](deploy/run_local_cluster.py#L118). Each block must contain at least one submitted transaction. All four nodes must report the same block hashes, executor receipt digests and counts of matching transactions at each rank.

**Inspect the run.** Open `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json`.

1. Check `confirmed_round` for pipeline 0 at rank 2 and pipeline 1 at rank 3. Transaction counts can vary between runs.
2. Use `artifacts.node_logs` to find the run directory. For node 0, compare the `acked` entries in `data/node-0/orderer/state.jsonl` with the `committed` receipts in `data/node-0/executor/receipts.jsonl` and `data/node-0/application/receipts.jsonl`. Match by rank and block hash. The executor receipt links to the application receipt through `application_receipt_digest`.

The runner stops the nodes on exit and returns a nonzero status on failure. Use `--keep` to inspect a successful cluster until you press Ctrl+C. If a run fails, check `error_detail` and `artifacts.stderr`. Use `--check-secs 60` for longer deadlines or `--base-port 18080 --http-base 19000` if the default ports are busy.

## Notation and code

The implementation calls a pipeline an `instance` or `lane`. With two pipelines starting at height 1, the first two ranks are $2 \times 1 + 0 = 2$ and $2 \times 1 + 1 = 3$.

The paper uses $S_t$ for the protocol state at adaptation interval $t$. The links below point to the records and checks for each concept.

| Paper notation | Meaning | Where to look |
| --- | --- | --- |
| $K$, $j$, $h$ | Pipeline count, zero-based pipeline index and local block height | [`ExpectedGlobalRank`](src/evolvbft/types/rank_authority.go#L18) takes `localHeight`, `instanceID` and `numInstances` in that order. |
| $r = Kh + j$ | Global rank | [`SubmitCommitted`](src/evolvbft/consensus/hotstuff/orderer.go#L560) checks rank coordinates. [`NextDelivery`](src/evolvbft/consensus/hotstuff/orderer.go#L639) delivers blocks in rank order. |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$ | The demo uses four equal-weight validators and a fault bound of one. [`NewValidatorSet`](src/evolvbft/types/types.go#L1046) requires more than two thirds of the voting power, giving three votes here. |
| $\kappa_t$, $\mathcal V_t$, $\mathcal L_t$ | Configuration, validators and authorized primaries at interval $t$ | [`InstalledConfiguration`](src/evolvbft/consensus/reconfig/activation.go#L468) records the membership. The [consensus engine](src/evolvbft/consensus/hotstuff/engine.go#L3589) resolves eligible primaries. |
| $H_t$, $R_t$ | Executed prefix and receipts | [`InspectOwnPrefix`](src/evolvbft/consensus/hotstuff/own_prefix.go#L45) checks [executor](src/evolvbft/consensus/hotstuff/executor_store.go#L391) and [application](src/evolvbft/consensus/hotstuff/executor_store.go#L110) receipts against ordered positions. |
| $Q_t$ | Requests and outstanding service obligations | The [transaction queue](src/evolvbft/consensus/mempool/mempool.go#L44) holds pending inputs. [Batch results](src/evolvbft/consensus/hotstuff/batch_completion.go#L97) record request identities and outcomes. |
| $\nu_t$, $z_t$ | Policy version and scores after exploration | [`Explain`](src/evolvbft/adaptive/additive_policy_v1.go#L82) computes feature contributions and the base score. [`MapPositiveParameterV1`](src/evolvbft/adaptive/additive_policy_v1.go#L188) takes a score after exploration. |
| $o_t$, $u_t$, $a$ | Observation, raw suggestion and governed action | [`Controller.Tick`](src/evolvbft/adaptive/controller.go#L289) applies governance and guardrails, then runs [membership checks](src/evolvbft/adaptive/safety.go#L157) when configured. The [effects journal](src/evolvbft/adaptive/effects_v1.go#L280) records the raw and checked actions separately. |

## Build and test

Run these commands from the repository root to build the node separately and run the short Go test suite.

```sh
go -C src build -o ../build/ ./cmd/evolvbft
go -C src test ./... -short -count=1
```

### Focused checks

The local demo keeps membership fixed. Run the following tests individually to inspect ordering, recovery and adaptation.

- **MPA** rejects [invalid rank coordinates](src/evolvbft/types/rank_authority_test.go#L8).
- **DMR** keeps [voting disabled during recovery](src/evolvbft/consensus/reconfig/coordinator_test.go#L795).
- **SEA** replays [a policy score and its feature contributions](src/evolvbft/adaptive/additive_policy_v1_test.go#L19) and checks that [trust estimates cannot lower the certified fault bound](src/evolvbft/adaptive/safety_hardening_test.go#L9).

```sh
go -C src test ./evolvbft/types -run '^TestGlobalRankAuthorityValidatesBijectionAndBounds$' -count=1
go -C src test ./evolvbft/consensus/reconfig -run '^TestCertifiedActivationCoordinatorRecoveryCompletionKeepsReleaseFenced$' -count=1
go -C src test ./evolvbft/adaptive -run '^TestAdditiveV1PaperExampleAndExactReplay$' -count=1
go -C src test ./evolvbft/adaptive -run '^TestTrustEstimateCannotLowerCertifiedFaultBudget$' -count=1
```

## Bounded model checking

The [eight TLA+ models](tla/models/) cover the bounded checks in the supplementary material. Install Java and download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). Replace the example path with the downloaded file.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

The last line should read `36/36 cases matched their expected outcomes.` The [reference results](tla/results.csv) cover **13 positive checks, 19 negative controls and 4 reachability witnesses**. The [model guide](tla/README.md#read-the-results) explains the expected counterexamples and [bounds](tla/README.md#model-scope).

## Performance tools

The following tools estimate throughput for 1,000 logical identities. The scale simulator uses a latency model. The control-plane test times local operations in a single process.

| Tool | How to interpret the output |
| --- | --- |
| [Scale simulator](src/evolvbft/benchmark/scale_1k_bench.go#L28) | The default model credits one batch per pipeline per round. The batch size of 4,352 transactions was calibrated to the paper's reported rate of about 320,000 transactions per second with ten pipelines. |
| [Control-plane test](src/evolvbft/integration/e2e_1000node_throughput_test.go) | The test generates events for 50 epochs. Both rates assume 8,192 transactions per batch. The model divides by a fixed 26 ms interval. The local projection divides by the median epoch time (`epoch_p50_ms`). |

## Repository structure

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
