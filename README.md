# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[🚀 Quick start](#run-the-prototype) · [🧪 Protocol checks](#build-and-test) · [🧭 Notation](#notation-and-code) · [🔍 TLA+](#bounded-model-checking) · [📄 Paper results](#results-reported-in-the-paper) · [📂 Repository](#repository-structure)

Evolv-BFT is a self-evolving Byzantine fault-tolerant (BFT) protocol for multi-agent collaboration. A mobile Byzantine adversary can switch targets as agents join or leave. This repository provides the Go consensus prototype, protocol tests and eight bounded TLA+ models.

- Its **Multi-Pipeline Agreement (MPA)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **Dynamic Membership Reconfiguration (DMR)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **Self-Evolving Adaptation (SEA)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

## Run the prototype

Install **Go 1.25+** and **Python 3.10+**. From the repository root, run the [prototype checks](deploy/check_prototype.py). On Windows, use `python` in place of `python3`.

```sh
python3 deploy/check_prototype.py
```

The command checks that network tests use isolated fixtures and then runs six protocol tests. It then builds the Go binaries, starts four validators on two pipelines and submits transactions. The first build may download Go modules. A successful run ends with the following confirmation and a path to the run summary.

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

The [local demo](deploy/run_local_cluster.py#L118) checks the first complete round. Every node must agree on the block hash, execution receipt digest and number of matching transactions at each rank. Each block must contain at least one transaction submitted during the run.

<details>
<summary>Inspect receipts or run the cluster separately</summary>

Open `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json`. The `confirmed_round` array lists pipeline 0 at rank 2 and pipeline 1 at rank 3. Transaction counts vary by run.

Follow `artifacts.node_logs` to the run directory. Under `data/node-0/`, match the `acked` entries in `orderer/state.jsonl` to the `committed` entries in `executor/receipts.jsonl` and `application/receipts.jsonl` by rank and block hash. The executor receipt links to the application receipt through `application_receipt_digest`.

Run `python3 deploy/run_local_cluster.py` for the cluster alone. It uses fixed membership, deterministic test keys and loopback ports 8080–8083 and 9000–9003. Use `--base-port 18080 --http-base 19000` if the ports are busy, `--check-secs 60` for a longer deadline or `--keep` to inspect a successful run before shutdown.

</details>

## Build and test

The six checks exercise protocol rules separately from the fixed-membership demo.

| Component | What the tests check |
| --- | --- |
| **MPA** | [Global ordering](src/evolvbft/types/rank_authority_test.go#L8) rejects invalid pipeline indices and ranks. |
| **DMR** | [Recovery](src/evolvbft/consensus/reconfig/coordinator_test.go#L835) restores the successor configuration across pipelines. [Voting stays disabled](src/evolvbft/consensus/reconfig/coordinator_test.go#L795) until recovery completes. |
| **SEA** | The tests cover [replaying a score and its feature contributions](src/evolvbft/adaptive/additive_policy_v1_test.go#L19), [constraining a proposed action](src/evolvbft/adaptive/controller_test.go#L117) and [preserving the certified fault bound](src/evolvbft/adaptive/safety_hardening_test.go#L9). |

Use these commands to build the node separately and run the short Go test suite.

```sh
go -C src build -o ../build/ ./cmd/evolvbft
go -C src test ./... -short -count=1
```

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

## Bounded model checking

The [eight TLA+ models](tla/models/) cover the bounded checks in the supplementary material. Install Java and download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). Replace the example path with the downloaded file.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

The last line should read `36/36 cases matched their expected outcomes.` The [reference results](tla/results.csv) cover **13 positive checks, 19 negative controls and 4 reachability witnesses**. The [model guide](tla/README.md#read-the-results) explains the expected counterexamples and [bounds](tla/README.md#model-scope).

## Results reported in the paper

> TLA+ formal verification and theoretical analysis prove that Evolv-BFT preserves safety and liveness.
>
> On Amazon EC2 with 1,000 nodes, Evolv-BFT achieves 320 ktx/s, exceeding 3.1× and 4.5× the throughput of Ladon (EuroSys 2025) and Bullshark (CCS 2022), while sustaining consensus under 33% membership changes.
>
> On V2X-Sim, an autonomous-driving multi-agent collaboration platform, our Evolv-BFT-based Proactive Defense (EPD) framework restores performance (`mAP@0.5`) from 2.3% to the benign ceiling of 82.4%.

The throughput benchmark used **1,000 validators and ten pipelines**. The **33% membership replacement** trial used **100 validators and four pipelines**. The local checks exercise the consensus prototype. The full Amazon EC2 and V2X-Sim experiments are outside the scope of this release.

## Repository structure

| Path | Contents |
| --- | --- |
| [`src/cmd/evolvbft/`](src/cmd/evolvbft/) | Node startup, transaction submission and runtime integration |
| [`src/cmd/evolvbft-genesis/`](src/cmd/evolvbft-genesis/) | Initial membership, identities and pipeline configuration |
| [`src/evolvbft/consensus/hotstuff/`](src/evolvbft/consensus/hotstuff/) | MPA proposals, voting, global ordering and execution receipts |
| [`src/evolvbft/consensus/reconfig/`](src/evolvbft/consensus/reconfig/) | DMR handover, configuration activation and recovery |
| [`src/evolvbft/adaptive/`](src/evolvbft/adaptive/) | SEA observations, policy decisions, safety checks and feedback |
| [`src/evolvbft/benchmark/`](src/evolvbft/benchmark/) | [Optional local performance tools](src/evolvbft/benchmark/README.md) |
| [`src/evolvbft/integration/`](src/evolvbft/integration/) | Control-plane scenarios and in-process tests |
| [`deploy/`](deploy/) | Prototype checks, cluster runner and configuration generator |
| [`tla/`](tla/) | Bounded protocol models, configurations, runner and checked results |
