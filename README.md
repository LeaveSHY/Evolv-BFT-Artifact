# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[🚀 Quick start](#run-the-prototype) · [🧪 Protocol checks](#build-and-test) · [🧭 Notation](#notation-and-code) · [🔍 TLA+](#bounded-model-checking) · [📄 Paper results](#results-reported-in-the-paper) · [📂 Repository](#repository-structure)

Evolv-BFT is a self-evolving Byzantine fault-tolerant (BFT) protocol for multi-agent collaboration. As agents join or leave, a mobile Byzantine adversary can shift its attacks from one agent to another.

- Its **Multi-Pipeline Agreement (MPA)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **Dynamic Membership Reconfiguration (DMR)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **Self-Evolving Adaptation (SEA)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

This repository contains the **Go consensus prototype**, [six focused protocol checks](#build-and-test) and [eight bounded TLA+ models](tla/README.md).

## Run the prototype

Install **Go 1.25+**, **Python 3.10+** and **Git**. On Windows, use `python` in place of `python3`. The first build may download Go modules.

```sh
git clone --branch prototype --single-branch https://github.com/LeaveSHY/Evolv-BFT-Artifact.git
cd Evolv-BFT-Artifact
python3 deploy/check_prototype.py
```

The [runner](deploy/check_prototype.py) checks the network test setup, runs six protocol tests and starts a local cluster. By default, four validators process transactions on two pipelines with fixed membership.

**✅ Expected confirmation**

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

For each block in the first complete round, the [cluster runner](deploy/run_local_cluster.py#L118) checks that all four nodes agree on the block hash, execution receipt digest and count of submitted transactions included in the block. It requires at least one matching transaction per block.

<details>
<summary>🔎 Inspect the ordered blocks and execution receipts</summary>

Open `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json`. The `confirmed_round` array lists pipeline 0 at rank 2 and pipeline 1 at rank 3. Transaction counts vary by run.

Use `artifacts.node_logs` to locate the run directory. Under `data/node-0/`, match the entries below by rank and block hash.

| File | What to check |
| --- | --- |
| `orderer/state.jsonl` | Each `acked` entry references an executor receipt by `executor_receipt_digest`. |
| `executor/receipts.jsonl` | Each `committed` receipt links to the application receipt through `application_receipt_digest`. |
| `application/receipts.jsonl` | The `committed` receipt and the executor receipt have the same `post_state_root`. |

</details>

<details>
<summary>🔧 Run the cluster separately or troubleshoot a failed run</summary>

Run `python3 deploy/run_local_cluster.py` for the cluster alone. It uses deterministic test keys and binds only to `127.0.0.1`. The runner stops the nodes on exit.

- **Ports in use** — add `--base-port 18080 --http-base 19000` to change the default ranges of 8080–8083 and 9000–9003.
- **Confirmation timeout** — add `--check-secs 60` to extend the default 30-second deadline.
- **Inspect a live cluster** — add `--keep` and press Ctrl+C when finished.
- **Cluster startup failure** — check `error_detail` and follow `artifacts.stderr` and `artifacts.node_logs` in the summary.

</details>

## Build and test

Each link opens the corresponding Go test. The demo checks ordering and execution with fixed membership. The tests also cover reconfiguration and adaptation.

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

The paper uses $S_t$ for a projection of the protocol state at adaptation interval $t$. The table links each quantity to its implementation or to the records used to inspect it.

| Paper notation | Meaning | Where to look |
| --- | --- | --- |
| $K$, $j$, $h$ | Pipeline count, zero-based pipeline index and local block height | [`ExpectedGlobalRank`](src/evolvbft/types/rank_authority.go#L18) takes `localHeight`, `instanceID` and `numInstances` in that order. |
| $r = Kh + j$ | Global rank | [`SubmitCommitted`](src/evolvbft/consensus/hotstuff/orderer.go#L560) checks rank coordinates. [`NextDelivery`](src/evolvbft/consensus/hotstuff/orderer.go#L639) delivers blocks in rank order. |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$ | In the demo, four equal-weight validators tolerate one fault. [`NewValidatorSet`](src/evolvbft/types/types.go#L1046) requires more than two thirds of the voting power, so the demo requires three votes. |
| $\kappa_t$, $\mathcal V_t$, $\mathcal L_t$ | Configuration, validators and authorized primaries at interval $t$ | [`InstalledConfiguration`](src/evolvbft/consensus/reconfig/activation.go#L468) records the membership. The [consensus engine](src/evolvbft/consensus/hotstuff/engine.go#L3589) resolves eligible primaries. |
| $H_t$, $R_t$ | Executed prefix and receipts | [`InspectOwnPrefix`](src/evolvbft/consensus/hotstuff/own_prefix.go#L45) checks [executor](src/evolvbft/consensus/hotstuff/executor_store.go#L391) and [application](src/evolvbft/consensus/hotstuff/executor_store.go#L110) receipts against ordered positions. |
| $Q_t$ | Requests and outstanding service obligations | The [transaction queue](src/evolvbft/consensus/mempool/mempool.go#L44) holds pending inputs. [Batch results](src/evolvbft/consensus/hotstuff/batch_completion.go#L97) record request identities and outcomes. |
| $\nu_t$, $z_t$ | Policy version and scores after exploration | [`Explain`](src/evolvbft/adaptive/additive_policy_v1.go#L82) computes feature contributions and the base score. [`MapPositiveParameterV1`](src/evolvbft/adaptive/additive_policy_v1.go#L188) takes a score after exploration. |
| $o_t$, $u_t$, $a$ | Observation, raw suggestion and governed action | [`Controller.Tick`](src/evolvbft/adaptive/controller.go#L289) applies governance and guardrails, then runs [membership checks](src/evolvbft/adaptive/safety.go#L157) when configured. The [effects journal](src/evolvbft/adaptive/effects_v1.go#L280) records the raw and checked actions separately. |

## Bounded model checking

The [eight TLA+ models](tla/models/) check selected safety and progress properties under the [bounds and fairness assumptions](tla/README.md#model-scope) in the supplementary material. Install Java and download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). Replace the example path with the downloaded file.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

**Expected summary** · `36/36 cases matched their expected outcomes.`

The [reference results](tla/results.csv) include **13 positive checks, 19 negative controls and 4 reachability witnesses**. The [model guide](tla/README.md#read-the-results) explains why some cases produce counterexamples. [Compare the state counts with the supplementary table](tla/README.md#correspondence-with-the-supplementary-table).

## Results reported in the paper

> TLA+ formal verification and theoretical analysis prove that Evolv-BFT preserves safety and liveness.
>
> On Amazon EC2 with 1,000 nodes, Evolv-BFT achieves 320 ktx/s, exceeding 3.1× and 4.5× the throughput of Ladon (EuroSys 2025) and Bullshark (CCS 2022), while sustaining consensus under 33% membership changes.
>
> On V2X-Sim, an autonomous-driving multi-agent collaboration platform, our Evolv-BFT-based Proactive Defense (EPD) framework restores performance (`mAP@0.5`) from 2.3% to the benign ceiling of 82.4%.

The paper reports throughput for **1,000 validators and ten pipelines** and tests **33% membership replacement** separately with **100 validators and four pipelines**. The commands in this guide run the local consensus prototype and bounded checks. Reproducing the full Amazon EC2 and V2X-Sim experiments requires separate workloads and infrastructure.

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
