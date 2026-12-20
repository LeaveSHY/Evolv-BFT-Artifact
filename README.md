# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[🚀 Quick start](#run-the-prototype) · [🧪 Protocol checks](#build-and-test) · [🔍 TLA+](#bounded-model-checking) · [📄 Paper results](#results-reported-in-the-paper) · [🧭 Notation](#notation-and-code) · [📂 Code](#repository-structure)

As agents join or leave a collaboration, mobile Byzantine adversaries can shift their attacks from one agent to another. **Evolv-BFT** is a self-evolving Byzantine fault-tolerant (BFT) protocol for multi-agent collaboration.

- Its **[Multi-Pipeline Agreement (MPA)](src/evolvbft/consensus/hotstuff/)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **[Dynamic Membership Reconfiguration (DMR)](src/evolvbft/consensus/reconfig/)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **[Self-Evolving Adaptation (SEA)](src/evolvbft/adaptive/)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

## Run the prototype

Install **Go 1.25+**, **Python 3.10+** and **Git**. On Windows, replace `python3` with `python`.

```sh
git clone --branch prototype --single-branch https://github.com/LeaveSHY/Evolv-BFT-Artifact.git
cd Evolv-BFT-Artifact
python3 deploy/check_prototype.py
```

The [quick start](deploy/check_prototype.py) runs six protocol checks, builds the Go prototype and starts a local cluster with four validators, two pipelines and fixed membership. The first build may download Go modules.

**✅ Expected confirmation**

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

The [cluster check](deploy/run_local_cluster.py#L118) compares the first complete round across all four nodes. Each block must include at least one submitted transaction. Its hash, execution receipt digest and count of matching transactions must agree across nodes.

<details>
<summary>🔎 Trace a block from ordering to execution</summary>

Open `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json`. Under `confirmed_round`, find rank 2 on pipeline 0 or rank 3 on pipeline 1. Use `artifacts.node_logs` to locate the run directory.

Follow the same rank and block hash through these files under `data/node-0/`.

| File | What to match |
| --- | --- |
| `orderer/state.jsonl` | The `acked` record's `executor_receipt_digest` matches the executor's `receipt_digest`. |
| `executor/receipts.jsonl` | The `committed` receipt's `application_receipt_digest` matches the application's `receipt_digest`. |
| `application/receipts.jsonl` | The application and executor receipts agree on `post_state_root`. |

</details>

<details>
<summary>🔧 Cluster options and troubleshooting</summary>

Run `python3 deploy/run_local_cluster.py` for the cluster alone. It uses deterministic test keys and binds only to `127.0.0.1`. The runner stops the nodes on exit.

- **Ports in use** — add `--base-port 18080 --http-base 19000` to change the default ranges of 8080–8083 and 9000–9003.
- **Confirmation timeout** — add `--check-secs 60` to extend the 30-second deadline.
- **Live inspection** — add `--keep` and press Ctrl+C when finished.
- **Startup failure** — inspect `error_detail`, `artifacts.stderr` and `artifacts.node_logs` in the summary.

</details>

## Build and test

| Mechanism | Go implementation | What the six quick-start tests check |
| --- | --- | --- |
| **MPA** | [Global ordering](src/evolvbft/consensus/hotstuff/orderer.go#L560) | With five pipelines, height 3 on pipeline 2 maps to [rank 17](src/evolvbft/types/rank_authority_test.go#L8). Invalid coordinates and mismatched ranks are rejected. |
| **DMR** | [Successor installation](src/evolvbft/consensus/reconfig/coordinator.go#L1059) and [recovery](src/evolvbft/consensus/reconfig/coordinator.go#L1877) | Recovery installs the [same successor on every pipeline](src/evolvbft/consensus/reconfig/coordinator_test.go#L835) and [keeps voting disabled](src/evolvbft/consensus/reconfig/coordinator_test.go#L795) until reconciliation completes. |
| **SEA** | [Policy controller](src/evolvbft/adaptive/controller.go#L289) and [membership checks](src/evolvbft/adaptive/safety.go#L157) | Reloading a policy reproduces [its score of 0.25 and each feature contribution](src/evolvbft/adaptive/additive_policy_v1_test.go#L19). The controller [raises a proposed committee size of 3 to 4](src/evolvbft/adaptive/controller_test.go#L117). Trust estimates [cannot lower the certified fault bound](src/evolvbft/adaptive/safety_hardening_test.go#L9). |

Build the node and run the short Go test suite from the repository root.

```sh
go -C src build -o ../build/ ./cmd/evolvbft
go -C src test ./... -short -count=1
```

## Bounded model checking

The [eight TLA+ models](tla/models/) check selected safety and progress properties under the [model bounds and fairness assumptions](tla/README.md#model-scope). Install Java and download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). Substitute the path to the downloaded file below.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

**✅ Expected summary** · `36/36 cases matched their expected outcomes.`

The [results](tla/results.csv) cover **13 positive checks, 19 negative controls and 4 reachability witnesses**. The [model guide](tla/README.md#run-the-checks) walks through a check and its negative control, then [maps all eight models to the supplementary table](tla/README.md#correspondence-with-the-supplementary-table).

## Results reported in the paper

> TLA+ formal verification and theoretical analysis prove that Evolv-BFT preserves safety and liveness.
>
> On Amazon EC2 with 1,000 nodes, Evolv-BFT achieves 320 ktx/s, exceeding 3.1× and 4.5× the throughput of Ladon (EuroSys 2025) and Bullshark (CCS 2022), while sustaining consensus under 33% membership changes.
>
> On V2X-Sim, an autonomous-driving multi-agent collaboration platform, our Evolv-BFT-based Proactive Defense (EPD) framework restores performance (`mAP@0.5`) from 2.3% to the benign ceiling of 82.4%.

The throughput benchmark used **1,000 validators and ten pipelines**. A separate four-pipeline trial replaced **33 of 100 validators**. The V2X-Sim result averages three runs of 30 frames each, with one of six vehicles sending spoofed reports.

## Notation and code

The code calls a pipeline an `instance` or `lane`. With $K$ pipelines, a block at height $h$ on pipeline $j$ has global rank $r = Kh + j$. In the demo, $K = 2$ and $h = 1$, so pipelines 0 and 1 start at ranks 2 and 3.

| Paper notation | Meaning | Implementation |
| --- | --- | --- |
| $K$, $j$, $h$ | Pipeline count, zero-based pipeline index and local height | [`ExpectedGlobalRank`](src/evolvbft/types/rank_authority.go#L18) takes the arguments in the order $h, j, K$. |
| $r$ | Global rank | [`SubmitCommitted`](src/evolvbft/consensus/hotstuff/orderer.go#L560) validates coordinates. [`NextDelivery`](src/evolvbft/consensus/hotstuff/orderer.go#L639) delivers blocks in order. |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$ | [`NewValidatorSet`](src/evolvbft/types/types.go#L1046) requires more than two thirds of the active voting power. In the demo, four equal-weight validators and a fault bound of one give a quorum of three. |

<details>
<summary>🧭 Protocol state, receipts and policy decisions</summary>

At adaptation interval $t$, the paper uses $S_t$ for a projection of the protocol state.

| Paper notation | Meaning | Where to look |
| --- | --- | --- |
| $\kappa_t$, $\mathcal V_t$, $\mathcal L_t$ | Configuration, validators and authorized primaries at interval $t$ | [`InstalledConfiguration`](src/evolvbft/consensus/reconfig/activation.go#L468) records the membership. The [consensus engine](src/evolvbft/consensus/hotstuff/engine.go#L3589) resolves eligible primaries. |
| $H_t$, $R_t$ | Executed prefix and receipts | [`InspectOwnPrefix`](src/evolvbft/consensus/hotstuff/own_prefix.go#L45) checks [executor](src/evolvbft/consensus/hotstuff/executor_store.go#L391) and [application](src/evolvbft/consensus/hotstuff/executor_store.go#L110) receipts against ordered positions. |
| $Q_t$ | Requests and outstanding service obligations | The [transaction queue](src/evolvbft/consensus/mempool/mempool.go#L44) holds pending inputs. [Batch results](src/evolvbft/consensus/hotstuff/batch_completion.go#L97) record request identities and outcomes. |
| $\nu_t$, $z_t$ | Policy version and scores after exploration | [`Explain`](src/evolvbft/adaptive/additive_policy_v1.go#L82) computes feature contributions and the base score. [`MapPositiveParameterV1`](src/evolvbft/adaptive/additive_policy_v1.go#L188) takes a score after exploration. |
| $o_t$, $u_t$, $a$ | Observation, raw suggestion and governed action | [`Controller.Tick`](src/evolvbft/adaptive/controller.go#L289) applies governance and guardrails, then runs [membership checks](src/evolvbft/adaptive/safety.go#L157) when configured. The [effects journal](src/evolvbft/adaptive/effects_v1.go#L280) records the raw and checked actions separately. |

</details>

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
