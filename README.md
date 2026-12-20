# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[🚀 Quick start](#run-the-prototype) · [🧪 Protocol checks](#build-and-test) · [🔍 TLA+](#bounded-model-checking) · [📄 Paper results](#results-reported-in-the-paper) · [🧭 Notation](#notation-and-code) · [📂 Code](#repository-structure)

Byzantine Fault Tolerant (BFT) protocols help establish trust for multi-agent collaboration in many domains such as autonomous driving and embodied AI.
However, as agents participate dynamically, mobile Byzantine adversaries can shift attacks to corrupt different agents, threatening collaboration.
Unfortunately, existing protocols typically rely on static settings that cannot adapt to evolving mobile Byzantine adversaries and dynamic environments.

To solve these challenges, we propose **Evolv-BFT**, a self-evolving BFT protocol with high performance.

- Its **[Multi-Pipeline Agreement (MPA)](src/evolvbft/consensus/mpa/)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **[Dynamic Membership Reconfiguration (DMR)](src/evolvbft/consensus/dmr/)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **[Self-Evolving Adaptation (SEA)](src/evolvbft/sea/)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

The end-to-end architecture follows **MPA → DMR → SEA → EPD**. The paper's application-layer **Evolv-BFT-based Proactive Defense (EPD)** framework uses the ordered and authenticated outputs of the protocol components.

## Run the prototype

Install **Go 1.25+**, **Python 3.10+** and **Git**. On Windows, replace `python3` with `python`.

```sh
git clone --branch prototype --single-branch https://github.com/LeaveSHY/Evolv-BFT-Artifact.git
cd Evolv-BFT-Artifact
python3 deploy/check_prototype.py
```

The default command runs one network-fixture guard and seven protocol checks, builds the Go prototype and starts a local cluster with four validators, two pipelines and fixed membership. The first build may download Go modules. To run the eight checks without starting the local cluster, use:

```sh
python3 deploy/check_prototype.py --checks-only
```

**✅ Expected confirmation**

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

The [cluster check](deploy/run_local_cluster.py#L118) compares the first complete round across all four nodes. Each block must include at least one submitted transaction. Its hash, execution receipt digest and count of matching transactions must agree across nodes.

<details>
<summary>🔎 Trace a block from ordering to execution</summary>

After a successful run, `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json` is created in the local checkout. Under `confirmed_round`, find rank 2 on pipeline 0 or rank 3 on pipeline 1. Use `artifacts.node_logs` to locate the run directory.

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
- **Startup failure** — inspect `error_detail`, `artifacts.stderr` and `artifacts.node_logs` in the generated summary.

</details>

## Build and test

| Mechanism | Go implementation | What the seven protocol checks verify |
| --- | --- | --- |
| **MPA** | [Global ordering](src/evolvbft/consensus/mpa/orderer.go#L560) | [Rank validation](src/evolvbft/types/rank_authority_test.go#L8) rejects invalid coordinates. Blocks arriving in the order 3, 2, 4, 5 are [delivered in the order 2, 3, 4, 5](src/evolvbft/consensus/mpa/orderer_test.go#L10). |
| **DMR** | [Successor installation](src/evolvbft/consensus/dmr/coordinator.go#L1052) and [recovery](src/evolvbft/consensus/dmr/coordinator.go#L1877) | Recovery installs the [same successor on every pipeline](src/evolvbft/consensus/dmr/coordinator_test.go#L835) and [keeps voting disabled](src/evolvbft/consensus/dmr/coordinator_test.go#L795) until reconciliation completes. |
| **SEA** | [Policy controller](src/evolvbft/sea/controller.go#L289) and [membership checks](src/evolvbft/sea/safety.go#L157) | Reloading a policy reproduces [its score of 0.25 and each feature contribution](src/evolvbft/sea/additive_policy_v1_test.go#L19). The controller [raises a proposed committee size of 3 to 4](src/evolvbft/sea/controller_test.go#L117). Trust estimates [cannot lower the certified fault bound](src/evolvbft/sea/safety_hardening_test.go#L9). |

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

| Metric | Meaning |
| --- | --- |
| `ktx/s` | Thousand transactions per second. |
| `mAP@0.5` | Mean average precision at an intersection-over-union threshold of 0.5. |

The reported Amazon EC2 measurement used **1,000 nodes and ten pipelines**. The membership-change measurement used four pipelines and replaced **33 of 100 members**. The V2X-Sim measurement averages three runs of 30 frames, with one of six vehicles sending spoofed reports.

## Notation and code

With $K$ pipelines, a block at height $h$ on pipeline $j$ has global rank $r = Kh + j$. Here, $K$ is the number of pipelines, $h$ is the zero-based local height and $j$ is the zero-based pipeline index. In the demo, $K = 2$ and $h = 1$, so pipelines 0 and 1 start at ranks 2 and 3.

At adaptation interval $t$, $S_t$ denotes the protocol-state projection used by SEA. An authenticated observation $o_t$ produces a raw suggestion, and MPA/DMR governs whether that suggestion can become an action:

$$
\widetilde a_t = \pi_{\theta_{\nu_t}}(o_t),
\qquad
(a_t,\chi_t) = \operatorname{Cert}_{\mathrm{MPA/DMR}}(S_t,\widetilde a_t).
$$

Here, $\nu_t$ is the SEA policy version and $\chi_t \in \{0,1\}$ records certification. Only a suggestion with $\chi_t = 1$ enters protocol ordering, installation and execution.

| Paper notation | Meaning | Implementation |
| --- | --- | --- |
| $K$, $j$, $h$ | Pipeline count, zero-based pipeline index and local height | [`ExpectedGlobalRank`](src/evolvbft/types/rank_authority.go#L18) takes the arguments in the order $h, j, K$. |
| $r$ | Global rank | [`SubmitCommitted`](src/evolvbft/consensus/mpa/orderer.go#L560) validates coordinates. [`NextDelivery`](src/evolvbft/consensus/mpa/orderer.go#L639) delivers blocks in order. |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$ | [`NewValidatorSet`](src/evolvbft/types/types.go#L1046) requires more than two thirds of the active voting power. In the demo, four equal-weight validators and a fault bound of one give a quorum of three. |

<details>
<summary>🧭 Protocol state, receipts and policy decisions</summary>

| Paper notation | Meaning | Where to look |
| --- | --- | --- |
| $S_t$ | Protocol-state projection at adaptation interval $t$ | [`Controller.Tick`](src/evolvbft/sea/controller.go#L289) reads authenticated observations and records the governed result. |
| $\kappa_t$, $\mathcal V_t$, $\mathcal L_t$ | Configuration, validators and authorized primaries at interval $t$ | [`InstalledConfiguration`](src/evolvbft/consensus/dmr/activation.go#L469) records the membership. The [MPA engine](src/evolvbft/consensus/mpa/engine.go#L3591) resolves eligible primaries. |
| $H_t$, $R_t$ | Executed prefix and receipts | [`InspectOwnPrefix`](src/evolvbft/consensus/mpa/own_prefix.go#L45) checks [executor](src/evolvbft/consensus/mpa/executor_store.go#L391) and [application](src/evolvbft/consensus/mpa/executor_store.go#L110) receipts against ordered positions. |
| $Q_t$ | Requests and outstanding service obligations | The [transaction queue](src/evolvbft/consensus/mempool/mempool.go#L44) holds pending inputs. [Batch results](src/evolvbft/consensus/mpa/batch_completion.go#L97) record request identities and outcomes. |
| $\nu_t$, $z_t$ | Policy version and scores after exploration | [`Explain`](src/evolvbft/sea/additive_policy_v1.go#L82) computes feature contributions and the base score. [`MapPositiveParameterV1`](src/evolvbft/sea/additive_policy_v1.go#L188) takes a score after exploration. |
| $o_t$, $u_t$, $a$ | Observation, raw suggestion and governed action | [`Controller.Tick`](src/evolvbft/sea/controller.go#L289) applies governance and guardrails, then runs [membership checks](src/evolvbft/sea/safety.go#L157) when configured. The [effects journal](src/evolvbft/sea/effects_v1.go#L280) records the raw and checked actions separately. |

</details>

## Repository structure

| Path | Contents |
| --- | --- |
| [`src/cmd/evolvbft/`](src/cmd/evolvbft/) | Node startup, transaction submission and runtime integration |
| [`src/cmd/evolvbft-genesis/`](src/cmd/evolvbft-genesis/) | Initial membership, identities and pipeline configuration |
| [`src/evolvbft/consensus/mpa/`](src/evolvbft/consensus/mpa/) | MPA proposals, voting, global ordering and execution receipts |
| [`src/evolvbft/consensus/dmr/`](src/evolvbft/consensus/dmr/) | DMR handover, configuration activation and recovery |
| [`src/evolvbft/sea/`](src/evolvbft/sea/) | SEA observations, policy decisions, safety checks and feedback |
| [`src/evolvbft/bootstrap/`](src/evolvbft/bootstrap/) | Runtime configuration, identities and deployment certificates |
| [`src/evolvbft/network/`](src/evolvbft/network/) | In-process and libp2p transport adapters |
| [`src/evolvbft/types/`](src/evolvbft/types/) | Blocks, votes, certificates, ranks and state-sync types |
| [`src/evolvbft/integration/`](src/evolvbft/integration/) | Protocol integration scenarios and in-process tests |
| [`deploy/`](deploy/) | Prototype checks, local cluster runner and configuration generator |
| [`tla/`](tla/) | Bounded protocol models, configurations, runner and checked results |
