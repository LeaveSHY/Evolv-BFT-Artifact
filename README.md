# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[📄 Paper results](#results-reported-in-the-paper) · [🚀 Quick start](#run-the-prototype) · [🧪 Protocol tests](#build-and-test) · [🔍 TLA+](#bounded-model-checking) · [🧭 Notation](#notation-and-code) · [📂 Code map](#repository-structure)

Byzantine Fault Tolerant (BFT) protocols help establish trust for multi-agent collaboration in many domains such as autonomous driving and embodied AI.
However, as agents participate dynamically, mobile Byzantine adversaries can shift attacks to corrupt different agents, threatening collaboration.
Unfortunately, existing protocols typically rely on static settings that cannot adapt to evolving mobile Byzantine adversaries and dynamic environments.

We propose **Evolv-BFT**, a self-evolving BFT protocol with high performance.

- Its **[Multi-Pipeline Agreement (MPA)](src/evolvbft/consensus/mpa/)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **[Dynamic Membership Reconfiguration (DMR)](src/evolvbft/consensus/dmr/)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **[Self-Evolving Adaptation (SEA)](src/evolvbft/sea/)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

## Results reported in the paper

> TLA+ formal verification and theoretical analysis prove that Evolv-BFT preserves safety and liveness.
>
> On Amazon EC2 with 1,000 nodes, Evolv-BFT achieves **320 ktx/s**, exceeding **3.1×** and **4.5×** the throughput of Ladon (EuroSys 2025) and Bullshark (CCS 2022), while sustaining consensus under **33% membership changes**.
>
> On V2X-Sim, an autonomous-driving multi-agent collaboration platform, our Evolv-BFT-based Proactive Defense (EPD) framework restores performance (`mAP@0.5`) from **2.3%** to the benign ceiling of **82.4%**.

The throughput experiment used 1,000 validators and 10 pipelines. In a separate experiment with 4 pipelines, consensus continued as 33 of 100 validators were replaced.

`ktx/s` means thousands of transactions per second. `mAP@0.5` is mean average precision at an intersection-over-union threshold of 0.5.

## Run the prototype

Install **Go 1.25+**, **Python 3.10+** and **Git**. On Windows, replace `python3` with `python`.

```sh
git clone --branch prototype --single-branch https://github.com/LeaveSHY/Evolv-BFT-Artifact.git
cd Evolv-BFT-Artifact
python3 deploy/check_prototype.py
```

The command runs the [protocol tests](#build-and-test), builds the Go node and starts four local validators on two pipelines with fixed membership. The first build may download Go modules.

**✅ Successful run**

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

Each block in the first round must [contain a submitted transaction](deploy/run_local_cluster.py#L118). [All four validators](deploy/run_local_cluster.py#L197) must agree on the global rank, block hash, execution receipt digest and number of matching transactions for each block.

<details>
<summary>🔎 Trace a block from ordering to execution</summary>

Open `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json`. In `confirmed_round`, choose rank 2 (pipeline 0) or rank 3 (pipeline 1). The paths in `artifacts.node_logs` identify the run directory.

Follow the same rank and block hash through these files under `data/node-0/`.

| File | What to match |
| --- | --- |
| `orderer/state.jsonl` | The `acked` record's `executor_receipt_digest` matches the executor's `receipt_digest`. |
| `executor/receipts.jsonl` | The `committed` receipt's `application_receipt_digest` matches the application's `receipt_digest`. |
| `application/receipts.jsonl` | The `committed` application and executor receipts agree on `post_state_root`. |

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

To run the [network isolation check](src/evolvbft/network/libp2p/host_test.go#L242) and seven [protocol tests](deploy/check_prototype.py) without starting a cluster, run the following command from the repository root.

```sh
python3 deploy/check_prototype.py --checks-only
```

```text
PASS: protocol checks completed; local cluster skipped
```

| Mechanism | What the tests check |
| --- | --- |
| [MPA](src/evolvbft/consensus/mpa/) | The [rank check](src/evolvbft/types/rank_authority_test.go#L8) rejects invalid coordinates. The orderer [delivers blocks in order](src/evolvbft/consensus/mpa/orderer_test.go#L10) even when rank 3 arrives before rank 2. |
| [DMR](src/evolvbft/consensus/dmr/) | Recovery [installs the same successor on every pipeline](src/evolvbft/consensus/dmr/coordinator_test.go#L835) and [keeps voting disabled](src/evolvbft/consensus/dmr/coordinator_test.go#L795) until reconciliation completes. |
| [SEA](src/evolvbft/sea/) | The tests [replay a policy score and its feature contributions](src/evolvbft/sea/additive_policy_v1_test.go#L19), [enforce the minimum committee size](src/evolvbft/sea/controller_test.go#L117) and [preserve the certified fault bound](src/evolvbft/sea/safety_hardening_test.go#L9). |

Build the node and run the short Go test suite from the repository root.

```sh
go -C src build -o ../build/ ./cmd/evolvbft
go -C src test ./... -short -count=1
```

## Bounded model checking

The [eight TLA+ models](tla/README.md#model-scope) check safety and progress properties under the bounds and fairness assumptions of each configuration. Install Java, download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar) and substitute the path to the downloaded file.

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

```text
36/36 cases matched their expected outcomes.
```

The [results](tla/results.csv) include **13 positive checks**, **19 negative controls** that expose specific violations and **4 witnesses** that demonstrate reachability. The [model guide](tla/README.md#run-the-checks) shows how to reproduce a counterexample and [compare state counts with the supplementary material](tla/README.md#correspondence-with-the-supplementary-table).

## Notation and code

**Why does the first round have ranks 2 and 3?** With $K$ pipelines, the [global rank](src/evolvbft/types/rank_authority.go#L18) of a block at local height $h$ on pipeline $j$ is $r = Kh + j$. Pipeline indices start at zero. The first data blocks have height one. In the local run, $K = 2$, so the two blocks have ranks $2 \times 1 + 0 = 2$ and $2 \times 1 + 1 = 3$.

| Paper notation | Meaning | Where to look |
| --- | --- | --- |
| $r$ | Global rank across pipelines | [`SubmitCommitted`](src/evolvbft/consensus/mpa/orderer.go#L560) validates the rank. [`NextDelivery`](src/evolvbft/consensus/mpa/orderer.go#L639) waits for the next rank. |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$ | With four equal-weight validators and a fault bound of one, the local run requires [three votes](src/evolvbft/types/types.go#L1062). |
| $H_t$, $R_t$ | Executed prefix and receipts at adaptation interval $t$ | [`InspectOwnPrefix`](src/evolvbft/consensus/mpa/own_prefix.go#L45) checks [executor](src/evolvbft/consensus/mpa/executor_store.go#L391) and [application](src/evolvbft/consensus/mpa/executor_store.go#L110) receipts against ordered blocks. |
| $o_t$, $u_t$, $a$ | Authenticated observation, raw proposal and constrained action | [`Controller.Tick`](src/evolvbft/sea/controller.go#L289) checks the proposal. When enabled, the [effects journal](src/evolvbft/sea/effects_v1.go#L280) records the raw and checked actions separately. |

## Repository structure

| Path | Contents |
| --- | --- |
| [`src/cmd/evolvbft/`](src/cmd/evolvbft/) | Node startup, transaction submission and protocol integration |
| [`src/cmd/evolvbft-genesis/`](src/cmd/evolvbft-genesis/) | Initial membership, identities and pipeline configuration |
| [`src/evolvbft/consensus/mpa/`](src/evolvbft/consensus/mpa/) | MPA proposals, voting, global ordering and execution receipts |
| [`src/evolvbft/consensus/dmr/`](src/evolvbft/consensus/dmr/) | DMR handover, configuration activation and recovery |
| [`src/evolvbft/sea/`](src/evolvbft/sea/) | SEA observations, policy decisions, safety checks and feedback |
| [`src/evolvbft/bootstrap/`](src/evolvbft/bootstrap/) | Runtime configuration, identities and deployment certificates |
| [`src/evolvbft/network/`](src/evolvbft/network/) | In-process and libp2p transport adapters |
| [`src/evolvbft/types/`](src/evolvbft/types/) | Blocks, votes, certificates, ranks and state-sync types |
| [`src/evolvbft/integration/`](src/evolvbft/integration/) | Protocol integration scenarios and in-process tests |
| [`deploy/`](deploy/) | Prototype checks, local cluster runner and configuration generator |
| [`tla/`](tla/) | TLA+ models, configurations, runner and results |
