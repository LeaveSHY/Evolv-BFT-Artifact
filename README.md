# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

[Run the prototype](#run-the-prototype) · [Notation and code](#notation-and-code) · [Tests](#build-and-test) · [Bounded model checking](#bounded-model-checking) · [Repository structure](#repository-structure)

This repository contains the Go prototype of Evolv-BFT, a self-evolving Byzantine fault-tolerant (BFT) protocol for multi-agent collaboration.

- Its **Multi-Pipeline Agreement (MPA)** architecture runs concurrent pipelines under a global order, providing a high-performance foundation and a rich adaptation space for self-evolution.
- Its **Dynamic Membership Reconfiguration (DMR)** mechanism embeds seamless handover into pipelines to sustain consensus during membership changes.
- Its **Self-Evolving Adaptation (SEA)** algorithm adjusts runtime settings from authenticated observations, enabling Evolv-BFT to adapt to evolving mobile Byzantine adversaries and dynamic environments.

## Run the prototype

Install **Go 1.25+** and **Python 3.10+**. From the repository root, run

```sh
python3 deploy/run_local_cluster.py
```

On Windows, use `python deploy/run_local_cluster.py`. The first build downloads Go modules. The runner uses only the Python standard library.

The [runner](deploy/run_local_cluster.py) builds the node and genesis generator, then starts **four local nodes with two pipelines** and submits test transactions. Membership stays fixed. The nodes use deterministic test keys and listen on `127.0.0.1` (ports 8080–8083 and 9000–9003).

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

A pass requires all four nodes to agree on the first complete round. Each block must contain a submitted transaction. The runner matches the ordering record, executor receipt and application receipt, then compares the block hashes and receipt digests across nodes.

Open `experiments/results/local_cluster_smoke/local_cluster_smoke_summary.json` and inspect `confirmed_round`. The default run records ranks **2** and **3** for pipelines **0** and **1**. The summary also lists the paths to the node logs.

The runner stops the nodes on exit and returns a nonzero status on failure. Use `--keep` to keep a successful run active, `--check-secs 60` to allow 60 seconds each for connection and confirmation, or `--base-port 18080 --http-base 19000` to change ports.

## Notation and code

| Paper notation | Meaning in the prototype | Code |
| --- | --- | --- |
| $K$, $j$, $h$ | Pipeline count, zero-based pipeline index and local block height. The first data block has height 1. | [Rank coordinates](src/evolvbft/types/rank_authority.go) |
| $r = Kh + j$ | Global rank. With two pipelines, height 1 gives ranks 2 and 3, then height 2 gives 4 and 5. | [Global orderer](src/evolvbft/consensus/hotstuff/orderer.go) |
| $n_e$, $f_e$, $q_e = n_e - f_e$ | Validator count, fault bound and quorum in configuration $e$. Both demo pipelines have the same four validators, a fault bound of one and a quorum of three. | [Validator set and quorum certificates](src/evolvbft/types/types.go) |
| $o_t$, $u_t$ | Observation and raw suggestion at step $t$. The decision trace separates the candidate, governed, masked and applied actions. | [Observations and decisions](src/evolvbft/adaptive/types.go) |
| $\nu_t$, $z_t$ | Policy version and scores after exploration. The additive policy explains feature contributions. The parameter mapping takes the explored score as input. | [Policy and parameter mapping](src/evolvbft/adaptive/additive_policy_v1.go) |

## Build and test

To build the node separately and run the short Go test suite, start at the repository root.

```sh
cd src
go build -o ../build/ ./cmd/evolvbft
go test ./... -short -count=1
```

For a closer look, run these tests from `src/`.

| What to check | Command |
| --- | --- |
| [MPA rejects invalid rank coordinates](src/evolvbft/types/rank_authority_test.go) | `go test ./evolvbft/types -run '^TestGlobalRankAuthorityValidatesBijectionAndBounds$' -count=1` |
| [DMR keeps voting disabled during recovery](src/evolvbft/consensus/reconfig/coordinator_test.go) | `go test ./evolvbft/consensus/reconfig -run '^TestCertifiedActivationCoordinatorRecoveryCompletionKeepsReleaseFenced$' -count=1` |
| [SEA replays a policy score and its feature contributions](src/evolvbft/adaptive/additive_policy_v1_test.go) | `go test ./evolvbft/adaptive -run '^TestAdditiveV1PaperExampleAndExactReplay$' -count=1` |
| [Trust estimates cannot lower the certified fault budget](src/evolvbft/adaptive/safety_hardening_test.go) | `go test ./evolvbft/adaptive -run '^TestTrustEstimateCannotLowerCertifiedFaultBudget$' -count=1` |

**Performance tools.** The [scale simulator](src/evolvbft/benchmark/scale_1k_bench.go) estimates rates from modeled round times. Its default batch size was calibrated to about 320,000 transactions per second at 1,000 replicas and ten instances. The [control-plane test](src/evolvbft/integration/e2e_1000node_throughput_test.go) uses 1,000 in-process identities. It divides an assumed batch of 8,192 transactions by a fixed 26 ms budget or by the median local processing time. Both tools report projections.

## Bounded model checking

The eight [TLA+ models](tla/) cover the checks in the supplementary material. Install Java and download [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar). From the repository root, run

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

Expect `36/36 cases matched their expected outcomes.` The [reference run](tla/results.csv) covers 13 positive checks, 19 negative controls and 4 reachability witnesses. The [model guide](tla/README.md#read-the-results) explains which counterexamples are expected and how to read the logs.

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
