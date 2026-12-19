# Evolv-BFT: Securing Multi-Agent Collaboration against Mobile Byzantine Adversaries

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

The demo builds the node and genesis generator, starts four local processes with two pipelines, and submits test transactions. It uses deterministic test keys and listens on `127.0.0.1` (ports 8080–8083 and 9000–9003).

```text
PASS: 4 nodes agreed on 2 ordered blocks
```

Each node must record the same first two blocks in global order, one from each pipeline. The runner checks each block for submitted transactions and matches its ordering record to the executor and application receipts. It then stops the nodes. A timeout or mismatch returns a nonzero exit code.

The runner prints the path to `local_cluster_smoke_summary.json`. The summary lists the block hashes, receipt digests and node logs. Use `--keep` to leave the nodes running or `--base-port 18080 --http-base 19000` to change ports.

## Build and test

To build the node separately and run the short Go test suite, start at the repository root.

```sh
cd src
go build -o ../build/ ./cmd/evolvbft
go test ./... -short -count=1
```

The demo uses fixed membership. The test suite also exercises membership handover and adaptive policy checks.

## Bounded model checking

The [TLA+ models](tla/) reproduce the eight rows of the bounded model-checking table in the supplementary material. With Java and [TLA+ Tools v1.7.4](https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar), run

```sh
python3 tla/check.py --jar /path/to/tla2tools.jar
```

The [reference run](tla/results.csv) covers 13 positive checks, 19 negative controls and 4 reachability witnesses.

## Repository structure

| Path | Contents |
| --- | --- |
| [`src/cmd/evolvbft/`](src/cmd/evolvbft/) | Node startup, transaction submission and runtime integration |
| [`src/cmd/evolvbft-genesis/`](src/cmd/evolvbft-genesis/) | Initial membership, identities and pipeline configuration |
| [`src/evolvbft/consensus/hotstuff/`](src/evolvbft/consensus/hotstuff/) | MPA proposals, voting, global ordering and execution receipts |
| [`src/evolvbft/consensus/reconfig/`](src/evolvbft/consensus/reconfig/) | DMR handover, configuration activation and recovery |
| [`src/evolvbft/adaptive/`](src/evolvbft/adaptive/) | SEA observations, policy decisions, safety checks and feedback |
| [`deploy/`](deploy/) | Local cluster runner and configuration generator |
| [`tla/`](tla/) | Bounded protocol models, configurations, runner and checked results |
