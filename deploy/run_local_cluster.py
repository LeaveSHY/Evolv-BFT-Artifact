#!/usr/bin/env python3
"""Build and run a local Evolv-BFT cluster with deterministic test identities."""

import argparse
from base64 import b64decode, b64encode
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
LOCAL = "127.0.0.1"
GO = os.environ.get("EVOLVBFT_GO_BIN", "go")
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nodes", type=int, default=4)
    parser.add_argument("--instances", type=int, default=2, help="parallel consensus pipelines")
    parser.add_argument("--base-port", type=int, default=8080)
    parser.add_argument("--http-base", type=int, default=9000)
    parser.add_argument("--seed", default="localtest")
    parser.add_argument("--global-f", type=int, default=1)
    parser.add_argument("--pipeline-f", type=int, default=1)
    parser.add_argument("--gbc-members", type=int, default=4)
    parser.add_argument("--gbc-f", type=int, default=1)
    parser.add_argument("--application-f", type=int, default=0)
    parser.add_argument("--timeout", type=int, default=4000, help="view timeout in milliseconds")
    parser.add_argument("--check-secs", type=int, default=30, help="confirmation deadline in seconds")
    parser.add_argument("--keep", action="store_true", help="keep a successful cluster running")
    parser.add_argument("--certified", action="store_true", help=argparse.SUPPRESS)  # Accepted for compatibility with existing commands.
    args = parser.parse_args()
    if min(args.nodes, args.instances, args.check_secs, args.timeout) <= 0:
        parser.error("nodes, instances and timeouts must be positive")
    if min(args.base_port, args.http_base) < 1 or max(args.base_port, args.http_base) + args.nodes > 65536:
        parser.error("invalid port range")
    if abs(args.base_port - args.http_base) < args.nodes:
        parser.error("node and admin port ranges overlap")
    return args


def prepare(args, work, stdout, stderr):
    def run(*cmd):
        subprocess.run(cmd, cwd=ROOT / "src", stdout=stdout, stderr=stderr,
                       creationflags=HIDDEN, check=True)

    build = Path(os.environ.get("EVOLVBFT_LOCAL_BUILD_DIR", ROOT / "build")).resolve()
    build.mkdir(parents=True, exist_ok=True)
    suffix = ".exe" if os.name == "nt" else ""
    node, genesis = (build / (name + suffix) for name in ("evolvbft", "evolvbft-genesis"))
    for binary in (node, genesis):
        run(GO, "build", "-o", binary, "./cmd/" + binary.stem)
    manifest = work / "genesis.json"
    hosts = work / "hosts.txt"
    hosts.write_text(LOCAL + "\n", encoding="ascii")
    run(genesis, f"-nodes={args.nodes}", f"-pipelines={args.instances}",
        f"-global-fault-budget={args.global_f}", f"-pipeline-fault-budget={args.pipeline_f}",
        f"-gbc-members={args.gbc_members}", f"-gbc-fault-budget={args.gbc_f}",
        f"-application-fault-budget={args.application_f}",
        f"-authority-seed={args.seed}-local-development-authority",
        "-insecure-deterministic-test-keys", f"-seed={args.seed}",
        f"-base-host={LOCAL}", f"-base-port={args.base_port}", f"-out={manifest}")
    run(sys.executable, ROOT / "deploy" / "generate_config.py", "--hosts", hosts,
        "--nodes", str(args.nodes), "--manifest", manifest, "--output-dir", work / "config",
        "--base-port", str(args.base_port), "--http-base-port", str(args.http_base),
        "--instances", str(args.instances), "--timeout-ms", str(args.timeout))
    return node


def launch(args, work, node, children):
    # Never send test traffic to a different process already using a demo port.
    for base in (args.base_port, args.http_base):
        for index in range(args.nodes):
            with socket.socket() as probe:
                probe.bind((LOCAL, base + index))
    for i in range(args.nodes):
        state = work / "data" / f"node-{i}"
        for name in ("hotstuff", "startup", "activation", "gbc", "state-sync", "blocks",
                     "orderer", "executor", "application", "original-signatures"):
            (state / name).mkdir(parents=True)
        config = work / "config"
        cmd = [node, "-loopback-only", f"-id={i}", f"-port={args.base_port + i}",
               f"-http={args.http_base + i}", f"-total-nodes={args.nodes}",
               f"-initial-validators={args.nodes}", f"-instances={args.instances}",
               f"-timeout-ms={args.timeout}", f"-manifest={config}/manifests/node-{i}-manifest.json",
               f"-consensus-signer-bundle={config}/signer-bundles/node-{i}.json"]
        with (work / f"node-{i}.log").open("wb") as log:
            children.append(subprocess.Popen(cmd, cwd=work, stdout=log, stderr=subprocess.STDOUT,
                                             creationflags=HIDDEN))


def request(port, path, data=None):
    conn = HTTPConnection(LOCAL, port, timeout=1)
    try:
        conn.request("GET" if data is None else "POST", path, body=data)
        response = conn.getresponse()
        body = response.read()
        if response.status != 200:
            raise RuntimeError(f"{path} on port {port} returned {response.status}: {body[:160]!r}")
        return json.loads(body) if data is None else None
    finally:
        conn.close()


def check_nodes(children):
    for i, child in enumerate(children):
        if child.poll() is not None:
            raise RuntimeError(f"node {i} exited with code {child.returncode}, see node-{i}.log")


def confirmed_round(state, instances, submitted):
    """Match the first complete global round to the local durable journals."""
    def records(name):
        with (state / name).open(encoding="utf-8") as stream:
            for line in stream:
                if line.endswith("\n"):  # The node may be appending the next record.
                    yield json.loads(line)

    def commits(name):
        return {r["rank"]: r for row in records(name + "/receipts.jsonl")
                if (r := row["receipt"])["status"] == "committed"}

    executor = commits("executor")
    application = commits("application")
    confirmed = []
    for row in records("orderer/state.jsonl"):
        ack = row["record"]
        if ack["event"] != "acked":
            continue
        rank = ack["rank"]
        lane = len(confirmed)
        receipt, app = executor.get(rank), application.get(rank)
        block = ack["output"]["Block"]
        if not (receipt and app and block and rank == instances + lane
                and not ack["output"]["IsNil"] and ack["output"]["InstanceID"] == lane
                and block["Rank"] == rank and block["LaneID"] == lane
                and ack["disposition"] == "committed" and receipt.get("execution_applied")
                and ack["hash"] == block["Hash"] == receipt["block_hash"] == app["block_hash"]
                and ack["executor_receipt_digest"] == receipt["receipt_digest"]
                and receipt["post_state_root"] == app["post_state_root"]
                and receipt["application_receipt_digest"] == app["receipt_digest"]):
            raise RuntimeError(f"{state.name}: inconsistent receipt for rank {rank}")
        data = json.loads(b64decode(block["Data"], validate=True))
        matches = {tx["Payload"] for vertex in data["Vertices"] for tx in vertex["Txs"]} & submitted
        if not matches:
            raise RuntimeError(f"{state.name}: no submitted transaction at rank {rank}")
        confirmed.append(dict(rank=rank, lane=lane, block_hash=ack["hash"],
                              receipt_digest=receipt["receipt_digest"], transactions=len(matches)))
        if len(confirmed) == instances:
            return confirmed
    raise RuntimeError(f"{state.name}: missing confirmations for the first global round")


def exercise(args, children, results, work, submitted):
    ports = range(args.http_base, args.http_base + args.nodes)
    deadline = time.monotonic() + args.check_secs
    while time.monotonic() < deadline:
        check_nodes(children)
        connected = True
        for item, port in zip(results, ports):
            try:
                peers = request(port, "/network")["connection"]["connected_peers"]
                item.update(reachable=True, connected_peers=peers)
                connected &= peers >= args.nodes - 1
            except (OSError, HTTPException):
                item["reachable"] = False
                connected = False
        if connected:
            break
        time.sleep(0.2)
    else:
        raise RuntimeError("cluster did not connect before the startup deadline")

    # Successive batches give chained consensus enough proposals to commit.
    deadline = time.monotonic() + args.check_secs
    while time.monotonic() < deadline:
        check_nodes(children)
        for port in ports:
            payload = f"local-{args.seed}-{len(submitted)}".encode()
            request(port, "/tx", payload)
            submitted.add(b64encode(payload).decode("ascii"))
        time.sleep(0.2)
        for item, port in zip(results, ports):
            metrics = request(port, "/metrics")
            count = metrics["global_confirmed_total"] - metrics["global_confirmed_nil"]
            item.update(reachable=True, committed_blocks=count, committed_blocks_observed=count > 0,
                        metrics=metrics)
        if all(item["committed_blocks"] >= args.instances for item in results):
            check_nodes(children)
            rounds = [confirmed_round(work / "data" / f"node-{i}", args.instances, submitted)
                      for i in range(args.nodes)]
            if any(other != rounds[0] for other in rounds[1:]):
                raise RuntimeError("nodes disagree on the first global round")
            return rounds[0]
    return []


def stop(children):
    for child in children:
        if child.poll() is None:
            child.terminate()
    for child in children:
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def main():
    args = arguments()
    root = Path(os.environ.get("EVOLVBFT_LOCAL_CLUSTER_OUTPUT_DIR",
                               ROOT / "experiments/results/local_cluster_smoke")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=root))
    summary = root / "local_cluster_smoke_summary.json"
    children = []
    results = [dict(node_id=i, reachable=False, committed_blocks_observed=False)
               for i in range(args.nodes)]
    submitted = set()
    confirmed = []
    error = ""
    status = "failed"
    print(f"Building Evolv-BFT. Run directory: {work}", flush=True)
    try:
        with (work / "stdout.txt").open("wb") as stdout, (work / "stderr.txt").open("wb") as stderr:
            node = prepare(args, work, stdout, stderr)
        launch(args, work, node, children)
        print(f"Starting {args.nodes} nodes with {args.instances} pipelines on {LOCAL}", flush=True)
        confirmed = exercise(args, children, results, work, submitted)
        if confirmed:
            status = "passed"
        else:
            status = "partial"
            error = "timed out waiting for a complete round on every node"
    except (OSError, HTTPException, subprocess.CalledProcessError, RuntimeError, ValueError, KeyError, TypeError) as exc:
        error = str(exc)
    except KeyboardInterrupt:
        error = "interrupted"
    finally:
        try:
            committed = sum(item["committed_blocks_observed"] for item in results)
            reachable = sum(item["reachable"] for item in results)
            code = 0 if status == "passed" else 1
            outcome = ("matched_receipts" if confirmed else "incomplete_round" if committed
                       else "no_commits_observed" if reachable else "unreachable_nodes")
            payload = {
                "suite": "evolvbft-local-cluster", "status": status, "exit_code": code,
                "timestamp": datetime.now(timezone.utc).isoformat(), "error_detail": error,
                "command": sys.argv, "submitted_transactions": len(submitted),
                "confirmed_round": confirmed,
                "evidence_manifest": {"producer": "deploy/run_local_cluster.py",
                                      "evidence_kinds": ["local_cluster_smoke"],
                                      "claim_boundary": "local fixed-membership prototype run"},
                "verification": {"nodes_requested": args.nodes, "nodes_checked": len(children),
                                 "truthful_outcome": outcome,
                                 "reachable_nodes": reachable, "committed_nodes": committed,
                                 "node_results": results},
                "artifacts": {"stdout": str(work / "stdout.txt"), "stderr": str(work / "stderr.txt"),
                              "node_logs": [str(work / f"node-{i}.log") for i in range(len(children))]},
            }
            serialized = json.dumps(payload, indent=2) + "\n"
            (work / summary.name).write_text(serialized, encoding="utf-8")
            summary.write_text(serialized, encoding="utf-8")
            if confirmed:
                print(f"PASS: {args.nodes} nodes agreed on {len(confirmed)} ordered blocks")
                for record in confirmed:
                    count = record["transactions"]
                    unit = "transaction" if count == 1 else "transactions"
                    print(f"  rank {record['rank']}, pipeline {record['lane']}, "
                          f"{count} submitted {unit}")
            else:
                print(f"{status}: {committed}/{args.nodes} nodes confirmed non-nil blocks")
            print(f"Summary: {summary}", flush=True)
            if error:
                print(error, file=sys.stderr)
            if args.keep and not code:
                print("Press Ctrl+C to stop.", flush=True)
                while True:
                    check_nodes(children)
                    time.sleep(1)
        except KeyboardInterrupt:
            pass
        finally:
            stop(children)
    return code


if __name__ == "__main__":
    sys.exit(main())
