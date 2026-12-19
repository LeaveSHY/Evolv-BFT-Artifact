#!/usr/bin/env python3
"""Replay the bounded checks with TLC 2.19. Only the Python standard library is needed."""

import argparse
import csv
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
JAR_SHA256 = "936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
COUNTS = re.compile(
    r"^([\d,]+) states generated, ([\d,]+) distinct states found, "
    r"([\d,]+) states left on queue\.$", re.M
)
COMPLETE = "Model checking completed. No error has been found."


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_cases():
    with (ROOT / "cases.csv").open(encoding="utf-8", newline="") as stream:
        cases = list(csv.DictReader(stream))
    names = {row["case"] for row in cases}
    modules = {row["module"] for row in cases}
    kinds = Counter(row["kind"] for row in cases)
    if (len(names) != len(cases) or len(modules) != 8
            or kinds != {"positive": 13, "negative": 19, "witness": 4}
            or names != {p.stem for p in (ROOT / "configs").glob("*.cfg")}
            or modules != {p.stem for p in (ROOT / "models").glob("*.tla")}):
        raise ValueError("Incomplete or inconsistent set of cases, models or configurations")
    return cases


def classify(code, text, config):
    """Identify the observed outcome before consulting the expected result."""
    stats = COUNTS.findall(text)
    counts = tuple(int(s.replace(",", "")) for s in stats[-1]) if stats else ("", "", "")
    errors = [s for s in text.splitlines() if s.startswith("Error:")]
    properties = re.findall(r"^PROPERT(?:Y|IES)\s+(\w+)", config, re.M)
    if code == 0 and not errors and COMPLETE in text and counts[2] == 0:
        if not properties or "Finished checking temporal properties" in text:
            return "complete", str(counts[1]), counts
    if code == 12 and errors:
        match = re.fullmatch(r"Error: Invariant (\w+) is violated(\.| by the initial state:)", errors[0])
        if match and (("by the initial state:" in errors[0] and len(errors) == 1)
                      or ("State 1:" in text and errors[1:] == ["Error: The behavior up to this point is:"])):
            return "invariant", match[1], counts
    # Each temporal negative control has a single configured liveness property.
    if (code == 13 and len(properties) == 1 and "State 1:" in text
            and ("Stuttering" in text or "Back to state" in text)
            and errors == ["Error: Temporal properties were violated.",
                           "Error: The following behavior constitutes a counter-example:"]):
        return "temporal", properties[0], counts
    return "unexpected", "", counts


def run_case(row, jar, output, timeout):
    name, module = row["case"], row["module"]
    model = ROOT / "models" / (module + ".tla")
    config = ROOT / "configs" / (name + ".cfg")
    log = output / (name + ".log")
    # TLC may write traces beside the input. Isolate every execution, including Java's temp files.
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        work = Path(tmp)
        shutil.copyfile(model, work / model.name)
        shutil.copyfile(config, work / config.name)
        cmd = ["java", "-Xmx256m", "-XX:+UseParallelGC", "-Djava.io.tmpdir=" + tmp,
               "-cp", str(jar), "tlc2.TLC", "-workers", "1", "-fp", "0", "-metadir", "states"]
        if module == "GeneratedControl":
            cmd.append("-deadlock")  # The other configurations set CHECK_DEADLOCK FALSE.
        cmd.extend(["-config", config.name, model.name])
        with log.open("wb") as stream:
            try:
                proc = subprocess.run(cmd, cwd=work, stdout=stream, stderr=subprocess.STDOUT,
                                      timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                code = proc.returncode
            except subprocess.TimeoutExpired:
                code = "timeout"
    text = log.read_text(encoding="utf-8", errors="replace")
    outcome, observed, counts = classify(code, text, config.read_text(encoding="utf-8"))
    expected_type = "complete" if row["kind"] == "positive" else "invariant"
    if row["expected"] in ("AllEnter", "Completion"):
        expected_type = "temporal"
    ok = (outcome, observed) == (expected_type, row["expected"])
    return {**row, "outcome": outcome, "observed": observed, "exit": code,
            "generated": counts[0], "distinct": counts[1], "queued": counts[2],
            "matched": ok, "model_sha256": digest(model), "config_sha256": digest(config)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", type=Path, required=True, help="Path to the v1.7.4 tla2tools.jar")
    parser.add_argument("--case", action="append", help="Run only this case from cases.csv (repeatable)")
    parser.add_argument("--output", type=Path, help="New directory for full logs and results.csv")
    parser.add_argument("--timeout", type=int, default=600, help="Seconds per case (default 600)")
    args = parser.parse_args()
    cases = load_cases()
    jar = args.jar.resolve()
    if not jar.is_file() or digest(jar) != JAR_SHA256:
        parser.error("Expected tla2tools.jar from the TLA+ Tools v1.7.4 release (see tla/README.md)")
    if not shutil.which("java") or args.timeout <= 0:
        parser.error("Java must be on PATH and the timeout must be positive")
    if args.case:
        unknown = set(args.case) - {c["case"] for c in cases}
        if unknown:
            parser.error("Unknown case(s): " + ", ".join(sorted(unknown)))
        cases = [c for c in cases if c["case"] in args.case]
    if args.output:
        output = args.output.resolve()
        output.mkdir(parents=True, exist_ok=False)
    else:
        output = Path(tempfile.mkdtemp(prefix="evolvbft-tlc-")).resolve()
    print(f"Logs and results: {output}", flush=True)
    matched = 0
    with (output / "results.csv").open("w", encoding="utf-8", newline="") as stream:
        for index, case in enumerate(cases, start=1):
            result = run_case(case, jar, output, args.timeout)
            if index == 1:
                writer = csv.DictWriter(stream, fieldnames=result.keys(), lineterminator="\n")
                writer.writeheader()
            writer.writerow(result)
            stream.flush()
            matched += result["matched"]
            status = "OK" if result["matched"] else "MISMATCH"
            print(f"{status} {case['case']} ({case['kind']}): {result['outcome']} "
                  f"{result['observed']} (exit {result['exit']})", flush=True)
    print(f"{matched}/{len(cases)} cases matched their expected outcomes.")
    return 0 if matched == len(cases) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        sys.exit(f"Check failed: {exc}")
