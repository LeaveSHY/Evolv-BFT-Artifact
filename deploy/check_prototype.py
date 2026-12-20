#!/usr/bin/env python3
"""Run selected protocol tests and the local consensus demo from any directory."""

import json
import subprocess
import sys

from run_local_cluster import GO, HIDDEN, ROOT, main as run_cluster


CHECKS = {
    "types": {
        "TestGlobalRankAuthorityValidatesBijectionAndBounds": "MPA: global rank and bounds",
    },
    "consensus/mpa": {
        "TestGlobalOrderer_DeterministicOrdering": "MPA: deliver out-of-order arrivals in global rank order",
    },
    "consensus/dmr": {
        "TestCertifiedActivationCoordinatorRecoveryContinuesAfterHistoricalConsumers":
            "DMR: restore a successor configuration across pipelines",
        "TestCertifiedActivationCoordinatorRecoveryCompletionKeepsReleaseFenced":
            "DMR: keep voting disabled until recovery completes",
    },
    "sea": {
        "TestAdditiveV1PaperExampleAndExactReplay": "SEA: replay feature contributions and score",
        "TestControllerTickAppliesSanitizedPolicyAction": "SEA: apply a constrained policy action",
        "TestTrustEstimateCannotLowerCertifiedFaultBudget": "SEA: preserve the certified fault bound",
    },
}


def check_tests(checks):
    expected = {(f"evolvbft/evolvbft/{pkg}", test): label
                for pkg, tests in checks.items() for test, label in tests.items()}
    pattern = "^(" + "|".join(test for _, test in expected) + ")$"
    command = [GO, "test", "-json", "-count=1", "-run", pattern,
               *("./evolvbft/" + pkg for pkg in checks)]
    result = subprocess.run(command, cwd=ROOT / "src", stdout=subprocess.PIPE, creationflags=HIDDEN)
    passed = set()
    for line in result.stdout.splitlines():
        event = json.loads(line)
        if event["Action"] == "pass":
            passed.add((event.get("Package"), event.get("Test")))
        if result.returncode and "Output" in event:
            print(event["Output"], end="", file=sys.stderr)
    for key, label in expected.items():
        print("PASS:" if key in passed else "NOT PASSED:", label, flush=True)
    # A successful go test exit alone also permits skipped tests and empty selections.
    return result.returncode or int(not passed.issuperset(expected))


def main():
    if any(arg in ("-h", "--help") for arg in sys.argv[1:]):
        print(__doc__, "Options below apply to the local cluster.")
        return run_cluster()
    try:
        guard = check_tests({"network/libp2p": {
            "TestTestFixturesAvoidProductionLibp2pConstructor": "network fixture isolation",
        }})
        return guard or check_tests(CHECKS) or run_cluster()
    except (OSError, ValueError) as exc:
        print(f"Cannot run protocol checks: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
