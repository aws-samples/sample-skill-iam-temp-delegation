#!/usr/bin/env python3
"""
Deterministic gate tests (tier 1).

Runs the deterministic gate on every unit and functional test case and compares
its findings against the "stage": "gate" entries in each case's expected.json.
No LLM is involved, so results are reproducible run to run.

A case passes when the gate's findings and the expected gate findings match
exactly as a multiset of (severity, message), compared case-insensitively.
Extra or missing gate findings fail the case, and so does any error while
loading the case or running the gate (the gate runs in strict mode, with no
fallback). An empty case set is a failure, not a pass.

Usage:
    python3 evals/gate_tests.py [--results-dir evals/results]

Writes <results-dir>/gate_test_results.json and exits 0 (all pass) or 1.
Requires AWS credentials with access-analyzer:ValidatePolicy.
"""

import json
import sys
from collections import Counter
from pathlib import Path

EVALS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(EVALS_DIR))

from run_gate_standalone import run_gate_on_test_case  # noqa: E402

RESULTS_DIR = EVALS_DIR / "results"


def _key(finding: dict) -> tuple[str, str]:
    return (finding.get("severity", "").lower(), finding.get("message", "").lower())


def check_case(tc_dir: Path) -> dict:
    expected = json.loads((tc_dir / "expected.json").read_text())
    expected_gate = [f for f in expected if f.get("stage") == "gate"]
    actual_gate = run_gate_on_test_case(tc_dir, strict=True)

    exp = Counter(_key(f) for f in expected_gate)
    act = Counter(_key(f) for f in actual_gate)
    missing = list((exp - act).elements())
    extra = list((act - exp).elements())

    return {
        "passed": not missing and not extra,
        "expected": len(expected_gate),
        "actual": len(actual_gate),
        "missing": [{"severity": s, "message": m} for s, m in missing],
        "extra": [{"severity": s, "message": m} for s, m in extra],
    }


def main() -> int:
    args = sys.argv[1:]
    results_dir = RESULTS_DIR
    if len(args) >= 2 and args[0] == "--results-dir":
        results_dir = Path(args[1])

    # Remove any previous results first, so a crash can't leave a stale file
    # for ci_gate.py to read
    results_dir.mkdir(parents=True, exist_ok=True)
    results_path = results_dir / "gate_test_results.json"
    results_path.unlink(missing_ok=True)

    case_dirs = sorted((EVALS_DIR / "unit-tests").glob("*/")) + sorted(
        (EVALS_DIR / "functional-tests").glob("*/")
    )

    test_cases = {}
    for tc_dir in case_dirs:
        if not (tc_dir / "expected.json").exists():
            continue
        try:
            result = check_case(tc_dir)
        except Exception as e:
            result = {"passed": False, "error": f"{type(e).__name__}: {e}",
                      "expected": 0, "actual": 0, "missing": [], "extra": []}
        test_cases[tc_dir.name] = result
        status = "PASS" if result["passed"] else "FAIL"
        print(f"  {status}: {tc_dir.name} (expected {result['expected']}, got {result['actual']})")
        if "error" in result:
            print(f"      error   {result['error'][:200]}")
        for f in result["missing"]:
            print(f"      missing [{f['severity']}] {f['message'][:120]}")
        for f in result["extra"]:
            print(f"      extra   [{f['severity']}] {f['message'][:120]}")

    total = len(test_cases)
    passed = sum(1 for r in test_cases.values() if r["passed"])
    output = {
        "summary": {"total_tests": total, "passed": passed, "failed": total - passed},
        "test_cases": test_cases,
    }

    results_path.write_text(json.dumps(output, indent=2) + "\n")

    if total == 0:
        print("\nGate tests: no test cases found")
        return 1
    print(f"\nGate tests: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
