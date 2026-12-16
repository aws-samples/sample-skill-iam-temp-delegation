#!/usr/bin/env python3
"""
CI gate: exits 0 (proceed) or 1 (break pipeline).

Two tiers:
- Tier 1 (blocking): deterministic gate tests from gate_test_results.json
  (written by gate_tests.py). Every case must pass.
- Tier 2 (tracked): LLM review scores from deepeval_results.json. Reported and
  logged, but only blocks when --llm-blocking is passed.

Usage:
    python3 evals/ci_gate.py [--results-dir evals/results] [--min-pass-rate 0.90] [--llm-blocking]
"""

import json
import sys
from pathlib import Path

RESULTS_DIR = Path(__file__).parent / "results"
MIN_PASS_RATE = 0.90

# Parse optional args
args = sys.argv[1:]
results_dir = RESULTS_DIR
min_pass_rate = MIN_PASS_RATE
llm_blocking = False

while args:
    if args[0] == "--results-dir" and len(args) > 1:
        results_dir = Path(args[1])
        args = args[2:]
    elif args[0] == "--min-pass-rate" and len(args) > 1:
        min_pass_rate = float(args[1])
        args = args[2:]
    elif args[0] == "--llm-blocking":
        llm_blocking = True
        args = args[1:]
    else:
        args = args[1:]

# --- Tier 1: deterministic gate tests (blocking) ---
gate_results_path = results_dir / "gate_test_results.json"
if not gate_results_path.exists():
    print(f"ERROR: {gate_results_path} not found. Run gate_tests.py first.")
    sys.exit(1)

gate_results = json.loads(gate_results_path.read_text())
gate_total = gate_results["summary"]["total_tests"]
gate_passed = gate_results["summary"]["passed"]
gate_failing = [name for name, data in gate_results["test_cases"].items() if not data.get("passed")]

print(f"Gate tests (blocking): {gate_passed}/{gate_total} passed")
if gate_failing:
    print("Failed:")
    for name in gate_failing:
        print(f"  - {name}")

# --- Tier 2: LLM review scores (tracked) ---
results_path = results_dir / "deepeval_results.json"
test_cases = {}
total = passed = 0
pass_rate = 0
if results_path.exists():
    results = json.loads(results_path.read_text())
    summary = results["summary"]
    test_cases = results["test_cases"]
    total = summary["total_tests"]
    passed = summary["passed"]
    pass_rate = passed / total if total else 0

    label = "blocking" if llm_blocking else "tracked, non-blocking"
    print(f"\nLLM review tests ({label}): {passed}/{total} passed ({pass_rate:.0%})")
    print(f"Threshold: {min_pass_rate:.0%}")
    if summary["failed"]:
        print("Failed:")
        for name, data in test_cases.items():
            if not data.get("passed"):
                print(f"  - {name}")
elif llm_blocking:
    print(f"ERROR: {results_path} not found and --llm-blocking was set. Run eval_deepeval.py first.")
    sys.exit(1)

# Gate decision
gate_ok = gate_total > 0 and gate_passed == gate_total
llm_ok = pass_rate >= min_pass_rate
gate_result = "PASS" if gate_ok and (llm_ok or not llm_blocking) else "FAIL"
print(f"\nGATE: {gate_result}")

# === Append to test run log ===
from datetime import datetime

log_file = Path(__file__).parent / "test_run_log.txt"

failing_cases = [name for name, data in test_cases.items() if not data.get("passed")]

# Check for functional test results
func_results_path = results_dir / "functional_deepeval_results.json"
func_passed = func_total = 0
func_failing = []
if func_results_path.exists():
    func_results = json.loads(func_results_path.read_text())
    func_summary = func_results["summary"]
    func_total = func_summary["total_tests"]
    func_passed = func_summary["passed"]
    func_test_cases = func_results["test_cases"]
    func_failing = [name for name, data in func_test_cases.items() if not data.get("passed")]

log_entry = []
log_entry.append("=" * 64)
log_entry.append(f"Run: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
log_entry.append(f"Gate tests (blocking): {gate_passed}/{gate_total} passed")
if total:
    log_entry.append(f"Unit tests: {passed}/{total} passed ({pass_rate:.0%})")
if func_total:
    func_rate = func_passed / func_total
    log_entry.append(f"Functional tests: {func_passed}/{func_total} passed ({func_rate:.0%})")
log_entry.append(f"Threshold: {min_pass_rate:.0%} ({'blocking' if llm_blocking else 'tracked, non-blocking'})")
log_entry.append(f"Gate: {gate_result}")
if gate_failing:
    log_entry.append("Failing gate tests:")
    for name in gate_failing:
        log_entry.append(f"    - {name}")
if failing_cases:
    log_entry.append("Failing unit cases:")
    for name in failing_cases:
        log_entry.append(f"    - {name}")
if func_failing:
    log_entry.append("Failing functional cases:")
    for name in func_failing:
        log_entry.append(f"    - {name}")
log_entry.append("")

with open(log_file, "a") as f:
    f.write("\n".join(log_entry) + "\n")

print(f"\nRun logged to: {log_file}")

sys.exit(0 if gate_result == "PASS" else 1)
