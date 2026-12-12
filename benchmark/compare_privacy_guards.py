"""Evaluate the archived and hardened guards on identical local inputs."""

import argparse
import hashlib
import json
import math
import platform
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from evaluate_privacy_guard import ROOT, fields, measure
from guard_reference.step19 import sanitize as before_guard
from src.privacy_guard import sanitize as after_guard
from test_privacy_guard_robustness import RELEASE, WITHHOLD
from validate_pilot import read_bundle

ARCHIVE = ROOT / "benchmark" / "guard_reference" / "step19.py"
EXPECTED_ARCHIVE = "b4cb100e9c396c3c00afc18bd830fb98f2a31e9304b6353b4d6137a1d22f0d88"
HISTORICAL_RESULTS = {
    "pilot_privacy_guard_development.json": "dd2750381246921a492eaf0a9d536bd6258b292df7654cacf381a7cb1d708057",
    "pilot_standard_robin_baseline.csv": "cc9e9202d85dc68ce14e3b8db79a59ade7b69d8f84faf2ccb44c4ca33b09634b",
    "pilot_standard_robin_baseline.json": "1151b16ccecd0ba3b4d0869a5d9effce815f84b75237575da53e76d769d3bb06",
}


def sha256(path: Path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def robustness(guard):
    wrong_output = [name for name, field, expected in RELEASE if guard(field).text != expected]
    unsafe_or_wrong_issue = []
    for name, field, issue in WITHHOLD:
        result = guard(field)
        if not result.blocked or issue not in result.issues:
            unsafe_or_wrong_issue.append(name)
    return {
        "examples": len(RELEASE) + len(WITHHOLD),
        "passed": len(RELEASE) + len(WITHHOLD) - len(wrong_output) - len(unsafe_or_wrong_issue),
        "wrong_output_cases": wrong_output, "withholding_or_issue_mismatches": unsafe_or_wrong_issue,
    }


def benchmark(inputs):
    guards = {"step19": before_guard, "step20": after_guard}
    times = {name: [] for name in guards}
    for _ in range(3):
        for guard in guards.values():
            for value in inputs:
                guard(value)
    for trial in range(24):
        order = list(guards) if trial % 2 == 0 else list(reversed(guards))
        for name in order:
            guard = guards[name]
            start = perf_counter_ns()
            for value in inputs:
                guard(value)
            times[name].append(perf_counter_ns() - start)
    stats = {}
    for name, durations in times.items():
        mid = median(durations) / 1_000_000
        stats[name] = {
            "median_batch_ms": mid,
            "p95_batch_ms": sorted(durations)[math.ceil(0.95 * len(durations)) - 1] / 1_000_000,
            "median_amortized_us_per_field": mid * 1000 / len(inputs),
        }
    paired = median(after - before for before, after in zip(times["step19"], times["step20"], strict=True))
    return {
        "fields_per_batch": len(inputs), "warmup_batches_per_version": 3, "paired_trials": 24,
        "paired_median_change_ms": paired / 1_000_000, "platform": platform.platform(),
        "python": platform.python_version(), **stats,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-report", action="store_true")
    args = parser.parse_args()
    archive_hash = sha256(ARCHIVE)
    if archive_hash != EXPECTED_ARCHIVE:
        raise SystemExit("Archived Step 19 implementation hash mismatch")
    results = ROOT / "benchmark" / "results"
    prior_hashes = {name: sha256(results / name) for name in HISTORICAL_RESULTS}
    if prior_hashes != HISTORICAL_RESULTS:
        raise SystemExit("Historical result hash mismatch")
    bundle = read_bundle()
    fixtures = [json.loads(line) for line in bundle["pilot/fixtures.jsonl"].splitlines()]
    timing_inputs = tuple(value for fixture in fixtures for _, value in fields(fixture["inputs"]))
    report = {
        "purpose": "standalone_pilot_development_comparison",
        "step19_source_sha256": archive_hash,
        "step20_source_sha256": sha256(ROOT / "src" / "privacy_guard.py"),
        "historical_report_sha256": prior_hashes,
        "step19": measure(bundle, before_guard),
        "step20": measure(bundle, after_guard),
        "robustness": {"step19": robustness(before_guard), "step20": robustness(after_guard)},
        "timing": benchmark(timing_inputs),
    }
    if args.write_report:
        path = results / "pilot_privacy_guard_hardening_comparison.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    for name in ("step19", "step20"):
        print(name, json.dumps({
            key: report[name][key] for key in ("detection", "outcome_counts", "fact_assessment_counts", "issues")
        }, ensure_ascii=True))
    print("Robustness", json.dumps(report["robustness"], ensure_ascii=True))
    print("Timing", json.dumps(report["timing"], ensure_ascii=True))


if __name__ == "__main__":
    main()
