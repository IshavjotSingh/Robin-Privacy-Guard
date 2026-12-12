"""Capture or verify the read-only experiment protocol and release snapshot."""

import argparse
import hashlib
import json
import platform
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
FREEZE = HERE / "protocol_freeze.json"
ROBIN_COMMIT = "b5d4f5f509fac39d65d3a28fd1d78b56efbeeaf4"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def robin_commit():
    kwargs = {"cwd": ROOT / "robin", "check": True, "capture_output": True, "text": True}
    commit = subprocess.run(["git", "rev-parse", "HEAD"], **kwargs).stdout.strip()
    dirty = subprocess.run(["git", "--no-optional-locks", "status", "--short"], **kwargs).stdout.strip()
    if commit != ROBIN_COMMIT or dirty:
        raise SystemExit("Robin checkout differs from the approved baseline")
    return commit


def snapshot():
    files = [
        ROOT / name for name in (
            "src/privacy_guard.py", "src/robin_integration.py", "requirements-robin-lock.txt",
            "data/synthetic/synthetic_dataset.csv", "benchmark/guard_reference/step19.py",
            "benchmark/evaluate_privacy_guard.py", "benchmark/validate_pilot.py",
            "benchmark/compare_privacy_guards.py",
        )
    ]
    for directory in ("benchmark/offline_robin", "benchmark/results", "benchmark/v1", "benchmark/expanded"):
        files.extend(path for path in (ROOT / directory).rglob("*") if path.is_file()
                     and path.suffix in {".py", ".ps1", ".json", ".jsonl", ".csv", ".md", ".txt"} and path != FREEZE)
    return {
        "protocol_version": "expanded-offline-v1",
        "status": "frozen_protocol_candidate_data_pending_human_review",
        "python": platform.python_version(),
        "robin_commit": robin_commit(),
        "sha256": {path.relative_to(ROOT).as_posix(): digest(path) for path in sorted(files)},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    if args.verify:
        previous = json.loads(FREEZE.read_bytes())
        if robin_commit() != previous["robin_commit"] or platform.python_version() != previous["python"]:
            raise SystemExit("Runtime provenance mismatch")
        for name, expected in previous["sha256"].items():
            if digest(ROOT / name) != expected:
                raise SystemExit(f"Frozen artifact hash mismatch: {name}")
        print(f"Verified {len(previous['sha256'])} frozen hashes and Robin commit.")
        return
    record = snapshot()
    with FREEZE.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(record, handle, sort_keys=True, indent=2)
        handle.write("\n")
    print(f"Froze {len(record['sha256'])} artifact hashes and Robin commit.")


if __name__ == "__main__":
    main()
