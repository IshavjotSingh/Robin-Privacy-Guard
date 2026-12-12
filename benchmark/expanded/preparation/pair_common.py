"""Split allowlist and file provenance for the Step 24 preparation."""

import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPANDED = HERE.parent
RELEASE = EXPANDED / "v1"
APPROVAL = HERE / "expanded_pair_approval.json"
HELD_OUT_APPROVAL = HERE / "step27_freeze.json"
SPLIT_COUNTS = {"development": 600, "validation": 200}


def allow_split(split):
    if split not in SPLIT_COUNTS:
        raise ValueError("Only development and validation are authorized for preparation")
    return split


def approval_for(split, path=APPROVAL):
    allow_split(split)
    if not path.is_file():
        raise PermissionError("Comparative evaluation requires a separate recorded user approval")
    record = json.loads(path.read_bytes())
    freeze = hashlib.sha256((EXPANDED / "protocol_freeze.json").read_bytes()).hexdigest()
    if (
        record.get("purpose") != "step24_expanded_paired_evaluation"
        or record.get("explicit_user_approval") is not True
        or record.get("protocol_freeze_sha256") != freeze
        or split not in record.get("approved_splits", ())
        or set(record["approved_splits"]) - SPLIT_COUNTS.keys()
    ):
        raise PermissionError("Comparative approval does not match this split and protocol")


def release_rows(split, basename):
    allow_split(split)
    if basename not in {"fixtures.jsonl", "annotations.jsonl"}:
        raise ValueError("Unexpected split artifact")
    manifest = json.loads((RELEASE / "manifest.json").read_bytes())
    key = f"{split}/{basename}"
    data = (RELEASE / key).read_bytes()
    if hashlib.sha256(data).hexdigest() != manifest["sha256"][key]:
        raise ValueError("Expanded input no longer matches its release hash")
    rows = [json.loads(line) for line in data.splitlines()]
    if len(rows) != len({row["record_id"] for row in rows}) or len(rows) != SPLIT_COUNTS[split]:
        raise ValueError("Split record count or identities do not match")
    if basename == "fixtures.jsonl" and any(row["split"] != split for row in rows):
        raise ValueError("Fixture split mismatch")
    return rows


def held_out_inputs():
    """Explicit Step 27 entry point. Reads only the released held-out fixtures."""
    record = json.loads(HELD_OUT_APPROVAL.read_bytes())
    snapshot = hashlib.sha256((HERE / "step26_snapshot.json").read_bytes()).hexdigest()
    manifest = json.loads((RELEASE / "manifest.json").read_bytes())
    fixture_hash = manifest["sha256"]["held_out/fixtures.jsonl"]
    commitment = manifest["held_out_gold_commitments"]["held_out/annotations.jsonl"]
    if (
        record.get("purpose") != "step27_final_held_out_offline"
        or record.get("explicit_user_approval") is not True
        or record.get("approved_split") != "held_out"
        or record.get("step26_snapshot_sha256") != snapshot
        or record.get("held_out_fixture_sha256") != fixture_hash
        or record.get("held_out_gold_sha256") != commitment
    ):
        raise PermissionError("Held-out authorization does not match the frozen release")
    data = (RELEASE / "held_out/fixtures.jsonl").read_bytes()
    if hashlib.sha256(data).hexdigest() != fixture_hash:
        raise ValueError("Held-out fixture hash mismatch")
    rows = [json.loads(line) for line in data.splitlines()]
    if len(rows) != 200 or len({row["record_id"] for row in rows}) != 200 or any(row["split"] != "held_out" for row in rows):
        raise ValueError("Unexpected held-out fixture scope")
    return rows, fixture_hash, commitment
