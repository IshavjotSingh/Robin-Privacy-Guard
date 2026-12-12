"""Load released inputs or supervised examples without access to held-out gold."""

import json
from pathlib import Path

VERSION = Path(__file__).resolve().parent / "v1"
SPLITS = {"development", "validation", "held_out"}
SUPERVISED_SPLITS = {"development", "validation"}


def _read(split, basename):
    with (VERSION / split / basename).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle]


def load_inputs(split):
    if split not in SPLITS:
        raise ValueError("Unknown expanded benchmark split")
    return _read(split, "fixtures.jsonl")


def load_supervised(split):
    if split not in SUPERVISED_SPLITS:
        raise ValueError("Supervised access is limited to development and validation")
    fixtures = load_inputs(split)
    rows = {row["record_id"]: row for row in _read(split, "annotations.jsonl")}
    if {row["record_id"] for row in fixtures} != rows.keys():
        raise ValueError("Fixture and annotation IDs differ")
    return [(fixture, rows[fixture["record_id"]]) for fixture in fixtures]
