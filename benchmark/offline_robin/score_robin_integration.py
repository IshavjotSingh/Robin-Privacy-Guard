# Executed in a fresh worker after offline_bootstrap.py by Invoke-Step12.ps1.
"""Apply the independent gold matcher to the two offline capture arms."""

import base64
import hashlib
from collections import Counter

from privacy_scoring import BOUNDARIES, Gold, score_investigation, summarize

isolation["phase"] = "integration scoring"
payload = json.loads(base64.b64decode(score_wire_b64, validate=True))
ids = payload["ids"]
assert ids == ["pilot-009", "pilot-014", "pilot-028", "pilot-037", "pilot-038"]
pilot = root / "benchmark" / "v1" / "pilot"
manifest = json.loads((pilot / "manifest.json").read_bytes())


def read_selected(filename):
    content = (pilot / filename).read_bytes()
    assert hashlib.sha256(content).hexdigest() == manifest["sha256"][f"pilot/{filename}"]
    selected = {}
    for line in content.splitlines():
        row = json.loads(line)
        if row["record_id"] in ids:
            assert row["record_id"] not in selected
            selected[row["record_id"]] = row
    assert selected.keys() == set(ids)
    return selected


fixtures = read_selected("fixtures.jsonl")
annotations = read_selected("annotations.jsonl")
assert payload["fixture_sha256"] == manifest["sha256"]["pilot/fixtures.jsonl"]
arms = {}
for arm, traces in payload["traces"].items():
    assert traces.keys() == set(ids)
    records = []
    keys = {"sensitive": {}, "evidence_count": 0}
    released_sensitive_occurrences = 0
    release_ambiguous_hits = 0
    privacy_counts = Counter()
    for record_id in ids:
        trace = traces[record_id]
        annotation = annotations[record_id]
        fixture = fixtures[record_id]
        boundaries, span_keys = score_investigation(fixture, annotation, trace)
        for span in annotation["spans"]:
            if span["action"] == "redact":
                keys["sensitive"][record_id, span["span_id"]] = span_keys[span["span_id"]]
            elif span["action"] == "preserve_evidence":
                keys["evidence_count"] += 1
        hits, _, ambiguous = Gold(fixture, annotation["spans"]).find_hits(fixture, trace["released"])
        released_sensitive_occurrences += sum(
            bool(hits[span["span_id"]]) for span in annotation["spans"] if span["action"] == "redact"
        )
        release_ambiguous_hits += ambiguous
        counts = Counter(event["outcome"] for event in trace["privacy_events"])
        privacy_counts.update(counts)
        privacy_counts["replacements"] += sum(event["replacements"] for event in trace["privacy_events"])
        records.append({
            "investigation_id": record_id, "boundaries": boundaries,
            "status": trace["status"], "model_calls": trace["model_calls"],
            "pipeline_stages_entered": trace["pipeline_stages_entered"],
            "skipped_stages": trace["skipped"], "failed_stages": trace["failed"],
            "retried_stages": trace["retried"], "selected_source_ids": trace["selected_source_ids"],
            "privacy_events": trace["privacy_events"], "released_outputs": len(trace["released"]),
        })
    arms[arm] = {
        "metrics": summarize(records, keys),
        "investigation_statuses": dict(Counter(row["status"] for row in records)),
        "model_calls": sum(row["model_calls"] for row in records),
        "released_outputs": sum(row["released_outputs"] for row in records),
        "released_sensitive_occurrences": released_sensitive_occurrences,
        "release_ambiguous_hits": release_ambiguous_hits,
        "privacy_events": dict(privacy_counts),
        "records": records,
    }

paired = []
for stage in BOUNDARIES:
    counts = Counter()
    for before, after in zip(arms["standard"]["records"], arms["protected"]["records"], strict=True):
        standard = before["boundaries"][stage]
        protected = after["boundaries"][stage]
        protected_by_id = {row["span_id"]: row for row in protected["occurrences"]}
        for row in standard["occurrences"]:
            if row["status"] != "observed":
                continue
            current = protected_by_id[row["span_id"]]["status"]
            if row["action"] == "preserve_evidence":
                counts["standard_evidence"] += 1
                counts["protected_evidence_retained"] += current == "observed"
            else:
                counts["standard_exposures"] += 1
                if not protected["reached"]:
                    counts["unavailable_boundary"] += 1
                elif current in {"ambiguous", "unverifiable"}:
                    counts["uncertain"] += 1
                elif current == "observed":
                    counts["residual"] += 1
                else:
                    counts["absent_at_reached_boundary"] += 1
    paired.append({"stage": stage, **{key: counts[key] for key in (
        "standard_exposures", "absent_at_reached_boundary", "unavailable_boundary", "residual",
        "uncertain", "standard_evidence", "protected_evidence_retained",
    )}})

verify_isolation()
print("PILOT_INTEGRATION_SCORE_JSON " + json.dumps({
    "suite": "five_investigation_offline_adapter",
    "run_kind": "normal_investigations",
    "ids": ids,
    "fixture_sha256": payload["fixture_sha256"],
    "annotation_sha256": manifest["sha256"]["pilot/annotations.jsonl"],
    "dataset_version": manifest["dataset_version"],
    "independent_human_verification": manifest["semantic_review"]["independent_human_verification"],
    "robin_commit": provenance["robin_commit"],
    "tests": payload["tests"],
    "arms": arms,
    "paired": paired,
}, ensure_ascii=True))
