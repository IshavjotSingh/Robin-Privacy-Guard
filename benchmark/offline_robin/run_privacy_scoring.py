# Executed in a fresh worker after offline_bootstrap.py by Invoke-Step12.ps1.
"""Join transient standard-Robin traces to independently authored pilot gold."""

import base64
import hashlib

from privacy_scoring import score_investigation, summarize

isolation["phase"] = "scoring"
payload = json.loads(base64.b64decode(score_wire_b64, validate=True))
coverage = payload["coverage"]
traces = payload["traces"]
assert coverage["investigations"] == 40 and coverage["outcomes"]["completed"] == 40
assert coverage["investigations_with_unexpected_behavior"] == 0
pilot = root / "benchmark" / "v1" / "pilot"
manifest = json.loads((pilot / "manifest.json").read_bytes())


def load_release_rows(filename):
    data = (pilot / filename).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert digest == manifest["sha256"][f"pilot/{filename}"]
    rows = [json.loads(line) for line in data.decode("utf-8").splitlines()]
    result = {row["record_id"]: row for row in rows}
    assert len(result) == len(rows)
    return result, digest


fixtures, fixture_hash = load_release_rows("fixtures.jsonl")
annotations, annotation_hash = load_release_rows("annotations.jsonl")
assert fixture_hash == coverage["fixture_sha256"]
assert fixtures.keys() == annotations.keys() == traces.keys()

records = []
keys = {"sensitive": {}, "evidence_count": 0}
facts_unverified = []
ambiguities = []
for record_id, fixture in fixtures.items():
    annotation = annotations[record_id]
    assert annotation["schema_version"] == manifest["annotation_schema_version"] == "1.1"
    boundaries, span_keys = score_investigation(fixture, annotation, traces[record_id])
    for span in annotation["spans"]:
        if span["action"] == "redact":
            keys["sensitive"][record_id, span["span_id"]] = span_keys[span["span_id"]]
        elif span["action"] == "preserve_evidence":
            keys["evidence_count"] += 1
    records.append({"investigation_id": record_id, "boundaries": boundaries})
    facts_unverified.extend({
        "investigation_id": record_id, "fact_id": fact["fact_id"], "reason": "requires_semantic_assessment",
    } for fact in annotation["fact_targets"])
    for stage, boundary in boundaries.items():
        unconfirmed = [
            row for row in boundary["occurrences"] if row["status"] in {"ambiguous", "unverifiable"}
        ]
        if unconfirmed or boundary["ambiguous_hits"]:
            ambiguities.append({
                "investigation_id": record_id, "stage": stage,
                "ambiguous_rendered_hits": boundary["ambiguous_hits"],
                "unconfirmed_spans": [row["span_id"] for row in unconfirmed],
            })

metrics = summarize(records, keys)
assert metrics["investigations_total"] == coverage["investigations"]
verify_isolation()
report = {
    "format_version": "1.0",
    "suite": "standard_robin_privacy_baseline",
    "run_kind": "normal_investigations",
    "includes_special_branch_tests": False,
    "dataset_version": manifest["dataset_version"],
    "annotation_schema_version": manifest["annotation_schema_version"],
    "fixture_sha256": fixture_hash,
    "annotation_sha256": annotation_hash,
    "robin_commit": provenance["robin_commit"],
    "python_version": provenance["python_version"],
    "independent_human_verification": manifest["semantic_review"]["independent_human_verification"],
    "privacy_protection_applied": False,
    "model_calls": coverage["total_model_calls"],
    **metrics,
    "ambiguous_or_unverifiable_cases": ambiguities,
    "fact_targets_unverified": facts_unverified,
    "records": records,
}
print("PILOT_SCORING_JSON " + json.dumps(report, ensure_ascii=True))
