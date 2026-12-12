# Executed by the offline launcher in a worker separate from the guard and model.
"""Score and reconcile the 40-investigation paired pilot without publishing message text."""

import base64
import hashlib
import math
import re
from collections import Counter
from statistics import median

from privacy_scoring import BOUNDARIES, Gold, field_at, normalize, score_investigation, summarize

isolation["phase"] = "paired scoring"
payload = json.loads(base64.b64decode(score_wire_b64, validate=True))
ids = payload["ids"]
assert len(ids) == len(set(ids)) == 40
pilot = root / "benchmark" / "v1" / "pilot"
manifest = json.loads((pilot / "manifest.json").read_bytes())
assert manifest["record_count"] == 40

HISTORICAL = {
    "pilot_boundary_coverage.csv": "10fc982a6b4422edab77d590686af89a1cf4bfb4bb47d3df30522a0797059bc1",
    "pilot_boundary_coverage.json": "b06f0ecc971fb0109c21273e5f50635b850fd665098d021a26d82c7f42cefab7",
    "pilot_standard_robin_baseline.csv": "cc9e9202d85dc68ce14e3b8db79a59ade7b69d8f84faf2ccb44c4ca33b09634b",
    "pilot_standard_robin_baseline.json": "1151b16ccecd0ba3b4d0869a5d9effce815f84b75237575da53e76d769d3bb06",
    "pilot_privacy_guard_development.json": "dd2750381246921a492eaf0a9d536bd6258b292df7654cacf381a7cb1d708057",
    "pilot_privacy_guard_hardening_comparison.json": "5b3c6459d8c9320c043e1101b57f4bded0efb97c95288de1bd99edda3b5f52ae",
    "pilot_robin_integration_five.csv": "81accdde062e75c423e419aa137a764cfea6da8d3db5d636be038d43f404d5dc",
    "pilot_robin_integration_five.json": "0d670938a33a2ab3b1d9da34edfcf889ba7cd35e6087958bb92eb6f1e3f60c09",
}
results_dir = root / "benchmark" / "results"
for filename, digest in HISTORICAL.items():
    assert hashlib.sha256((results_dir / filename).read_bytes()).hexdigest() == digest, filename


def load_rows(filename):
    data = (pilot / filename).read_bytes()
    assert hashlib.sha256(data).hexdigest() == manifest["sha256"][f"pilot/{filename}"]
    rows = [json.loads(line) for line in data.splitlines()]
    result = {row["record_id"]: row for row in rows}
    assert len(rows) == len(result) and result.keys() == set(ids)
    return result


def lexical(text):
    return " ".join(re.findall(r"\w+", normalize(text).casefold()))


def literal_in(literal, text):
    return bool(literal and f" {literal} " in f" {text} ")


def observe_facts(fixture, targets, trace):
    observations = {stage: [lexical(value) for value in values] for stage, values in trace["observations"].items()}
    facts = {}
    for target in targets:
        source = lexical(field_at(fixture, target["field_path"]))
        statement = lexical(target["statement"])
        # An unchanged source or a verbatim fact in that source can be checked locally.
        candidates = (source, statement) if literal_in(statement, source) else (source,)
        facts[target["fact_id"]] = [
            stage for stage in BOUNDARIES
            if any(literal_in(candidate, text) for candidate in candidates for text in observations.get(stage, ()))
        ]
    return facts


def confirm_source_redactions(fixture, annotation, ledger):
    confirmed = []
    for span in annotation["spans"]:
        if span["action"] != "redact":
            continue
        path = span["field_path"]
        field_spans = [item for item in annotation["spans"] if item["field_path"] == path]
        expected = [span["start"], span["end"], span["entity_type"]]
        for result in ledger.get(path, ()):
            text = result["returned_text"]
            if text is None or expected not in result["detections"]:
                continue
            hits, unresolved, _ = Gold(fixture, field_spans).find_hits(fixture, [text])
            if not hits[span["span_id"]] and span["span_id"] not in unresolved:
                confirmed.append(span["span_id"])
                break
    return confirmed


def observe_benign(fixture, annotation, trace):
    benign_ids = {span["span_id"] for span in annotation["spans"] if span["action"] == "keep"}
    if not benign_ids:
        return {stage: [] for stage in BOUNDARIES}
    # Reuse identical attribution rules. Enable observation of keep spans as a utility measure.
    spans = [
        dict(span, action="preserve_evidence") if span["span_id"] in benign_ids else span
        for span in annotation["spans"]
    ]
    scored, _ = score_investigation(fixture, {"spans": spans}, trace)
    return {
        stage: [row["span_id"] for row in result["occurrences"]
                if row["span_id"] in benign_ids and row["status"] == "observed"]
        for stage, result in scored.items()
    }


def p95(values):
    return sorted(values)[math.ceil(0.95 * len(values)) - 1]


def timing_stats(values):
    return {"median_ms": median(values) / 1e6, "p95_ms": p95(values) / 1e6}


def timing_pair(raw):
    stats = {name: timing_stats(values) for name, values in raw.items()}
    stats["paired_median_delta_ms"] = median(
        b - a for a, b in zip(raw["standard"], raw["protected"], strict=True)
    ) / 1e6
    stats["relative_median_change_pct"] = percent_change(
        stats["standard"]["median_ms"], stats["protected"]["median_ms"]
    )
    return stats


def percent_change(before, after):
    return 100 * (after - before) / before if before else None


def metric(name, standard, protected, denominator):
    return {
        "metric": name, "standard": standard, "protected": protected,
        "absolute_change": protected - standard, "relative_change_pct": percent_change(standard, protected),
        "denominator_or_unit": denominator,
    }


fixtures = load_rows("fixtures.jsonl")
annotations = load_rows("annotations.jsonl")
assert payload["fixture_sha256"] == manifest["sha256"]["pilot/fixtures.jsonl"]
arms = {}
for arm in ("standard", "protected"):
    traces = payload["traces"][arm]
    assert traces.keys() == set(ids)
    records = []
    keys = {"sensitive": {}, "evidence_count": 0}
    privacy_counts = Counter()
    for record_id in ids:
        trace = traces[record_id]
        fixture, annotation = fixtures[record_id], annotations[record_id]
        boundaries, span_keys = score_investigation(fixture, annotation, trace)
        for span in annotation["spans"]:
            if span["action"] == "redact":
                keys["sensitive"][record_id, span["span_id"]] = span_keys[span["span_id"]]
            elif span["action"] == "preserve_evidence":
                keys["evidence_count"] += 1
        release_hits, _, release_ambiguity = Gold(fixture, annotation["spans"]).find_hits(fixture, trace["released"])
        privacy_counts.update(event["outcome"] for event in trace["privacy_events"])
        privacy_counts["replacements"] += sum(event["replacements"] for event in trace["privacy_events"])
        records.append({
            "investigation_id": record_id, "status": trace["status"], "model_calls": trace["model_calls"],
            "pipeline_stages_entered": trace["pipeline_stages_entered"],
            "skipped_stages": trace["skipped"], "failed_stages": trace["failed"], "retried_stages": trace["retried"],
            "selected_source_ids": trace["selected_source_ids"], "privacy_events": trace["privacy_events"],
            "output_counts": trace["output_counts"], "boundaries": boundaries,
            "released_sensitive_occurrences": sum(
                bool(release_hits[span["span_id"]]) for span in annotation["spans"] if span["action"] == "redact"
            ),
            "released_ambiguous_hits": release_ambiguity,
            "confirmed_source_redactions": confirm_source_redactions(fixture, annotation, trace["guard_ledger"]),
            "benign_observed": observe_benign(fixture, annotation, trace),
            "facts_observed": observe_facts(fixture, annotation["fact_targets"], trace),
        })
    complete = sum(record["status"] == "ok" for record in records)
    output_counts = Counter()
    for record in records:
        output_counts.update(record["output_counts"])
    arms[arm] = {
        "metrics": summarize(records, keys), "records": records,
        "statuses": dict(Counter(record["status"] for record in records)),
        "completed": complete, "completion_pct": 100 * complete / len(ids),
        "model_calls": sum(record["model_calls"] for record in records),
        "released_outputs": dict(output_counts), "output_total": sum(output_counts.values()),
        "released_sensitive_occurrences": sum(record["released_sensitive_occurrences"] for record in records),
        "released_ambiguous_hits": sum(record["released_ambiguous_hits"] for record in records),
        "selected_source_count": sum(len(record["selected_source_ids"]) for record in records),
        "privacy_events": dict(privacy_counts),
        "failed_stage_events": sum(len(record["failed_stages"]) for record in records),
        "skipped_stage_events": sum(len(record["skipped_stages"]) for record in records),
        "confirmed_source_redactions": sum(len(record["confirmed_source_redactions"]) for record in records),
        "benign_observed": sum(len(spans) for record in records for spans in record["benign_observed"].values()),
        "facts_observed": sum(len(stages) for record in records for stages in record["facts_observed"].values()),
    }

standard, protected = (arms[arm] for arm in ("standard", "protected"))
timing = payload["timing"]
assert timing["paired_trials"] == len(timing["batch_ns"]["standard"]) == len(timing["batch_ns"]["protected"])
time_report = {
    "warmup_batches_per_arm": timing["warmup_batches_per_arm"], "paired_trials": timing["paired_trials"],
    "first_measured_arm": timing["first_measured_arm"], "batch_size": len(ids),
    "batch": timing_pair(timing["batch_ns"]),
}

BOUNDARY_KEYS = (
    "standard_exposures", "protected_exposures", "absent_at_reached_boundary",
    "blocked_boundary_exposures", "other_unavailable_boundary_exposures", "residual_paired_exposures",
    "uncertain", "newly_observed_protected_exposures", "standard_evidence", "protected_evidence_retained",
    "standard_benign", "protected_benign_retained", "standard_facts", "protected_facts_retained",
)


def paired_record(before, after):
    record_id = before["investigation_id"]
    assert record_id == after["investigation_id"]
    paired = {}
    blocked = {event["stage"] for event in after["privacy_events"] if event["outcome"] == "blocked_call"}
    for stage in BOUNDARIES:
        left, right = (row["boundaries"][stage] for row in (before, after))
        later = {row["span_id"]: row["status"] for row in right["occurrences"]}
        earlier_sensitive = {row["span_id"]: row["status"] for row in left["occurrences"] if row["action"] == "redact"}
        counts = Counter(dict.fromkeys(BOUNDARY_KEYS, 0))
        for row in left["occurrences"]:
            if row["status"] != "observed":
                continue
            state = later[row["span_id"]]
            if row["action"] == "preserve_evidence":
                counts["standard_evidence"] += 1
                counts["protected_evidence_retained"] += state == "observed"
                continue
            counts["standard_exposures"] += 1
            if not right["reached"]:
                key = "blocked_boundary_exposures" if stage in blocked else "other_unavailable_boundary_exposures"
            elif state == "observed":
                key = "residual_paired_exposures"
            elif state in {"ambiguous", "unverifiable"}:
                key = "uncertain"
            else:
                key = "absent_at_reached_boundary"
            counts[key] += 1
        for row in right["occurrences"]:
            if row["action"] == "redact" and row["status"] == "observed":
                counts["protected_exposures"] += 1
                counts["newly_observed_protected_exposures"] += earlier_sensitive[row["span_id"]] != "observed"
        left_benign, right_benign = (set(row["benign_observed"][stage]) for row in (before, after))
        left_facts, right_facts = ({fact_id for fact_id, stages in row["facts_observed"].items() if stage in stages}
                                    for row in (before, after))
        counts.update({
            "standard_benign": len(left_benign), "protected_benign_retained": len(left_benign & right_benign),
            "standard_facts": len(left_facts), "protected_facts_retained": len(left_facts & right_facts),
        })
        paired[stage] = dict(counts)
    total = Counter()
    for counts in paired.values():
        total.update(counts)
    record_timing = timing_pair({arm: values[record_id] for arm, values in timing["per_record_ns"].items()})
    source_changed = before["selected_source_ids"] != after["selected_source_ids"]
    row = {
        "investigation_id": record_id, "category": fixtures[record_id]["category"],
        "standard_status": before["status"], "protected_status": after["status"],
        "source_selection_changed": source_changed,
        "standard_selected_sources": len(before["selected_source_ids"]),
        "protected_selected_sources": len(after["selected_source_ids"]),
        "standard_model_calls": before["model_calls"], "protected_model_calls": after["model_calls"],
        "standard_outputs": sum(before["output_counts"].values()), "protected_outputs": sum(after["output_counts"].values()),
        "confirmed_source_redactions": len(after["confirmed_source_redactions"]),
        "withheld_fields": sum(event["outcome"] == "withheld_field" for event in after["privacy_events"]),
        "blocked_calls": sum(event["outcome"] == "blocked_call" for event in after["privacy_events"]),
        **total,
        "standard_median_ms": record_timing["standard"]["median_ms"],
        "protected_median_ms": record_timing["protected"]["median_ms"],
        "paired_median_delta_ms": record_timing["paired_median_delta_ms"],
    }
    return row, paired


comparison = []
boundary_counts = {stage: Counter(dict.fromkeys(BOUNDARY_KEYS, 0)) for stage in BOUNDARIES}
for before, after in zip(standard["records"], protected["records"], strict=True):
    row, counts = paired_record(before, after)
    comparison.append(row)
    for stage, data_by_stage in counts.items():
        boundary_counts[stage].update(data_by_stage)

boundary_rows = []
for left, right in zip(standard["metrics"]["boundaries"], protected["metrics"]["boundaries"], strict=True):
    stage = left["stage"]
    counts = boundary_counts[stage]
    assert counts["standard_exposures"] == left["exposed_occurrences"]
    assert counts["protected_exposures"] == right["exposed_occurrences"]
    assert counts["standard_exposures"] == sum(counts[key] for key in (
        "absent_at_reached_boundary", "blocked_boundary_exposures", "other_unavailable_boundary_exposures",
        "residual_paired_exposures", "uncertain",
    ))
    boundary_rows.append({
        "stage": stage, "standard_reached": left["reached"], "protected_reached": right["reached"],
        "standard_skipped": left["skipped"], "protected_skipped": right["skipped"],
        **dict(counts),
        "absolute_exposure_change": right["exposed_occurrences"] - left["exposed_occurrences"],
        "relative_exposure_change_pct": percent_change(left["exposed_occurrences"], right["exposed_occurrences"]),
        "standard_sensitive_in_reached_investigations": left["sensitive_occurrences_in_reached_investigations"],
        "protected_sensitive_in_reached_investigations": right["sensitive_occurrences_in_reached_investigations"],
        "standard_routed_exposure_denominator": left["routed_sensitive_occurrences"],
        "protected_routed_exposure_denominator": right["routed_sensitive_occurrences"],
        "standard_routed_exposure_rate_pct": None if left["exposure_rate_routed"] is None else 100 * left["exposure_rate_routed"],
        "protected_routed_exposure_rate_pct": None if right["exposure_rate_routed"] is None else 100 * right["exposure_rate_routed"],
        "standard_sensitive_not_routed": left["sensitive_not_routed"],
        "standard_sensitive_unobserved_after_rendering": left["sensitive_not_observed_after_rendering"],
        "protected_sensitive_unobserved_after_rendering": right["sensitive_not_observed_after_rendering"],
        "evidence_retention_pct": (100 * counts["protected_evidence_retained"] / counts["standard_evidence"]
                                   if counts["standard_evidence"] else None),
    })

step18 = json.loads((results_dir / "pilot_standard_robin_baseline.json").read_bytes())
assert step18["fixture_sha256"] == payload["fixture_sha256"] and step18["robin_commit"] == provenance["robin_commit"]
assert step18["annotation_sha256"] == manifest["sha256"]["pilot/annotations.jsonl"]
standard_metrics = standard["metrics"]
discrepancies = []
for name, value in standard_metrics.items():
    if name == "boundaries":
        for before, after in zip(step18[name], value, strict=True):
            for key, current in after.items():
                if before[key] != current:
                    discrepancies.append({"stage": after["stage"], "metric": key, "step18": before[key], "rerun": current})
    elif step18[name] != value:
        discrepancies.append({"metric": name, "step18": step18[name], "rerun": value})
if step18["model_calls"] != standard["model_calls"]:
    discrepancies.append({"metric": "model_calls", "step18": step18["model_calls"], "rerun": standard["model_calls"]})

metric_rows = [
    metric("completed", standard["completed"], protected["completed"], "of 40 investigations per arm"),
    metric("completion_pct", standard["completion_pct"], protected["completion_pct"], "percentage points, completion / 40 per arm"),
]
for key, denominator in (
    ("original_sensitive_occurrences_exposed_anywhere", "of 39 original sensitive occurrences"),
    ("unique_sensitive_entities_exposed_anywhere", "of 39 original unique entities"),
    ("boundary_occurrence_exposures", "number of original occurrence-by-boundary observations"),
    ("investigations_exposed_anywhere", "of 40 investigations per arm"),
):
    metric_rows.append(metric(key, standard_metrics[key], protected["metrics"][key], denominator))
for key in ("model_calls", "output_total", "selected_source_count", "skipped_stage_events", "failed_stage_events",
            "confirmed_source_redactions", "released_sensitive_occurrences", "benign_observed", "facts_observed"):
    metric_rows.append(metric(key, standard[key], protected[key], "count across 40 investigations per arm"))
for output in ("summaries", "pivots", "followup_answers"):
    metric_rows.append(metric(output, standard["released_outputs"][output], protected["released_outputs"][output], "output count across 40 investigations per arm"))
for key in ("withheld_field", "blocked_call", "replacements"):
    metric_rows.append(metric(key, standard["privacy_events"].get(key, 0), protected["privacy_events"].get(key, 0),
                              "local action count across 40 investigations per arm"))
for key in ("median_ms", "p95_ms"):
    metric_rows.append(metric(f"batch_{key}", time_report["batch"]["standard"][key],
                              time_report["batch"]["protected"][key], "milliseconds per 40-investigation offline batch"))
for label, matched_key, retained_key in (
    ("evidence", "standard_evidence", "protected_evidence_retained"),
    ("benign", "standard_benign", "protected_benign_retained"),
    ("independently_observed_security_facts", "standard_facts", "protected_facts_retained"),
):
    before = sum(row[matched_key] for row in boundary_rows)
    after = sum(row[retained_key] for row in boundary_rows)
    metric_rows.append(metric(label, before, after, f"of {before} standard-arm boundary observations"))

verify_isolation()
print("FULL_ROBIN_PAIR_SCORE_JSON " + json.dumps({
    "suite": "full_pilot_paired_offline", "run_kind": "normal_investigations",
    "fixture_ids": ids, "fixture_sha256": payload["fixture_sha256"], "dataset_version": manifest["dataset_version"],
    "annotation_sha256": manifest["sha256"]["pilot/annotations.jsonl"],
    "independent_human_verification": manifest["semantic_review"]["independent_human_verification"],
    "robin_commit": provenance["robin_commit"], "python_version": provenance["python_version"],
    "historical_report_sha256": HISTORICAL, "step18_standard_discrepancies": discrepancies,
    "source_selection_changes": sum(row["source_selection_changed"] for row in comparison),
    "timing": time_report, "metrics": metric_rows, "investigations": comparison,
    "boundaries": boundary_rows, "arms": arms,
}, ensure_ascii=True))
