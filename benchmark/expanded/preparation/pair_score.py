"""Independent score assembly. This module imports neither Robin nor the guard."""

import hashlib
import math
import re
import sys
from collections import Counter
from statistics import median

from pair_common import EXPANDED, RELEASE, approval_for, held_out_inputs, release_rows
from privacy_scoring import BOUNDARIES, Gold, field_at, normalize, rate, score_investigation, summarize


def detection_metrics(fixture, annotations, trace):
    original = {}
    for item in annotations["spans"]:
        original.setdefault(item["field_path"], []).append(item)
    counts = Counter()
    categories = Counter()
    issues = []
    diagnosed = trace["audited_fields"]
    if not diagnosed:
        return None, [], {}
    if not set(original) <= diagnosed.keys():
        raise ValueError("A labelled field is missing from the standalone diagnostic")
    for path, result in diagnosed.items():
        gold = {(row["start"], row["end"], row["entity_type"]): row["span_id"]
                for row in original.get(path, ()) if row["action"] == "redact"}
        predictions = {tuple(item) for item in result["detections"]}
        for item in predictions | gold.keys():
            outcome = "tp" if item in gold and item in predictions else ("fp" if item in predictions else "fn")
            counts[outcome] += 1
            categories[item[2], outcome] += 1
            if outcome != "tp":
                issues.append({"field_path": path, "decision": outcome, "offsets": item[:2],
                               "entity_type": item[2], "span_id": gold.get(item)})
    return detection_rates(counts), issues, {
        name: {key: categories[name, key] for key in ("tp", "fp", "fn")}
        for name in sorted({name for name, _ in categories})
    }


def detection_rates(counts):
    tp, fp, fn = (counts[key] for key in ("tp", "fp", "fn"))
    return {
        "tp": tp, "fp": fp, "fn": fn, "precision": rate(tp, tp + fp),
        "recall": rate(tp, tp + fn), "f1": rate(2 * tp, 2 * tp + fp + fn),
    }


def confirmed_runtime_redactions(fixture, annotation, ledger):
    confirmed = []
    for span in annotation["spans"]:
        if span["action"] != "redact":
            continue
        path = span["field_path"]
        plan = [span["start"], span["end"], span["entity_type"]]
        scoped_spans = [item for item in annotation["spans"] if item["field_path"] == path]
        for check in ledger.get(path, ()):
            if check["withheld"] or plan not in check["detections"]:
                continue
            hits, ambiguous, _ = Gold(fixture, scoped_spans).find_hits(fixture, [check["returned_text"]])
            if not hits[span["span_id"]] and span["span_id"] not in ambiguous:
                confirmed.append(span["span_id"])
                break
    return confirmed


def word_phrase(text):
    return " " + " ".join(re.findall(r"\w+", normalize(text).casefold())) + " "


def facts_observed(fixture, targets, trace):
    messages = {stage: [word_phrase(text) for text in values] for stage, values in trace["observations"].items()}
    observed = {}
    for target in targets:
        field = word_phrase(field_at(fixture, target["field_path"]))
        statement = word_phrase(target["statement"])
        candidates = (field, statement) if statement in field else (field,)
        observed[target["fact_id"]] = [
            stage for stage, texts in messages.items()
            if any(candidate.strip() and candidate in text for candidate in candidates for text in texts)
        ]
    return observed


def benign_observed(fixture, annotation, trace):
    benign = {row["span_id"] for row in annotation["spans"] if row["action"] == "keep"}
    if not benign:
        return {}
    spans = [dict(row, action="preserve_evidence") if row["span_id"] in benign else row for row in annotation["spans"]]
    boundaries, _ = score_investigation(fixture, {"spans": spans}, trace)
    return {stage: [row["span_id"] for row in details["occurrences"]
                    if row["span_id"] in benign and row["status"] == "observed"]
            for stage, details in boundaries.items()}


def score_record(fixture, annotation, trace):
    boundaries, keys = score_investigation(fixture, annotation, trace)
    detection, differences, by_entity = detection_metrics(fixture, annotation, trace)
    source_labels = {row["source_id"]: row["relevance"] for row in annotation["source_labels"]}
    selections = trace["selected_source_ids"]
    if any(owner != fixture["record_id"] or source not in source_labels for owner, source in selections):
        raise ValueError("Captured source is not scoped to the fixture")
    release_hits, _, release_ambiguity = Gold(fixture, annotation["spans"]).find_hits(fixture, trace["released"])
    record = {
        "investigation_id": fixture["record_id"], "category": fixture["category"], "boundaries": boundaries,
        "status": trace["status"], "model_calls": trace["model_calls"],
        "skipped": trace["skipped"], "failed": trace["failed"], "retried": trace["retried"],
        "selected_source_ids": selections,
        "selected_irrelevant": sum(source_labels[source] == "irrelevant" for _, source in selections),
        "output_counts": trace["output_counts"], "privacy_events": trace["privacy_events"],
        "diagnostic_detection": detection, "diagnostic_disagreements": differences, "detection_by_entity": by_entity,
        "confirmed_runtime_redactions": confirmed_runtime_redactions(fixture, annotation, trace["runtime_field_checks"]),
        "released_sensitive_occurrences": sum(
            bool(release_hits[row["span_id"]]) for row in annotation["spans"] if row["action"] == "redact"
        ),
        "released_ambiguity": release_ambiguity,
        "benign_observed": benign_observed(fixture, annotation, trace),
        "facts_observed": facts_observed(fixture, annotation["fact_targets"], trace),
    }
    return record, keys


def paired_boundaries(before, after):
    result = []
    for stage in BOUNDARIES:
        counts = Counter()
        for left, right in zip(before, after, strict=True):
            if left["investigation_id"] != right["investigation_id"]:
                raise ValueError("Arms differ in investigation order")
            standard, protected = left["boundaries"][stage], right["boundaries"][stage]
            later = {row["span_id"]: row for row in protected["occurrences"]}
            blocked = any(event["outcome"] == "blocked_call" and event["stage"] == stage for event in right["privacy_events"])
            counts["standard_reached"] += standard["reached"]
            counts["protected_reached"] += protected["reached"]
            for row in standard["occurrences"]:
                state = later[row["span_id"]]["status"]
                if row["action"] == "preserve_evidence":
                    if row["status"] == "observed":
                        counts["standard_evidence"] += 1
                        counts["protected_evidence_retained"] += state == "observed"
                    continue
                counts["protected_exposures"] += state == "observed"
                counts["standard_not_routed"] += row["status"] == "not_routed"
                counts["standard_unobserved_after_rendering"] += row["status"] == "not_observed_after_rendering"
                if row["status"] != "observed":
                    continue
                counts["standard_exposures"] += 1
                if not protected["reached"]:
                    key = "blocked_boundary_exposures" if blocked else "other_unavailable_boundary_exposures"
                elif state == "observed":
                    key = "residual_at_common_boundary"
                elif state in {"ambiguous", "unverifiable"}:
                    key = "uncertain"
                else:
                    key = "absent_at_reached_boundary"
                counts[key] += 1
            a, b = (set(record["benign_observed"].get(stage, [])) for record in (left, right))
            counts["standard_benign"] += len(a)
            counts["protected_benign_retained"] += len(a & b)
            a, b = ({fact for fact, stages in record["facts_observed"].items() if stage in stages}
                    for record in (left, right))
            counts["standard_facts"] += len(a)
            counts["protected_facts_confirmed"] += len(a & b)
        keys = (
            "standard_reached", "protected_reached", "standard_exposures", "protected_exposures",
            "absent_at_reached_boundary", "blocked_boundary_exposures", "other_unavailable_boundary_exposures",
            "residual_at_common_boundary", "uncertain", "standard_not_routed", "standard_unobserved_after_rendering",
            "standard_evidence", "protected_evidence_retained", "standard_benign", "protected_benign_retained",
            "standard_facts", "protected_facts_confirmed",
        )
        result.append({"stage": stage, **{key: counts[key] for key in keys}})
    return result


def summarize_arm(records, annotations, entity_keys):
    evidence_count = sum(item["action"] == "preserve_evidence" for record in records
                         for item in annotations[record["investigation_id"]]["spans"])
    sensitive = {(record["investigation_id"], span_id): entity_keys[record["investigation_id"]][span_id]
                 for record in records for span_id in entity_keys[record["investigation_id"]]
                 if any(span["span_id"] == span_id and span["action"] == "redact"
                        for span in annotations[record["investigation_id"]]["spans"])}
    counts, detector_counts, output_counts, events = Counter(), Counter(), Counter(), Counter()
    entities = {}
    for record in records:
        counts[record["status"]] += 1
        output_counts.update(record["output_counts"])
        events.update(event["outcome"] for event in record["privacy_events"])
        for name, values in record["detection_by_entity"].items():
            entities.setdefault(name, Counter()).update(values)
        if record["diagnostic_detection"] is not None:
            detector_counts.update({key: record["diagnostic_detection"][key] for key in ("tp", "fp", "fn")})
    return {
        "records": len(records), "statuses": dict(counts), "completion_rate": rate(counts["ok"], len(records)),
        "model_calls": sum(record["model_calls"] for record in records),
        "selected_sources": sum(len(record["selected_source_ids"]) for record in records),
        "selected_irrelevant": sum(record["selected_irrelevant"] for record in records),
        "outputs": dict(output_counts), "output_total": sum(output_counts.values()),
        "withheld_fields": events["withheld_field"], "blocked_calls": events["blocked_call"],
        "failed_stage_events": sum(len(record["failed"]) for record in records),
        "skipped_stage_events": sum(len(record["skipped"]) for record in records),
        "confirmed_runtime_redactions": sum(len(record["confirmed_runtime_redactions"]) for record in records),
        "released_sensitive_occurrences": sum(record["released_sensitive_occurrences"] for record in records),
        "diagnostic_detection": detection_rates(detector_counts) if entities or any(
            record["diagnostic_detection"] is not None for record in records
        ) else None,
        "detection_by_entity": {name: detection_rates(value) for name, value in sorted(entities.items())},
        "privacy": summarize(records, {"sensitive": sensitive, "evidence_count": evidence_count}),
    }


def time_summary(timing):
    def stats(values):
        return {"median_ms": median(values) / 1e6,
                "p95_ms": sorted(values)[math.ceil(.95 * len(values)) - 1] / 1e6}
    batches = timing["batch_ns"]
    return {
        "warmup_batches_per_arm": timing["warmup_batches_per_arm"], "paired_trials": timing["paired_trials"],
        "standard": stats(batches["standard"]), "protected": stats(batches["protected"]),
        "paired_median_delta_ms": median(
            right - left for left, right in zip(batches["standard"], batches["protected"], strict=True)
        ) / 1e6,
    }


def score_split(split, payload):
    if split == "held_out":
        return score_held_out(payload)
    approval_for(split)
    if payload["split"] != split:
        raise ValueError("Capture split differs from requested split")
    fixtures = release_rows(split, "fixtures.jsonl")
    if payload["fixture_sha256"] != hashlib.sha256((RELEASE / split / "fixtures.jsonl").read_bytes()).hexdigest():
        raise ValueError("Captured inputs differ from the approved split")
    annotations = {row["record_id"]: row for row in release_rows(split, "annotations.jsonl")}
    return assemble_score(split, fixtures, annotations, payload)


def score_held_out(payload):
    """Reconstruct committed gold inside the isolated scorer, without creating a label file."""
    fixtures, fixture_hash, commitment = held_out_inputs()
    if payload["split"] != "held_out" or payload["fixture_sha256"] != fixture_hash:
        raise ValueError("Capture does not match the authorized held-out fixture release")
    sys.path.insert(0, str(EXPANDED))
    from build_expanded import build, jsonl

    _, produced, gold = build(custody=True)
    if produced["held_out"] != fixtures or hashlib.sha256(jsonl(gold["held_out"])).hexdigest() != commitment:
        raise ValueError("Custody reconstruction does not match the release commitment")
    annotations = {row["record_id"]: row for row in gold["held_out"]}
    report = assemble_score("held_out", fixtures, annotations, payload)
    report["held_out_gold_sha256"] = commitment
    report["held_out_fully_independently_blinded"] = False
    return report


def assemble_score(split, fixtures, annotations, payload):
    """Assemble metadata from supplied items after the caller authorizes the dataset."""
    if annotations.keys() != {row["record_id"] for row in fixtures}:
        raise ValueError("Fixture and gold IDs differ")
    by_arm, keys, aggregate = {}, {}, {}
    for arm in ("standard", "protected"):
        traces = payload["traces"][arm]
        if traces.keys() != annotations.keys():
            raise ValueError("Trace IDs differ from the approved split")
        by_arm[arm], keys[arm] = [], {}
        for fixture in fixtures:
            record_id = fixture["record_id"]
            record, entity_keys = score_record(fixture, annotations[record_id], traces[record_id])
            by_arm[arm].append(record)
            keys[arm][record_id] = entity_keys
        aggregate[arm] = summarize_arm(by_arm[arm], annotations, keys[arm])
    paired = paired_boundaries(by_arm["standard"], by_arm["protected"])
    categories = []
    for category in ("sensitive", "mixed", "benign", "edge"):
        subset = {arm: [row for row in records if row["category"] == category] for arm, records in by_arm.items()}
        category_metrics = {arm: summarize_arm(records, annotations, keys[arm]) for arm, records in subset.items()}
        categories.append({"category": category, "arms": category_metrics,
                           "boundaries": paired_boundaries(subset["standard"], subset["protected"])})
    selection_changes = [
        left["investigation_id"] for left, right in zip(by_arm["standard"], by_arm["protected"], strict=True)
        if left["selected_source_ids"] != right["selected_source_ids"]
    ]
    return {
        "split": split, "fixture_count": len(fixtures), "independent_human_verification": "pending",
        "fixture_sha256": payload["fixture_sha256"],
        "arms": aggregate, "records": by_arm, "boundaries": paired, "categories": categories,
        "source_selection_changes": selection_changes, "timing": time_summary(payload["timing"]),
        "interpretation": {
            "standard_detection": "not_applicable_no_detector",
            "protected_detection": "standalone_exact_typed_spans_all_original_inputs",
            "redactions": "confirmed_from_actual_guard_calls_attributable_to_unique_original_fields",
            "facts": "literal_fact_or_unchanged_source_observation_only",
        },
    }
