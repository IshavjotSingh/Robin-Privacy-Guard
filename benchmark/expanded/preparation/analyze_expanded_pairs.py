"""Analyze scored metadata and authored labels without loading captured messages."""

import argparse
import csv
import json
import random
from collections import Counter, defaultdict

from pair_common import HERE, approval_for, release_rows

REPORTS = HERE / "reports"
STAGES = ("refine", "search", "filter", "summarize", "pivots", "followup")
BOOTSTRAP_SEED = 250025
BOOTSTRAP_REPLICATES = 4000


def ratio(n, d):
    return n / d if d else None


def detection_stats(tp, fp, fn):
    return {"precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn), "f1": ratio(2 * tp, 2 * tp + fp + fn)}


def label_location(path):
    parts = path.split("/")
    if parts[2] == "search_results":
        return parts[-1]
    if parts[2] == "pages":
        return "page"
    if parts[2] == "followup":
        return f"followup_{parts[3]}"
    return parts[2]


def observed(record, actions):
    return {(stage, item["span_id"]) for stage, boundary in record["boundaries"].items()
            for item in boundary["occurrences"] if item["action"] in actions and item["status"] == "observed"}


def marker_pairs(values, reverse=False):
    if reverse:
        return {(stage, item) for stage, items in values.items() for item in items}
    return {(stage, fact) for fact, stages in values.items() for stage in stages}


def interval(samples):
    available = sorted(value for value in samples if value is not None)
    if not available:
        return None
    return [available[int(0.025 * (len(available) - 1))], available[int(0.975 * (len(available) - 1))]]


def family_bootstrap(families):
    rng = random.Random(BOOTSTRAP_SEED)
    clusters = list(families.values())
    series = defaultdict(list)
    for _ in range(BOOTSTRAP_REPLICATES):
        counts = Counter()
        for sample in rng.choices(clusters, k=len(clusters)):
            counts.update(sample)
        detected = detection_stats(counts["tp"], counts["fp"], counts["fn"])
        for key, value in detected.items():
            series[key].append(value)
        for key, dividend, divisor in (
            ("exposed_investigation_rate_delta", counts["protected_exposed_investigations"] - counts["standard_exposed_investigations"], counts["records"]),
            ("completion_rate_delta", counts["protected_completed"] - counts["standard_completed"], counts["records"]),
            ("protected_residual_boundary_rate", counts["protected_boundary_exposures"], counts["protected_routed_sensitive_opportunities"]),
            ("evidence_retention", counts["retained_evidence"], counts["standard_evidence"]),
            ("fact_confirmation_retention", counts["retained_facts"], counts["standard_facts"]),
        ):
            series[key].append(ratio(dividend, divisor))
    return {key: interval(values) for key, values in series.items()}


def write_csv(path, rows):
    # Rows can differ in the categories represented by their count fields.
    columns = list(dict.fromkeys(name for row in rows for name in row))
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def analyze(split, write, reports=REPORTS):
    approval_for(split)
    report = json.loads((reports / f"expanded_{split}.json").read_bytes())
    if report["split"] != split:
        raise ValueError("Scored file split mismatch")
    fixtures = {row["record_id"]: row for row in release_rows(split, "fixtures.jsonl")}
    annotations = {row["record_id"]: row for row in release_rows(split, "annotations.jsonl")}
    if fixtures.keys() != annotations.keys() or any(
        {row["investigation_id"] for row in report["records"][arm]} != fixtures.keys()
        or len(report["records"][arm]) != len(fixtures)
        for arm in ("standard", "protected")
    ):
        raise ValueError("Scored rows, fixture IDs and annotation IDs differ")
    entity_counts = defaultdict(Counter)
    entity_stage_counts = defaultdict(Counter)
    location_counts = defaultdict(Counter)
    families = defaultdict(Counter)
    records = []
    failures = []
    fact_unconfirmed = []
    for left, right in zip(report["records"]["standard"], report["records"]["protected"], strict=True):
        record_id = left["investigation_id"]
        if record_id != right["investigation_id"]:
            raise ValueError("Paired investigation mismatch")
        fixture, annotation = fixtures[record_id], annotations[record_id]
        family = fixture["template_family_id"]
        by_span = {span["span_id"]: span for span in annotation["spans"]}
        protected_exposure = observed(right, {"redact"})
        standard_exposure = observed(left, {"redact"})
        standard_evidence, protected_evidence = (observed(record, {"preserve_evidence"}) for record in (left, right))
        standard_benign, protected_benign = (marker_pairs(record["benign_observed"], reverse=True) for record in (left, right))
        standard_facts, protected_facts = (marker_pairs(record["facts_observed"]) for record in (left, right))
        for stage, fact_id in sorted(standard_facts - protected_facts):
            fact_unconfirmed.append({"investigation_id": record_id, "scenario_family": family, "stage": stage,
                                     "fact_id": fact_id, "protected_boundary_reached": right["boundaries"][stage]["reached"]})
        for span in annotation["spans"]:
            if span["action"] == "redact":
                entity_counts[span["entity_type"]]["gold"] += 1
                location_counts[label_location(span["field_path"])]["gold"] += 1
        for issue in right["diagnostic_disagreements"]:
            entity_counts[issue["entity_type"]][issue["decision"]] += 1
            location = label_location(issue["field_path"])
            location_counts[location][issue["decision"]] += 1
            failures.append({"investigation_id": record_id, "scenario_family": family, "source": "diagnostic",
                             "location": location, **issue})
        for arm, exposures in (("standard", standard_exposure), ("protected", protected_exposure)):
            for span_id in {span_id for _, span_id in exposures}:
                span = by_span[span_id]
                entity_counts[span["entity_type"]][f"{arm}_unique_occurrences_exposed"] += 1
                location_counts[label_location(span["field_path"])][f"{arm}_unique_occurrences_exposed"] += 1
            for stage, span_id in sorted(exposures):
                span = by_span[span_id]
                location = label_location(span["field_path"])
                entity_counts[span["entity_type"]][f"{arm}_boundary_exposures"] += 1
                entity_stage_counts[(span["entity_type"], stage)][arm] += 1
                location_counts[location][f"{arm}_boundary_exposures"] += 1
                if arm == "protected":
                    failures.append({"investigation_id": record_id, "scenario_family": family, "source": "residual",
                                     "stage": stage, "span_id": span_id, "entity_type": span["entity_type"],
                                     "field_path": span["field_path"], "location": location})
        events = Counter(event["outcome"] for event in right["privacy_events"])
        for event in right["privacy_events"]:
            if event["outcome"] in {"withheld_field", "blocked_call"}:
                failures.append({"investigation_id": record_id, "scenario_family": family, "source": "guard_action",
                                 "stage": event["stage"], "decision": event["outcome"],
                                 "target": event["target"], "reasons": event["reasons"]})
        for stage, kind in right["failed"].items():
            failures.append({"investigation_id": record_id, "scenario_family": family, "source": "pipeline_failure",
                             "stage": stage, "reason": kind})
        detected = right["diagnostic_detection"]
        record_counts = {
            "records": 1, "tp": detected["tp"], "fp": detected["fp"], "fn": detected["fn"],
            "standard_completed": int(left["status"] == "ok"), "protected_completed": int(right["status"] == "ok"),
            "standard_exposed_investigations": int(bool(standard_exposure)),
            "protected_exposed_investigations": int(bool(protected_exposure)),
            "standard_boundary_exposures": len(standard_exposure),
            "protected_boundary_exposures": len(protected_exposure),
            "protected_routed_sensitive_opportunities": sum(
                row["routed"] and row["action"] == "redact"
                for boundary in right["boundaries"].values() if boundary["reached"] for row in boundary["occurrences"]
            ),
            "standard_evidence": len(standard_evidence), "retained_evidence": len(standard_evidence & protected_evidence),
            "standard_benign": len(standard_benign), "retained_benign": len(standard_benign & protected_benign),
            "standard_facts": len(standard_facts), "retained_facts": len(standard_facts & protected_facts),
            "confirmed_redactions": len(right["confirmed_runtime_redactions"]),
            "withheld_fields": events["withheld_field"], "blocked_calls": events["blocked_call"],
        }
        families[family].update(record_counts)
        row = {"investigation_id": record_id, "scenario_family": family, "category": fixture["category"], **record_counts}
        for arm, values in (("standard", left), ("protected", right)):
            row[f"{arm}_status"] = values["status"]
            row[f"{arm}_model_calls"] = values["model_calls"]
            row[f"{arm}_selected_relevant"] = len(values["selected_source_ids"]) - values["selected_irrelevant"]
            row[f"{arm}_selected_irrelevant"] = values["selected_irrelevant"]
            row[f"{arm}_outputs"] = sum(values["output_counts"].values())
            row[f"{arm}_failed_stages"] = ",".join(sorted(values["failed"]))
            row[f"{arm}_skipped_stages"] = ",".join(values["skipped"])
        row["source_selection_changed"] = left["selected_source_ids"] != right["selected_source_ids"]
        records.append(row)

    def rollup(groups, name):
        rows = []
        for key, counts in sorted(groups.items()):
            tp = counts["gold"] - counts["fn"]
            std, pro = counts["standard_boundary_exposures"], counts["protected_boundary_exposures"]
            rows.append({
                name: key, "gold": counts["gold"], "tp": tp, "fp": counts["fp"], "fn": counts["fn"],
                **detection_stats(tp, counts["fp"], counts["fn"]),
                "standard_original_occurrences_exposed": counts["standard_unique_occurrences_exposed"],
                "protected_original_occurrences_exposed": counts["protected_unique_occurrences_exposed"],
                "standard_boundary_exposures": std, "protected_boundary_exposures": pro,
                "exposure_reduction": ratio(std - pro, std),
            })
        return rows

    entity_rows = rollup(entity_counts, "entity_type")
    location_rows = rollup(location_counts, "input_location")
    entity_stage_rows = [
        {"entity_type": entity, "stage": stage, "standard": entity_stage_counts[entity, stage]["standard"],
         "protected": entity_stage_counts[entity, stage]["protected"],
         "exposure_reduction": ratio(entity_stage_counts[entity, stage]["standard"] - entity_stage_counts[entity, stage]["protected"],
                                     entity_stage_counts[entity, stage]["standard"])}
        for entity in sorted(entity_counts) for stage in STAGES
    ]
    family_rows = [{"scenario_family": name, **counts, **detection_stats(counts["tp"], counts["fp"], counts["fn"])}
                   for name, counts in sorted(families.items())]
    for arm in ("standard", "protected"):
        expected = report["arms"][arm]
        actual_boundaries = sum(row[f"{arm}_boundary_exposures"] for row in records)
        if actual_boundaries != expected["privacy"]["boundary_occurrence_exposures"]:
            raise ValueError("Per-investigation exposures do not reconcile with the scored aggregate")
    if any(sum(row[key] for row in records) != report["arms"]["protected"]["diagnostic_detection"][key]
           for key in ("tp", "fp", "fn")):
        raise ValueError("Per-investigation detection counts do not reconcile")
    if sum(row["source_selection_changed"] for row in records) != len(report["source_selection_changes"]):
        raise ValueError("Source-selection changes do not reconcile")
    timing = report["timing"]
    timing_rows = []
    for metric in ("median_ms", "p95_ms"):
        before, after = (timing[arm][metric] for arm in ("standard", "protected"))
        timing_rows.append({"split": split, "metric": metric, "standard": before, "protected": after,
                            "absolute_overhead_ms": after - before, "relative_overhead": ratio(after - before, before)})
    result = {
        "split": split, "scenario_families": len(families), "replicates": BOOTSTRAP_REPLICATES, "seed": BOOTSTRAP_SEED,
        "interval_method": "paired descriptive percentile bootstrap resampling entire scenario families within split",
        "intervals_95": family_bootstrap(families),
        "fact_unconfirmed": fact_unconfirmed,
        "failure_counts": dict(Counter(row["source"] for row in failures)),
        "timing_comparison": timing_rows,
        "paired_median_delta_ms": timing["paired_median_delta_ms"],
    }
    if write:
        for suffix, rows in (
            ("entities", entity_rows), ("entity_boundaries", entity_stage_rows), ("locations", location_rows),
            ("scenario_families", family_rows), ("investigations", records), ("timing", timing_rows),
        ):
            write_csv(reports / f"expanded_{split}_{suffix}.csv", rows)
        data = {"summary": result, "cases": failures}
        (reports / f"expanded_{split}_failure_metadata.json").write_text(
            json.dumps(data, ensure_ascii=True, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return result


def compare_step26(reports, write):
    rows = []
    for split in ("development", "validation"):
        before = json.loads((REPORTS / f"expanded_{split}.json").read_bytes())
        after = json.loads((reports / f"expanded_{split}.json").read_bytes())
        if before["fixture_sha256"] != after["fixture_sha256"] or after["implementation_version"] != "Step26":
            raise ValueError("Step 25 and Step 26 inputs or implementation provenance do not match")

        def metrics(report):
            protected = report["arms"]["protected"]
            boundaries = report["boundaries"]
            return {
                **protected["diagnostic_detection"],
                "completed": protected["statuses"]["ok"],
                "model_calls": protected["model_calls"],
                "released_outputs": protected["output_total"],
                "confirmed_redactions": protected["confirmed_runtime_redactions"],
                "withheld_fields": protected["withheld_fields"],
                "blocked_calls": protected["blocked_calls"],
                "failed_stage_events": protected["failed_stage_events"],
                "residual_original_occurrences": protected["privacy"]["original_sensitive_occurrences_exposed_anywhere"],
                "residual_boundary_exposures": protected["privacy"]["boundary_occurrence_exposures"],
                "residual_released_occurrences": protected["released_sensitive_occurrences"],
                "evidence_retained": sum(row["protected_evidence_retained"] for row in boundaries),
                "evidence_in_standard": sum(row["standard_evidence"] for row in boundaries),
                "benign_retained": sum(row["protected_benign_retained"] for row in boundaries),
                "benign_in_standard": sum(row["standard_benign"] for row in boundaries),
                "facts_confirmed": sum(row["protected_facts_confirmed"] for row in boundaries),
                "facts_in_standard": sum(row["standard_facts"] for row in boundaries),
                "selection_changes": len(report["source_selection_changes"]),
                **{f"residual_{row['stage']}": row["protected_exposures"] for row in boundaries},
            }

        old, new = metrics(before), metrics(after)
        print(split, "standard arm results match Step 25:", before["arms"]["standard"] == after["arms"]["standard"])
        for key, value in old.items():
            rows.append({
                "split": split, "metric": key, "step25": value, "step26": new[key], "delta": new[key] - value,
            })
    if write:
        write_csv(reports / "step25_to_step26_comparison.csv", rows)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-reports", action="store_true")
    parser.add_argument("--step26", action="store_true")
    args = parser.parse_args()
    reports = REPORTS / "step26" if args.step26 else REPORTS
    for split in ("development", "validation"):
        print(json.dumps(analyze(split, args.write_reports, reports), ensure_ascii=True))
    if args.step26:
        compare_step26(reports, args.write_reports)


if __name__ == "__main__":
    main()
