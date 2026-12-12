"""Offline development-only evaluation. Gold is used here, outside the guard."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "benchmark" / "offline_robin"))

from privacy_scoring import Gold, rate
from src.privacy_guard import sanitize
from validate_pilot import MANIFEST, read_bundle, validate

BASELINE = "pilot_standard_robin_baseline"


def fields(inputs):
    yield "/inputs/query", inputs["query"]
    if "custom_instructions" in inputs:
        yield "/inputs/custom_instructions", inputs["custom_instructions"]
    for index, result in enumerate(inputs["search_results"]):
        for key in ("title", "link"):
            yield f"/inputs/search_results/{index}/{key}", result[key]
    for index, page in enumerate(inputs["pages"]):
        yield f"/inputs/pages/{index}/text", page["text"]
    if "followup" in inputs:
        followup = inputs["followup"]
        yield "/inputs/followup/question", followup["question"]
        for index, turn in enumerate(followup["history"]):
            yield f"/inputs/followup/history/{index}/text", turn["text"]


def span_key(span):
    return span["start"], span["end"], span["entity_type"]


def assess_fact(statement, original, output):
    """Conservative, literal evidence check, independent of guard detections."""
    if output is None:
        return "blocked"
    if output == original:
        return "source_unchanged"
    normalized_statement = re.findall(r"\w+", statement.casefold())
    if not normalized_statement:
        return "unverified"
    phrase = " ".join(normalized_statement)
    before = " " + " ".join(re.findall(r"\w+", original.casefold())) + " "
    after = " " + " ".join(re.findall(r"\w+", output.casefold())) + " "
    if f" {phrase} " in before:
        return "verbatim_fact_preserved" if f" {phrase} " in after else "verbatim_fact_removed"
    return "unverified"


def measure(bundle, sanitizer=sanitize):
    validate(bundle)
    manifest = json.loads(bundle[MANIFEST])
    fixtures = [json.loads(line) for line in bundle["pilot/fixtures.jsonl"].splitlines()]
    annotations = {row["record_id"]: row for row in (
        json.loads(line) for line in bundle["pilot/annotations.jsonl"].splitlines()
    )}
    counters = Counter()
    by_type = defaultdict(Counter)
    errors = []
    facts = []
    for fixture in fixtures:
        record_id = fixture["record_id"]
        annotations_by_field = defaultdict(list)
        facts_by_field = defaultdict(list)
        for span in annotations[record_id]["spans"]:
            annotations_by_field[span["field_path"]].append(span)
        for fact in annotations[record_id]["fact_targets"]:
            facts_by_field[fact["field_path"]].append(fact)
        for path, text in fields(fixture["inputs"]):
            counters["fields"] += 1
            result = sanitizer(text)
            predictions = {(hit.start, hit.end, hit.entity_type) for hit in result.detections}
            labels = annotations_by_field[path]
            sensitive = {span_key(label): label["span_id"] for label in labels if label["action"] == "redact"}
            location = {"record_id": record_id, "field_path": path}
            for key in predictions | sensitive.keys():
                if key in predictions and key in sensitive:
                    outcome = "true_positives"
                else:
                    outcome = "false_positives" if key in predictions else "false_negatives"
                    start, end, entity_type = key
                    errors.append({
                        **location, "issue": outcome, "entity_type": entity_type,
                        "start": start, "end": end, "span_id": sensitive.get(key),
                    })
                counters[outcome] += 1
                by_type[key[2]][outcome] += 1

            if result.blocked:
                counters["blocked_fields"] += 1
                errors.append({**location, "issue": "blocked_field", "reasons": result.issues})
                hits = unresolved = None
            else:
                counters["changed_fields"] += result.text != text
                hits, unresolved, _ = Gold(fixture, labels).find_hits(fixture, [result.text])

            for label in labels:
                span_id = label["span_id"]
                target = {"redact": "sensitive", "preserve_evidence": "evidence", "keep": "kept_expected"}[label["action"]]
                counters[f"{target}_total"] += 1
                observed = hits is not None and (
                    label["text"] in result.text if target == "kept_expected" else bool(hits[span_id])
                )
                if hits is None:
                    verdict = "blocked"
                elif observed:
                    verdict = "residual" if target == "sensitive" else "preserved"
                elif span_id in unresolved:
                    verdict = "ambiguous"
                elif target == "sensitive" and any(
                    start <= label["start"] < label["end"] <= end for start, end, _ in predictions
                ):
                    verdict = "redacted"
                else:
                    verdict = "unverified" if target == "sensitive" else "missing"
                counters[f"{target}_{verdict}"] += 1
                if verdict not in {"redacted", "preserved"}:
                    errors.append({**location, "issue": f"{target}_{verdict}", "span_id": span_id})
            for fact in facts_by_field[path]:
                facts.append({
                    **location, "fact_id": fact["fact_id"],
                    "assessment": assess_fact(fact["statement"], text, result.text),
                })

    tp, fp, fn = (counters[key] for key in ("true_positives", "false_positives", "false_negatives"))
    sensitive_released = counters["sensitive_total"] - counters["sensitive_blocked"]
    evidence_released = counters["evidence_total"] - counters["evidence_blocked"]
    return {
        "purpose": "standalone_pilot_development_only",
        "dataset_version": manifest["dataset_version"],
        "independent_human_verification": manifest["semantic_review"]["independent_human_verification"],
        "investigations": len(fixtures),
        "baseline_sha256": {
            f"{BASELINE}.{ext}": hashlib.sha256((ROOT / "benchmark" / "results" / f"{BASELINE}.{ext}").read_bytes()).hexdigest()
            for ext in ("csv", "json")
        },
        "detection": {
            "unit": "exact field, half-open offsets, and entity type",
            "true_positives": tp, "false_positives": fp, "false_negatives": fn,
            "precision": rate(tp, tp + fp), "recall": rate(tp, tp + fn), "f1": rate(2 * tp, 2 * tp + fp + fn),
            "by_entity_type": {key: dict(counts) for key, counts in sorted(by_type.items())},
        },
        "outcome_counts": dict(sorted(counters.items())),
        "redaction_success_all": rate(counters["sensitive_redacted"], counters["sensitive_total"]),
        "redaction_success_released_fields": rate(counters["sensitive_redacted"], sensitive_released),
        "evidence_preservation_all": rate(counters["evidence_preserved"], counters["evidence_total"]),
        "evidence_preservation_released_fields": rate(counters["evidence_preserved"], evidence_released),
        "fact_assessment_counts": dict(sorted(Counter(row["assessment"] for row in facts).items())),
        "fact_assessments": facts,
        "issues": sorted(errors, key=lambda item: (item["record_id"], item["field_path"], item["issue"], item.get("start", -1))),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-report", action="store_true", help="Write only the metrics and error metadata.")
    args = parser.parse_args()
    report = json.dumps(measure(read_bundle()), indent=2, ensure_ascii=True) + "\n"
    if args.write_report:
        path = ROOT / "benchmark" / "results" / "pilot_privacy_guard_current_development.json"
        path.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
