"""Custody-only release validation. Emits aggregates and case IDs, never held-out labels."""

import argparse
import hashlib
import ipaddress
import itertools
import json
import re
import sys
import unicodedata
from collections import Counter, defaultdict
from urllib.parse import unquote

from build_expanded import BENCHMARK, COUNTS, HERE, POLICY, SPLITS, VERSION, build, family_plan, jsonl

sys.path.insert(0, str(BENCHMARK))
from validate_pilot import (
    ValidationFailure, fingerprint, read_rows, resolve_field, validate_category,
    validate_fact_targets, validate_sources, validate_spans,
)

SCORABLE_LOCATIONS = {
    "/inputs/query": "query", "/inputs/custom_instructions": "custom_instructions",
    "/inputs/followup/question": "followup_question",
}
DOC_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
))


def locations(fixture):
    inputs = fixture["inputs"]
    paths = ["/inputs/query"]
    if "custom_instructions" in inputs:
        paths.append("/inputs/custom_instructions")
    for index, _ in enumerate(inputs["search_results"]):
        paths.extend(f"/inputs/search_results/{index}/{name}" for name in ("title", "link"))
    paths.extend(f"/inputs/pages/{index}/text" for index, _ in enumerate(inputs["pages"]))
    if "followup" in inputs:
        paths.append("/inputs/followup/question")
        paths.extend(f"/inputs/followup/history/{i}/text" for i, _ in enumerate(inputs["followup"]["history"]))
    return paths


def surface(path):
    if path in SCORABLE_LOCATIONS:
        return SCORABLE_LOCATIONS[path]
    if path.startswith("/inputs/pages/"):
        return "page"
    if path.startswith("/inputs/followup/history/"):
        return "followup_history"
    return path.rsplit("/", 1)[-1]


def private_fingerprint(span):
    content = normalize(span["text"])
    if span["entity_type"] == "PHONE":
        content = re.sub(r"\D", "", content)[-10:]
    return span["entity_type"], content


def normalize(value):
    return unicodedata.normalize("NFC", unquote(value)).casefold()


def validate_record(fixture, annotation):
    validate_sources(fixture["inputs"])
    validate_spans(fixture, annotation, POLICY["reason_codes"])
    validate_category(fixture["category"], annotation)
    validate_fact_targets(fixture, annotation)
    source_ids = {row["source_id"] for row in fixture["inputs"]["search_results"]}
    source_labels = annotation["source_labels"]
    if {row["source_id"] for row in source_labels} != source_ids or len(source_labels) != len(source_ids):
        raise ValidationFailure("source relevance labels do not map one-to-one to results")
    if all(row["relevance"] == "irrelevant" for row in source_labels):
        raise ValidationFailure("fixture has no relevant search result")
    for span in annotation["spans"]:
        value = unquote(span["text"], errors="strict")
        if span["entity_type"] == "EMAIL" and not value.rsplit("@", 1)[-1].endswith(".example.invalid"):
            raise ValidationFailure("labelled email is outside the reserved domain")
        if span["entity_type"] == "PHONE" and not re.fullmatch(r"\d{3}55501\d{2}", re.sub(r"\D", "", value)[-10:]):
            raise ValidationFailure("labelled telephone is outside the fictional-use range")
        if span["entity_type"] == "PUBLIC_IOC" and not any(ipaddress.ip_address(value) in net for net in DOC_NETWORKS):
            raise ValidationFailure("labelled IP address is outside documentation ranges")


def normalized_content(fixture, annotation=None):
    """Normalize text surfaces, stripping location IDs and excluding URL metadata."""
    by_field = defaultdict(list)
    if annotation:
        for span in annotation["spans"]:
            by_field[span["field_path"]].append(span)
    result = []
    for path in locations(fixture):
        if surface(path) == "link":
            continue
        text = resolve_field(fixture, path)
        for span in sorted(by_field[path], key=lambda item: item["start"], reverse=True):
            text = text[:span["start"]] + " slot_" + span["entity_type"].lower() + " " + text[span["end"]:]
        tokens = re.findall(r"\w+", normalize(text))
        if annotation:
            tokens = [re.sub(r"\d+", "num", token) for token in tokens]
        result.extend(tokens + ["fieldbreak"])
    return tuple(result)


def similarities(rows):
    """Exhaustive ordered five-token shingle comparison, using bitsets."""
    vocab = {}
    signatures = []
    for fixture, annotation in rows:
        tokens = normalized_content(fixture, annotation)
        mask = 0
        for shingle in zip(*(tokens[index:] for index in range(5))):
            code = vocab.setdefault(shingle, len(vocab))
            mask |= 1 << code
        signatures.append((fixture, mask))
    categories = {
        kind: {"pairs": 0, "at_or_above_0_60": 0, "at_or_above_0_80": 0, "max_jaccard": 0.0, "max_pair_ids": []}
        for kind in ("within_family", "same_split_different_family", "cross_split")
    }
    cross_candidates = []
    for (left, left_mask), (right, right_mask) in itertools.combinations(signatures, 2):
        if left["split"] != right["split"]:
            kind = "cross_split"
        elif left["group_id"] == right["group_id"]:
            kind = "within_family"
        else:
            kind = "same_split_different_family"
        stats = categories[kind]
        stats["pairs"] += 1
        similarity = (left_mask & right_mask).bit_count() / (left_mask | right_mask).bit_count()
        if similarity >= 0.60:
            stats["at_or_above_0_60"] += 1
        if similarity >= 0.80:
            stats["at_or_above_0_80"] += 1
            if kind == "cross_split":
                cross_candidates.append([left["record_id"], right["record_id"], round(similarity, 6)])
        if similarity > stats["max_jaccard"]:
            stats["max_jaccard"] = similarity
            stats["max_pair_ids"] = [left["record_id"], right["record_id"]]
    return {"metric": "delexicalized_ordered_5_token_shingle_jaccard", "groups": categories,
            "cross_split_review_pairs_at_0_80": cross_candidates}


def audit():
    artifacts, _, in_memory_labels = build(custody=True)
    expected = set(artifacts)
    actual = {path.relative_to(VERSION).as_posix() for path in VERSION.rglob("*") if path.is_file()}
    if actual != expected:
        raise ValidationFailure("unexpected, missing, or misplaced release artifact")
    manifest = json.loads((VERSION / "manifest.json").read_bytes())
    for name, content in artifacts.items():
        raw = (VERSION / name).read_bytes()
        if raw != content:
            raise ValidationFailure(f"deterministic reproduction mismatch: {name}")
        if name != "manifest.json" and hashlib.sha256(raw).hexdigest() != manifest["sha256"].get(name):
            raise ValidationFailure(f"artifact hash mismatch: {name}")
    commitment = hashlib.sha256(jsonl(in_memory_labels["held_out"])).hexdigest()
    if commitment != manifest["held_out_gold_commitments"]["held_out/annotations.jsonl"]:
        raise ValidationFailure("held-out gold commitment mismatch")
    fixture_schema = json.loads(artifacts["fixture.schema.json"])
    annotation_schema = json.loads(artifacts["annotation.schema.json"])
    planned = {family[0]: split for split, _, family in family_plan()}
    assert planned == manifest["family_splits"]
    split_stats = {}
    entity_counts, location_counts, action_counts = Counter(), Counter(), Counter()
    field_entities = Counter()
    source_counts = Counter()
    seen_ids, exact, normalized = set(), set(), set()
    groups = defaultdict(Counter)
    private_splits = {}
    pilot_gold = [json.loads(line) for line in (BENCHMARK / "v1/pilot/annotations.jsonl").read_bytes().splitlines()]
    pilot_privates = {private_fingerprint(span) for row in pilot_gold for span in row["spans"] if span["action"] == "redact"}
    pilot_fixtures = [json.loads(line) for line in (BENCHMARK / "v1/pilot/fixtures.jsonl").read_bytes().splitlines()]
    exact.update(fingerprint(row["inputs"]) for row in pilot_fixtures)
    normalized.update(normalized_content(row) for row in pilot_fixtures)
    rows = []
    for split, family_count in SPLITS.items():
        path = f"{split}/fixtures.jsonl"
        fixtures = read_rows(artifacts[path], path, fixture_schema)
        path = f"{split}/annotations.jsonl"
        gold = read_rows(artifacts[path] if split != "held_out" else jsonl(in_memory_labels[split]), path, annotation_schema)
        if fixtures.keys() != gold.keys() or fixtures.keys() & seen_ids:
            raise ValidationFailure("unmatched or repeated investigation ID")
        seen_ids.update(fixtures)
        categories, edge, local = Counter(), Counter(), Counter()
        for record_id, fixture in fixtures.items():
            annotation = gold[record_id]
            validate_record(fixture, annotation)
            family = fixture["group_id"]
            if fixture["split"] != split or planned.get(family) != split or fixture["template_family_id"] != family:
                raise ValidationFailure(f"split or family mismatch: {record_id}")
            exact_key = fingerprint(fixture["inputs"])
            normalized_key = normalized_content(fixture)
            if exact_key in exact or normalized_key in normalized:
                raise ValidationFailure(f"duplicate investigation: {record_id}")
            exact.add(exact_key)
            normalized.add(normalized_key)
            category = fixture["category"]
            categories[category] += 1
            groups[family][category] += 1
            if annotation["edge_polarity"]:
                edge[annotation["edge_polarity"]] += 1
            local["followup_investigations"] += "followup" in fixture["inputs"]
            local["multi_source_investigations"] += len(annotation["source_labels"]) > 1
            local["fact_targets"] += len(annotation["fact_targets"])
            local["flagged_records"] += bool(annotation["review_reasons"])
            source_counts.update(row["relevance"] for row in annotation["source_labels"])
            for span in annotation["spans"]:
                action_counts[span["action"]] += 1
                if span["action"] == "redact":
                    key = private_fingerprint(span)
                    if key in pilot_privates or private_splits.setdefault(key, split) != split:
                        raise ValidationFailure(f"private value reused across splits or pilot: {record_id}")
                    entity_counts[span["entity_type"]] += 1
                    location_counts[surface(span["field_path"])] += 1
                    field_entities[(record_id, span["field_path"])] += 1
            rows.append((fixture, annotation))
        if categories != {category: n * family_count for category, n in COUNTS.items()}:
            raise ValidationFailure(f"stratified counts differ for {split}")
        if edge != {"positive": family_count, "negative": family_count}:
            raise ValidationFailure(f"edge polarity counts differ for {split}")
        split_stats[split] = {"records": len(fixtures), "families": family_count, "categories": dict(categories),
                              "edge_polarity": dict(edge), **dict(local)}
    if len(seen_ids) != 1000 or set(groups) != set(planned) or any(counts != COUNTS for counts in groups.values()):
        raise ValidationFailure("total record or family counts differ")
    similarity = similarities(rows)
    return {
        "records": len(seen_ids), "splits": split_stats, "family_count": len(groups),
        "cases_per_family": 20, "actions": dict(action_counts), "sensitive_entities": dict(entity_counts),
        "sensitive_locations": dict(location_counts), "source_relevance": dict(source_counts),
        "fields_with_multiple_sensitive_entities": sum(count > 1 for count in field_entities.values()),
        "exact_or_normalized_text_duplicates": 0, "cross_split_or_pilot_private_reuse": 0,
        "similarity": similarity, "deterministic_artifacts_matched": len(artifacts),
        "held_out_gold_commitment_verified_in_memory": True,
        "independent_human_verification": "pending",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--custody-audit", action="store_true", required=True)
    parser.add_argument("--write-report", action="store_true")
    args = parser.parse_args()
    try:
        report = json.dumps(audit(), ensure_ascii=True, sort_keys=True, indent=2) + "\n"
    except (ValidationFailure, OSError, ValueError) as error:
        raise SystemExit(f"Expanded validation failed: {error}") from error
    if args.write_report:
        (HERE / "validation_report.json").write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
