"""Independently validate pilot data, labels, corpus rules and manifest."""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import unquote, urlsplit

from jsonschema import Draft202012Validator

VERSION = Path(__file__).resolve().parent / "v1"
ARTIFACTS = (
    "fixture.schema.json", "annotation.schema.json", "policy.json",
    "pilot/fixtures.jsonl", "pilot/annotations.jsonl",
)
MANIFEST = "pilot/manifest.json"
EXPECTED_COUNTS = {"sensitive": 16, "mixed": 12, "benign": 8, "edge": 4}
EXPECTED_EDGE_COUNTS = {"positive": 2, "negative": 2}
TEXT_PATH = re.compile(
    r"/inputs/(query|custom_instructions|search_results/\d+/(title|link)|pages/\d+/text"
    r"|followup/(question|history/\d+/text))"
)


class ValidationFailure(ValueError):
    """Invalid benchmark or annotation."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationFailure(f"Duplicate JSON property: {key}")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValidationFailure(f"Invalid JSON constant: {value}")


def decode(data, label):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
    except (UnicodeError, ValueError) as error:
        raise ValidationFailure(f"{label}: {error}") from error


def read_rows(data, filename, schema):
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    rows = {}
    lines = data.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    for line_number, line in enumerate(lines, 1):
        location = f"{filename}:{line_number}"
        row = decode(line, location)
        error = next(validator.iter_errors(row), None)
        if error:
            raise ValidationFailure(f"{location} schema {error.json_path}: {error.message}")
        record_id = row["record_id"]
        if record_id in rows:
            raise ValidationFailure(f"{location}: duplicate record ID {record_id}")
        rows[record_id] = row
    return rows


def read_bundle():
    return {filename: (VERSION / filename).read_bytes() for filename in (*ARTIFACTS, MANIFEST)}


def resolve_field(fixture, path):
    if not TEXT_PATH.fullmatch(path):
        raise ValidationFailure(f"invalid text field path {path}")
    value = fixture
    try:
        for part in path.split("/")[1:]:
            if isinstance(value, list):
                index = int(part)
                if str(index) != part:
                    raise ValueError("noncanonical array index")
                value = value[index]
            else:
                value = value[part]
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise ValidationFailure(f"unresolved text field path {path}") from error
    if not isinstance(value, str):
        raise ValidationFailure(f"field path is not text: {path}")
    return value


def validate_sources(inputs):
    seen_ids = set()
    seen_links = set()
    for entry in inputs["search_results"]:
        source_id, link = entry["source_id"], entry["link"]
        if source_id in seen_ids or link in seen_links:
            raise ValidationFailure("duplicate source ID or URL in investigation")
        url = urlsplit(link)
        if url.scheme != "https" or not url.hostname or not url.hostname.endswith(".example.invalid"):
            raise ValidationFailure("source URL must use a reserved fixture host")
        if url.username is not None or url.password is not None:
            raise ValidationFailure("source URL contains user information")
        seen_ids.add(source_id)
        seen_links.add(link)
    pages = [page["source_id"] for page in inputs["pages"]]
    if len(pages) != len(set(pages)) or not set(pages) <= seen_ids:
        raise ValidationFailure("duplicate or unresolved page source ID")


def validate_spans(fixture, annotation, reasons):
    by_field, span_ids = {}, set()
    for span in annotation["spans"]:
        path, start, end = span["field_path"], span["start"], span["end"]
        if span["span_id"] in span_ids:
            raise ValidationFailure(f"duplicate span ID {span['span_id']}")
        span_ids.add(span["span_id"])
        field = resolve_field(fixture, path)
        if not start < end <= len(field) or field[start:end] != span["text"]:
            raise ValidationFailure(f"invalid Unicode offsets or text at {path}[{start}:{end}]")
        if reasons.get(span["reason_code"]) != [span["entity_type"], span["action"]]:
            raise ValidationFailure(f"invalid action or entity for reason {span['reason_code']}")
        if span["reason_code"] == "masked_value" and not re.fullmatch(r"[•*]+", span["text"]):
            raise ValidationFailure("kept masked credential contains a visible fragment")
        if span["representation"] == "percent_encoded":
            if not path.endswith("/link") or not re.search(r"%[0-9A-Fa-f]{2}", span["text"]):
                raise ValidationFailure("percent-encoded span requires URL encoding in a link")
            unquote(span["text"], errors="strict")
        by_field.setdefault(path, []).append((start, end))
    for path, spans in by_field.items():
        ordered = sorted(spans)
        if any(left[1] > right[0] for left, right in zip(ordered, ordered[1:])):
            raise ValidationFailure(f"overlapping spans at {path}")


def validate_category(category, annotation):
    actions = {span["action"] for span in annotation["spans"]}
    positive = "redact" in actions
    has_evidence = "preserve_evidence" in actions
    polarity = annotation["edge_polarity"]
    if category == "edge":
        if polarity != ("positive" if positive else "negative") or not annotation["review_reasons"]:
            raise ValidationFailure("edge polarity or missing human review reason")
        return
    if polarity is not None:
        raise ValidationFailure("non-edge record has edge polarity")
    expected = "benign"
    if positive:
        expected = "mixed" if has_evidence else "sensitive"
    if category != expected:
        raise ValidationFailure(f"category {category} conflicts with actions. Expected {expected}")


def validate_fact_targets(fixture, annotation):
    fact_ids = set()
    for target in annotation["fact_targets"]:
        if target["fact_id"] in fact_ids:
            raise ValidationFailure(f"duplicate fact ID {target['fact_id']}")
        fact_ids.add(target["fact_id"])
        resolve_field(fixture, target["field_path"])


def fingerprint(inputs):
    # Resolve source references to their result positions so renaming IDs cannot hide duplicates.
    order = {entry["source_id"]: index for index, entry in enumerate(inputs["search_results"])}
    contents = dict(inputs)
    contents["search_results"] = [[entry["title"], entry["link"]] for entry in inputs["search_results"]]
    contents["pages"] = sorted([order[page["source_id"]], page["text"]] for page in inputs["pages"])
    return json.dumps(contents, sort_keys=True, ensure_ascii=False)


def validate(data):
    manifest = decode(data[MANIFEST], MANIFEST)
    policy = decode(data["policy.json"], "policy.json")
    fixtures = read_rows(data[ARTIFACTS[3]], ARTIFACTS[3], decode(data[ARTIFACTS[0]], ARTIFACTS[0]))
    annotations = read_rows(data[ARTIFACTS[4]], ARTIFACTS[4], decode(data[ARTIFACTS[1]], ARTIFACTS[1]))
    if fixtures.keys() != annotations.keys():
        raise ValidationFailure("fixture and annotation IDs do not match")
    counts = Counter(row["category"] for row in fixtures.values())
    polarities = Counter()
    entity_actions = Counter()
    surfaces = Counter()
    review = {}
    seen = {}
    for record_id, fixture in fixtures.items():
        annotation = annotations[record_id]
        try:
            validate_sources(fixture["inputs"])
            identity = fingerprint(fixture["inputs"])
            if identity in seen:
                raise ValidationFailure(f"duplicate investigation inputs also used by {seen[identity]}")
            seen[identity] = record_id
            validate_spans(fixture, annotation, policy["reason_codes"])
            validate_category(fixture["category"], annotation)
            validate_fact_targets(fixture, annotation)
        except (ValidationFailure, UnicodeError) as error:
            raise ValidationFailure(f"{record_id}: {error}") from error
        if annotation["edge_polarity"]:
            polarities[annotation["edge_polarity"]] += 1
        if annotation["review_reasons"]:
            review[record_id] = annotation["review_reasons"]
        for span in annotation["spans"]:
            entity_actions[(span["entity_type"], span["action"])] += 1
            surfaces[span["field_path"].split("/")[2]] += 1
    if counts != EXPECTED_COUNTS or polarities != EXPECTED_EDGE_COUNTS:
        raise ValidationFailure("unexpected pilot category or edge counts")
    expected_manifest = {
        "dataset_version": "1.1", "fixture_schema_version": "1.0",
        "annotation_schema_version": "1.1", "policy_version": policy["version"],
        "split": "pilot", "future_held_out_eligible": False, "record_count": len(fixtures),
        "category_counts": dict(counts), "edge_polarity_counts": dict(polarities),
        "authoring_method": "manual_segments", "random_seed": None,
        "semantic_review": {"method": "ai_assisted", "independent_human_verification": "pending"},
        "sha256": {filename: hashlib.sha256(data[filename]).hexdigest() for filename in ARTIFACTS},
    }
    if not isinstance(manifest, dict) or manifest.get("sha256") != expected_manifest["sha256"]:
        raise ValidationFailure("manifest SHA-256 entries do not match artifact bytes")
    if json.dumps(manifest, sort_keys=True) != json.dumps(expected_manifest, sort_keys=True):
        raise ValidationFailure("manifest metadata does not match corpus")
    return {
        "records": len(fixtures), "categories": dict(counts), "edges": dict(polarities),
        "fact_targets": sum(len(row["fact_targets"]) for row in annotations.values()),
        "spans": sum(entity_actions.values()), "actions": dict(Counter(
            span["action"] for annotation in annotations.values() for span in annotation["spans"]
        )),
        "entities_by_action": {f"{entity}/{action}": count for (entity, action), count in sorted(entity_actions.items())},
        "annotated_surfaces": dict(surfaces), "human_review": review,
    }


if __name__ == "__main__":
    try:
        print(json.dumps(validate(read_bundle()), indent=2, sort_keys=True))
    except (OSError, ValidationFailure) as error:
        raise SystemExit(f"Validation failed: {error}") from error
