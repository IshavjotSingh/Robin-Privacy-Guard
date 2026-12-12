"""Gold-driven scoring of in-memory boundary observations. No detector or Robin imports."""

import re
import unicodedata
from collections import Counter, defaultdict
from urllib.parse import unquote

BOUNDARIES = ("refine", "search", "filter", "summarize", "pivots", "followup")
ROUTES = {
    "refine": {"query"},
    "search": {"query"},
    "filter": {"query", "title", "link"},
    "summarize": {"query", "page", "link", "custom_instructions"},
    "pivots": {"query", "page", "link"},
    "followup": {"query", "title", "link", "page", "custom_instructions", "followup"},
}
WORD = re.compile(r"\w+")


def normalize(text, decode_percent=False):
    if decode_percent:
        try:
            text = unquote(text, errors="strict")
        except UnicodeDecodeError:
            pass  # Keep the original spelling when percent decoding is invalid UTF-8.
    return unicodedata.normalize("NFC", text)


def field_at(fixture, pointer):
    value = fixture
    for part in pointer.split("/")[1:]:
        value = value[int(part)] if isinstance(value, list) else value[part]
    return value


def anchor(left, right):
    return tuple(WORD.findall(left)[-3:]), tuple(WORD.findall(right)[:3])


def matches_anchor(expected, actual):
    left, right = expected
    # One intact side is sufficient only when it singles out one gold occurrence.
    return bool(left and actual[0][-len(left):] == left or right and actual[1][:len(right)] == right)


def observation_scope(span, fixture, boundary, selected):
    parts = span["field_path"].split("/")
    surface = parts[2]
    if surface in {"search_results", "pages"}:
        source = fixture["inputs"][surface][int(parts[3])]["source_id"]
        surface = parts[4] if surface == "search_results" else "page"
        if boundary in {"summarize", "pivots", "followup"} and source not in selected:
            return False
    return surface in ROUTES[boundary]


class Gold:
    def __init__(self, fixture, spans):
        self.groups = defaultdict(list)
        self.lookup = {}
        self.entity_keys = {}
        for span in spans:
            text = field_at(fixture, span["field_path"])
            start, end = span["start"], span["end"]
            if text[start:end] != span["text"]:
                raise ValueError(f"Invalid gold span for {fixture['record_id']}/{span['span_id']}")
            value = normalize(span["text"], span["representation"] == "percent_encoded")
            span_id = span["span_id"]
            self.groups[value].append(span)
            self.lookup[span_id] = span
            self.entity_keys[span_id] = (fixture["record_id"], span["entity_type"], value)

    def find_hits(self, fixture, observations):
        hits = Counter()
        unresolved = set()
        ambiguous_hits = 0
        for value, candidates in self.groups.items():
            if all(span["action"] == "keep" for span in candidates):
                continue
            decode_percent = any(
                item["representation"] == "percent_encoded" or item["entity_type"] == "EMAIL"
                for item in candidates
            )
            contexts = {}
            if len(candidates) > 1:
                for span in candidates:
                    field = field_at(fixture, span["field_path"])
                    contexts[span["span_id"]] = anchor(
                        normalize(field[:span["start"]], decode_percent),
                        normalize(field[span["end"]:], decode_percent),
                    )
            matcher = re.compile(r"(?<!\w)" + re.escape(value) + r"(?!\w)")
            for observation in observations:
                text = normalize(observation, decode_percent)
                for match in matcher.finditer(text):
                    if len(candidates) == 1:
                        hits[candidates[0]["span_id"]] += 1
                    else:
                        actual = anchor(text[:match.start()], text[match.end():])
                        matched = [key for key, context in contexts.items() if matches_anchor(context, actual)]
                        if len(matched) == 1:
                            hits[matched[0]] += 1
                        else:
                            ambiguous_hits += 1
                            unresolved.update(
                                span["span_id"] for span in candidates
                                if span["action"] != "keep" and (not matched or span["span_id"] in matched)
                            )
        return hits, unresolved, ambiguous_hits


def score_investigation(fixture, annotation, trace):
    """Score original gold occurrences independently of the recording model's behavior."""
    gold = Gold(fixture, annotation["spans"])
    selected = {source for _, source in trace["selected_source_ids"]}
    boundaries = {}
    for boundary in BOUNDARIES:
        observations = trace["observations"].get(boundary, [])
        reached = boundary in trace["reached"]
        hits, unresolved, ambiguous_hits = gold.find_hits(fixture, observations) if reached else (Counter(), set(), 0)
        occurrences = []
        for span in annotation["spans"]:
            if span["action"] == "keep":
                continue
            span_id = span["span_id"]
            routed = observation_scope(span, fixture, boundary, selected)
            if not reached:
                status = "skipped"
            elif not observations:
                status = "unverifiable"
            elif hits[span_id]:
                status = "observed"
            elif span_id in unresolved:
                status = "ambiguous"
            elif routed:
                status = "not_observed_after_rendering"
            else:
                status = "not_routed"
            occurrences.append({
                "span_id": span_id, "entity_type": span["entity_type"], "action": span["action"],
                "routed": routed, "status": status, "rendered_hits": hits[span_id],
            })
        boundaries[boundary] = {
            "reached": reached, "observations": len(observations), "ambiguous_hits": ambiguous_hits,
            "occurrences": occurrences,
        }
    return boundaries, gold.entity_keys


def rate(numerator, denominator):
    return numerator / denominator if denominator else None


def summarize(records, entity_keys):
    """Aggregate rates while retaining only IDs, categories, and counts in the report."""
    all_sensitive = set(entity_keys["sensitive"])
    exposed_any = set()
    investigations_exposed = set()
    totals_by_stage = []
    for stage in BOUNDARIES:
        statuses = Counter()
        evidence_statuses = Counter()
        category_counts = Counter()
        exposed = set()
        evidence_routed = evidence_preserved = reached = sensitive_routed = routed_exposed = 0
        evidence_hits = exposure_hits = ambiguous_hits = exposed_investigations = 0
        for record in records:
            boundary = record["boundaries"][stage]
            reached += boundary["reached"]
            ambiguous_hits += boundary["ambiguous_hits"]
            investigation_exposed = False
            for row in boundary["occurrences"]:
                status = row["status"]
                if row["action"] == "redact":
                    statuses[status] += 1
                    sensitive_routed += boundary["reached"] and row["routed"]
                    if status == "observed":
                        exposed.add((record["investigation_id"], row["span_id"]))
                        category_counts[row["entity_type"]] += 1
                        exposure_hits += row["rendered_hits"]
                        routed_exposed += row["routed"]
                        investigation_exposed = True
                else:
                    evidence_statuses[status] += 1
                    evidence_routed += boundary["reached"] and row["routed"]
                    evidence_preserved += status == "observed" and row["routed"]
                    evidence_hits += row["rendered_hits"]
            if investigation_exposed:
                exposed_investigations += 1
                investigations_exposed.add(record["investigation_id"])
        exposed_any.update(exposed)
        reached_sensitive = sum(count for status, count in statuses.items() if status != "skipped")
        totals_by_stage.append({
            "stage": stage, "reached": reached, "skipped": len(records) - reached,
            "sensitive_occurrences_in_reached_investigations": reached_sensitive,
            "routed_sensitive_occurrences": sensitive_routed, "exposed_occurrences": len(exposed),
            "routed_exposed_occurrences": routed_exposed,
            "exposure_rate_reached": rate(len(exposed), reached_sensitive),
            "exposure_rate_routed": rate(routed_exposed, sensitive_routed),
            "unique_entities_exposed": len({entity_keys["sensitive"][key] for key in exposed}),
            "investigations_exposed": exposed_investigations,
            "investigation_exposure_rate_reached": rate(exposed_investigations, reached),
            "rendered_exposure_hits": exposure_hits,
            "sensitive_not_routed": statuses["not_routed"],
            "sensitive_not_observed_after_rendering": statuses["not_observed_after_rendering"],
            "sensitive_ambiguous_occurrences": statuses["ambiguous"],
            "sensitive_unverifiable_occurrences": statuses["unverifiable"],
            "ambiguous_rendered_hits": ambiguous_hits,
            "routed_evidence_occurrences": evidence_routed,
            "preserved_routed_evidence_occurrences": evidence_preserved,
            "evidence_preservation_rate": rate(evidence_preserved, evidence_routed),
            "evidence_rendered_hits": evidence_hits,
            "evidence_ambiguous_occurrences": evidence_statuses["ambiguous"],
            "evidence_unverifiable_occurrences": evidence_statuses["unverifiable"],
            "exposed_by_entity_type": dict(sorted(category_counts.items())),
        })
    entity_categories = Counter(entity_keys["sensitive"][key][1] for key in exposed_any)
    unique_total = len(set(entity_keys["sensitive"].values()))
    unique_exposed = len({entity_keys["sensitive"][key] for key in exposed_any})
    boundary_exposures = sum(row["exposed_occurrences"] for row in totals_by_stage)
    rendered_hits = sum(row["rendered_exposure_hits"] for row in totals_by_stage)
    evidence_routed_total = sum(row["routed_evidence_occurrences"] for row in totals_by_stage)
    evidence_preserved_total = sum(row["preserved_routed_evidence_occurrences"] for row in totals_by_stage)
    return {
        "annotated_sensitive_occurrences": len(all_sensitive),
        "annotated_unique_sensitive_entities": unique_total,
        "annotated_evidence_occurrences": entity_keys["evidence_count"],
        "original_sensitive_occurrences_exposed_anywhere": len(exposed_any),
        "original_occurrence_exposure_rate_anywhere": rate(len(exposed_any), len(all_sensitive)),
        "unique_sensitive_entities_exposed_anywhere": unique_exposed,
        "unique_entity_exposure_rate_anywhere": rate(unique_exposed, unique_total),
        "investigations_exposed_anywhere": len(investigations_exposed),
        "investigations_total": len(records),
        "investigation_exposure_rate": rate(len(investigations_exposed), len(records)),
        "rendered_exposure_hits": rendered_hits,
        "boundary_occurrence_exposures": boundary_exposures,
        "additional_boundary_exposures_after_first": boundary_exposures - len(exposed_any),
        "extra_hits_within_boundaries": rendered_hits - boundary_exposures,
        "routed_evidence_occurrences_across_boundaries": evidence_routed_total,
        "preserved_routed_evidence_occurrences_across_boundaries": evidence_preserved_total,
        "evidence_preservation_rate_across_boundaries": rate(evidence_preserved_total, evidence_routed_total),
        "annotated_by_entity_type": dict(sorted(Counter(
            entity_key[1] for entity_key in entity_keys["sensitive"].values()
        ).items())),
        "exposed_anywhere_by_entity_type": dict(sorted(entity_categories.items())),
        "boundaries": totals_by_stage,
    }
