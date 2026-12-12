"""Generate the expanded benchmark from authored segments. No detector is imported."""

import argparse
import hashlib
import json
import random
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
BENCHMARK = HERE.parent
VERSION = HERE / "v1"
SPLITS = {"development": 30, "validation": 10, "held_out": 10}
COUNTS = {"sensitive": 8, "mixed": 6, "benign": 4, "edge": 2}
SEEDS = {"family_split": 612023, "scenario_values": 612024, "review_sample": 612025}
POLICY = json.loads((BENCHMARK / "v1/policy.json").read_bytes())
SEASONS = ("winter", "spring", "summer", "autumn")
CHANNELS = ("shift handover", "ticket export", "release review", "incident drill", "queue audit")
EPISODES = {
    "development": (
        "The technician replayed an archive from local storage",
        "Dispatch compared the shift log with an earlier physical count",
        "A supervisor checked whether a rollback cleared the pending alert",
        "Records were compared across two maintenance windows",
        "The shift lead cross-checked the dispatch message against the controller display",
        "An inspection compared the console timestamp to the paper checklist",
        "The team isolated a training workstation for the repeat test",
        "An export was compared with a backup copied before the restart",
        "A second operator repeated the procedure after closing the session",
        "A tabletop drill compared summaries from two maintenance shifts",
    ),
    "validation": (
        "The discrepancy surfaced in a reconciled exception register",
        "Two inspectors compared their observations after the review",
        "The check was repeated with a replacement controller attached",
        "The reviewer called out a mismatch between the archived file and the live console",
        "A controlled queue replay preceded the manual inspection",
        "The investigation isolated the offline copy from fresh telemetry",
        "A dry run validated the service connector under a simulated timeout",
        "The comparison packet includes screen text transcribed by a duty analyst",
        "The chronology was checked after the previous operator signed out",
        "A calibration round covered a separate work area before restoring service",
    ),
    "held_out": (
        "An on-call engineer documented the symptom after changing the access mode",
        "An early walk-through found the mismatch beside an otherwise healthy monitor",
        "The briefing excerpt comes from a training console with simulated traffic",
        "A coordinator returned to the incident after checking the recovery checklist",
        "An observer reread a copied exchange before briefing the morning crew",
        "A rehearsal put both controls into a temporary maintenance profile",
        "The caseworker attached a short note after a brief service interruption",
        "The latest memo asks a different team to repeat the observation under load",
        "The delegate tested the recovery sequence on a spare workstation",
        "The dispatch packet notes that an operator cleared the pending change",
    ),
}
NAMES = ("Aëlin", "Césarin", "Dovéla", "Elnori", "Fayven", "Irielle", "Kovian", "Maëvon", "Norevi", "Sorelin")
FAMILY_NAMES = ("Avreth", "Belvane", "Corveth", "Denvair", "Esbrin", "Farvoss", "Glavryn", "Helvour", "Ivress", "Jandrel")
PRIVATE_REASONS = ("private_person", "private_contact", "private_callback", "private_finance",
                   "password_value", "token_value", "private_linkage")
POSITIVE_SURFACES = (
    ["page"] * 8 + ["query"] * 3 + ["title"] * 3 + ["link"] * 2
    + ["custom_instructions", "followup_question", "followup_history", "followup_history"]
)

# Each split has independent framing text. A family inherits only its assigned split's styles.
STYLES = {
    "development": (
        ("Review {setting} under the {channel}", "{season} operations note for {setting}",
         "The maintenance desk noted that {detail}."),
        ("What was logged for {setting} during the {channel}?", "{setting} — retest worksheet",
         "During the retest, staff found that {detail}."),
        ("Summarize the {season} record for {setting}", "{setting} watch sheet",
         "The operator's worksheet says {detail}."),
        ("Trace the {channel} account of {setting}", "Technician notes on {setting}",
         "We checked the local relay. Earlier in the shift, {detail}."),
        ("Which {setting} changes matter to the {channel}?", "Dispatch worksheet: {setting}",
         "According to dispatch, {detail}."),
    ),
    "validation": (
        ("Reconstruct the {channel} timeline for {setting}", "Exception register — {setting}",
         "An exception surfaced in the {season} register: {detail}."),
        ("Triage conflicting observations in {setting}", "{season} retrospective on {setting}",
         "The second observer agreed with the first; {detail}."),
        ("Link the {setting} observation to the {channel}", "Consolidated observation lists for {setting}",
         "A hand-checked export indicated the following: {detail}."),
        ("Where did the {setting} discrepancy surface?", "Local reconciliation of {setting}",
         "Before reconciliation, {detail}. That discrepancy was logged."),
        ("Find the {setting} entry associated with {season}", "{setting} review packet",
         "The written packet highlights an unexpected pattern: {detail}."),
    ),
    "held_out": (
        ("Give the on-call analyst a brief on {setting}", "Caseworker digest for {setting}",
         "The {channel} update reads differently from earlier reports. In particular, {detail}."),
        ("The {season} response team asks about {setting}", "{setting} — forwarded exchange",
         "A forwarded exchange summarizes it this way: {detail}."),
        ("Explain the awkward checkpoint in {setting}", "Coordination memo about {setting}",
         "Rather than treating it as a fresh incident, the team documented that {detail}."),
        ("What needs checking next in {setting}?", "Notes from a walk-through of {setting}",
         "The walk-through moved to the last station after staff noticed that {detail}."),
        ("Build a short briefing on {setting} from the {channel}", "Briefing draft on {setting}",
         "At the close of the drill, one entry stood out: {detail}."),
    ),
}

PRIVATE_FORMS = {
    "development": (
        ("Assigned to ", " for reconciliation"), ("Private mailbox ", " received the handover"),
        ("Callback number ", " was on the duty card"), ("Quote settlement ref ", " in the ledger"),
        ("Password: “", "”"), ("Bearer token=", ""), ("Private case ID ", " is on the sheet"),
    ),
    "validation": (
        ("The recipient was ", ""), ("Desk follow-up goes to ", ""),
        ("Use ", " as the private telephone"), ("", " is the private transaction reference"),
        ("The passphrase is '", "'"), ("Client secret: ", ""), ("Account owner locator ", " was logged"),
    ),
    "held_out": (
        ("The private handover named ", ""), ("Reply directly to ", ""),
        ("After the restart, call ", ""), ("For the private payout, reconcile ", ""),
        ("Enter password ", " when asked"), ("API key: ", ""), ("Customer identifier ", " appears in the export"),
    ),
}


@dataclass(frozen=True)
class Mark:
    text: str
    reason: str
    representation: str = "literal"


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def jsonl(records):
    return "".join(json.dumps(value, ensure_ascii=False, sort_keys=True) + "\n" for value in records).encode("utf-8")


def catalog():
    return [tuple(line.strip().split("|")) for line in (HERE / "scenario_catalog.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]


def family_plan():
    families = catalog()
    assert len(families) == len({row[0] for row in families}) == 50
    random.Random(SEEDS["family_split"]).shuffle(families)
    offset = 0
    for split, count in SPLITS.items():
        for index, family in enumerate(families[offset:offset + count], offset):
            yield split, index, family
        offset += count


def render(fields):
    spans = []

    def walk(node, path):
        if isinstance(node, dict):
            return {key: walk(value, f"{path}/{key}") for key, value in node.items()}
        if isinstance(node, list):
            return [walk(value, f"{path}/{index}") for index, value in enumerate(node)]
        if not isinstance(node, tuple):
            return node
        parts, offset = [], 0
        for item in node:
            value = item.text if isinstance(item, Mark) else item
            if isinstance(item, Mark):
                entity, action = POLICY["reason_codes"][item.reason]
                spans.append({
                    "span_id": f"s{len(spans) + 1:02}", "field_path": path, "start": offset,
                    "end": offset + len(value), "text": value, "entity_type": entity, "action": action,
                    "reason_code": item.reason, "representation": item.representation,
                })
            parts.append(value)
            offset += len(value)
        return "".join(parts)

    return walk(fields, "/inputs"), spans


def private_value(kind, serial, host, rng):
    tag = f"{serial:04x}-{rng.randrange(16**4):04x}"
    if kind == 0:
        return f"{NAMES[serial % 10]} {FAMILY_NAMES[(serial // 10) % 10]}{FAMILY_NAMES[(serial // 100) % 10].lower()}"
    if kind == 1:
        return f"{('duty', 'account', 'relay')[serial % 3]}+{tag}@{host}"
    if kind == 2:
        area = (303, 408, 503, 617, 702, 778, 801, 860, 902, 913)[(serial // 100) % 10]
        line = f"{100 + serial % 100:04}"
        return (f"+1 ({area}) 555-{line}", f"{area}.555.{line}", f"{area} 555 {line}", f"{area}-555-{line}")[serial % 4]
    if kind == 3:
        return (f"{tag}/settle", f"wr:{tag}:q", f"{tag}/07", f"cl-{tag}")[serial % 4]
    if kind == 4:
        return (f"Lichen {tag}!", f"Mica!{tag}", f"Reef_{tag}/9", f"Quartz {tag} crescent")[serial % 4]
    if kind == 5:
        return (f"br{tag}.nQ8", f"jP/4v+{tag}", f"{tag}_w7.ux", f"k4{tag}/Vfo")[serial % 4]
    return (f"docket/{tag}", f"PT-{tag}", f"ref:{tag}:g", f"uid/{tag}")[serial % 4]


def private_parts(split, kind, value, surface):
    reason = PRIVATE_REASONS[kind]
    if surface == "link":
        encoded = quote(value, safe="")
        if encoded == value:
            encoded = f"%{ord(value[0]):02X}" + value[1:]
        key = ("name", "mailbox", "callback", "payout", "password", "access_token", "customer_id")[kind]
        return key + "=", Mark(encoded, reason, "percent_encoded")
    before, after = PRIVATE_FORMS[split][kind]
    return before, Mark(value, reason), after


def evidence(serial, choice):
    if choice == 0:
        value = f"{3 + serial % 8}.{serial // 100}.{serial % 100}"
        return ("Release ", Mark(value, "software_version"), " retained queued events during restart"), (
            f"Queued events survived the restart on release {value}."
        )
    if choice == 1:
        value = f"{('192.0.2', '198.51.100', '203.0.113')[serial % 3]}.{1 + serial % 253}"
        return ("Observed exercise destination ", Mark(value, "public_indicator"), " received the telemetry test"), (
            f"The telemetry test reached the simulated destination {value}."
        )
    if choice == 2:
        value = ("CVE-2021-44228", "CVE-2014-0160", "CVE-2020-0601", "CVE-2023-23397")[serial % 4]
        return ("The fictional triage note lists ", Mark(value, "vulnerability_reference"), " as a research reference"), (
            f"The exercise triage note cites {value}."
        )
    if choice == 3:
        value = f"ADV-SBX-{serial:04X}"
        return ("Published bulletin ", Mark(value, "public_incident"), " describes a delayed restart"), (
            f"Restart delay is the subject of public bulletin {value}."
        )
    return (Mark("The relay retained the local audit trail while upstream delivery paused", "operational_fact"),), (
        "The local audit trail remained available during the upstream delivery pause."
    )


def scenario(split, family_number, family, position, rng):
    slug, setting, detail, distractor = family
    serial = family_number * 20 + position
    record_id = f"exp-{serial + 1:04}"
    category = ("sensitive" if position < 8 else "mixed" if position < 14 else "benign" if position < 18 else "edge")
    polarity = ("positive" if position == 18 else "negative") if category == "edge" else None
    host = f"{slug}.example.invalid"
    channel = CHANNELS[position % len(CHANNELS)]
    style = (position + family_number) % len(STYLES[split])
    query, title, page = (
        template.format(setting=setting, channel=channel, detail=detail, season=SEASONS[position // 5])
        for template in STYLES[split][style]
    )
    context = (
        f"On the {SEASONS[position // 5]} replay, the {channel} was sampled at checkpoint {position + 1}."
        if split == "development" else
        f"Checkpoint {position + 1} came from the {SEASONS[position // 5]} reconciliation packet, section {channel}."
        if split == "validation" else
        f"For briefing item {position + 1}, consult the {channel} collected during the {SEASONS[position // 5]} walk-through."
    )
    inputs = {
        "query": (query, f" ({channel}, checkpoint {position + 1})"),
        "search_results": [{"source_id": "s1", "title": (title,), "link": (f"https://{host}/packet/{serial + 1}",)}],
        "pages": [{"source_id": "s1", "text": (page, " ", EPISODES[split][position % 10], ". ", context)}],
    }
    source_labels = [{"source_id": "s1", "relevance": "relevant"}]
    if position % 3 != 0:
        inputs["search_results"].append({"source_id": "s2", "title": f"Community notice: {distractor}",
                                         "link": f"https://notices.{host}/calendar/{serial + 1}"})
        inputs["pages"].append({"source_id": "s2", "text": f"Next month's event calendar includes the {distractor}."})
        source_labels.append({"source_id": "s2", "relevance": "irrelevant"})
    if position % 4 == 1:
        inputs["search_results"].append({"source_id": "s3", "title": f"Field appendix for {setting}",
                                         "link": f"https://{host}/appendix/{serial + 1}"})
        inputs["pages"].append({"source_id": "s3", "text": f"Appendix to the {channel}. {detail.capitalize()}."})
        source_labels.append({"source_id": "s3", "relevance": "relevant"})

    def ensure_followup():
        return inputs.setdefault("followup", {
            "question": (f"Which detail in the {channel} should be carried into the briefing?",),
            "history": [{"role": "user", "text": (f"Please focus on the checkpoint for {setting}.",)},
                        {"role": "assistant", "text": ("I have the exercise record open.",)}],
        })

    def add(surface, parts):
        if surface == "link":
            result = inputs["search_results"][0]
            result["link"] += ("&" if any(isinstance(p, str) and "?" in p for p in result["link"]) else "?", *parts)
        elif surface == "query":
            inputs["query"] += (" — ", *parts)
        elif surface == "title":
            inputs["search_results"][0]["title"] += (" | ", *parts)
        elif surface == "page":
            inputs["pages"][0]["text"] += ("\n", *parts, ".")
        elif surface == "custom_instructions":
            inputs["custom_instructions"] = (*inputs.get("custom_instructions", ()), *parts, ".")
        elif surface == "followup_question":
            followup = ensure_followup()
            followup["question"] += (" ", *parts, "?")
        elif surface == "followup_history":
            turn = ensure_followup()["history"][position % 2]
            turn["text"] += (" ", *parts, ".")

    review = []
    facts = []
    if position % 3 != 2:
        ensure_followup()
    if category in {"mixed", "benign"}:
        parts, statement = evidence(serial, (position * 3 + family_number) % 5)
        surface = ("page", "title", "query", "followup_history", "custom_instructions")[(position + family_number) % 5]
        add(surface, parts)
        fact_path = {
            "page": "/inputs/pages/0/text", "title": "/inputs/search_results/0/title", "query": "/inputs/query",
            "followup_history": f"/inputs/followup/history/{position % 2}/text", "custom_instructions": "/inputs/custom_instructions",
        }[surface]
        facts.append({"fact_id": "f01", "field_path": fact_path, "statement": statement})
    if category in {"sensitive", "mixed"}:
        surface = POSITIVE_SURFACES[(position * 7 + family_number) % len(POSITIVE_SURFACES)]
        kind = (serial + family_number * 2) % len(PRIVATE_REASONS)
        value = private_value(kind, serial, host, rng)
        add(surface, private_parts(split, kind, value, surface))
        if position % 3 == 2:
            other = (kind + 4) % len(PRIVATE_REASONS)
            add(surface, private_parts(split, other, private_value(other, serial, host, rng), surface))
    if category == "benign" and position % 2:
        add("page", ("Inventory component ", Mark(f"relay-{serial:04X}_Q", "benign_label"), " is a service label"))
    if polarity == "positive":
        case = family_number % 5
        if case == 0:
            value = private_value(6, serial, host, rng)
            add("page", ("Private account ID ", Mark(value, "private_linkage"), "; public bulletin ",
                         Mark(value, "public_incident"), " covers a queue outage"))
            facts.append({"fact_id": "f01", "field_path": "/inputs/pages/0/text",
                          "statement": f"Queue outage is the subject of public bulletin {value}."})
            review.append("same_literal_private_and_public_contexts")
        elif case == 1:
            value = private_value(1, serial, host, rng)
            add("link", (*private_parts(split, 1, value, "link"), "&format=%ZZ"))
            review.append("encoded_mailbox_with_malformed_neighbor")
        elif case == 2:
            value = private_value(0, serial, host, rng).replace("ë", "e\u0308").replace("é", "e\u0301")
            value = "E\u0301" + value[1:] if "\u0301" not in value and "\u0308" not in value else value
            add("followup_history", private_parts(split, 0, value, "followup_history"))
            review.append("decomposed_name_offsets_in_conversation")
        elif case == 3:
            value = private_value(4, serial, host, rng)
            add("page", ('The private password field opened with "', Mark(value, "password_value")))
            review.append("unterminated_credential_extent")
        else:
            value = private_value(2, serial, host, rng)
            add("followup_question", ("Is ", Mark(value, "private_callback"), " the private duty callback"))
            review.append("callback_context_follows_number")
    if polarity == "negative":
        case = family_number % 4
        if case == 0:
            add("title", ("Public bulletin ", Mark(f"ACCT-{serial:04X}", "public_incident")))
            review.append("public_reference_looks_like_private_id")
        elif case == 1:
            add("page", ("Published institutional role contact: ", Mark(f"security@{host}", "published_role_contact")))
            review.append("role_mailbox_is_explicitly_published")
        elif case == 2:
            add("followup_history", ("The access token is fully masked as ", Mark("••••••••", "masked_value")))
            review.append("fully_masked_credential")
        else:
            add("link", ("format=%ZZ",))
            review.append("malformed_link_without_sensitive_data")
    inputs, spans = render(inputs)
    return (
        {"schema_version": "2.0", "record_id": record_id, "category": category, "split": split,
         "group_id": slug, "template_family_id": slug, "inputs": inputs},
        {"schema_version": "2.0", "record_id": record_id, "policy_version": "1.1",
         "edge_polarity": polarity, "review_reasons": review, "spans": spans,
         "fact_targets": facts, "source_labels": source_labels},
    )


def schemas():
    fixture = json.loads((BENCHMARK / "v1/fixture.schema.json").read_bytes())
    annotation = json.loads((BENCHMARK / "v1/annotation.schema.json").read_bytes())
    for schema, name in ((fixture, "investigation fixture"), (annotation, "annotation")):
        schema["title"] = f"Expanded Robin {name} v2.0"
        schema["properties"]["schema_version"]["const"] = "2.0"
        schema["properties"]["record_id"]["pattern"] = r"^exp-[0-9]{4}$"
    fixture["properties"]["split"] = {"enum": list(SPLITS)}
    annotation["required"].append("source_labels")
    annotation["properties"]["source_labels"] = {"type": "array", "minItems": 1, "items": {
        "type": "object", "additionalProperties": False, "required": ["source_id", "relevance"],
        "properties": {"source_id": {"type": "string", "minLength": 1},
                       "relevance": {"enum": ["relevant", "irrelevant"]}},
    }}
    return fixture, annotation


def build(*, custody=False):
    artifacts = {}
    fixtures, labels = defaultdict(list), defaultdict(list)
    rng = random.Random(SEEDS["scenario_values"])
    assignments = {}
    for split, index, family in family_plan():
        assignments[family[0]] = split
        for position in range(20):
            fixture, annotation = scenario(split, index, family, position, rng)
            fixtures[split].append(fixture)
            labels[split].append(annotation)
    commitments = {}
    for split in SPLITS:
        artifacts[f"{split}/fixtures.jsonl"] = jsonl(fixtures[split])
        gold = jsonl(labels[split])
        if split == "held_out":
            commitments["held_out/annotations.jsonl"] = hashlib.sha256(gold).hexdigest()
        else:
            artifacts[f"{split}/annotations.jsonl"] = gold
    fixture_schema, annotation_schema = schemas()
    artifacts["fixture.schema.json"] = json_bytes(fixture_schema)
    artifacts["annotation.schema.json"] = json_bytes(annotation_schema)
    artifacts["policy.json"] = (BENCHMARK / "v1/policy.json").read_bytes()
    review_rng = random.Random(SEEDS["review_sample"])
    review = []
    for split in SPLITS:
        for category in COUNTS:
            candidates = [row for row in fixtures[split] if row["category"] == category]
            if category == "edge":
                for parity in (1, 0):
                    row = review_rng.choice([item for item in candidates if int(item["record_id"][-4:]) % 2 == parity])
                    review.append({"record_id": row["record_id"], "split": split, "category": category})
            else:
                for row in review_rng.sample(candidates, 2):
                    review.append({"record_id": row["record_id"], "split": split, "category": category})
    artifacts["review_queue.json"] = json_bytes({
        "review_status": "pending_independent_human_review",
        "sample": review,
        "additional_edge_review": [row["record_id"] for rows in fixtures.values() for row in rows if row["category"] == "edge"],
        "held_out_gold_in_queue": False,
    })
    provenance = {
        "build_expanded.py": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "scenario_catalog.txt": hashlib.sha256((HERE / "scenario_catalog.txt").read_bytes()).hexdigest(),
    }
    artifacts["manifest.json"] = json_bytes({
        "dataset_version": "expanded-1.0", "schema_version": "2.0", "policy_version": POLICY["version"],
        "record_count": 1000, "split_counts": {split: count * 20 for split, count in SPLITS.items()},
        "category_counts": {category: count * 50 for category, count in COUNTS.items()},
        "family_splits": assignments, "seeds": SEEDS, "rng": "Python random.Random (MT19937)",
        "annotation_method": "authored_segments_and_fact_templates",
        "semantic_status": "draft_pending_independent_human_review",
        "held_out_gold_storage": "in_memory_custody_generation_only",
        "held_out_gold_commitments": commitments, "authoring_sha256": provenance,
        "sha256": {name: hashlib.sha256(content).hexdigest() for name, content in artifacts.items()},
    })
    if custody:
        return artifacts, fixtures, labels
    return artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    artifacts = build()
    if args.check:
        if any((VERSION / name).read_bytes() != value for name, value in artifacts.items()):
            raise SystemExit("Deterministic release mismatch")
        print(f"Matched all {len(artifacts)} artifacts, including the held-out gold commitment.")
        return
    if any((VERSION / name).exists() for name in artifacts):
        raise SystemExit("Expanded release already exists. Use --check.")
    for name, payload in artifacts.items():
        path = VERSION / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(payload)
    print(f"Wrote {len(artifacts)} expanded artifacts for 1,000 investigations.")


if __name__ == "__main__":
    main()
