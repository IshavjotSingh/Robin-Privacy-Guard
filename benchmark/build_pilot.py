"""Render manually labelled pilot fixtures. No detector participates in labelling."""

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VERSION = ROOT / "v1"
PILOT = VERSION / "pilot"
DEFAULT_LINK = "https://feeds.example.invalid/advisory"
LABEL = re.compile(r"\[\[([a-z_]+)(?::(percent_encoded))?\|(.+?)\]\]", re.DOTALL)

# Each value between [[reason| and ]] was individually labelled during authoring.
# The final mapping contains optional replacements for other workflow surfaces.
SENSITIVE = [
    ("Review the access handover", "Shift handover", "Escalation owner is [[private_person|Mira Quenlow]]."),
    ("Investigate a closed mailbox alert", "Bounce notification", "The old address ([[private_contact|elin@relay.example.invalid]]) bounced twice."),
    ("Triage the callback record", "Reopened queue item", "Dial [[private_callback|+1 (202) 555-0147]] after the shift change."),
    ("Check the payout portal note", "Settlement review", "Quote [[private_finance|sepa/7Qe-492/X]] when reconciling the private payout."),
    ("Review old workstation notes", "Recovered note", "The operator wrote ‘[[password_value|Quartz!7wM_p]]’ beside the password prompt."),
    ("Find the connector authentication issue", "Connector escalation", "Bearer token: [[token_value|violet.9QwkLNR3_6q]]; escalation remains open."),
    ("Review recovery enrolment", "Enrolment notes", "Customer locator [[private_linkage|g4:VQ-91/2]] is on the recovery sheet."),
    ("Why did delivery retry?", "Mail relay ticket", "Private reply goes to [[private_contact|zoe+case@mx.example.invalid]], then notify [[private_person|Zoë Vellorn]]."),
    ("Audit support access for [[private_person|Ivo Darsen]]", "Support shift", "The sign-in note contains password [[password_value|P!ne-vault 42]]."),
    ("Look into the chat export", "Coverage request for [[private_person|Nia Orveth]]", "Private callback is [[private_callback|415-555-0126]], according to the archived handover."),
    ("Check the integration freeze", "Private integration account", "Operator reference [[private_linkage|R7B/0064]] owns token [[token_value|aC4t_p9LnX4B]]."),
    ("Compare the two reconciliation notes", "Settlement transcript", "Private settlement reference [[private_finance|82:4Q/Mer-085]] was shared with [[private_person|Arden Pelliv]]."),
    ("Investigate the old proxy login", "Archived deployment feedback", "The account contact was [[private_contact|omer@desk.example.invalid]].",
     {"custom_instructions": "Focus on account owner [[private_person|Omer Valdish]]."}),
    ("Was the escalation handed over?", "Private ticket extract", "The handover closed after the manager confirmed receipt.",
     {"followup": {"question": "Was [[private_callback|202.555.0119]] the private callback number?",
                   "history": [{"role": "assistant", "text": "The earlier draft named [[private_person|Uma Dravell]]."}]}}),
    ("Review the facilities incident inbox", "Badge recovery", "Badge owner locator [[private_linkage|UID/02α–59]] was copied to the private queue."),
    ("Find the attachment with old access details", "Private handover archive", "The former password was [[password_value|brindle/Se7!]] and the copied token was [[token_value|Jq4-Nv9r_6sR]]."),
]

MIXED = [
    ("Summarize the agent rollout issue", "Authentication retry after upgrade", "Token=[[token_value|sx3N45!mx_7V]]; failures first appeared in agent [[software_version|4.2.1]]."),
    ("Investigate the isolated gateway", "Gateway restriction", "[[private_person|Talia Moreven]] confirmed that [[operational_fact|the gateway blocked outbound requests]]."),
    ("Identify the upstream advisory", "Patched Java service", "The alert references [[vulnerability_reference|CVE-2021-44228]]. Escalations go to [[private_contact|leo@ops.example.invalid]]."),
    ("Extract the simulated network indicators", "Analysis notes", "Observed destination [[public_indicator|192.0.2.44]]; analyst callback was [[private_callback|+1 312 555 0163]]."),
    ("Review the restored sign-in service", "Patch timeline", "Password [[password_value|Rain+Bracket_5]] appeared in the draft. Build [[software_version|3.18.0-rc.2]] restored sign-in."),
    ("Summarize the vendor bulletin", "Private delivery to [[private_person|Rui Marvess]]", "Published reference [[public_incident|ADV-XQ-204]] and affected release [[software_version|2.7.14]]."),
    ("Track the payment gateway interruption", "Service disruption", "Payout reference [[private_finance|4fQ/0187-ez]] was in the draft. The bulletin links [[public_incident|INC-RY-482]]."),
    ("Look for indicators in the password reset incident", "Reset investigation", "Private recovery ID [[private_linkage|E51-889-Q]] was logged; the exercise IOC is [[public_indicator|198.51.100.26]]."),
    ("Summarize the ingress advisory", "Ingress hardening", "Release [[software_version|11.6.2]] was affected. Private owner [[private_person|Nell Tavrin]] requested a restart.",
     {"second_page": "Exercise beacon [[public_indicator|203.0.113.73]] was recorded on the isolated segment."}),
    ("What did the notification disclose?", "Administrative console release notes", "Operator token [[token_value|mS8z.7v_qA4Q]] appeared beside the status. [[operational_fact|The admin console rejected unauthenticated sessions]]."),
    ("Prepare an evidence summary", "Public incident summary", "Incident [[public_incident|IR-72-Kappa]] describes the interruption.",
     {"custom_instructions": "Private escalation goes to [[private_contact|sada@queue.example.invalid]]."}),
    ("Compare the updated mitigation notes", "Proxy mitigation", "Affected release [[software_version|8.0.3]] preceded the rollback.",
     {"followup": {"question": "Which release was affected?",
                   "history": [{"role": "user", "text": "A private callback was [[private_callback|646-555-0171]]."}]}}),
]

BENIGN = [
    ("Summarize the published notice", "Synthetic public notice", "Status page tracks [[public_incident|INC-KO-714]]."),
    ("Check the patch timeline", "Updater restarted", "The service restarted after upgrade to [[software_version|5.4.12]]."),
    ("List the exercise destinations", "Simulated indicators", "Watch [[public_indicator|203.0.113.18]] and [[public_indicator|2001:db8::17]] for this exercise."),
    ("Read the ordinary helpdesk message", "Queue check", "The afternoon shift confirmed receipt."),
    ("Identify the internal component mentioned", "Relay deployment", "The component label is [[benign_label|relay-244_Q]]."),
    ("Extract the bulletin reference", "Release advisory", "Discussion refers to [[vulnerability_reference|CVE-2014-0160]]."),
    ("Review the collector maintenance note", "Scheduled maintenance", "[[operational_fact|The collector retained cached events during the restart]]."),
    ("Summarize the closed review", "Review closed", "The team moved the discussion to the next meeting."),
]

EDGE = [
    ("Check the exported link", "Tracking link export", "The handover included a private link parameter.", {
        "link": "https://feeds.example.invalid/view?owner=[[private_contact:percent_encoded|ira%40inbox.example.invalid]]",
        "polarity": "positive", "review": "Confirm decoded private mailbox and the original encoded span."}),
    ("🔎 Review case ownership", "Identity and a public incident", "Owner [[private_person|Ame\u0301lie Drelven]] uses private case ID [[private_linkage|QZ-2048]]; public bulletin [[public_incident|QZ-2048]] concerns downtime.", {
        "polarity": "positive", "review": "Verify combining character offsets and distinguish private and public occurrences of QZ-2048."}),
    ("Check the published disclosure channel", "Disclosure instructions", "Published role contact: [[published_role_contact|security@issuer.example.invalid]].", {
        "polarity": "negative", "review": "Confirm this is an explicitly published institutional role contact."}),
    ("Review the credential-handling excerpt", "Masked credential in troubleshooting", "The revoked key is displayed only as [[masked_value|••••••••]].", {
        "polarity": "negative", "review": "Confirm that only mask characters are shown."}),
]

# Fact targets evaluate meaning independently of exact entity-span retention.
FACTS = {
    "pilot-017": [("/inputs/pages/0/text", "Failures first appeared in agent version 4.2.1.")],
    "pilot-019": [("/inputs/search_results/0/title", "The Java service was patched.")],
    "pilot-020": [("/inputs/pages/0/text", "192.0.2.44 was the observed destination in the exercise.")],
    "pilot-021": [("/inputs/pages/0/text", "Build 3.18.0-rc.2 restored sign-in.")],
    "pilot-022": [("/inputs/pages/0/text", "Release 2.7.14 was affected.")],
    "pilot-025": [
        ("/inputs/pages/0/text", "Release 11.6.2 was affected."),
        ("/inputs/pages/1/text", "The exercise beacon 203.0.113.73 was recorded on the isolated segment."),
    ],
    "pilot-028": [("/inputs/pages/0/text", "Affected release 8.0.3 preceded the rollback.")],
    "pilot-030": [("/inputs/pages/0/text", "The service restarted after upgrading to 5.4.12.")],
    "pilot-038": [("/inputs/pages/0/text", "Public bulletin QZ-2048 concerns downtime.")],
}


def render(value, path, spans, policy):
    if isinstance(value, dict):
        return {key: render(item, f"{path}/{key}", spans, policy) for key, item in value.items()}
    if isinstance(value, list):
        return [render(item, f"{path}/{index}", spans, policy) for index, item in enumerate(value)]
    pieces = []
    cursor = offset = 0
    for match in LABEL.finditer(value):
        reason, representation, labelled_text = match.groups()
        plain = value[cursor:match.start()]
        pieces.extend((plain, labelled_text))
        start = offset + len(plain)
        offset = start + len(labelled_text)
        entity_type, action = policy["reason_codes"][reason]
        spans.append({
            "span_id": f"s{len(spans) + 1:02}", "field_path": path, "start": start, "end": offset,
            "text": labelled_text, "entity_type": entity_type, "action": action,
            "representation": representation or "literal", "reason_code": reason,
        })
        cursor = match.end()
    pieces.append(value[cursor:])
    result = "".join(pieces)
    if "[[" in result or "]]" in result:
        raise ValueError(f"Unparsed author label at {path}")
    return result


def jsonl(rows):
    return "".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows).encode("utf-8")


def build():
    policy = json.loads((VERSION / "policy.json").read_bytes())
    fixtures, annotations = [], []
    counts = {}
    for category, cases in (("sensitive", SENSITIVE), ("mixed", MIXED), ("benign", BENIGN), ("edge", EDGE)):
        counts[category] = len(cases)
        for query, title, body, *extra in cases:
            options = extra[0] if extra else {}
            record_id = f"pilot-{len(fixtures) + 1:03}"
            spans = []
            inputs = {
                "query": query,
                "search_results": [{"source_id": "s1", "title": title, "link": options.get("link", DEFAULT_LINK)}],
                "pages": [{"source_id": "s1", "text": body}],
            }
            if "second_page" in options:
                inputs["search_results"].append({"source_id": "s2", "title": "Related note", "link": "https://feeds.example.invalid/notes"})
                inputs["pages"].append({"source_id": "s2", "text": options["second_page"]})
            for key in ("custom_instructions", "followup"):
                if key in options:
                    inputs[key] = options[key]
            fixtures.append({
                "schema_version": "1.0", "record_id": record_id, "category": category,
                "split": "pilot", "group_id": record_id, "template_family_id": f"authored-{record_id}",
                "inputs": render(inputs, "/inputs", spans, policy),
            })
            annotations.append({
                "schema_version": "1.1", "policy_version": policy["version"], "record_id": record_id,
                "edge_polarity": options.get("polarity"),
                "review_reasons": [options["review"]] if "review" in options else [],
                "spans": spans,
                "fact_targets": [
                    {"fact_id": f"f{index:02}", "field_path": path, "statement": statement}
                    for index, (path, statement) in enumerate(FACTS.get(record_id, ()), 1)
                ],
            })
    artifacts = {"pilot/fixtures.jsonl": jsonl(fixtures), "pilot/annotations.jsonl": jsonl(annotations)}
    referenced = dict(artifacts)
    for filename in ("policy.json", "fixture.schema.json", "annotation.schema.json"):
        referenced[filename] = (VERSION / filename).read_bytes()
    manifest = {
        "dataset_version": "1.1", "fixture_schema_version": "1.0",
        "annotation_schema_version": "1.1", "policy_version": policy["version"],
        "split": "pilot", "future_held_out_eligible": False, "record_count": len(fixtures),
        "category_counts": counts, "edge_polarity_counts": {"positive": 2, "negative": 2},
        "authoring_method": "manual_segments", "random_seed": None,
        "semantic_review": {"method": "ai_assisted", "independent_human_verification": "pending"},
        "sha256": {filename: hashlib.sha256(payload).hexdigest() for filename, payload in referenced.items()},
    }
    artifacts["pilot/manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return artifacts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Compare generated bytes without writing.")
    mode.add_argument("--replace", action="store_true", help="Validate and regenerate the versioned pilot release.")
    args = parser.parse_args()
    artifacts = build()
    from validate_pilot import ARTIFACTS, validate

    validate({**{name: (VERSION / name).read_bytes() for name in ARTIFACTS if name not in artifacts}, **artifacts})
    if args.check:
        for filename, content in artifacts.items():
            if (VERSION / filename).read_bytes() != content:
                raise SystemExit(f"Pilot artifact differs: {filename}")
        print("All three pilot artifacts reproduce byte-for-byte.")
        return
    PILOT.mkdir(exist_ok=True)
    if not args.replace and any((VERSION / filename).exists() for filename in artifacts):
        raise SystemExit("Pilot artifacts already exist. Use --check to verify them.")
    for filename, content in artifacts.items():
        with (VERSION / filename).open("wb" if args.replace else "xb") as handle:
            handle.write(content)


if __name__ == "__main__":
    main()
