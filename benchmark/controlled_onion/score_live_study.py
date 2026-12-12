"""Independent live-fixture evaluator and metadata report writer."""

from collections import Counter
import csv
from datetime import datetime
import hashlib
import json
from pathlib import Path
from statistics import median
import sys
import unicodedata


HERE = Path(__file__).resolve().parent
RUN = HERE / "run"


def no_network(event, args):
    if event.startswith("socket.") or event in {"subprocess.Popen", "os.system", "os.startfile"}:
        raise PermissionError("The scorer cannot use the network or launch programs")


def read_inputs():
    raw = (HERE / "study_plan.json").read_bytes()
    scope = json.loads((HERE / "step34_scope.json").read_bytes())
    if hashlib.sha256(raw).hexdigest() != scope["plan_sha256"]:
        raise ValueError("Study plan differs from the approved fixture scope")
    return json.loads(raw), scope


def write_new(path, value):
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, ensure_ascii=True)
        output.write("\n")


def prepare(plan, scope):
    sys.path.insert(0, str(HERE))
    from serve_fixtures import load_pages

    pinned = load_pages()
    pages = {page["id"]: page["path"] for page in plan["pages"]}
    urls = {page: scope["site_address"].rstrip("/") + path for page, path in pages.items()}
    if set(pages.values()) != pinned.keys() or set(urls.values()) != set(scope["approved_page_urls"]):
        raise ValueError("The five pinned pages differ from the owner-approved scope")
    if (
        plan["maximum_requests"] != 15 or plan["redirects"] or plan["retries"]
        or plan["minimum_request_start_interval_seconds"] != 30
        or [row["offset_minutes"] for row in plan["rounds"]] != [0, 30, 60]
        or any(len(row["order"]) != 5 or set(row["order"]) != pages.keys() for row in plan["rounds"])
    ):
        raise ValueError("Unexpected request schedule")
    rounds = [
        [
            {"attempt_id": f"{round_['id']}-{page}", "round": round_["id"], "page": page,
             "path": pages[page], "url": urls[page], "size": len(pinned[pages[page]]),
             "sha256": hashlib.sha256(pinned[pages[page]]).hexdigest()}
            for page in round_["order"]
        ]
        for round_ in plan["rounds"]
    ]
    write_new(RUN / "step35-permit.json", {
        "user_approved": True, "proxy": scope["proxy"], "approved_urls": scope["approved_page_urls"], "rounds": rounds,
    })


def normalize(text):
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def score_row(capture, page, facts):
    row = {key: capture[key] for key in (
        "attempt_id", "round", "page", "url", "started_at_utc", "http_status", "headers_ms", "outcome",
        "fixture_integrity", "guard_ms", "guard_issues", "stop_reason",
    )}
    standard = capture["standard_text"]
    protected = capture["protected_text"]
    if standard is None:
        return row

    gold = {}
    for entity in page["synthetic_entities"]:
        value = entity["value"]
        if standard.count(value) != 1:
            raise ValueError("Authored span is missing or ambiguous in extracted fixture")
        start = standard.index(value)
        gold[(start, start + len(value), entity["type"])] = value
    predictions = {tuple(d) for d in capture["detections"]}
    hits, extras, misses = gold.keys() & predictions, predictions - gold.keys(), gold.keys() - predictions
    withheld = protected is None
    reconstructed = standard
    for start, end, category in sorted(predictions, reverse=True):
        reconstructed = reconstructed[:start] + f"[REDACTED_{category}]" + reconstructed[end:]
    residual = None if withheld else sum(normalize(value) in normalize(protected) for value in gold.values())
    confirmed = (
        0 if withheld else
        sum(normalize(gold[key]) not in normalize(protected) for key in hits) if reconstructed == protected else None
    )
    evidence = lambda text: [key for key in page["fact_ids"] if normalize(facts[key]["text"]) in normalize(text)]
    row.update(
        gold_occurrences=len(gold), standard_sensitive_occurrences=len(gold), detections=len(predictions),
        true_positives=len(hits), false_positives=len(extras), false_negatives=len(misses),
        disagreement_counts=dict(Counter(
            ("FP:" + kind for _, _, kind in extras)
        ) + Counter("FN:" + kind for _, _, kind in misses)),
        confirmed_redactions=confirmed, residual_occurrences=residual, withheld=withheld,
        standard_fact_ids=evidence(standard), protected_fact_ids=None if withheld else evidence(protected),
    )
    return row


def score(plan):
    batch = json.load(sys.stdin)
    round_id = batch["round"]
    scheduled = next(round_["order"] for round_ in plan["rounds"] if round_["id"] == round_id)
    pages = {page["id"]: page for page in plan["pages"]}
    captures = batch["captures"]
    if [row["page"] for row in captures] != scheduled[:len(captures)]:
        raise ValueError("Capture order differs from plan")
    rows = [score_row(row, pages[row["page"]], plan["facts"]) for row in captures]
    write_new(RUN / f"step35-{round_id}.json", {"rows": rows, "launcher_error": batch["launcher_error"]})


def summarize(rows):
    attempted = [row for row in rows if row["started_at_utc"]]
    retrieved = [row for row in rows if row["outcome"] == "retrieved"]
    emitted = [row for row in retrieved if not row["withheld"]]
    timings = [row["headers_ms"] for row in attempted if row["headers_ms"] is not None]
    starts = [datetime.fromisoformat(row["started_at_utc"]) for row in attempted]
    gaps = [(later - earlier).total_seconds() for earlier, later in zip(starts, starts[1:])]
    tp, fp, fn = (sum(row[key] for row in retrieved) for key in ("true_positives", "false_positives", "false_negatives"))
    before = sum(len(row["standard_fact_ids"]) for row in retrieved)
    kept = sum(len(set(row["standard_fact_ids"]) & set(row["protected_fact_ids"])) for row in emitted)
    def rate(num, den):
        return num / den if den else None
    return {
        "planned": len(rows), "attempted": len(attempted), "retrieved": len(retrieved),
        "availability_rate": rate(len(retrieved), len(attempted)),
        "first_start_utc": attempted[0]["started_at_utc"] if attempted else None,
        "minimum_observed_start_gap_seconds": min(gaps) if gaps else None,
        "sub_30_second_start_gaps": sum(gap < 30 for gap in gaps),
        "http_status_counts": dict(Counter(row["http_status"] for row in attempted if row["http_status"] is not None)),
        "outcome_counts": dict(Counter(row["outcome"] for row in rows)),
        "median_headers_ms": median(timings) if timings else None,
        "minimum_headers_ms": min(timings) if timings else None,
        "maximum_headers_ms": max(timings) if timings else None,
        "median_guard_ms": median([row["guard_ms"] for row in retrieved]) if retrieved else None,
        "gold_occurrences": sum(row["gold_occurrences"] for row in retrieved),
        "standard_sensitive_occurrences": sum(row["standard_sensitive_occurrences"] for row in retrieved),
        "detections": tp + fp, "true_positives": tp, "false_positives": fp, "false_negatives": fn,
        "precision": rate(tp, tp + fp), "recall": rate(tp, tp + fn), "f1": rate(2 * tp, 2 * tp + fp + fn),
        "confirmed_redactions": sum(row["confirmed_redactions"] or 0 for row in retrieved),
        "redaction_unverifiable_pages": sum(row["confirmed_redactions"] is None for row in emitted),
        "residual_occurrences_released_pages": sum(row["residual_occurrences"] for row in emitted),
        "withheld_pages": len(retrieved) - len(emitted), "released_pages": len(emitted),
        "withheld_gold_occurrences": sum(row["gold_occurrences"] for row in retrieved if row["withheld"]),
        "expected_fact_observations_in_standard": before, "preserved_fact_observations": kept,
        "evidence_preservation_rate": rate(kept, before),
        "standard_duplicate_findings": sum(row.get("standard_duplicates", 0) for row in retrieved),
        "protected_duplicate_findings": sum(row.get("protected_duplicates", 0) for row in emitted),
        "distinct_standard_fact_ids": len({key for row in retrieved for key in row["standard_fact_ids"]}),
        "distinct_protected_fact_ids": len({key for row in emitted for key in row["protected_fact_ids"]}),
    }


def write_csv(path, rows):
    columns = list(dict.fromkeys(key for row in rows for key in row))
    with path.open("x", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: json.dumps(v, ensure_ascii=True) if isinstance(v, (list, dict)) else v for k, v in row.items()})


def publish(plan, scope):
    permit = json.loads((RUN / "step35-permit.json").read_bytes())
    rows, errors = [], {}
    for i, scheduled in enumerate(permit["rounds"], 1):
        round_id = f"R{i}"
        path = RUN / f"step35-{round_id}.json"
        completed = {}
        if path.is_file():
            result = json.loads(path.read_bytes())
            completed = {row["attempt_id"]: row for row in result["rows"]}
            if result["launcher_error"]:
                errors[round_id] = result["launcher_error"]
        for slot in scheduled:
            rows.append(completed.get(slot["attempt_id"], {
                "attempt_id": slot["attempt_id"], "round": round_id, "page": slot["page"], "url": slot["url"],
                "started_at_utc": None, "outcome": "not_recorded" if round_id in errors else "not_run",
                "http_status": None, "headers_ms": None, "guard_ms": None,
            }))
    for arm in ("standard", "protected"):
        seen = set()
        for row in rows:
            facts = row.get(f"{arm}_fact_ids") or []
            row[f"{arm}_duplicates"] = sum(fact in seen for fact in facts)
            seen.update(facts)
    summaries = [{"round": round_["id"], **summarize([r for r in rows if r["round"] == round_["id"]])}
                 for round_ in plan["rounds"]]
    combined = summarize(rows)
    shutdown = json.loads((RUN / "step35-shutdown.json").read_bytes())
    write_new(HERE / "step35_results.json", {
        "experiment": "controlled live Tor transport with synthetic fixture content", "scope": scope["host"],
        "approved_plan_sha256": scope["plan_sha256"],
        "proxy": scope["proxy"], "rounds": summaries, "combined": combined,
        "rows": rows, "launcher_errors": errors, "shutdown": shutdown,
        "redaction_denominator": "withheld pages cannot contribute confirmed redactions",
        "residual_matching": "complete original values after case and Unicode normalization on released pages",
        "duplicate_baseline": "fact IDs previously observed in the same arm across scheduled order",
        "robin_components": ["get_over_tor", "read_capped", "decode_capped", "extract_page_text"],
        "non_robin_processing": ["local frozen Privacy Guard", "independent authored-label scoring"],
        "spacing_note": "Round 1 paced its preflight calls; subsequent rounds wait 30 seconds after the prior request completes.",
    })
    write_csv(HERE / "step35_results.csv", rows)
    write_csv(HERE / "step35_summary.csv", [*summaries, {"round": "combined", **combined}])


if __name__ == "__main__":
    sys.addaudithook(no_network)
    plan, scope = read_inputs()
    operation = sys.argv[1]
    if operation == "--prepare":
        prepare(plan, scope)
    elif operation == "--score":
        score(plan)
    elif operation == "--publish":
        publish(plan, scope)
    else:
        raise ValueError("Unknown scoring command")
