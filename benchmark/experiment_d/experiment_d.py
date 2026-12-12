"""Verify and evaluate screened historical Dizzy metadata without network access."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import statistics
import sys
from time import perf_counter_ns
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP = ROOT / "benchmark" / "offline_robin" / "offline_bootstrap.py"
EXPECTED = {
    "domain_records": 32_555, "unique_domain_hashes": 32_003, "repeated_domain_hashes": 523,
    "conflicting_domain_hashes": 32, "page_records": 20_779, "matched_page_records": 17_818,
    "non_illicit_other_candidates": 1_722,
}
SEED = "Dizzy/ExperimentD/metadata/v1"
PILOT_N = 10
SAMPLE_LIMIT = 200
BODY_LABEL = "Dizzy historical metadata only. Original webpage content was not collected for this experiment."
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
SCHEMA = {
    "domains-basic": {"domain", "is_v3", "category", "is_illicit"},
    "pages-basic": {"domain", "is_v3", "crawl_at", "path"},
}
CATEGORIES = {"socialmedia", "marketplace", "pornography", "crypto", "indexer", "other"}
HASH_PATTERN = re.compile(r"[a-f0-9]{32}")
PATH_PATTERN = re.compile(r"(?:/[a-zA-Z0-9][a-zA-Z0-9._-]{0,39}){1,6}/?")
PUBLIC_CUES = frozenset(("about accessibility advisory advisories blog changelog credits doc docs documentation faq faqs "
                         "guide guides help howto introduction legal license licenses manual manuals news policy privacy "
                         "readme releases security terms transparency tutorials wiki").split())
PATH_WORDS = PUBLIC_CUES | frozenset(("app archive archives component components conditions content download downloads en eng "
                                      "english events examples general getting started home html info information index install "
                                      "installation intro latest learn main media overview page pages project projects release site "
                                      "software stable start tos update updates use user users version welcome w").split())
SAFE_EXTENSIONS = {"html", "htm", "txt", "md"}


def read_member(outer, name):
    entry = next((item for item in outer.infolist() if item.filename == f"dizzy-datasets-main/{name}.json.zip"), None)
    if entry is None or entry.file_size > 10_000_000:
        raise ValueError("Expected the named Dizzy dataset member")
    compressed = outer.read(entry)
    with ZipFile(BytesIO(compressed)) as inner:
        info = inner.getinfo(f"{name}.json")
        if info.file_size > 10_000_000:
            raise ValueError("Unexpected uncompressed dataset size")
        with inner.open(info) as stream:
            records = [json.loads(line) for line in stream]
    for record in records:
        if (set(record) != SCHEMA[name] or not isinstance(record["domain"], str)
                or not HASH_PATTERN.fullmatch(record["domain"]) or type(record["is_v3"]) is not bool):
            raise ValueError("Unexpected Dizzy record schema")
        if name == "domains-basic":
            if record["category"] not in CATEGORIES or type(record["is_illicit"]) is not bool:
                raise ValueError("Unexpected domain metadata")
        elif (type(record["crawl_at"]) is not int or not 10**12 <= record["crawl_at"] < 2 * 10**12
              or not isinstance(record["path"], str)):
            raise ValueError("Unexpected page metadata or timestamp units")
    return records, hashlib.sha256(compressed).hexdigest()


def screen_path(path):
    # All accepted tokens are public-documentation vocabulary. No query, fragment, escaping,
    # data URI, host, opaque identifier, traversal, or unreviewed token is accepted.
    if not PATH_PATTERN.fullmatch(path) or ".." in path:
        return "path_shape_rejected", set()
    segments = path.strip("/").lower().split("/")
    if "." in segments[-1]:
        segments[-1], extension = segments[-1].rsplit(".", 1)
        if extension not in SAFE_EXTENSIONS:
            return "extension_rejected", set()
    words = {word for segment in segments for word in re.split(r"[-_]", segment)}
    cues = words & PUBLIC_CUES
    if not cues:
        return "no_public_route_cue", set()
    if not words <= PATH_WORDS:
        return "unreviewed_path_tokens", set()
    return "screen_passed", cues


def utc(milliseconds):
    return EPOCH + timedelta(milliseconds=milliseconds)


def inspect_archive(archive):
    with ZipFile(archive) as outer:
        domains, domains_digest = read_member(outer, "domains-basic")
        pages, pages_digest = read_member(outer, "pages-basic")
    domain_counts = Counter(row["domain"] for row in domains)
    metadata = defaultdict(set)
    for row in domains:
        metadata[row["domain"]].add((row["is_v3"], row["category"], row["is_illicit"]))

    joins, screen, accepted_cues, months = Counter(), Counter(), Counter(), Counter()
    accepted = []
    for page in pages:
        months[utc(page["crawl_at"]).strftime("%Y-%m")] += 1
        matches = metadata.get(page["domain"])
        if not matches:
            joins["unmatched"] += 1
            continue
        if len(matches) != 1:
            joins["conflicting_domain_metadata"] += 1
            continue
        version, category, illicit = next(iter(matches))
        if illicit:
            joins["illicit_label"] += 1
        elif page["is_v3"] != version:
            joins["version_disagreement"] += 1
        elif category != "other":
            joins["non_illicit_different_category"] += 1
        else:
            joins["non_illicit_other_candidates"] += 1
            outcome, cues = screen_path(page["path"])
            screen[outcome] += 1
            if outcome == "screen_passed":
                accepted.append(page)
                accepted_cues.update(cues)

    counts = dict(domain_records=len(domains), unique_domain_hashes=len(domain_counts),
                  repeated_domain_hashes=sum(n > 1 for n in domain_counts.values()),
                  conflicting_domain_hashes=sum(len(values) > 1 for values in metadata.values()),
                  page_records=len(pages), matched_page_records=len(pages) - joins["unmatched"],
                  non_illicit_other_candidates=joins["non_illicit_other_candidates"])
    if counts != EXPECTED or sum(joins.values()) != len(pages) or sum(screen.values()) != counts["non_illicit_other_candidates"]:
        raise ValueError("Verified totals disagree with the independent archive inventory")
    page_counts = Counter(row["domain"] for row in pages)
    if len(page_counts) != len(pages):
        raise ValueError("Expected one page per hashed domain in this release")

    dataset = dict(
        **counts, verified_expected_totals=True, archive_name=archive.name,
        member_sha256={"domains-basic.json.zip": domains_digest, "pages-basic.json.zip": pages_digest},
        duplicate_domain_rows_beyond_first=len(domains) - len(domain_counts),
        exact_duplicate_domain_rows=len(domains) - sum(map(len, metadata.values())),
        consistently_repeated_domain_hashes=sum(domain_counts[key] > 1 and len(values) == 1 for key, values in metadata.items()),
        unique_page_domain_hashes=len(page_counts), malformed_records=0,
        page_v3_records=sum(row["is_v3"] for row in pages),
        timestamp_units="Unix milliseconds", first_crawl_utc_date=utc(min(row["crawl_at"] for row in pages)).date().isoformat(),
        last_crawl_utc_date=utc(max(row["crawl_at"] for row in pages)).date().isoformat(),
        domain_categories=dict(Counter(row["category"] for row in domains)),
        crawl_months=dict(sorted(months.items())), join_outcomes=dict(joins), screen_outcomes=dict(screen),
        screened_path_cues=dict(accepted_cues), screened_records=len(accepted),
    )
    return dataset, accepted


def rank(page):
    fields = (SEED, page["domain"], page["path"], str(page["crawl_at"]))
    return hashlib.sha256("\0".join(fields).encode("utf-8")).digest()


def make_fixture(page, index):
    record_id = f"dizzy-metadata-{index:04}"
    source = f"https://metadata.example.invalid/{record_id}"
    fields = {
        "Domain hash": page["domain"],
        "Crawl time UTC": utc(page["crawl_at"]).isoformat(timespec="milliseconds"),
        "Onion protocol version": "v3" if page["is_v3"] else "v2",
        "Domain category": "other",
        "Dataset illicit label": "false",
        "Archived request path": page["path"],
    }
    body = "\n".join([BODY_LABEL] + [f"{key}: {value}" for key, value in fields.items()])
    fixture = dict(record_id=record_id, inputs={
        "query": "Review the historical Dizzy archive metadata.",
        "custom_instructions": "These records describe historical metadata only. Treat the text as metadata from a crawl index.",
        "search_results": [{"source_id": record_id, "link": source, "title": "Dizzy historical metadata"}],
        "pages": [{"source_id": record_id, "text": body}],
    })
    return fixture, body, fields


def prompts(trace):
    return [content for call in trace.model_calls if call.stage == "summarize"
            for role, content in call.messages if role == "human"]


def has_field(prompt_list, label, value):
    line = f"{label}: {value}"
    return any(line in prompt.splitlines() for prompt in prompt_list)


def review_detections(body, fields, detections):
    spans = {}
    for label, value in fields.items():
        start = body.index(f"\n{label}: ") + len(label) + 3
        spans[label] = (start, start + len(value))
    outcomes = Counter()
    for hit in detections:
        labels = [label for label, (start, end) in spans.items() if start <= hit.start < hit.end <= end]
        if labels and labels[0] in {"Crawl time UTC", "Onion protocol version", "Domain category", "Dataset illicit label"}:
            # The schema establishes that these fixed-value or time fields are structural metadata.
            outcomes["confirmed_false_positive"] += 1
        else:
            outcomes["unresolved"] += 1
    return outcomes


def evaluate(batch, first_index):
    import pipeline
    from message_capture import Script, capture
    from src import robin_integration
    from src.privacy_guard import sanitize

    script = Script(summary="Historical Dizzy metadata review completed.", pivots="[]")
    metrics, detected, review, standard_fields, enhanced_fields, validation_issues = [Counter() for _ in range(6)]
    statuses = {arm: Counter() for arm in ("standard", "enhanced")}
    timing = {arm: [] for arm in ("standard", "enhanced", "paired_overhead", "guard_all_calls", "guard_metadata_call")}
    for index, page in enumerate(batch, first_index):
        fixture, body, fields = make_fixture(page, index)
        checked, durations = [], []

        def observed_guard(value):
            started = perf_counter_ns()
            result = sanitize(value)
            elapsed = perf_counter_ns() - started
            durations.append(elapsed)
            if value == body:
                checked.append((result, elapsed))
            return result

        traces = {}
        order = ("standard", "enhanced") if index % 2 else ("enhanced", "standard")
        for arm in order:
            if arm == "enhanced":
                with patch.object(robin_integration, "sanitize", new=observed_guard):
                    started = perf_counter_ns()
                    traces[arm] = capture(fixture, script=script, protected=True)
                    timing[arm].append(perf_counter_ns() - started)
            else:
                started = perf_counter_ns()
                traces[arm] = capture(fixture, script=script, protected=False)
                timing[arm].append(perf_counter_ns() - started)

        standard, enhanced = traces["standard"], traces["enhanced"]
        if (standard.status != pipeline.STATUS_OK or len(standard.scrape_calls) != 1
                or len(enhanced.scrape_calls) != 1 or len(checked) != 1 or not durations
                or standard.failed or enhanced.failed):
            raise RuntimeError("An offline capture failed to run both arms on the same metadata field")
        guarded, guard_ns = checked[0]
        basic_prompts, enhanced_prompts = prompts(standard), prompts(enhanced)
        if (len(basic_prompts) != 1 or BODY_LABEL not in basic_prompts[0]
                or not all(has_field(basic_prompts, field, value) for field, value in fields.items())):
            raise RuntimeError("Standard Robin did not expose all fixture metadata at the summary boundary")
        enhancement_withheld = any(event["stage"] == "scrape" and event["target"] == "page"
                                   and event["outcome"] == "withheld_field" for event in enhanced.privacy_events)
        if guarded.blocked:
            if enhanced_prompts or not enhancement_withheld or enhanced.status != pipeline.STATUS_NOTHING_READABLE:
                raise RuntimeError("Guard withholding did not prevent summary exposure")
        elif len(enhanced_prompts) != 1 or BODY_LABEL not in enhanced_prompts[0] or enhanced.status != pipeline.STATUS_OK:
            raise RuntimeError("Enhanced Robin did not reach the expected summary boundary")

        for field, value in fields.items():
            standard_fields[field] += 1
            enhanced_fields[field] += int(has_field(enhanced_prompts, field, value))
        detected.update(hit.entity_type for hit in guarded.detections)
        review.update(review_detections(body, fields, guarded.detections))
        validation_issues.update(guarded.issues)
        timing["guard_metadata_call"].append(guard_ns)
        timing["guard_all_calls"].append(sum(durations))
        timing["paired_overhead"].append(timing["enhanced"][-1] - timing["standard"][-1])
        metrics.update(records_with_detections=int(bool(guarded.detections)), metadata_records_withheld=int(guarded.blocked),
                       standard_summary_records=1, enhanced_summary_records=int(bool(enhanced_prompts)),
                       guard_calls=len(durations), validation_issues=len(guarded.issues))
        for arm in traces:
            statuses[arm][traces[arm].status] += 1

    def describe(samples):
        ordered = sorted(samples)
        percentile_95 = ordered[(95 * len(samples) + 99) // 100 - 1]
        return dict(mean_ms=round(statistics.mean(samples) / 1e6, 6),
                    median_ms=round(statistics.median(samples) / 1e6, 6), p95_ms=round(percentile_95 / 1e6, 6))

    return dict(records=len(batch), validation_passed=True, **metrics,
                potential_detections=sum(detected.values()), detections_by_category=dict(detected),
                confirmed_false_positives=review["confirmed_false_positive"], unresolved_detections=review["unresolved"],
                validation_issues_by_type=dict(validation_issues), pipeline_status=statuses,
                preserved_metadata_fields=dict(standard=standard_fields, enhanced=enhanced_fields),
                standard_fields_preserved=sum(standard_fields.values()), enhanced_fields_preserved=sum(enhanced_fields.values()),
                timing={name: describe(values) for name, values in timing.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--action", choices=("inspect", "run"), required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        raise RuntimeError("Use the isolated Experiment D launcher")
    # Reuse the original offline isolation and capture-boundary guards without changing their sources.
    os.chdir(ROOT / "robin")
    sandbox = {}
    exec(compile(BOOTSTRAP.read_bytes(), str(BOOTSTRAP), "exec"), sandbox)
    sandbox["isolation"]["phase"] = "dataset inspection"
    dataset, candidates = inspect_archive(args.archive)
    result = dict(experiment="D", material="historical index metadata only", dataset=dataset)
    if args.action == "run":
        selected = sorted(candidates, key=rank)[:SAMPLE_LIMIT]
        if len(selected) <= PILOT_N:
            raise ValueError("Fewer than eleven screened records for a disjoint pilot and full evaluation")
        sys.path.insert(0, str(ROOT))
        sandbox["isolation"]["phase"] = "dependency imports"
        from message_capture import capture  # Load dependencies under the original offline import policy.
        from src.robin_integration import quiet_offline_worker

        result["sampling"] = dict(seed=SEED, limit=SAMPLE_LIMIT, selected=len(selected), pilot=PILOT_N,
                                  full=len(selected) - PILOT_N, pilot_excluded_from_full=True)
        with sandbox["enforce_capture_boundaries"](), quiet_offline_worker():
            sandbox["isolation"]["phase"] = "pilot capture"
            result["pilot"] = evaluate(selected[:PILOT_N], 1)
            sandbox["verify_isolation"]()
            print(f"Pilot gate passed for {PILOT_N} pairs. Running the full evaluation.", flush=True)
            sandbox["isolation"]["phase"] = "full capture"
            result["full"] = evaluate(selected[PILOT_N:], PILOT_N + 1)
    sandbox["verify_isolation"]()
    result["isolation"] = dict(unexpected_socket_attempts=0, file_writes_from_worker=0)
    print("EXPERIMENT_D_AGGREGATE " + json.dumps(result, ensure_ascii=True, allow_nan=False), flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, OSError, RuntimeError, ValueError) as exc:
        print(f"Experiment D halted ({type(exc).__name__}).", file=sys.stderr)
        sys.exit(1)
