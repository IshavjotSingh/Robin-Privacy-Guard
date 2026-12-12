# Executed after offline_bootstrap.py by Invoke-Step12.ps1.
"""Run only normal pilot investigations and emit metadata for the launcher."""

import hashlib
from collections import Counter, defaultdict

blocked_label_files.update({"annotations.jsonl", "build_pilot.py"})
isolation["phase"] = "dependency imports"
from message_capture import STAGES, capture

isolation["phase"] = "full pilot"
MODEL_STAGES = ("refine", "filter", "summarize", "pivots", "followup")
NORMAL_STAGES = STAGES[:7]
BOUNDARY_COUNTS = ("eligible", "reached", "skipped", "failed", "retries", "model_calls", "messages", "rendered_chars")


def investigation_row(fixture, trace):
    inputs = fixture["inputs"]
    followup = inputs.get("followup")
    results = inputs["search_results"]
    pages = inputs["pages"]
    query_chars = len(inputs["query"])
    custom_instruction_chars = len(inputs.get("custom_instructions", ""))
    result_title_chars = sum(len(row["title"]) for row in results)
    result_url_chars = sum(len(row["link"]) for row in results)
    page_chars = sum(len(page["text"]) for page in pages)
    followup_question_chars = len(followup["question"]) if followup else 0
    followup_history_chars = sum(len(turn["text"]) for turn in followup["history"]) if followup else 0
    selected_sources = [source for call in trace.scrape_calls for source in call["source_ids"]]
    expected_sources = {
        (fixture["record_id"], row["source_id"]) for row in pages
    }
    stage_calls = Counter(call.stage for call in trace.model_calls)
    expected_stages = NORMAL_STAGES + (("followup",) if followup else ())
    expected_calls = Counter(stage for stage in expected_stages if stage in MODEL_STAGES)
    coverage = {}
    for stage in STAGES:
        calls = [call for call in trace.model_calls if call.stage == stage]
        messages = [content for call in calls for _, content in call.messages]
        coverage[stage] = {
            "eligible": int(stage in expected_stages),
            "reached": int(stage in trace.reached),
            "skipped": int(stage in trace.skipped),
            "failed": int(stage in trace.failed),
            "retries": trace.retried.get(stage, 0),
            "model_calls": len(calls),
            "messages": len(messages),
            "rendered_chars": sum(len(content) for content in messages),
        }
    checks = {
        "stage_sequence": tuple(trace.reached) == expected_stages,
        "model_call_counts": stage_calls == expected_calls,
        "search_spy_count": len(trace.search_calls) == 1,
        "refined_query_matches_script": all(call["query"] == inputs["query"] for call in trace.search_calls),
        "scrape_spy_count": len(trace.scrape_calls) == 1,
        "selected_sources_match_fixture_pages": (
            set(selected_sources) == expected_sources and len(selected_sources) == len(expected_sources)
        ),
        "scripted_outputs": bool(trace.summary) and trace.pivots == ["review synthetic advisory"],
        "no_retries": not trace.retried,
        "no_failed_stages": not trace.failed,
    }
    return {
        "investigation_id": trace.investigation_id,
        "category": fixture["category"],
        "robin_status": trace.status,
        "outcome": "completed" if trace.status == "ok" else ("failed" if trace.failed else "skipped"),
        "reached": trace.reached,
        "skipped": trace.skipped,
        "failures": trace.failed,
        "retries": trace.retried,
        "search_calls": len(trace.search_calls),
        "scrape_calls": len(trace.scrape_calls),
        "model_calls": len(trace.model_calls),
        "scoped_source_ids": selected_sources,
        "input_sizes": {
            "query_chars": query_chars,
            "custom_instruction_chars": custom_instruction_chars,
            "search_results": len(results),
            "result_title_chars": result_title_chars,
            "result_url_chars": result_url_chars,
            "pages": len(pages),
            "page_chars": page_chars,
            "followup_question_chars": followup_question_chars,
            "followup_history_chars": followup_history_chars,
            "total_text_chars": (
                query_chars + custom_instruction_chars + result_title_chars + result_url_chars
                + page_chars + followup_question_chars + followup_history_chars
            ),
        },
        "unexpected": [name for name, passed in checks.items() if not passed],
    }, coverage


pilot_dir = root / "benchmark" / "v1" / "pilot"
manifest = json.loads((pilot_dir / "manifest.json").read_bytes())
fixture_data = (pilot_dir / "fixtures.jsonl").read_bytes()
fixture_sha256 = hashlib.sha256(fixture_data).hexdigest()
assert fixture_sha256 == manifest["sha256"]["pilot/fixtures.jsonl"]
fixtures = [json.loads(line) for line in fixture_data.decode("utf-8").splitlines()]
assert len(fixtures) == len({row["record_id"] for row in fixtures}) == manifest["record_count"] == 40
assert all(row["split"] == "pilot" for row in fixtures)

records = []
score_traces = {}
totals = {stage: Counter(dict.fromkeys(BOUNDARY_COUNTS, 0)) for stage in STAGES}
with enforce_capture_boundaries():
    for fixture in fixtures:
        trace = capture(fixture)
        row, coverage = investigation_row(fixture, trace)
        row["boundary_counts"] = coverage
        records.append(row)
        for stage, counts in coverage.items():
            totals[stage].update(counts)
        if globals().get("capture_for_scoring", False):
            observations = defaultdict(list)
            for call in trace.model_calls:
                observations[call.stage].extend(content for _, content in call.messages)
            observations["search"].extend(call["query"] for call in trace.search_calls)
            score_traces[trace.investigation_id] = {
                "reached": trace.reached, "observations": observations,
                "selected_source_ids": row["scoped_source_ids"],
            }
verify_isolation()

outcomes = Counter(record["outcome"] for record in records)
report = {
    "format_version": "1.0",
    "suite": "full_pilot",
    "run_kind": "normal_investigations",
    "includes_special_branch_tests": False,
    "dataset_version": manifest["dataset_version"],
    "fixture_sha256": fixture_sha256,
    "robin_commit": provenance["robin_commit"],
    "python_version": provenance["python_version"],
    "independent_human_verification": manifest["semantic_review"]["independent_human_verification"],
    "size_unit": "unicode_code_points",
    "investigations": len(records),
    "outcomes": {name: outcomes[name] for name in ("completed", "failed", "skipped")},
    "total_model_calls": sum(record["model_calls"] for record in records),
    "total_input_text_chars": sum(record["input_sizes"]["total_text_chars"] for record in records),
    "investigations_with_unexpected_behavior": sum(bool(record["unexpected"]) for record in records),
    "boundaries": [{"stage": stage, **totals[stage]} for stage in STAGES],
    "records": records,
}
assert report["total_model_calls"] == sum(row["model_calls"] for row in report["boundaries"])
if globals().get("capture_for_scoring", False):
    print("PILOT_TRACE_JSON " + json.dumps({"coverage": report, "traces": score_traces}, ensure_ascii=True))
else:
    print("PILOT_COVERAGE_JSON " + json.dumps(report, ensure_ascii=True))
