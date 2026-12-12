"""Gold-free capture worker for approved expanded evaluation, or synthetic preflight."""

import hashlib
import json
from collections import defaultdict
from time import perf_counter_ns
from unittest.mock import patch

from pair_common import EXPANDED, RELEASE, approval_for, held_out_inputs, release_rows


def fields(inputs):
    yield "/inputs/query", inputs["query"]
    if "custom_instructions" in inputs:
        yield "/inputs/custom_instructions", inputs["custom_instructions"]
    for index, result in enumerate(inputs["search_results"]):
        for key in ("title", "link"):
            yield f"/inputs/search_results/{index}/{key}", result[key]
    for index, page in enumerate(inputs["pages"]):
        yield f"/inputs/pages/{index}/text", page["text"]
    followup = inputs.get("followup")
    if followup:
        yield "/inputs/followup/question", followup["question"]
        for index, turn in enumerate(followup["history"]):
            yield f"/inputs/followup/history/{index}/text", turn["text"]


def pack(trace, audited_fields, runtime_field_checks=None):
    observations = defaultdict(list)
    for call in trace.model_calls:
        observations[call.stage].extend(content for _, content in call.messages)
    observations["search"].extend(call["query"] for call in trace.search_calls)
    return {
        "reached": [stage for stage, values in observations.items() if values],
        "observations": observations,
        "selected_source_ids": [source for call in trace.scrape_calls for source in call["source_ids"]],
        "status": trace.status, "model_calls": len(trace.model_calls),
        "skipped": trace.skipped, "failed": trace.failed, "retried": trace.retried,
        "released": [value for value in [trace.summary, *trace.pivots, trace.followup_answer] if value],
        "output_counts": {"summaries": int(bool(trace.summary)), "pivots": len(trace.pivots),
                          "followup_answers": int(bool(trace.followup_answer))},
        "privacy_events": trace.privacy_events,
        "audited_fields": audited_fields,
        "runtime_field_checks": runtime_field_checks or {},
    }


def capture_split(split, capture, sanitize, enforce_capture_boundaries):
    from src import robin_integration

    if split == "held_out":
        fixtures, fixture_hash, _ = held_out_inputs()
    else:
        approval_for(split)
        fixtures = release_rows(split, "fixtures.jsonl")
        fixture_hash = hashlib.sha256((RELEASE / split / "fixtures.jsonl").read_bytes()).hexdigest()
    config = json.loads((EXPANDED / "evaluation_config.json").read_bytes())
    budget = config["scraped_content_budget_chars"]
    traces = {"standard": {}, "protected": {}}
    with enforce_capture_boundaries():
        for fixture in fixtures:
            record_id = fixture["record_id"]
            # Diagnostic detection covers every original field, even one omitted by Robin.
            # The detector receives text only. Gold is joined in a separate worker.
            audited = {}
            paths_by_value = defaultdict(list)
            for path, text in fields(fixture["inputs"]):
                paths_by_value[text].append(path)
                result = sanitize(text)
                audited[path] = pack_check(result)
            seen = defaultdict(list)

            def observe(text):
                result = sanitize(text)
                paths = paths_by_value.get(text, ())
                if len(paths) == 1 and (result.detections or result.blocked):
                    check = pack_check(result)
                    if check not in seen[paths[0]]:
                        seen[paths[0]].append(check)
                return result

            traces["standard"][record_id] = pack(capture(fixture, content_chars=budget), {})
            with patch.object(robin_integration, "sanitize", side_effect=observe):
                trace = capture(fixture, protected=True, content_chars=budget)
            traces["protected"][record_id] = pack(trace, audited, seen)
        timing = time_pairs(fixtures, capture, config["timing"], budget)
    return {
        "split": split, "fixture_sha256": fixture_hash,
        "traces": traces, "timing": timing,
    }


def pack_check(result):
    return {
        "detections": [[span.start, span.end, span.entity_type] for span in result.detections],
        "returned_text": result.text,
        "withheld": result.blocked,
    }


def time_pairs(fixtures, capture, timing, budget):
    arms = ("standard", "protected")
    batches = {arm: [] for arm in arms}
    warmup, trials = timing["warmup_batches_per_arm"], timing["paired_trials"]
    for trial in range(warmup + trials):
        for arm in arms if trial % 2 == 0 else reversed(arms):
            start = perf_counter_ns()
            for fixture in fixtures:
                capture(fixture, protected=arm == "protected", content_chars=budget)
            duration = perf_counter_ns() - start
            if trial >= warmup:
                batches[arm].append(duration)
    return {"warmup_batches_per_arm": warmup, "paired_trials": trials, "batch_ns": batches}


