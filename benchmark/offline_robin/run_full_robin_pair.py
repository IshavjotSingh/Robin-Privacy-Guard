# Executed after offline_bootstrap.py by Invoke-Step12.ps1.
"""Capture measured offline pairs without loading annotations in the capture worker."""

import hashlib
from collections import defaultdict
from time import perf_counter_ns

blocked_label_files.update({
    "annotations.jsonl", "build_pilot.py", "evaluate_privacy_guard.py",
    "pilot_standard_robin_baseline.json", "pilot_standard_robin_baseline.csv",
    "pilot_privacy_guard_development.json", "pilot_privacy_guard_hardening_comparison.json",
    "pilot_robin_integration_five.json", "pilot_robin_integration_five.csv",
})
sys.path.insert(0, str(root))
isolation["phase"] = "dependency imports"
from message_capture import capture
from src import robin_integration


def input_fields(inputs):
    yield "/inputs/query", inputs["query"]
    if "custom_instructions" in inputs:
        yield "/inputs/custom_instructions", inputs["custom_instructions"]
    for index, source in enumerate(inputs["search_results"]):
        for key in ("title", "link"):
            yield f"/inputs/search_results/{index}/{key}", source[key]
    for index, page in enumerate(inputs["pages"]):
        yield f"/inputs/pages/{index}/text", page["text"]
    followup = inputs.get("followup")
    if followup:
        yield "/inputs/followup/question", followup["question"]
        for index, turn in enumerate(followup["history"]):
            yield f"/inputs/followup/history/{index}/text", turn["text"]


def audit_capture(fixture, protected):
    """Observe real guard results for attributable source fields without changing them."""
    field_paths = defaultdict(list)
    for path, value in input_fields(fixture["inputs"]):
        field_paths[value].append(path)
    ledger = defaultdict(list)
    guard = robin_integration.sanitize

    def observe(value):
        result = guard(value)
        paths = field_paths[value]
        if len(paths) == 1 and (result.detections or result.blocked):
            entry = {
                "returned_text": result.text,
                "detections": [(hit.start, hit.end, hit.entity_type) for hit in result.detections],
            }
            if entry not in ledger[paths[0]]:
                ledger[paths[0]].append(entry)
        return result

    if protected:
        with patch.object(robin_integration, "sanitize", side_effect=observe):
            trace = capture(fixture, protected=True)
    else:
        trace = capture(fixture)
    observations = defaultdict(list)
    for call in trace.model_calls:
        observations[call.stage].extend(content for _, content in call.messages)
    observations["search"].extend(call["query"] for call in trace.search_calls)
    return {
        "reached": [stage for stage, items in observations.items() if items],
        "pipeline_stages_entered": trace.reached,
        "skipped": trace.skipped,
        "failed": trace.failed,
        "retried": trace.retried,
        "status": trace.status,
        "model_calls": len(trace.model_calls),
        "observations": observations,
        "selected_source_ids": [source for call in trace.scrape_calls for source in call["source_ids"]],
        "released": [text for text in [trace.summary, *trace.pivots, trace.followup_answer] if text],
        "output_counts": {
            "summaries": int(bool(trace.summary)), "pivots": len(trace.pivots),
            "followup_answers": int(bool(trace.followup_answer)),
        },
        "privacy_events": trace.privacy_events,
        "guard_ledger": ledger,
    }


def time_pairs(fixtures):
    order = ("standard", "protected")
    warmup_batches = 3
    paired_trials = 20
    batch_ns = {arm: [] for arm in order}
    per_record_ns = {arm: {row["record_id"]: [] for row in fixtures} for arm in order}
    for trial in range(warmup_batches + paired_trials):
        for arm in (order if trial % 2 == 0 else order[::-1]):
            batch_start = perf_counter_ns()
            durations = []
            for fixture in fixtures:
                started = perf_counter_ns()
                capture(fixture, protected=arm == "protected")
                durations.append(perf_counter_ns() - started)
            elapsed = perf_counter_ns() - batch_start
            if trial >= warmup_batches:
                batch_ns[arm].append(elapsed)
                for fixture, duration in zip(fixtures, durations, strict=True):
                    per_record_ns[arm][fixture["record_id"]].append(duration)
    return {
        "warmup_batches_per_arm": warmup_batches,
        "paired_trials": paired_trials,
        "first_measured_arm": order[1],
        "batch_ns": batch_ns,
        "per_record_ns": per_record_ns,
    }


pilot = root / "benchmark" / "v1" / "pilot"
manifest = json.loads((pilot / "manifest.json").read_bytes())
data = (pilot / "fixtures.jsonl").read_bytes()
fixture_hash = hashlib.sha256(data).hexdigest()
assert fixture_hash == manifest["sha256"]["pilot/fixtures.jsonl"]
fixtures = [json.loads(line) for line in data.splitlines()]
ids = [fixture["record_id"] for fixture in fixtures]
assert len(ids) == len(set(ids)) == manifest["record_count"] == 40
assert all(fixture["split"] == "pilot" for fixture in fixtures)

isolation["phase"] = "full paired capture"
with enforce_capture_boundaries():
    traces = {
        arm: {fixture["record_id"]: audit_capture(fixture, arm == "protected") for fixture in fixtures}
        for arm in ("standard", "protected")
    }
    isolation["phase"] = "paired timing"
    timing = time_pairs(fixtures)
verify_isolation()
print("FULL_ROBIN_PAIR_TRACE_JSON " + json.dumps({
    "ids": ids, "fixture_sha256": fixture_hash, "traces": traces, "timing": timing,
}, ensure_ascii=True))
