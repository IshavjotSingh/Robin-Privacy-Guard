# Executed after offline_bootstrap.py by Invoke-Step12.ps1.
"""Test the adapter and capture only the five authorized paired investigations."""

import hashlib
import unittest
from collections import defaultdict

blocked_label_files.update({"annotations.jsonl", "build_pilot.py", "evaluate_privacy_guard.py"})
sys.path.insert(0, str(root))
isolation["phase"] = "dependency imports"
import test_robin_integration
from message_capture import capture

IDS = ("pilot-009", "pilot-014", "pilot-028", "pilot-037", "pilot-038")


def pack(trace):
    observations = defaultdict(list)
    for call in trace.model_calls:
        observations[call.stage].extend(content for _, content in call.messages)
    for call in trace.search_calls:
        observations["search"].append(call["query"])
    return {
        "reached": list(observations),
        "pipeline_stages_entered": trace.reached,
        "skipped": trace.skipped,
        "failed": trace.failed,
        "retried": trace.retried,
        "status": trace.status,
        "model_calls": len(trace.model_calls),
        "observations": observations,
        "selected_source_ids": [source for call in trace.scrape_calls for source in call["source_ids"]],
        "released": [value for value in [trace.summary, *trace.pivots, trace.followup_answer] if value],
        "privacy_events": trace.privacy_events,
    }


pilot = root / "benchmark" / "v1" / "pilot"
manifest = json.loads((pilot / "manifest.json").read_bytes())
data = (pilot / "fixtures.jsonl").read_bytes()
fixture_sha256 = hashlib.sha256(data).hexdigest()
assert fixture_sha256 == manifest["sha256"]["pilot/fixtures.jsonl"]
fixtures = {}
for line in data.splitlines():
    fixture = json.loads(line)
    if fixture["record_id"] in IDS:
        fixtures[fixture["record_id"]] = fixture
assert fixtures.keys() == set(IDS)

isolation["phase"] = "integration tests"
suite = unittest.defaultTestLoader.loadTestsFromModule(test_robin_integration)
with enforce_capture_boundaries():
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    if not globals().get("integration_tests_only", False):
        isolation["phase"] = "paired investigation capture"
        traces = {
            arm: {record_id: pack(capture(fixtures[record_id], protected=protected)) for record_id in IDS}
            for arm, protected in (("standard", False), ("protected", True))
        }
verify_isolation()
if globals().get("integration_tests_only", False):
    raise SystemExit(0)
print("PILOT_INTEGRATION_TRACE_JSON " + json.dumps({
    "ids": IDS, "fixture_sha256": fixture_sha256, "traces": traces,
    "tests": {"passed": result.testsRun - len(result.skipped), "failed": 0, "skipped": len(result.skipped)},
}, ensure_ascii=True))
