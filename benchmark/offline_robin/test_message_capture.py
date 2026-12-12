"""Verify rendered messages on five pilot fixtures and controlled branch replays."""

import json
import unittest
from copy import deepcopy
from pathlib import Path

from message_capture import Script, capture

PILOT_IDS = ("pilot-009", "pilot-028", "pilot-031", "pilot-037", "pilot-038")
FIXTURES = Path(__file__).resolve().parents[1] / "v1" / "pilot" / "fixtures.jsonl"


def body(call):
    return "\n".join(content for _, content in call.messages)


class MessageCaptureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {}
        requested = set(PILOT_IDS)
        with FIXTURES.open(encoding="utf-8") as handle:
            for line in handle:
                fixture = json.loads(line)
                record_id = fixture["record_id"]
                if record_id in requested:
                    cls.fixtures[record_id] = fixture
                    if cls.fixtures.keys() == requested:
                        break
        if cls.fixtures.keys() != requested:
            raise AssertionError("The five approved pilot fixtures must all exist")

    def test_five_pilot_investigations(self):
        traces = {}
        stages = ["refine", "filter", "summarize", "pivots"]
        for record_id in PILOT_IDS:
            with self.subTest(record_id=record_id):
                fixture = self.fixtures[record_id]
                trace = capture(fixture)
                traces[record_id] = trace
                expected = stages + (["followup"] if record_id == "pilot-028" else [])
                self.assertEqual([call.stage for call in trace.model_calls], expected)
                self.assertEqual(trace.status, "ok")
                self.assertEqual(trace.failed, {})
                self.assertEqual(trace.retried, {})
                self.assertIn("save", trace.skipped)
                self.assertEqual(trace.search_calls, [{"query": fixture["inputs"]["query"], "threads": 1}])
                self.assertEqual(trace.scrape_calls[0]["source_ids"], [(record_id, "s1")])
                self.assertEqual(trace.pivots, ["review synthetic advisory"])
                for call in trace.model_calls:
                    self.assertEqual(call.messages[0][0], "system")
                    self.assertEqual(call.messages[-1][0], "human")
                    self.assertEqual(call.attempt, 1)
                self.assertEqual(trace.model_calls[0].messages[-1][1], fixture["inputs"]["query"])
                self.assertIn(fixture["inputs"]["pages"][0]["text"], body(trace.model_calls[2]))
        sensitive, mixed, benign, encoded, contextual = (traces[record_id] for record_id in PILOT_IDS)
        self.assertIn("Ivo Darsen", sensitive.search_calls[0]["query"])
        self.assertIn("P!ne-vault 42", body(sensitive.model_calls[2]))
        self.assertIn("8.0.3", body(mixed.model_calls[2]))
        self.assertIn("646-555-0171", body(mixed.model_calls[-1]))
        self.assertIn("2001:db8::17", body(benign.model_calls[2]))
        url_value = "ira%40inbox.example.invalid"
        for stage_call in encoded.model_calls[1:]:
            self.assertIn(url_value, body(stage_call))
        self.assertEqual(body(contextual.model_calls[2]).count("QZ-2048"), 2)
        excerpts = (
            ("pilot-009", "refine", sensitive.model_calls[0].messages[-1]),
            ("pilot-037", "filter", ("human", next(line for line in body(encoded.model_calls[1]).splitlines() if line.startswith("1. ")))),
            ("pilot-038", "summarize", ("human", next(line for line in body(contextual.model_calls[2]).splitlines() if "QZ-2048" in line))),
            ("pilot-031", "pivots", ("human", next(line for line in body(benign.model_calls[3]).splitlines() if "2001:db8::17" in line))),
            ("pilot-028", "followup", mixed.model_calls[-1].messages[-2]),
        )
        for record_id, stage, (role, content) in excerpts:
            print("Synthetic trace:", json.dumps([record_id, stage, role, content]))

    def test_refinement_fallback_for_dropped_identifier(self):
        fixture = deepcopy(self.fixtures["pilot-009"])
        fixture["inputs"]["query"] += " CVE-2021-44228"
        trace = capture(fixture, script=Script(refined="Investigate support access"))
        self.assertEqual(trace.model_calls[0].reply, "Investigate support access")
        self.assertEqual(trace.search_calls[0]["query"], fixture["inputs"]["query"])
        self.assertEqual(trace.status, "ok")

    def test_filtering_retry_uses_rerendered_content(self):
        trace = capture(self.fixtures["pilot-037"], script=Script(filter_rate_limits=1))
        first, second = [call for call in trace.model_calls if call.stage == "filter"]
        self.assertEqual((first.attempt, second.attempt), (1, 2))
        self.assertEqual((first.outcome, second.outcome), ("rate_limited", "responded"))
        self.assertIn("ira%40inbox.example.invalid", body(first))
        self.assertNotIn("ira%40inbox.example.invalid", body(second))
        self.assertIn("Tracking link export", body(second))
        self.assertEqual(trace.retried, {"filter": 1})
        self.assertEqual(trace.failed, {})
        self.assertEqual(trace.status, "ok")

    def test_terminal_filter_failure_and_skipped_stages(self):
        trace = capture(self.fixtures["pilot-037"], script=Script(filter_rate_limits=2))
        self.assertEqual(trace.failed, {"filter": "RateLimitError"})
        self.assertEqual(trace.retried, {"filter": 1})
        self.assertEqual(trace.status, "failed")
        self.assertEqual(trace.skipped, ("scrape", "summarize", "pivots", "followup", "save"))

    def test_empty_filter_selection_is_not_a_failure(self):
        trace = capture(self.fixtures["pilot-009"], script=Script(selection=""))
        self.assertEqual(trace.status, "nothing_relevant")
        self.assertEqual(trace.failed, {})
        self.assertEqual(trace.retried, {})
        self.assertEqual(trace.skipped, ("scrape", "summarize", "pivots", "followup", "save"))

    def test_budgeted_pivots_and_followup_truncate_and_keep_fences(self):
        fixture = deepcopy(self.fixtures["pilot-028"])
        fixture["inputs"]["pages"][0]["text"] = "Page beginning. " + "x" * 14000 + " TAIL_MARKER"
        fixture["inputs"]["followup"]["history"].append({
            "role": "assistant", "text": "I checked the synthetic release information."
        })
        trace = capture(fixture, content_chars=20000)
        calls = {call.stage: call for call in trace.model_calls}
        self.assertEqual(trace.status, "ok")
        self.assertIn("TAIL_MARKER", body(calls["summarize"]))
        for stage in ("pivots", "followup"):
            self.assertIn("Page beginning.", body(calls[stage]))
            self.assertNotIn("TAIL_MARKER", body(calls[stage]))
            self.assertIn("<<<END_ROBIN_UNTRUSTED_CONTENT>>>", body(calls[stage]))
        self.assertEqual([role for role, _ in calls["followup"].messages], ["system", "human", "ai", "human"])
