"""Controlled integration cases with newly authored synthetic values."""

import json
import logging
import unittest

from message_capture import Script, capture
from message_capture import RecordingModel
from src.robin_integration import OfflineRobinAdapter


def fixture(query="Investigate the gateway", page="The gateway entered maintenance.", *, link=None, followup=None):
    inputs = {
        "query": query, "search_results": [{
            "source_id": "s1", "title": "Gateway recovery bulletin",
            "link": link or "https://advisory.example.invalid/gateway",
        }], "pages": [{"source_id": "s1", "text": page}],
    }
    if followup:
        inputs["followup"] = followup
    return {"record_id": "offline-branch", "inputs": inputs}


def messages(trace, stage):
    return "\n".join(content for call in trace.model_calls if call.stage == stage for _, content in call.messages)


class IntegrationTests(unittest.TestCase):
    def test_refinement_falls_back_to_sanitized_query_and_preserves_cve(self):
        trace = capture(
            fixture(query="Check case owner is Liora Quenwick; CVE-2021-44228"),
            script=Script(refined="Check the gateway"), protected=True,
        )
        self.assertEqual(trace.status, "ok")
        self.assertIn("CVE-2021-44228", messages(trace, "refine"))
        self.assertNotIn("Liora Quenwick", messages(trace, "refine"))
        self.assertEqual(trace.search_calls[0]["query"], "Check case owner is [REDACTED_PERSON_NAME]; CVE-2021-44228")

    def test_filter_retry_and_scrape_receive_the_correct_kind_of_source_reference(self):
        link = "https://node.example.invalid/report?owner=ada%40node.example.invalid"
        trace = capture(fixture(page=f"See {link}. Version 8.3.2 recovered.", link=link),
                        script=Script(filter_rate_limits=1), protected=True)
        self.assertEqual(trace.status, "ok")
        self.assertEqual(trace.retried, {"filter": 1})
        self.assertEqual(trace.scrape_calls[0]["source_ids"], [("offline-branch", "s1")])
        self.assertTrue(trace.source_aliases[0].startswith("https://sources.example.invalid/ref/"))
        for stage in ("filter", "summarize", "pivots"):
            self.assertNotIn("node.example.invalid", messages(trace, stage))
        self.assertIn(trace.source_aliases[0], messages(trace, "summarize"))
        self.assertIn("8.3.2", messages(trace, "summarize"))

    def test_withheld_page_never_falls_back_and_stops_downstream(self):
        trace = capture(fixture(page='Password: "unfinished phrase'), protected=True)
        self.assertEqual(trace.status, "nothing_readable")
        self.assertEqual([call.stage for call in trace.model_calls], ["refine", "filter"])
        self.assertEqual(trace.summary, "")
        self.assertEqual([event["stage"] for event in trace.privacy_events if event["outcome"] == "blocked_call"],
                         ["summarize", "pivots"])

    def test_unusable_query_blocks_refinement_and_search(self):
        trace = capture(fixture(query="contact@private.example.invalid"), protected=True)
        self.assertEqual(trace.status, "blocked")
        self.assertEqual(trace.model_calls, [])
        self.assertEqual(trace.search_calls, [])

    def test_refined_reply_cannot_reintroduce_known_unlabelled_value(self):
        trace = capture(fixture(query="Check owner: Aline Terwyn"), script=Script(refined="Aline Terwyn"), protected=True)
        self.assertEqual(trace.failed, {"refine": "PrivacyBlocked"})
        self.assertEqual(trace.search_calls, [])
        self.assertTrue(any("known_value_reintroduced" in event["reasons"] for event in trace.privacy_events))

    def test_generated_summary_and_pivots_are_checked_before_release(self):
        trace = capture(
            fixture(page="Private operator ID XT-205; public bulletin XT-205 reports a fix."),
            script=Script(
                summary="Contact: ivy@staff.example.invalid; software version 7.1.3",
                pivots=json.dumps(["XT-205", "public bulletin XT-205", "Mailbox: jen@staff.example.invalid"]),
            ),
            protected=True,
        )
        self.assertEqual(trace.status, "ok")
        self.assertEqual(trace.summary, "Contact: [REDACTED_EMAIL]; software version 7.1.3")
        self.assertEqual(trace.pivots, ["public bulletin XT-205", "Mailbox: [REDACTED_EMAIL]"])

    def test_followup_history_and_generated_answer_are_checked(self):
        trace = capture(fixture(followup={
            "question": "Was 514.555.0117 the private callback?",
            "history": [
                {"role": "assistant", "text": "The thread named Celeste Varnell."},
                {"role": "user", "text": 'Password: "unclosed value'},
            ],
        }), script=Script(followup="Reply to grey@cases.example.invalid."), protected=True)
        self.assertEqual(trace.status, "ok")
        content = messages(trace, "followup")
        self.assertNotIn("Celeste Varnell", content)
        self.assertNotIn("514.555.0117", content)
        self.assertNotIn("unclosed value", content)
        self.assertIn("[REDACTED_PHONE]", content)
        self.assertEqual(trace.followup_answer, "Reply to [REDACTED_EMAIL].")

    def test_unsafe_filter_reply_blocks_scraping(self):
        trace = capture(fixture(), script=Script(selection='Password: "unfinished'), protected=True)
        self.assertEqual(trace.failed, {"filter": "PrivacyBlocked"})
        self.assertEqual(trace.scrape_calls, [])
        self.assertIn("summarize", trace.skipped)

    def test_withheld_followup_question_does_not_reach_model(self):
        trace = capture(fixture(followup={
            "question": "june@hidden.example.invalid", "history": [],
        }), protected=True)
        self.assertEqual(trace.status, "ok")
        self.assertFalse(messages(trace, "followup"))
        self.assertTrue(any(event["stage"] == "followup" and event["outcome"] == "blocked_call"
                            for event in trace.privacy_events))

    def test_injected_failure_uses_safe_diagnostics_and_restores_logging(self):
        sample = "marlow@internal.example.invalid"

        def failing_search(*args):
            logging.error("Search returned %s", sample)
            raise ValueError(sample)

        previous = logging.root.manager.disable
        with self.assertNoLogs():
            result = OfflineRobinAdapter().run(
                query="Inspect the gateway", custom_instructions="", followup=None,
                llm_factory=lambda: RecordingModel(respond=lambda _: "Inspect the gateway"),
                search_fn=failing_search, scrape_fn=lambda *_: {}, on_stage=lambda _: None,
                max_results=1, max_scrape=1, content_chars=1000,
            )
        self.assertEqual(result.failed, {"search": "PrivacyBlocked"})
        self.assertNotIn(sample, repr(result))
        self.assertEqual(logging.root.manager.disable, previous)
