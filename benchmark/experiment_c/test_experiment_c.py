"""Offline checks using real Requests, Robin extraction, and the frozen guard."""

from copy import deepcopy
from datetime import date
from io import BytesIO, StringIO
import json
import sys
import unittest
from unittest.mock import patch

from requests import Response
from src.privacy_guard import Detection, GuardResult
from test_controlled_tor import fixture_endpoint, run_offline_tests

import experiment_c as experiment
import demo_display


TARGETS, HASH = experiment.load_manifest()
SENSITIVE_IDENTIFIER = "OFFLINE-FICTION-42"
SENSITIVE_TOKEN = "mock-invalid_8pR.tide"
HTML = (
    f'<main>Onion services use a rendezvous point. The client picks a Tor relay. '
    f'Introduction points are configured. Private case ID {SENSITIVE_IDENTIFIER} was recorded. '
    f'Access token: "{SENSITIVE_TOKEN}".</main><script>DO_NOT_EXTRACT</script>'
).encode()


def reviewed(target_id="tor-project"):
    target = deepcopy(TARGETS[target_id])
    target["authorization"].update(status="approved", approved_url=target["url"],
                                   reviewed_by="Offline test reviewer", reviewed_on=date.today().isoformat(),
                                   basis_kind="operator_permission", basis="Simulated written permission",
                                   review_reference="offline acceptance test", onion_policy_reference="offline test policy")
    return target


class ResponseBody(BytesIO):
    def release_conn(self):
        self.close()


class ExperimentTests(unittest.TestCase):
    def capture(self, status=200, body=HTML, target=None, manifest_hash=HASH, publish=None, demo_hash=None, **headers):
        target = target or reviewed()
        response = Response()
        response.status_code = status
        response.raw = ResponseBody(body)
        response.headers.update({"Content-Type": "text/html; charset=utf-8", **headers})
        with (
            patch.object(experiment.controlled_tor, "verify_local_proxy") as proxy,
            patch("requests.adapters.HTTPAdapter.send", return_value=response) as send,
        ):
            result = experiment.measure(target, manifest_hash, target["id"] in experiment.OPTIONAL, self.denials,
                                        publish, demo_hash)
        proxy.assert_called_once()
        if manifest_hash == HASH and (demo_hash is None or demo_hash == experiment.load_demo_approval()[1]):
            send.assert_called_once()
            request = send.call_args.args[0]
            self.assertEqual((request.method, request.url), ("GET", target["url"]))
            self.assertEqual(send.call_args.kwargs["proxies"]["http"], experiment.controlled_tor.PROXY_URL)
            self.assertTrue(send.call_args.kwargs["stream"])
            self.assertEqual(result[0]["http_status"], status)
            self.assertTrue(result[0]["headers_received"])
            self.assertGreaterEqual(result[0]["response_headers_ms"], 0)
            self.assertTrue(response.raw.closed)
        else:
            send.assert_not_called()
            response.close()
        return result

    def test_blocked_roster_never_contacts_proxy_and_optional_is_opt_in(self):
        targets = {target_id: reviewed(target_id) for target_id in TARGETS}
        for target in targets.values():
            target["authorization"]["status"] = "blocked"
        plan = experiment.select_targets(targets, False)
        self.assertEqual([row["target_id"] for row in plan], ["tor-project", "debian", "whonix"])
        self.assertFalse(any(row["approved"] for row in experiment.select_targets(targets, True)))
        with patch.object(experiment.controlled_tor, "verify_local_proxy") as proxy:
            for target in targets.values():
                with self.assertRaises(PermissionError):
                    experiment.measure(target, HASH, True, self.denials)
            proxy.assert_not_called()
        with self.assertRaises(PermissionError):
            experiment.require_approval(reviewed("qubes-os"))
        for target_id in TARGETS:
            experiment.require_approval(reviewed(target_id), True)

    def test_approval_needs_exact_scope_and_documented_basis(self):
        for field, value in (("approved_url", reviewed()["url"] + "?x=1"), ("basis_kind", "robots_allow"),
                             ("basis", "  "), ("review_reference", None), ("reviewed_by", ""),
                             ("onion_policy_reference", None), ("reviewed_on", "2999-01-01")):
            target = reviewed()
            target["authorization"][field] = value
            with self.subTest(field=field), self.assertRaises((ValueError, PermissionError)):
                experiment.require_approval(target)
        target = reviewed()
        target["verification"]["publisher_verified"] = False
        with self.assertRaises(PermissionError):
            experiment.require_approval(target)
        target = reviewed()
        target["authorization"]["run_id"] = "exec-c-offline"
        plan = experiment.select_targets({"tor-project": target}, False)
        self.assertEqual(plan[0]["approved_run_id"], "exec-c-offline")
        target["authorization"]["run_id"] = "../../other"
        with self.assertRaises(ValueError):
            experiment.require_approval(target)

    def test_exact_destination_rejects_aliases_queries_and_other_hosts(self):
        target_id = "tor-project"
        url = TARGETS[target_id]["url"]
        for variant in (url + "?x=1", url + "#x", url.replace("http:", "https:"), url.replace("http://", "http://a@"),
                        url.replace(".onion/", ".onion:80/"), url.replace("/index.html", "/"),
                        fixture_endpoint(7), TARGETS["debian"]["url"], "http://example.invalid/"):
            with self.subTest(variant=variant), self.assertRaises(PermissionError):
                experiment.require_destination(target_id, variant)
        for target_id in ("whonix", "qubes-os"):
            url = TARGETS[target_id]["url"]
            experiment.require_destination(target_id, url)
            with self.assertRaises(PermissionError):
                experiment.require_destination(target_id, url.replace("http://", "http://other."))

    def test_manifest_change_blocks_prepared_request(self):
        row, _, _ = self.capture(manifest_hash="0" * 64)
        self.assertEqual(row["outcome"], "request_policy_refused")
        self.assertFalse(row["attempted"])

    def test_demo_requires_its_own_exact_url_decision(self):
        target = reviewed()
        blocked = experiment.select_demo_target(target, {"status": "blocked"})
        self.assertFalse(blocked["approved"])
        self.assertEqual(blocked["url"], TARGETS["tor-project"]["url"])
        authorization = {"status": "approved", "approved_url": target["url"], "run_id": "c-demo-offline",
                         "authorized_by": "Offline reviewer", "authorized_on": date.today().isoformat(),
                         "decision_reference": "offline explicit decision"}
        approved = experiment.select_demo_target(target, authorization)
        self.assertTrue(approved["approved"])
        self.assertEqual(approved["approved_run_id"], "c-demo-offline")
        for key, value in (("run_id", target["authorization"]["run_id"]), ("authorized_by", ""),
                           ("decision_reference", None), ("approved_url", target["url"] + "#other")):
            with self.subTest(field=key), self.assertRaises(PermissionError):
                experiment.select_demo_target(target, {**authorization, key: value})
        with self.assertRaises(PermissionError):
            experiment.select_demo_target(reviewed("debian"), authorization)

    def test_demo_approval_change_blocks_prepared_request(self):
        row, _, _ = self.capture(demo_hash="0" * 64)
        self.assertEqual(row["outcome"], "request_policy_refused")
        self.assertFalse(row["attempted"])

    def test_demo_reports_unavailable_or_redirected_console_before_capture(self):
        with patch("builtins.open", side_effect=OSError), self.assertRaisesRegex(
            experiment.WorkerStartupError, "Could not open the local console"
        ):
            experiment.open_local_console("CONOUT$", "w")
        redirected = StringIO()
        with patch("builtins.open", return_value=redirected), self.assertRaisesRegex(
            experiment.WorkerStartupError, "attached local console"
        ):
            experiment.open_local_console("CONOUT$", "w")
        self.assertTrue(redirected.closed)

    def test_demo_only_shows_reviewed_excerpts_and_released_output(self):
        first = demo_display.REVIEWED_EXCERPTS[0]
        html = HTML.replace(b"<main>", f"<main>{first} ".encode(), 1)
        events = []

        def publish(kind, row):
            events.append((kind, deepcopy(row)))

        row, original, guard = self.capture(body=html, publish=publish)
        experiment.verify_public_evidence(reviewed(), row, original, guard)
        console = StringIO()
        demo_display.display(row, original, guard, console)
        output = console.getvalue()
        excerpts, protected = output.split("Privacy Guard output\n")
        self.assertIn(first, excerpts)
        self.assertIn("picks a Tor relay", excerpts)
        self.assertNotIn("Private case ID", excerpts)
        self.assertIn("[REDACTED_PRIVATE_IDENTIFIER]", protected)
        self.assertIn("[REDACTED_API_TOKEN]", protected)
        self.assertEqual(row["evidence_preserved"], 2)
        for value in (SENSITIVE_IDENTIFIER, SENSITIVE_TOKEN):
            self.assertNotIn(value, output)
            self.assertNotIn(value, json.dumps((events, row)))
        self.assertNotIn(protected.strip(), json.dumps(row))

    def test_demo_suppresses_withheld_text_and_excerpts_with_sensitive_offsets(self):
        excerpt = demo_display.REVIEWED_EXCERPTS[0]
        row, original, guard = self.capture(body=HTML.replace(b"<main>", f"<main>{excerpt} ".encode(), 1))
        hit = Detection(0, 5, "PRIVATE_IDENTIFIER")
        self.assertNotIn(excerpt, demo_display.reviewed_excerpts(original, GuardResult(guard.text, (hit,), ())))
        withheld = GuardResult(None, guard.detections, ("test_issue",))
        row.update(withheld=True, withheld_chars=len(original), redaction_count=0, validation_issues=["test_issue"])
        for label in row["evidence"]:
            label["protected"] = "withheld"
        experiment.verify_public_evidence(reviewed(), row, original, withheld)
        console = StringIO()
        demo_display.display(row, original, withheld, console)
        output = console.getvalue()
        self.assertIn("Text display suppressed", output)
        for value in (excerpt, SENSITIVE_IDENTIFIER, SENSITIVE_TOKEN, "Privacy Guard output"):
            self.assertNotIn(value, output)

    def robots_capture(self, status=200, body=b"User-agent: *\nDisallow: /assets/\n", **headers):
        response = Response()
        response.status_code = status
        response.raw = ResponseBody(body)
        response.headers.update({"Content-Type": "text/plain; charset=utf-8", **headers})
        with (patch.object(experiment.controlled_tor, "verify_local_proxy"),
              patch("requests.adapters.HTTPAdapter.send", return_value=response) as send):
            row = experiment.measure_robots(TARGETS["tor-project"], HASH, self.denials)
        send.assert_called_once()
        request = send.call_args.args[0]
        self.assertEqual((request.method, request.url), ("GET", experiment.ROBOTS_URLS["tor-project"]))
        self.assertEqual(request.headers["User-Agent"], "PrivacyGuard-ExperimentC/1.0")
        self.assertNotIn("Authorization", request.headers)
        self.assertNotIn("Cookie", request.headers)
        self.assertEqual(send.call_args.kwargs["proxies"]["http"], experiment.controlled_tor.PROXY_URL)
        self.assertTrue(send.call_args.kwargs["stream"])
        self.assertTrue(response.raw.closed)
        self.assertEqual(row["http_status"], status)
        self.assertIsNotNone(row["checked_at_utc"])
        return row

    def test_robots_uses_exact_policy_paths_and_separate_eligibility(self):
        with patch.object(experiment.controlled_tor, "verify_local_proxy") as proxy:
            for target_id in ("debian", "eff-ssd", "qubes-os"):
                with self.subTest(target_id=target_id), self.assertRaises(PermissionError):
                    experiment.measure_robots(TARGETS[target_id], HASH, self.denials)
            whonix = deepcopy(TARGETS["whonix"])
            whonix["access_policy"]["robots_operator_eligibility"] = "unconfirmed"
            with self.assertRaises(PermissionError):
                experiment.measure_robots(whonix, HASH, self.denials)
            for target_id, url in experiment.ROBOTS_URLS.items():
                for variant in (url.replace("http:", "https:"), url + "?url=/", TARGETS[target_id]["url"]):
                    target = deepcopy(TARGETS[target_id])
                    target["access_policy"]["proposed_robots_url"] = variant
                    with self.subTest(variant=variant), self.assertRaises(PermissionError):
                        experiment.measure_robots(target, HASH, self.denials)
            proxy.assert_not_called()
        whonix["access_policy"]["robots_operator_eligibility"] = "confirmed"
        self.assertTrue(experiment.select_robots_target(whonix)["policy_check_allowed"])
        with self.assertRaises(PermissionError):
            experiment.require_approval(whonix)

    def test_robots_rules_group_precedence_wildcards_and_ties(self):
        row = self.robots_capture(body=(
            b"User-agent: *\nDisallow: /\n"
            b"User-agent: privacyguard-experimentc\nDisallow: /onion-services/*\n"
            b"User-agent: PrivacyGuard-ExperimentC\nSitemap: https://example.invalid/map\n"
            b"Allow: /onion-services/overview/%69ndex.html$\nDisallow: /onion-services/overview/index.html$\n"
            b"Crawl-delay: 60\n"
        ))
        self.assertEqual(row["applicable_agents"], ["privacyguard-experimentc"])
        self.assertTrue(row["robots_article_permitted"])
        self.assertEqual(row["effective_rule"]["directive"], "allow")
        self.assertEqual(row["pacing_directives"], [{"directive": "crawl-delay", "value": "60"}])
        self.assertFalse(self.robots_capture(body=b"User-agent: *\nDisallow: /onion-services/*index.html$\n")
                         ["robots_article_permitted"])
        self.assertTrue(self.robots_capture()["robots_article_permitted"])

    def test_robots_rejects_redirect_errors_and_incomplete_policy(self):
        for status, outcome, headers in ((302, "redirect_refused", {"Location": TARGETS["tor-project"]["url"]}),
                                         (403, "access_blocked", {}), (404, "robots_missing", {}),
                                         (429, "rate_limited", {}), (503, "http_error", {}),
                                         (200, "response_limit", {"Content-Length": str(experiment.BODY_LIMIT + 1)}),
                                         (200, "unexpected_content_headers", {"Content-Type": "text/html"}),
                                         (200, "unexpected_content_headers", {"Content-Encoding": "gzip"})):
            with self.subTest(outcome=outcome):
                row = self.robots_capture(status, **headers)
                self.assertEqual(row["outcome"], outcome)
                self.assertIsNone(row["robots_article_permitted"])
        row = self.robots_capture(body=b" " * (experiment.BODY_LIMIT + 1))
        self.assertEqual((row["outcome"], row["body_bytes"]), ("response_limit", experiment.BODY_LIMIT))
        row = self.robots_capture(body=b"<html>verify you are human</html>")
        self.assertEqual(row["outcome"], "invalid_robots")
        self.assertIsNone(row["robots_article_permitted"])
        self.assertNotIn("verify you are human", json.dumps(row))

    def test_documented_subdomains_are_sent_verbatim(self):
        for target_id in ("whonix", "qubes-os"):
            target = reviewed(target_id)
            body = ("<main>" + ". ".join(target["page_markers"]) + "</main>").encode()
            with self.subTest(target_id=target_id):
                row, _, _ = self.capture(body=body, target=target)
                self.assertEqual(row["outcome"], "retrieved")

    def test_redirects_and_rate_limits_surface_status_without_following(self):
        for status in (301, 302, 303, 307, 308):
            for location in ("/elsewhere", "https://example.invalid/", TARGETS["debian"]["url"]):
                with self.subTest(status=status, location=location):
                    row, original, guard = self.capture(status, Location=location)
                    self.assertEqual(row["outcome"], "redirect_refused")
                    self.assertFalse(row["available"])
                    self.assertIsNone(original)
                    self.assertIsNone(guard)
        self.assertEqual(self.capture(429)[0]["outcome"], "rate_limited")

    def test_limits_and_unexpected_response_types_fail_closed(self):
        cap = experiment.BODY_LIMIT
        for headers, outcome in (({"Content-Length": str(cap + 1)}, "response_limit"),
                                 ({"Content-Length": "garbage"}, "invalid_content_length"),
                                 ({"Content-Length": "15", "Transfer-Encoding": "chunked"}, "invalid_content_length"),
                                 ({"Content-Length": str(len(HTML) + 1)}, "incomplete_body"),
                                 ({"Content-Encoding": "gzip"}, "unexpected_content_headers"),
                                 ({"Content-Type": "application/octet-stream"}, "unexpected_content_headers")):
            with self.subTest(headers=headers):
                row, original, _ = self.capture(**headers)
                self.assertEqual(row["outcome"], outcome)
                self.assertIsNone(original)
        padded = HTML + b" " * (cap - len(HTML))
        row, _, _ = self.capture(body=padded, **{"Content-Length": str(cap)})
        self.assertEqual((row["outcome"], row["body_bytes"]), ("retrieved", cap))
        row, _, _ = self.capture(body=padded + b"!")
        self.assertEqual((row["outcome"], row["body_bytes"]), ("response_limit", cap))
        self.assertEqual(self.capture(body=b"<main>Verify you are human</main>")[0]["outcome"], "page_identity_unconfirmed")

    def test_report_retains_labels_only_and_uses_one_transformation(self):
        from src.privacy_guard import sanitize

        events = []

        def publish(kind, row):
            events.append((kind, deepcopy(row)))

        with patch("src.privacy_guard.sanitize", wraps=sanitize) as guard_function:
            row, original, guard = self.capture(publish=publish)
        guard_function.assert_called_once_with(original)
        self.assertEqual(row["extracted_chars"], len(original))
        self.assertEqual(row["detection_categories"], {"PRIVATE_IDENTIFIER": 1, "API_TOKEN": 1})
        self.assertFalse(row["withheld"])
        self.assertGreaterEqual(row["privacy_guard_ms"], 0)
        self.assertEqual(row["validation_issues"], [])
        self.assertEqual([kind for kind, _ in events], ["attempt", "headers"])
        self.assertIsNone(events[0][1]["http_status"])
        self.assertEqual(events[1][1]["http_status"], 200)
        self.assertTrue(all(event[1]["extracted_chars"] is None for event in events))
        self.assertNotIn("DO_NOT_EXTRACT", original)
        for value in (SENSITIVE_IDENTIFIER, SENSITIVE_TOKEN):
            self.assertIn(value, original)
            self.assertNotIn(value, guard.text)
        console = StringIO()
        experiment.review_page(reviewed(), row, original, guard, StringIO("o\n1\n2\n1\n1\n1\n2\n"), console)
        self.assertIn(SENSITIVE_IDENTIFIER, console.getvalue())
        self.assertEqual((row["adjudicated_detections"], row["false_positives"]), (2, 1))
        self.assertEqual((row["evidence_original_present"], row["evidence_comparable"], row["evidence_preserved"]), (2, 2, 1))
        persisted = json.dumps(row)
        for value in (SENSITIVE_IDENTIFIER, SENSITIVE_TOKEN, original, guard.text):
            self.assertNotIn(value, persisted)

    def test_withholding_is_distinct_from_evidence_loss(self):
        with patch("src.privacy_guard.sanitize", return_value=GuardResult(None, (), ("test_issue",))):
            row, original, guard = self.capture()
        self.assertTrue(row["withheld"])
        self.assertEqual(row["validation_issues"], ["test_issue"])
        experiment.review_page(reviewed(), row, original, guard, StringIO("1\n3\n"), StringIO())
        self.assertEqual((row["evidence_original_present"], row["evidence_comparable"]), (1, 0))
        self.assertTrue(all(item["protected"] == "withheld" for item in row["evidence"]))

    def test_exact_public_evidence_review_still_reviews_detected_values_locally(self):
        row, original, guard = self.capture()
        self.assertEqual(row["redaction_count"], 2)
        self.assertEqual(row["protected_chars"], len(guard.text))
        self.assertEqual(row["withheld_chars"], 0)
        console = StringIO()
        experiment.review_page(reviewed(), row, original, guard, StringIO("1\n2\n"), console, verify_evidence=True)
        self.assertEqual(row["evidence_review_method"], "local_exact_phrase")
        self.assertEqual((row["evidence_original_present"], row["evidence_preserved"]), (2, 2))
        self.assertEqual((row["adjudicated_detections"], row["false_positives"]), (2, 1))
        self.assertIn(SENSITIVE_IDENTIFIER, console.getvalue())
        self.assertNotIn(SENSITIVE_IDENTIFIER, json.dumps(row))


def run_tests(denials):
    def no_connections(event, args):
        if event == "socket.connect":
            raise AssertionError("Offline validation attempted a connection")

    sys.addaudithook(no_connections)
    ExperimentTests.denials = denials
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ExperimentTests))
    transport_passed = run_offline_tests()
    return result.wasSuccessful() and transport_passed
