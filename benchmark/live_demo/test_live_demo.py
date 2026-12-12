"""Socket-free validation of the reusable demo and the existing transport policy."""

from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import MagicMock, patch

from requests import Response
from serve_fixtures import FixtureHandler, load_pages
from test_controlled_tor import fixture_endpoint, run_offline_tests

import live_demo as demo


ENDPOINT = fixture_endpoint(7) + "mixed/"


def private_run(url=ENDPOINT, hostname=None, stopped=False):
    run = MagicMock(spec=Path)
    paths = {name: MagicMock(spec=Path) for name in ("ready.json", "private-service", "stop", "shutdown.json")}
    run.__truediv__.side_effect = paths.__getitem__
    paths["stop"].exists.return_value = stopped
    paths["shutdown.json"].exists.return_value = False
    paths["ready.json"].read_bytes.return_value = json.dumps({"approved_url": url}).encode()
    paths["private-service"].__truediv__.return_value.read_text.return_value = (
        hostname if hostname is not None else ENDPOINT.split("/")[2]
    )
    return run


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = load_pages()

    def capture(self, status, body=b"", **headers):
        response = Response()
        response.status_code = status
        response.raw = BytesIO(body)
        response.raw.release_conn = response.raw.close
        response.headers.update({"Content-Type": demo.CONTENT_TYPE, **headers})
        with (
            patch.object(demo.controlled_tor, "verify_local_proxy") as proxy,
            patch("requests.adapters.HTTPAdapter.send", return_value=response) as send,
        ):
            report = demo.capture(private_run(), self.denials)
        proxy.assert_called_once()
        send.assert_called_once()
        request = send.call_args.args[0]
        self.assertEqual((request.method, request.url), ("GET", ENDPOINT))
        self.assertEqual(send.call_args.kwargs["proxies"]["http"], demo.controlled_tor.PROXY_URL)
        self.assertTrue(send.call_args.kwargs["stream"])
        self.assertEqual(report["http_status"], status)
        self.assertGreaterEqual(report["response_headers_ms"], 0)
        self.assertTrue(response.raw.closed)
        return report

    def test_five_pinned_fixtures_and_exact_origin_routes(self):
        self.assertEqual(set(self.pages), {"/advisories/", "/credentials/", "/mixed/", "/personal/", "/tokens/"})
        handler = MagicMock()
        handler.server.pages = self.pages
        for route in self.pages:
            handler.path = route
            FixtureHandler.do_GET(handler)
            handler.send_response.assert_called_with(200)
            handler.wfile.write.assert_called_with(self.pages[route])
        for route in ("/", "/mixed/?x=1", "/mixed", "/private-service/hostname"):
            handler.path = route
            FixtureHandler.do_GET(handler)
            handler.send_error.assert_called_with(404)
        self.assertEqual(handler.wfile.write.call_count, 5)

    def test_mixed_page_extraction_and_guard_display(self):
        report = self.capture(200, self.pages[demo.MIXED_ROUTE])
        self.assertEqual(report["outcome"], "Retrieved")
        self.assertGreaterEqual(report["privacy_guard_ms"], 0)
        self.assertEqual(report["issues"], [])
        self.assertEqual([item["entity_type"] for item in report["detections"]], ["PRIVATE_IDENTIFIER", "API_TOKEN"])
        for value in ("FICTION-42-TIDE", "invalid-fixture_8pR.tide"):
            self.assertIn(value, report["original"])
            self.assertNotIn(value, report["protected"])
        for fact in ("CVE-2024-3094", "xz-utils", "192.0.2.28"):
            self.assertIn(fact, report["protected"])
        output = StringIO()
        with redirect_stdout(output):
            demo.display(report)
        for heading in ("HTTP status", "Response header latency", "Privacy Guard processing time",
                        "Original extracted text", "Protected text", "Detections", "Privacy Guard validation issues"):
            self.assertIn(heading, output.getvalue())

    def test_body_and_decoding_headers_fail_closed(self):
        body = self.pages[demo.MIXED_ROUTE]
        for altered in (body[1:], body + b"!", b"!" + body[1:]):
            with self.subTest(size=len(altered)):
                report = self.capture(200, altered)
                self.assertEqual(report["outcome"], "Fixture body failed integrity verification")
                self.assertNotIn("original", report)
                self.assertIsNone(report["privacy_guard_ms"])
        report = self.capture(200, body, **{"Content-Type": "text/html; charset=latin-1"})
        self.assertEqual(report["outcome"], "Unexpected fixture response headers")

    def test_redirect_and_http_error_surface_headers_without_body(self):
        for location in ("/advisories/", fixture_endpoint(8), "https://example.invalid/"):
            with self.subTest(location=location):
                self.assertEqual(self.capture(302, Location=location)["outcome"], "Redirect refused")
        self.assertEqual(self.capture(404)["outcome"], "HTTP error")

    def test_wrong_destination_or_stopped_runtime_cannot_check_proxy(self):
        variants = (ENDPOINT.replace("mixed", "advisories"), ENDPOINT + "?x=1", ENDPOINT + "#test",
                    fixture_endpoint(8) + "mixed/", ENDPOINT.replace("http", "https"))
        with patch.object(demo.controlled_tor, "verify_local_proxy") as proxy:
            for url in variants:
                with self.subTest(url=url), self.assertRaises(PermissionError):
                    demo.capture(private_run(url), self.denials)
            with self.assertRaises(ValueError):
                demo.capture(private_run(hostname=ENDPOINT.split("/")[2].replace(".onion", ".onion/other.onion")), self.denials)
            with self.assertRaises(PermissionError):
                demo.capture(private_run(stopped=True), self.denials)
        proxy.assert_not_called()

    def test_stop_between_proxy_check_and_get_blocks_the_request(self):
        run = private_run()

        def stop_after_greeting():
            (run / "stop").exists.return_value = True

        with (
            patch.object(demo.controlled_tor, "verify_local_proxy", side_effect=stop_after_greeting),
            patch("requests.adapters.HTTPAdapter.send") as send,
        ):
            report = demo.capture(run, self.denials)
        self.assertEqual(report["outcome"], "Request stopped (PermissionError)")
        send.assert_not_called()


def validate(socket_denials):
    def no_connect(event, args):
        if event == "socket.connect":
            raise AssertionError("Offline validation attempted a socket connection")

    sys.addaudithook(no_connect)
    DemoTests.denials = socket_denials
    results = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(DemoTests))
    transport_passed = run_offline_tests()
    return results.wasSuccessful() and transport_passed
