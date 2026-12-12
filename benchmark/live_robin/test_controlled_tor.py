"""Offline checks for the project-owned Tor transport."""

import _socket
import base64
import hashlib
import socket
import sys
import unittest
from unittest.mock import MagicMock, patch

import controlled_tor as worker
from requests import Request, Response
from requests.utils import select_proxy


def fixture_endpoint(byte):
    key = bytes([byte]) * 32
    checksum = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    host = base64.b32encode(key + checksum + b"\x03").decode().lower()
    return f"http://{host}.onion/"


class TransportTests(unittest.TestCase):
    endpoint = fixture_endpoint(7)

    def test_proxy_selection_ignores_environment(self):
        settings = {"HTTP_PROXY": "http://127.0.0.1:9050", "NO_PROXY": "*"}
        with patch.dict("os.environ", settings), worker.tor_session() as session:
            for scheme in ("http", "https"):
                url = self.endpoint.replace("http", scheme, 1)
                prepared = session.prepare_request(Request("GET", url))
                merged = session.merge_environment_settings(prepared.url, {}, None, None, None)
                self.assertEqual(select_proxy(prepared.url, merged["proxies"]), worker.PROXY_URL)
                self.assertEqual(session.get_adapter(prepared.url).max_retries.total, 0)

    def test_direct_connections_denied(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
            for dst in (("192.0.2.1", 80), ("127.0.0.1", 9050), ("localhost", 9150)):
                with self.subTest(dst=dst), self.assertRaisesRegex(PermissionError, "outside the Tor proxy"):
                    peer.connect(dst)
        with self.assertRaisesRegex(PermissionError, "IPv4 TCP"):
            socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        with self.assertRaisesRegex(PermissionError, "IPv4 TCP"):
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def test_resolver_denied_and_numeric_proxy_supplied(self):
        for lookup in (socket.getaddrinfo, _socket.getaddrinfo):
            with self.assertRaises(PermissionError):
                lookup("example.invalid", 53)
        with self.assertRaises(PermissionError):
            socket.gethostbyname("example.invalid")
        self.assertEqual(socket.getaddrinfo(*worker.PROXY_SOCKET)[0][-1], worker.PROXY_SOCKET)

    def test_proxy_failure_has_no_direct_fallback(self):
        with (
            patch("socks.create_connection", side_effect=ConnectionRefusedError) as socks,
            patch("urllib3.util.connection.create_connection", side_effect=AssertionError("direct request")) as direct,
        ):
            self.assertEqual(worker.probe(self.endpoint, self.endpoint)["outcome"], "request_failed")
        socks.assert_called_once()
        self.assertEqual((socks.call_args.kwargs["proxy_addr"], socks.call_args.kwargs["proxy_port"]), worker.PROXY_SOCKET)
        self.assertTrue(socks.call_args.kwargs["proxy_rdns"])
        direct.assert_not_called()

    def test_only_exact_destination_allowed(self):
        variants = (
            fixture_endpoint(8), self.endpoint + "another", self.endpoint + "?extra=1",
            self.endpoint + "#fragment", self.endpoint.replace("http:", "https:"),
            self.endpoint.replace(".onion/", ".onion:80/"),
            self.endpoint.replace("http://", "http://user@"),
        )
        with patch.object(worker, "tor_session") as session:
            for variant in variants:
                with self.subTest(variant=variant), self.assertRaises(PermissionError):
                    worker.probe(variant, self.endpoint)
        session.assert_not_called()

    def test_whonix_www_exception_is_one_exact_url(self):
        url = worker.WHONIX_VERIFICATION_URL
        self.assertEqual(worker.exact_onion(url), url)
        variants = (url + "/", url + "?x=1", url.replace("http:", "https:"),
                    url.replace("/Verification_Assets", "/Documentation"),
                    url.replace("www.", "forums."),
                    self.endpoint.replace("http://", "http://www."))
        for variant in variants:
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                worker.exact_onion(variant)

        bare_host = url.replace("http://www.", "http://", 1)
        with patch.object(worker, "tor_session") as session, self.assertRaises(PermissionError):
            worker.probe(bare_host, url)
        session.assert_not_called()

        response = MagicMock(spec=Response, status_code=302, headers={"Location": bare_host})

        def send_response(*args, **kwargs):
            kwargs["hooks"]["response"](response)
            return response

        with patch("requests.Session.get", side_effect=send_response) as get:
            result = worker.probe(url, url)
        self.assertEqual(result["outcome"], "redirect_blocked")
        get.assert_called_once()
        self.assertEqual(get.call_args.args, (url,))
        self.assertFalse(get.call_args.kwargs["allow_redirects"])

    def test_every_redirect_is_stopped(self):
        for status in (301, 302, 303, 307, 308):
            for target in ("https://example.invalid/", fixture_endpoint(8), "/other", self.endpoint):
                with self.subTest(status=status, target=target):
                    reply = MagicMock(spec=Response, status_code=status, headers={"Location": target})

                    def send_response(*args, **kwargs):
                        kwargs["hooks"]["response"](reply)
                        return reply

                    with patch("requests.Session.get", side_effect=send_response) as get:
                        result = worker.probe(self.endpoint, self.endpoint)
                    self.assertEqual(result["outcome"], "redirect_blocked")
                    self.assertEqual(result["status"], status)
                    self.assertTrue(result["connection_succeeded"])
                    get.assert_called_once()
                    self.assertEqual(get.call_args.args, (self.endpoint,))
                    self.assertFalse(get.call_args.kwargs["allow_redirects"])
                    reply.close.assert_called_once()

    def test_single_response_does_not_consume_body(self):
        response = Response()
        response.status_code = 200

        def send_response(*args, **kwargs):
            kwargs["hooks"]["response"](response)
            return response

        with patch("requests.Session.get", side_effect=send_response) as get, patch.object(response, "close"):
            result = worker.probe(self.endpoint, self.endpoint)
        self.assertEqual(result["status"], 200)
        self.assertTrue(result["connection_succeeded"])
        self.assertGreaterEqual(result["response_headers_ms"], 0)
        get.assert_called_once()
        self.assertTrue(get.call_args.kwargs["stream"])
        self.assertIs(response._content, False)

    def test_approval_requires_listing_and_exact_url(self):
        config = dict(proxy_url=worker.PROXY_URL, proposed_endpoint=self.endpoint, publisher_listing_verified=False,
                      approved_endpoint=None)
        with self.assertRaises(PermissionError):
            worker.approved_endpoint(config)
        config["publisher_listing_verified"] = True
        config["approved_endpoint"] = self.endpoint + "different"
        with self.assertRaises(PermissionError):
            worker.approved_endpoint(config)
        config["approved_endpoint"] = self.endpoint
        self.assertEqual(worker.approved_endpoint(config), self.endpoint)


def run_offline_tests():
    def network_tripwire(event, args):
        if event == "socket.connect" and args[1] != worker.PROXY_SOCKET:
            raise AssertionError("A denied connection reached the offline test tripwire")
        if event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.getnameinfo"}:
            raise AssertionError("A denied DNS lookup reached the offline test tripwire")

    sys.addaudithook(network_tripwire)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TransportTests)
    return unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
