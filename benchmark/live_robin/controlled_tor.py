"""Single-destination Robin connectivity worker. Start through Invoke-ControlledTor.ps1."""

import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sys
from time import perf_counter
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
PROXY_SOCKET = ("127.0.0.1", 9150)
PROXY_URL = "socks5h://127.0.0.1:9150"
TIMEOUT = (15, 15)
WHONIX_VERIFICATION_URL = (
    "http://www.dds6qkxpwdeubwucdiaord2xgbbeyds25rbsgr73tbfpqpt4a6vjwsyd.onion/wiki/Verification_Assets"
)


def install_network_policy():
    socket_denials = []

    def check(event, args):
        if event == "socket.__new__":
            _, family, kind, protocol = args
            if (family, kind) == (socket.AF_INET, socket.SOCK_STREAM) and protocol in (0, socket.IPPROTO_TCP):
                return
            socket_denials.append(event)
            raise PermissionError("Only IPv4 TCP sockets are allowed")
        if event == "socket.connect":
            if args[1] == PROXY_SOCKET:
                return
            socket_denials.append(event)
            raise PermissionError("Socket destination is outside the Tor proxy")
        if event.startswith("socket.") and event != "socket.gethostname":
            socket_denials.append(event)
            raise PermissionError("Local socket operation is disabled")
        if event.startswith("ctypes.") or event.startswith("os.startfile") or event in {
            "subprocess.Popen", "os.system", "os.spawn", "os.exec", "os.posix_spawn",
            "os.mkdir", "os.remove", "os.rename", "os.rmdir",
        }:
            raise PermissionError("Native execution, child processes, and persistence are disabled")
        if event == "open" and args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
            raise PermissionError("Worker file writes are disabled")

    def proxy_address_info(host, port, family=0, type=0, proto=0, flags=0):
        # PySocks asks for the already numeric proxy address. Do not call a resolver.
        if (host, port) != PROXY_SOCKET or family not in (0, socket.AF_INET):
            socket_denials.append("local_dns")
            raise PermissionError("Local DNS resolution is disabled")
        if type not in (0, socket.SOCK_STREAM) or proto not in (0, socket.IPPROTO_TCP):
            socket_denials.append("local_dns")
            raise PermissionError("Only the Tor TCP proxy can be resolved")
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", PROXY_SOCKET)]

    sys.addaudithook(check)
    socket.getaddrinfo = proxy_address_info
    return socket_denials


def exact_onion(url):
    # Validate the underlying v3 identifier of the one documented www endpoint.
    # The caller still receives and must compare the original URL verbatim.
    v3_url = url.replace("http://www.", "http://", 1) if url == WHONIX_VERIFICATION_URL else url
    allowed = re.fullmatch(r"https?://([a-z2-7]{56})\.onion(?:/[A-Za-z0-9._~-]+)*/?", v3_url)
    parts = urlsplit(v3_url)
    if not allowed or not parts.path or parts.netloc != allowed[1] + ".onion":
        raise ValueError("Expected a canonical v3 onion URL without query, fragment, or explicit port")
    if any(segment in {".", ".."} for segment in parts.path.split("/")):
        raise ValueError("Dot path segments are disallowed")
    decoded = base64.b32decode(allowed[1].upper())
    checksum = hashlib.sha3_256(b".onion checksum" + decoded[:32] + b"\x03").digest()[:2]
    if decoded[32:] != checksum + b"\x03":
        raise ValueError("Invalid v3 onion address checksum")
    return url


def approved_endpoint(settings):
    if settings["proxy_url"] != PROXY_URL:
        raise ValueError("Runtime proxy differs from the fixed loopback proxy")
    proposal = exact_onion(settings["proposed_endpoint"])
    if settings["publisher_listing_verified"] is not True or settings["approved_endpoint"] != proposal:
        raise PermissionError("The exact endpoint requires publisher verification and recorded approval")
    return proposal


def read_exact(peer, count):
    received = bytearray()
    while len(received) < count:
        chunk = peer.recv(count - len(received))
        if not chunk:
            raise ConnectionError("Local SOCKS connection closed during greeting")
        received.extend(chunk)
    return bytes(received)


def verify_local_proxy():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
        peer.settimeout(3)
        peer.connect(PROXY_SOCKET)
        peer.sendall(b"\x05\x01\x00")
        if read_exact(peer, 2) != b"\x05\x00":
            raise ConnectionError("Unexpected local SOCKS greeting")


def tor_session():
    from requests import Session
    from requests.adapters import HTTPAdapter
    from scrape import no_redirect_target

    session = Session()
    session.trust_env = False
    session.proxies = {"http": PROXY_URL, "https": PROXY_URL}
    session.get_redirect_target = no_redirect_target
    session.mount("http://", HTTPAdapter(max_retries=0))
    session.mount("https://", HTTPAdapter(max_retries=0))
    return session


def probe(endpoint, allowed):
    from requests import RequestException
    from scrape import RedirectRefused, get_over_tor

    exact_onion(allowed)
    if endpoint != allowed:
        raise PermissionError("Request does not match the approved endpoint exactly")
    with tor_session() as session:
        headers_seen = {"status": None, "response_headers_ms": None}
        restrictions = []
        error_type = None

        def record_headers(response, **kwargs):
            headers_seen.update(status=response.status_code, response_headers_ms=round((perf_counter() - started) * 1000, 2))

        started = perf_counter()
        try:
            response, _ = get_over_tor(
                session, endpoint, allow_clearweb=False, max_redirects=0,
                timeout=TIMEOUT, headers={"User-Agent": "INSE6120-connectivity"},
                hooks={"response": record_headers},
            )
            with response:
                outcome = "redirect_blocked" if 300 <= response.status_code < 400 else "response"
        except RedirectRefused:
            outcome = "redirect_blocked"
        except RequestException as exc:
            outcome = "request_failed"
            error_type = type(exc).__name__
        if outcome == "redirect_blocked":
            restrictions.append("redirect_blocked")
        return {"outcome": outcome, "error_type": error_type, **headers_seen,
                "connection_succeeded": headers_seen["status"] is not None,
                "elapsed_ms": round((perf_counter() - started) * 1000, 2),
                "security_restrictions_triggered": restrictions}


def main():
    expected_venv = (HERE.parents[1] / ".venv").resolve()
    if not sys.dont_write_bytecode or Path(sys.prefix).resolve() != expected_venv:
        raise RuntimeError("Use the isolated project interpreter with bytecode disabled")
    socket_denials = install_network_policy()
    sys.path[:0] = [str(HERE), str(HERE.parents[1] / "robin")]
    settings = json.loads((HERE / "runtime.json").read_text(encoding="utf-8"))
    if settings["proxy_url"] != PROXY_URL:
        raise ValueError("Unexpected proxy configuration")
    exact_onion(settings["proposed_endpoint"])
    if os.environ["ROBIN_TOR_MODE"] == "Verify":
        from test_controlled_tor import run_offline_tests

        if not run_offline_tests():
            return 1
        verify_local_proxy()
        print("Local SOCKS5 greeting passed (05 00); no destination sent.")
        return 0
    if os.environ["ROBIN_TOR_MODE"] == "Connect":
        endpoint = approved_endpoint(settings)
        verify_local_proxy()
        started_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        result = probe(endpoint, endpoint)
        result.update(requested_url=endpoint, proxy_url=PROXY_URL, started_at_utc=started_at,
                      socket_policy_denials=socket_denials)
        print(json.dumps(result))
        return 0 if result["outcome"] == "response" else 1
    if os.environ["ROBIN_TOR_MODE"] == "Study":
        study_path = HERE.parent / "controlled_onion"
        sys.path[:0] = [str(study_path), str(HERE.parents[1])]
        from capture_live_round import run_round

        return run_round(socket_denials)
    raise ValueError("Unexpected worker mode")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (PermissionError, OSError, ValueError, RuntimeError) as exc:
        print(f"Stopped: {type(exc).__name__} (no request or response details recorded).", file=sys.stderr)
        sys.exit(1)
