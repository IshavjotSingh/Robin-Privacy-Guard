"""Retrieve and display one verified synthetic page through Robin's Tor transport."""

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import sys
from time import perf_counter_ns


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if __name__ == "__main__":
    sys.path[:0] = [
        str(ROOT / "robin"), str(HERE.parent / "live_robin"), str(HERE.parent / "controlled_onion"),
        str(ROOT), str(HERE), str(ROOT / ".venv" / "Lib" / "site-packages"),
    ]

import controlled_tor
from serve_fixtures import PAGE_FILES, load_pages


MIXED_ROUTE = "/mixed/"
MIXED_HASH = PAGE_FILES[MIXED_ROUTE][1]
CONTENT_TYPE = "text/html; charset=utf-8"


def approved_url(run):
    if (run / "stop").exists() or (run / "shutdown.json").exists():
        raise PermissionError("The demo is stopping or has stopped")
    status = json.loads((run / "ready.json").read_bytes())
    hostname = (run / "private-service" / "hostname").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[a-z2-7]{56}\.onion", hostname):
        raise ValueError("Expected a bare onion hostname")
    url = controlled_tor.exact_onion(f"http://{hostname}{MIXED_ROUTE}")
    if url != status["approved_url"]:
        raise PermissionError("The generated hostname differs from the approved mixed page")
    return url


def capture(run, socket_denials):
    from requests import RequestException
    from scrape import RedirectRefused, decode_capped, extract_page_text, get_over_tor, read_capped
    from src.privacy_guard import sanitize

    url = approved_url(run)
    expected_size = len(load_pages()[MIXED_ROUTE])
    report = dict(http_status=None, response_headers_ms=None, privacy_guard_ms=None)
    denied_before = len(socket_denials)

    def record_headers(response, **kwargs):
        report.update(http_status=response.status_code,
                      response_headers_ms=(perf_counter_ns() - started) / 1e6)

    try:
        controlled_tor.verify_local_proxy()
        with controlled_tor.tor_session() as session:
            send = session.send
            requested = False

            def send_allowed(request, **kwargs):
                nonlocal requested
                if requested or request.method != "GET" or request.url != url:
                    raise PermissionError("Only a single GET to the approved mixed URL is allowed")
                if approved_url(run) != url:
                    raise PermissionError("The approved destination changed before the request")
                requested = True
                return send(request, **kwargs)

            session.send = send_allowed
            started = perf_counter_ns()
            response, _ = get_over_tor(
                session, url, allow_clearweb=False, max_redirects=0,
                timeout=controlled_tor.TIMEOUT,
                headers={"User-Agent": "PrivacyGuard-LiveDemo", "Accept-Encoding": "identity"},
                hooks={"response": record_headers},
            )
            with response:
                if 300 <= response.status_code < 400:
                    return dict(report, outcome="Redirect refused")
                if response.status_code != 200:
                    return dict(report, outcome="HTTP error")
                if (response.headers.get("Content-Type", "").lower() != CONTENT_TYPE
                        or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
                    return dict(report, outcome="Unexpected fixture response headers")
                body = read_capped(response, expected_size + 1)
                if len(body) != expected_size or hashlib.sha256(body).hexdigest() != MIXED_HASH:
                    return dict(report, outcome="Fixture body failed integrity verification")
                original = extract_page_text(decode_capped(response, body))
        guard_start = perf_counter_ns()
        protected = sanitize(original)
        report.update(privacy_guard_ms=(perf_counter_ns() - guard_start) / 1e6)
    except RedirectRefused:
        return dict(report, outcome="Redirect refused")
    except (OSError, RequestException) as exc:
        if len(socket_denials) != denied_before:
            return dict(report, outcome="Socket policy denied a network operation")
        return dict(report, outcome=f"Request stopped ({type(exc).__name__})")
    if len(socket_denials) != denied_before:
        return dict(report, outcome="Socket policy denied a network operation")
    return dict(report, outcome="Retrieved", original=original, protected=protected.text,
                detections=[asdict(item) for item in protected.detections], issues=list(protected.issues))


def display(report):
    print(f"Outcome  {report['outcome']}")
    print(f"HTTP status  {report['http_status'] or 'Unavailable'}")
    for label, field in (("Response header latency", "response_headers_ms"),
                         ("Privacy Guard processing time", "privacy_guard_ms")):
        duration = report[field]
        formatted = "Unavailable" if duration is None else f"{duration:.3f} ms"
        print(f"{label}  {formatted}")
    if report["outcome"] != "Retrieved":
        return
    print(f"\nOriginal extracted text\n{report['original']}")
    protected = report["protected"] if report["protected"] is not None else "[Withheld by Privacy Guard]"
    print(f"\nProtected text\n{protected}")
    print("\nDetections (character ranges in the original text)")
    for item in report["detections"]:
        start, end = item["start"], item["end"]
        print(f"  {item['entity_type']} [{start}:{end}] {report['original'][start:end]!r}")
    if not report["detections"]:
        print("  None")
    print("\nPrivacy Guard validation issues")
    for issue in report["issues"] or ["None"]:
        print(f"  {issue}")


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise RuntimeError("Use the demo PowerShell launcher")
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--fixture-hash", action="store_true")
    group.add_argument("--validate", action="store_true")
    group.add_argument("--live", metavar="PRIVATE_RUNTIME", type=Path)
    args = parser.parse_args()
    denials = controlled_tor.install_network_policy()
    if args.fixture_hash:
        print(hashlib.sha256(load_pages()[MIXED_ROUTE]).hexdigest())
        return 0
    if args.validate:
        from test_live_demo import validate

        return 0 if validate(denials) else 1
    report = capture(args.live, denials)
    display(report)
    return 0 if report["outcome"] == "Retrieved" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyError, OSError, ValueError, RuntimeError) as exc:
        print(f"Demo stopped before verified output ({type(exc).__name__}). {exc}", file=sys.stderr)
        sys.exit(1)
