"""Allowlisted live retrieval and local transformation; no ground-truth input."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
from time import monotonic, perf_counter_ns, sleep

from controlled_tor import PROXY_URL, TIMEOUT, exact_onion, tor_session, verify_local_proxy


HERE = Path(__file__).resolve().parent
RUN = HERE / "run"


def capture(cue, socket_denials):
    from requests import RequestException
    from scrape import RedirectRefused, decode_capped, extract_page_text, get_over_tor, read_capped
    from src.privacy_guard import sanitize

    row = {**cue, "started_at_utc": None, "http_status": None, "headers_ms": None, "outcome": None,
           "fixture_integrity": None, "standard_text": None, "protected_text": None, "detections": None,
           "guard_ms": None, "guard_issues": [], "stop_reason": None}
    status = json.loads((RUN / "hosting-status.json").read_bytes())
    if status["status"] != "bootstrapped" or "http://" + status["hostname"] != cue["url"].removesuffix(cue["path"]):
        row.update(outcome="blocked_before_request", stop_reason="hosting_safety_status")
        return row
    denials_before = len(socket_denials)
    try:
        verify_local_proxy()
    except OSError:
        row.update(outcome="blocked_before_request", stop_reason="proxy_check_failed")
        return row

    def note_headers(response, **kwargs):
        row["http_status"] = response.status_code
        row["headers_ms"] = round((monotonic() - started) * 1000, 3)

    try:
        with tor_session() as session:
            row["started_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            started = monotonic()
            response, _ = get_over_tor(
                session, cue["url"], allow_clearweb=False, max_redirects=0,
                timeout=TIMEOUT, headers={"User-Agent": "INSE6120-researcher-fixture"},
                hooks={"response": note_headers},
            )
            with response:
                status_code = response.status_code
                if 300 <= status_code < 400:
                    row["outcome"] = "redirect_blocked"
                elif status_code != 200:
                    row["outcome"] = "http_error"
                elif response.headers.get("Content-Type", "").split(";", 1)[0].lower() != "text/html":
                    row.update(outcome="unexpected_content_type", stop_reason="fixture_integrity")
                else:
                    body = read_capped(response, cue["size"] + 1)
                    row["fixture_integrity"] = (
                        len(body) == cue["size"] and hashlib.sha256(body).hexdigest() == cue["sha256"]
                    )
                    if not row["fixture_integrity"]:
                        row.update(outcome="fixture_mismatch", stop_reason="fixture_integrity")
                    else:
                        text = extract_page_text(decode_capped(response, body))
                        guard_start = perf_counter_ns()
                        protected = sanitize(text)
                        row["guard_ms"] = (perf_counter_ns() - guard_start) / 1e6
                        row.update(
                            outcome="retrieved", standard_text=text, protected_text=protected.text,
                            detections=[[d.start, d.end, d.entity_type] for d in protected.detections],
                            guard_issues=list(protected.issues),
                        )
    except RedirectRefused:
        row["outcome"] = "redirect_blocked"
    except RequestException as exc:
        row["outcome"] = type(exc).__name__
    except Exception as exc:
        row.update(outcome=type(exc).__name__, stop_reason="unexpected_worker_failure")
    if socket_denials[denials_before:]:
        row["stop_reason"] = "runtime_network_policy_denial"
    return row


def run_round(socket_denials):
    def deny_gold(event, args):
        if event == "open" and isinstance(args[0], (str, bytes)):
            name = os.path.basename(os.fsdecode(args[0])).casefold()
            if name in {"study_plan.json", "score_live_study.py", "step35_results.json"}:
                raise PermissionError("Ground truth is unavailable in the capture worker")

    sys.addaudithook(deny_gold)
    permit = json.loads((RUN / "step35-permit.json").read_bytes())
    scope = json.loads((HERE / "step34_scope.json").read_bytes())
    current_round = int(os.environ["ROBIN_STUDY_ROUND"])
    if (
        permit["user_approved"] is not True or permit["proxy"] != PROXY_URL
        or permit["approved_urls"] != scope["approved_page_urls"]
        or not 1 <= current_round <= 3 or len(permit["rounds"]) != 3
        or sum(len(r) for r in permit["rounds"]) != 15
    ):
        raise PermissionError("Live study authorization does not match the approved scope")
    rows = permit["rounds"][current_round - 1]
    if len(rows) != 5 or {exact_onion(x["url"]) for x in rows} != set(scope["approved_page_urls"]):
        raise PermissionError("Round must use the five approved exact URLs")
    when = os.environ["ROBIN_STUDY_START_UTC"]
    if when:
        delay = (datetime.fromisoformat(when) - datetime.now(timezone.utc)).total_seconds()
        if not -30 <= delay <= 45:
            raise PermissionError("Collection is outside the authorized window")
        sleep(max(0, delay))
    for i, cue in enumerate(rows):
        row = capture(cue, socket_denials)
        print("STEP35_CAPTURE " + json.dumps(row, ensure_ascii=True), flush=True)
        if row["stop_reason"]:
            break
        if i + 1 < len(rows):
            sleep(30)
    return 0
