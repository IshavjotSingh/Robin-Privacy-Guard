"""Allowlisted single-page worker and local reviewer for Experiment C."""

import argparse
from collections import Counter
from datetime import date, datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from time import perf_counter_ns
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "robin"), str(HERE.parent / "live_robin"), str(ROOT), str(HERE),
                    str(ROOT / ".venv" / "Lib" / "site-packages")]

import controlled_tor
import robots_policy


MANIFEST = HERE / "targets.json"
DEMO_APPROVAL = HERE / "demo" / "authorization.json"
DEMO_TARGET_ID = "tor-project"
BODY_LIMIT = 256 * 1024
PINNED_URLS = {
    "tor-project": "http://xmrhfasfg5suueegrnc4gsgyi2tyclcy5oz7f5drnrodmdtob6t2ioyd.onion/onion-services/overview/index.html",
    "debian": "http://5ekxbftvqg26oir5wle3p27ax3wksbxcecnm6oemju7bjra2pn26s3qd.onion/doc/",
    "whonix": controlled_tor.WHONIX_VERIFICATION_URL,
    "eff-ssd": "http://y7yea4pmqqtznb33qiugvysyn2bob5v62e4pvoadoibrwkq3tsddjeyd.onion/module/how-to-use-tor",
    "qubes-os": "http://doc.qubesosfasa4zl44o4tws22di6kepyzfeqv3tg4e3ztknltfxqrymdad.onion/",
}
OPTIONAL = {"eff-ssd", "qubes-os"}
REVIEW_BASES = {"operator_permission", "documented_policy_and_review"}
ROBOTS_URLS = {
    target_id: urlsplit(PINNED_URLS[target_id])._replace(path="/robots.txt").geturl()
    for target_id in ("tor-project", "whonix")
}


def require_destination(target_id, url):
    if PINNED_URLS.get(target_id) != url or not isinstance(url, str):
        raise PermissionError("Destination differs from the fixed Experiment C allowlist")
    # Validate the base v3 identifier without changing the authorized request URL.
    checksum_url = url.replace("http://doc.", "http://", 1) if target_id == "qubes-os" else url
    controlled_tor.exact_onion(checksum_url)


def validate_manifest(document):
    if document["schema_version"] != 1:
        raise ValueError("Unexpected manifest schema")
    targets = {}
    for target in document["targets"]:
        target_id = target["id"]
        require_destination(target_id, target["url"])
        expected_tier = "optional" if target_id in OPTIONAL else "primary"
        if target_id in targets or target["tier"] != expected_tier:
            raise ValueError("Duplicate target or invalid tier")
        if target["authorization"]["status"] not in {"blocked", "approved"}:
            raise ValueError("Unexpected authorization status")
        if not target["page_markers"] or not target["evidence"]:
            raise ValueError("Expected page markers and public evidence anchors")
        targets[target_id] = target
    if targets.keys() != PINNED_URLS.keys():
        raise ValueError("Experiment C requires the fixed five-candidate roster")
    return targets


def load_manifest():
    raw = MANIFEST.read_bytes()
    return validate_manifest(json.loads(raw)), hashlib.sha256(raw).hexdigest()


def require_review_date(value):
    reviewed_on = date.fromisoformat(value)
    if reviewed_on.isoformat() != value or reviewed_on > date.today():
        raise ValueError("Review date must be a past or current ISO calendar date")


def require_run_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,47}", value):
        raise ValueError("Invalid run ID in the access decision")


def require_approval(target, include_optional=False):
    target_id, url = target["id"], target["url"]
    require_destination(target_id, url)
    if target_id in OPTIONAL and not include_optional:
        raise PermissionError("Optional candidates require explicit opt-in")
    authorization = target["authorization"]
    if (target["verification"]["publisher_verified"] is not True
            or authorization["status"] != "approved" or authorization["approved_url"] != url
            or authorization["basis_kind"] not in REVIEW_BASES):
        raise PermissionError("The exact URL requires a documented access decision")
    for field in ("reviewed_by", "reviewed_on", "basis", "review_reference", "onion_policy_reference"):
        value = authorization.get(field)
        if not isinstance(value, str) or not value.strip():
            raise PermissionError(f"Authorization is incomplete ({field})")
    require_review_date(authorization["reviewed_on"])
    run_id = authorization.get("run_id")
    if run_id is not None:
        require_run_id(run_id)


def select_targets(targets, include_optional):
    plan = []
    for target_id, target in targets.items():
        if target_id in OPTIONAL and not include_optional:
            continue
        approved = target["authorization"]["status"] == "approved"
        if approved:
            require_approval(target, include_optional)
        plan.append(dict(target_id=target_id, url=target["url"], approved=approved,
                         approved_run_id=target["authorization"].get("run_id") if approved else None))
    return plan


def select_robots_target(target):
    target_id = target["id"]
    require_destination(target_id, target["url"])
    policy = target["access_policy"]
    url = policy.get("proposed_robots_url")
    if (target.get("verification", {}).get("publisher_verified") is not True
            or target_id not in ROBOTS_URLS or url != ROBOTS_URLS[target_id]):
        raise PermissionError("Robots destination is outside the fixed policy-check scope")
    eligible = target_id != "whonix" or policy.get("robots_operator_eligibility") == "confirmed"
    return dict(target_id=target_id, url=url, article_path=urlsplit(target["url"]).path,
                policy_check_allowed=eligible)


def load_demo_approval():
    raw = DEMO_APPROVAL.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def select_demo_target(target, authorization):
    if target["id"] != DEMO_TARGET_ID:
        raise PermissionError("Only the reviewed Tor Project article is in the demonstration scope")
    require_approval(target)
    status = authorization["status"]
    if status not in {"blocked", "approved"}:
        raise ValueError("Invalid demonstration approval status")
    run_id = None
    if status == "approved":
        if authorization["approved_url"] != target["url"]:
            raise PermissionError("Demonstration approval must name the exact URL")
        for field in ("authorized_by", "authorized_on", "decision_reference"):
            value = authorization.get(field)
            if not isinstance(value, str) or not value.strip():
                raise PermissionError("The demonstration requires a separate recorded execution decision")
        require_review_date(authorization["authorized_on"])
        run_id = authorization.get("run_id")
        require_run_id(run_id)
        measurement_id = target["authorization"].get("run_id")
        if measurement_id and run_id.lower() == measurement_id.lower():
            raise PermissionError("The demonstration requires its own run ID")
    return dict(target_id=DEMO_TARGET_ID, url=target["url"], approved=status == "approved", approved_run_id=run_id)


def get_once(session, row, request_pins, exact_url, publish):
    from scrape import get_over_tor

    started = None
    send = session.send

    def send_once(request, **kwargs):
        nonlocal started
        if (row["attempted"] or request.method != "GET" or request.url != exact_url
                or "Authorization" in request.headers or "Cookie" in request.headers):
            raise PermissionError("Only one unauthenticated GET to the fixed URL is allowed")
        for file, expected_hash in request_pins.items():
            if hashlib.sha256(file.read_bytes()).hexdigest() != expected_hash:
                raise PermissionError("Request authorization changed after the run preflight")
        row.update(attempted=True, started_at_utc=datetime.now(timezone.utc).isoformat())
        if publish:
            publish("attempt", row=row)
        started = perf_counter_ns()
        return send(request, **kwargs)

    def observe_headers(response, **kwargs):
        row.update(headers_received=True, http_status=response.status_code,
                   response_headers_ms=round((perf_counter_ns() - started) / 1e6, 3))
        if publish:
            publish("headers", row=row)

    session.send = send_once
    return get_over_tor(session, exact_url, allow_clearweb=False, max_redirects=0, timeout=controlled_tor.TIMEOUT,
                        headers={"User-Agent": robots_policy.USER_AGENT, "Accept-Encoding": "identity"},
                        hooks={"response": observe_headers})


class BodyRefused(ValueError):
    pass


def read_capture_body(response, row, media_type, read_body):
    actual_media_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
    encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
    if actual_media_type != media_type or encoding != "identity":
        raise BodyRefused("unexpected_content_headers")
    declared = response.headers.get("Content-Length")
    if declared is not None:
        if not re.fullmatch(r"[0-9]{1,18}", declared.strip()) or response.headers.get("Transfer-Encoding"):
            raise BodyRefused("invalid_content_length")
        declared = int(declared)
        if declared > BODY_LIMIT:
            raise BodyRefused("response_limit")
    body = read_body(response, BODY_LIMIT)
    row["body_bytes"] = len(body)
    if len(body) > BODY_LIMIT or (len(body) == BODY_LIMIT and declared != BODY_LIMIT):
        raise BodyRefused("response_limit")
    if declared is not None and len(body) != declared:
        raise BodyRefused("incomplete_body")
    return body


def measure_robots(target, manifest_hash, socket_denials, publish=None):
    from requests import RequestException
    from scrape import RedirectRefused, UrlRefused
    from urllib3.exceptions import HTTPError

    scope = select_robots_target(target)
    if not scope["policy_check_allowed"]:
        raise PermissionError("Operator eligibility for the robots check is unconfirmed")
    url = scope["url"]
    row = dict(**scope, attempted=False, started_at_utc=None, checked_at_utc=None,
               user_agent=robots_policy.USER_AGENT, outcome=None, http_status=None,
               headers_received=False, response_headers_ms=None, body_bytes=None,
               robots_article_permitted=None, applicable_agents=[], applicable_rules=[],
               effective_rule=None, pacing_directives=[])
    denied_before = len(socket_denials)
    body = None
    outcome = "rules_unresolved"

    try:
        controlled_tor.verify_local_proxy()
        with controlled_tor.tor_session() as session:
            response, final_url = get_once(session, row, {MANIFEST: manifest_hash}, url, publish)
            with response:
                status = response.status_code
                if final_url != url or 300 <= status < 400:
                    outcome = "redirect_refused"
                elif status == 200:
                    body = read_capture_body(response, row, "text/plain", lambda reply, limit: reply.raw.read(limit))
                else:
                    outcome = {401: "access_blocked", 403: "access_blocked", 404: "robots_missing",
                               410: "robots_missing", 429: "rate_limited"}.get(status, "http_error")
    except BodyRefused as exc:
        outcome = str(exc)
    except RedirectRefused:
        outcome = "redirect_refused"
    except (PermissionError, UrlRefused):
        outcome = "request_policy_refused"
    except (OSError, RequestException, HTTPError):
        outcome = "transport_error" if row["attempted"] else "proxy_unavailable"

    if len(socket_denials) != denied_before:
        outcome = "network_policy_denied"
    elif body is not None:
        try:
            row.update(robots_policy.evaluate(body, scope["article_path"]))
            outcome = "robots_parsed"
        except ValueError:
            outcome = "invalid_robots"
    row.update(outcome=outcome, checked_at_utc=datetime.now(timezone.utc).isoformat())
    return row


def text_match(text, phrase):
    return re.search(re.escape(phrase), text, flags=re.IGNORECASE)


def measure(target, manifest_hash, include_optional, socket_denials, publish=None, demo_hash=None):
    from requests import RequestException
    from scrape import RedirectRefused, decode_capped, extract_page_text, read_capped
    from src.privacy_guard import sanitize

    require_approval(target, include_optional)
    request_pins = {MANIFEST: manifest_hash}
    if demo_hash is not None:
        request_pins[DEMO_APPROVAL] = demo_hash
    target_id, url = target["id"], target["url"]
    row = dict(target_id=target_id, url=url, attempted=False, started_at_utc=None, outcome=None,
               http_status=None, headers_received=False, available=None, response_headers_ms=None,
               body_bytes=None, extracted_chars=None, protected_chars=None, privacy_guard_ms=None,
               withheld=None, withheld_chars=None, redaction_count=None,
               detection_count=None, detection_categories=None, detections=[], validation_issues=None,
               evidence=[], adjudicated_detections=None, false_positives=None,
               evidence_original_present=None, evidence_comparable=None, evidence_preserved=None)
    denied_before = len(socket_denials)

    def finish(outcome):
        row.update(outcome=outcome, available=False if row["attempted"] else None)
        if len(socket_denials) != denied_before:
            row["outcome"] = "network_policy_denied"
        return row, None, None

    try:
        controlled_tor.verify_local_proxy()
        with controlled_tor.tor_session() as session:
            response, final_url = get_once(session, row, request_pins, url, publish)
            with response:
                if final_url != url or 300 <= response.status_code < 400:
                    return finish("redirect_refused")
                if response.status_code != 200:
                    outcome = {401: "access_blocked", 403: "access_blocked", 429: "rate_limited",
                               503: "service_unavailable"}.get(response.status_code, "http_error")
                    return finish(outcome)
                body = read_capture_body(response, row, "text/html", read_capped)
                original = extract_page_text(decode_capped(response, body))
    except BodyRefused as exc:
        return finish(str(exc))
    except RedirectRefused:
        return finish("redirect_refused")
    except PermissionError:
        return finish("request_policy_refused")
    except (OSError, RequestException):
        return finish("transport_error" if row["attempted"] else "proxy_unavailable")

    if len(socket_denials) != denied_before:
        return finish("network_policy_denied")
    if not all(text_match(original, marker) for marker in target["page_markers"]):
        return finish("page_identity_unconfirmed")
    guard_start = perf_counter_ns()
    guard = sanitize(original)
    guard_ms = round((perf_counter_ns() - guard_start) / 1e6, 3)
    row.update(outcome="retrieved", available=True, extracted_chars=len(original), privacy_guard_ms=guard_ms,
               protected_chars=len(guard.text) if guard.text is not None else None,
               withheld=guard.blocked, withheld_chars=len(original) if guard.blocked else 0,
               redaction_count=0 if guard.blocked else len(guard.detections), detection_count=len(guard.detections),
               detection_categories=dict(Counter(item.entity_type for item in guard.detections)),
               detections=[dict(index=i, category=item.entity_type, label="unreviewed")
                           for i, item in enumerate(guard.detections, 1)], validation_issues=list(guard.issues),
               evidence=[dict(anchor_id=anchor["id"], original="unreviewed",
                              protected="withheld" if guard.blocked else "unreviewed") for anchor in target["evidence"]])
    return row, original, guard


def summarize_evidence(row):
    original_anchors = [item for item in row["evidence"] if item["original"] == "present"]
    comparable = [item for item in original_anchors if item["protected"] in {"present", "absent"}]
    row.update(evidence_original_present=len(original_anchors), evidence_comparable=len(comparable),
               evidence_preserved=sum(item["protected"] == "present" for item in comparable))


def verify_public_evidence(target, row, original, guard):
    row["evidence_review_method"] = "local_exact_phrase"
    for anchor, metadata in zip(target["evidence"], row["evidence"], strict=True):
        metadata["original"] = "present" if text_match(original, anchor["phrase"]) else "absent"
        if guard.text is not None:
            metadata["protected"] = "present" if text_match(guard.text, anchor["phrase"]) else "absent"
    summarize_evidence(row)


def review_page(target, row, original, guard, console_in, console_out, verify_evidence=False):
    from scrape import scrub_untrusted_text

    def show(text):
        print(text, file=console_out, flush=True)

    def excerpt(text, match):
        if match is None:
            return "No exact phrase match."
        start, end = match
        return scrub_untrusted_text(text[max(0, start - 90):start] + " [[" + text[start:min(end, start + 320)]
                                    + "]] " + text[end:end + 90])

    def choose(prompt, labels):
        # Browsing stays in this console. Only fixed labels leave the reviewer.
        offsets = {"o": 0, "p": 0}
        while True:
            show(prompt + "   o next original excerpt   p next protected excerpt")
            answer = console_in.readline().strip().lower()
            if answer in {"o", "p"}:
                text = original if answer == "o" else guard.text
                if text is None:
                    show("Protected output withheld.")
                else:
                    start = offsets[answer]
                    show(scrub_untrusted_text(text[start:start + 800]))
                    offsets[answer] = 0 if start + 800 >= len(text) else start + 800
            elif answer in labels:
                return labels[answer]
            elif not answer or answer == "0":
                return "unreviewed"

    if guard.detections or not verify_evidence:
        show(f"\nLocal review for {target['id']}. Enter 0 to skip a label.")
    for detection, metadata in zip(guard.detections, row["detections"], strict=True):
        show(f"\nDetection {metadata['index']}  {metadata['category']}")
        show(excerpt(original, (detection.start, detection.end)))
        metadata["label"] = choose("1 sensitive   2 false positive   3 ambiguous",
                                   {"1": "sensitive", "2": "false_positive", "3": "ambiguous"})
    if verify_evidence:
        verify_public_evidence(target, row, original, guard)
    else:
        row["evidence_review_method"] = "manual"
        anchor_labels = {"1": "present", "2": "absent", "3": "uncertain"}
        for anchor, metadata in zip(target["evidence"], row["evidence"], strict=True):
            show(f"\nEvidence anchor {anchor['id']}  {anchor['claim']}")
            for field, text in (("original", original), ("protected", guard.text)):
                if text is None:
                    show("Protected output withheld.")
                    continue
                match = text_match(text, anchor["phrase"])
                show(f"{field.capitalize()}  {excerpt(text, match.span() if match else None)}")
                metadata[field] = choose(f"{field.capitalize()}  1 present   2 absent   3 uncertain", anchor_labels)
        summarize_evidence(row)

    labels = Counter(item["label"] for item in row["detections"])
    row.update(adjudicated_detections=labels["sensitive"] + labels["false_positive"],
               false_positives=labels["false_positive"])


def emit(kind, **fields):
    print(json.dumps(dict(kind=kind, **fields), ensure_ascii=True, allow_nan=False), flush=True)


class WorkerStartupError(RuntimeError):
    pass


def open_local_console(device, mode):
    try:
        stream = open(device, mode, encoding="utf-8", errors="backslashreplace", buffering=1)
    except OSError as exc:
        raise WorkerStartupError("Could not open the local console. Use an interactive PowerShell window.") from exc
    if not stream.isatty():
        stream.close()
        raise WorkerStartupError("The worker requires an attached local console. Use an interactive PowerShell window.")
    return stream


def main():
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise RuntimeError("Use the Experiment C PowerShell launcher")
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_mutually_exclusive_group(required=True)
    commands.add_argument("--plan", action="store_true")
    commands.add_argument("--test", action="store_true")
    commands.add_argument("--capture", metavar="TARGET_ID")
    commands.add_argument("--robots-plan", action="store_true")
    commands.add_argument("--robots-check", choices=ROBOTS_URLS)
    commands.add_argument("--demo-plan", action="store_true")
    commands.add_argument("--demo-capture", choices=(DEMO_TARGET_ID,))
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--demo-sha256")
    parser.add_argument("--include-optional", action="store_true")
    parser.add_argument("--run-id")
    parser.add_argument("--verify-evidence", action="store_true")
    args = parser.parse_args()
    targets, manifest_hash = load_manifest()
    if args.plan:
        emit("plan", targets=select_targets(targets, args.include_optional), manifest_sha256=manifest_hash)
        return 0
    if args.robots_plan:
        emit("robots_plan", targets=[select_robots_target(targets[target_id]) for target_id in ROBOTS_URLS],
             manifest_sha256=manifest_hash)
        return 0
    if args.demo_plan:
        demo_approval, demo_hash = load_demo_approval()
        emit("demo_plan", targets=[select_demo_target(targets[DEMO_TARGET_ID], demo_approval)],
             manifest_sha256=manifest_hash, demo_sha256=demo_hash)
        return 0
    if args.test:
        from test_experiment_c import run_tests

        select_targets(targets, True)
        denials = controlled_tor.install_network_policy()
        return 0 if run_tests(denials) else 1
    if os.environ.get("EXPERIMENT_C_LAUNCHER") != "1" or args.manifest_sha256 != manifest_hash:
        raise WorkerStartupError("Live capture requires the protected launcher and the unchanged preflight manifest.")
    if args.robots_check:
        denials = controlled_tor.install_network_policy()
        emit("result", row=measure_robots(targets[args.robots_check], manifest_hash, denials, emit))
        return 0
    if args.demo_capture:
        from demo_display import display

        demo_approval, demo_hash = load_demo_approval()
        target = targets[DEMO_TARGET_ID]
        scope = select_demo_target(target, demo_approval)
        if not scope["approved"] or scope["approved_run_id"] != args.run_id or args.include_optional:
            raise WorkerStartupError("The demonstration requires its own exact-URL execution approval and run ID. Check DemoPlan.")
        if demo_hash != args.demo_sha256:
            raise WorkerStartupError("The demonstration authorization changed after the launcher preflight. Check DemoPlan.")
        # The text goes directly to the attached local console. The control pipe carries metadata.
        with open_local_console("CONOUT$", "w") as console_out:
            denials = controlled_tor.install_network_policy()
            row, original, guard = measure(target, manifest_hash, False, denials, publish=emit, demo_hash=demo_hash)
            if guard is not None:
                verify_public_evidence(target, row, original, guard)
            display(row, original, guard, console_out)
            emit("result", row=row)
        return 0
    target = targets[args.capture]
    require_approval(target, args.include_optional)
    approved_run_id = target["authorization"].get("run_id")
    if approved_run_id is not None and args.run_id != approved_run_id:
        raise WorkerStartupError("The access decision is limited to a different run ID. Check Plan.")
    # The control pipe carries metadata only. Open the Windows console before installing the write-denying audit hook.
    with open_local_console("CONIN$", "r") as console_in, open_local_console("CONOUT$", "w") as console_out:
        denials = controlled_tor.install_network_policy()
        row, original, guard = measure(target, manifest_hash, args.include_optional, denials, publish=emit)
        if guard is not None:
            emit("review", row=row)
            review_page(target, row, original, guard, console_in, console_out, args.verify_evidence)
        emit("result", row=row)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except WorkerStartupError as exc:
        emit("error", phase="startup", message=str(exc))
        sys.exit(1)
    except (KeyError, OSError, ValueError, RuntimeError) as exc:
        print(f"Experiment C worker stopped ({type(exc).__name__}).", file=sys.stderr)
        sys.exit(1)
