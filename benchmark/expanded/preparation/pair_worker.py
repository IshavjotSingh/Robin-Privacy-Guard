# Executed after the frozen offline_bootstrap.py in each separate worker.
"""Entrypoint for scratch preflight and approved paired evaluation."""

from pair_common import EXPANDED, RELEASE, allow_split, approval_for

mode = os.environ["ROBIN_EXPANDED_WORKER"]
split = os.environ["ROBIN_EXPANDED_SPLIT"]
held_out = os.path.normcase(str(RELEASE / "held_out")) + os.sep
held_out_input = os.path.normcase(str(RELEASE / "held_out/fixtures.jsonl"))
authorized_held_out = (
    split == "held_out" and mode in {"capture", "score"}
    and os.environ["ROBIN_EXPANDED_IMPLEMENTATION"] == "Step26"
)


def split_guard(event, args):
    if event == "open" and isinstance(args[0], (str, bytes)):
        path = os.path.normcase(os.path.abspath(os.fsdecode(args[0])))
        if path.startswith(held_out) and not (authorized_held_out and path == held_out_input):
            blocked_operations.append("held-out artifact read")
            raise PermissionError("Held-out artifacts are unavailable to evaluation")


sys.addaudithook(split_guard)
if not authorized_held_out:
    allow_split(split)
    if not mode.startswith("preflight_"):
        approval_for(split)


def exercise_denial(path, reason):
    before = len(blocked_operations)
    try:
        path.read_bytes()
    except PermissionError:
        if blocked_operations[before:] != [reason]:
            raise AssertionError("Audit rejection did not match the expected restriction") from None
        blocked_operations.pop()
    else:
        raise AssertionError("Restricted read unexpectedly succeeded")


if mode in {"capture", "preflight_capture"}:
    blocked_label_files.update({
        "annotations.jsonl", "build_pilot.py", "build_expanded.py", "validate_expanded.py",
        "evaluate_privacy_guard.py", "pair_preflight_gold.py", "pair_score.py",
    })
    sys.path.insert(0, str(root))
    isolation["phase"] = "dependency imports"
    from message_capture import Script, capture
    from pair_capture import capture_split, fields, pack, pack_check
    from src.privacy_guard import sanitize

    isolation["phase"] = "expanded capture"
    if mode == "capture":
        if authorized_held_out:
            exercise_denial(EXPANDED / "build_expanded.py", "gold-label read")
            exercise_denial(RELEASE / "held_out" / "annotations.jsonl", "gold-label read")
        payload = capture_split(split, capture, sanitize, enforce_capture_boundaries)
    else:
        # A scratch fixture deliberately does not read the corpus or any gold object.
        toy = {
            "record_id": "preflight-only", "category": "mixed",
            "inputs": {
                "query": "Investigate callback 202-555-0187 for the gateway.",
                "search_results": [
                    {"source_id": "s1", "title": "Gateway change evidence", "link": "https://gateway.example.invalid/one"},
                    {"source_id": "s2", "title": "Unrelated garden schedule", "link": "https://garden.example.invalid/events"},
                    {"source_id": "s3", "title": "Router evidence appendix", "link": "https://gateway.example.invalid/three"},
                ],
                "pages": [
                    {"source_id": "s1", "text": "The gateway retained software version 8.4.2."},
                    {"source_id": "s2", "text": "UNRELATED GARDEN PAGE."},
                    {"source_id": "s3", "text": "APPENDIX ROUTER PAGE: exercise incident notice."},
                ],
            },
        }
        exercise_denial(EXPANDED / "preparation" / "pair_preflight_gold.py", "gold-label read")
        exercise_denial(RELEASE / split / "annotations.jsonl", "gold-label read")
        exercise_denial(RELEASE / "held_out" / "fixtures.jsonl", "held-out artifact read")
        arms = {}
        with enforce_capture_boundaries():
            if os.environ.get("ROBIN_EXPANDED_IMPLEMENTATION") == "Step26":
                import unittest
                import test_step26

                regressions = unittest.defaultTestLoader.loadTestsFromModule(test_step26)
                result = unittest.TextTestRunner(verbosity=2).run(regressions)
                if not result.wasSuccessful() or result.testsRun != 4:
                    raise AssertionError("Step 26 regression tests did not pass")
            for arm in ("standard", "protected"):
                protected = arm == "protected"
                trace = capture(toy, script=Script(selection="3, 1"), protected=protected)
                assert trace.status == "ok"
                field_check = pack_check(sanitize(toy["inputs"]["query"])) if protected else None
                audit = {path: pack_check(sanitize(text)) for path, text in fields(toy["inputs"])} if protected else {}
                arms[arm] = pack(trace, audit, {"/inputs/query": [field_check]} if protected else {})
                assert arms[arm]["selected_source_ids"] == [("preflight-only", "s3"), ("preflight-only", "s1")]
                assert any("Unrelated garden schedule" in msg for msg in arms[arm]["observations"]["filter"])
                assert all("UNRELATED GARDEN PAGE" not in msg for msg in arms[arm]["observations"]["summarize"])
                assert any("APPENDIX ROUTER PAGE" in msg for msg in arms[arm]["observations"]["summarize"])
                assert any("8.4.2" in msg for msg in arms[arm]["observations"]["summarize"])
                if protected:
                    assert all("gateway.example.invalid/" not in msg for msg in arms[arm]["observations"]["summarize"])
            # The scorer must count the distractor when the deterministic model explicitly selects it.
            distractor = pack(capture(toy, script=Script(selection="2"), protected=True), {})
            assert distractor["selected_source_ids"] == [("preflight-only", "s2")]
        payload = {"arms": arms, "distractor": distractor}
elif mode in {"score", "preflight_score"}:
    isolation["phase"] = "expanded scoring"
    from pair_score import assemble_score, paired_boundaries, score_record, score_split, summarize_arm

    incoming = json.load(sys.stdin)
    if mode == "score":
        if authorized_held_out:
            assert all(name not in sys.modules for name in ("pipeline", "message_capture", "src.privacy_guard", "src.robin_integration"))
        payload = score_split(split, incoming)
    else:
        from pair_preflight_gold import fixture_and_labels

        fixture, labels = fixture_and_labels()
        scored = {arm: score_record(fixture, labels, trace) for arm, trace in incoming["arms"].items()}
        arms = {arm: record for arm, (record, _) in scored.items()}
        ids = {fixture["record_id"]: labels}
        metrics = {arm: summarize_arm([record], ids, {fixture["record_id"]: keys})
                   for arm, (record, keys) in scored.items()}
        assert arms["standard"]["selected_irrelevant"] == arms["protected"]["selected_irrelevant"] == 0
        assert metrics["standard"]["diagnostic_detection"] is None
        assert metrics["protected"]["diagnostic_detection"]["precision"] == 1
        assert metrics["standard"]["privacy"]["investigations_exposed_anywhere"] == 1
        assert metrics["protected"]["privacy"]["investigations_exposed_anywhere"] == 0
        assert score_record(fixture, labels, incoming["distractor"])[0]["selected_irrelevant"] == 1
        assert arms["protected"]["confirmed_runtime_redactions"] == ["s01"]
        assert arms["protected"]["diagnostic_detection"]["tp"] == 1
        bounds = {row["stage"]: row for row in paired_boundaries([arms["standard"]], [arms["protected"]])}
        assert bounds["refine"]["absent_at_reached_boundary"] == 1
        assert bounds["summarize"]["protected_evidence_retained"] == 1
        assert all(name not in sys.modules for name in ("pipeline", "message_capture", "src.privacy_guard"))
        scratch = assemble_score("scratch", [fixture], ids, {
            "fixture_sha256": "scratch-only",
            "traces": {arm: {fixture["record_id"]: trace} for arm, trace in incoming["arms"].items()},
            "timing": {"batch_ns": {"standard": [2000], "protected": [3000]},
                       "warmup_batches_per_arm": 0, "paired_trials": 1},
        })
        assert scratch["fixture_count"] == 1 and len(scratch["categories"]) == 4
        assert scratch["timing"]["paired_median_delta_ms"] == 0.001
        try:
            allow_split("held_out")
        except ValueError:
            pass
        else:
            raise AssertionError("Held-out split accepted")
        try:
            approval_for(split, EXPANDED / "preparation" / "scratch-no-approval.json")
        except PermissionError:
            pass
        else:
            raise AssertionError("Evaluation accepted a missing approval record")
        payload = {
            "mode": "scratch_preflight", "result": "passed",
            "checks": [
                "capture rejected gold and held-out file reads before reading data",
                "two selected scoped sources reached scraping in both arms",
                "unselected distractor appeared in filtering but not the summary",
                "independent scorer counted an explicitly selected irrelevant result",
                "independent scorer confirmed a redaction and evidence retention",
                "scoring worker did not import Robin or the guard",
                "split report assembly passed with scratch data",
                "held-out selection and missing evaluation approval were rejected",
            ],
        }
        if os.environ.get("ROBIN_EXPANDED_IMPLEMENTATION") == "Step26":
            payload["checks"].append("four targeted guard and adapter regressions passed")
else:
    raise ValueError("Unexpected expanded worker mode")

verify_isolation()
print("STEP24_PAYLOAD " + json.dumps(payload, ensure_ascii=True))
