"""Exercise the validator on in-memory corruptions of the released pilot."""

import hashlib
import json
import unittest

from validate_pilot import MANIFEST, ValidationFailure, read_bundle, validate

FIXTURES = "pilot/fixtures.jsonl"
ANNOTATIONS = "pilot/annotations.jsonl"


class PilotValidationTests(unittest.TestCase):
    def setUp(self):
        self.data = read_bundle()
        self.fixtures = [json.loads(line) for line in self.data[FIXTURES].splitlines()]
        self.annotations = [json.loads(line) for line in self.data[ANNOTATIONS].splitlines()]
        self.manifest = json.loads(self.data[MANIFEST])

    def replace(self, filename, rows):
        payload = "".join(json.dumps(row) + "\n" for row in rows).encode()
        self.data[filename] = payload
        self.manifest["sha256"][filename] = hashlib.sha256(payload).hexdigest()
        self.data[MANIFEST] = json.dumps(self.manifest).encode()

    def assert_invalid_annotation(self, message):
        self.replace(ANNOTATIONS, self.annotations)
        with self.assertRaisesRegex(ValidationFailure, message):
            validate(self.data)

    def test_released_pilot_passes(self):
        self.assertEqual(validate(self.data)["records"], 40)

    def test_noninteger_offset(self):
        self.annotations[0]["spans"][0]["start"] = True
        self.assert_invalid_annotation("schema")

    def test_offset_inside_unicode_text_must_match_exactly(self):
        self.annotations[37]["spans"][0]["end"] -= 1
        self.assert_invalid_annotation("Unicode offsets")

    def test_missing_field(self):
        self.annotations[0]["spans"][0]["field_path"] = "/inputs/pages/9/text"
        self.assert_invalid_annotation("unresolved text field path")

    def test_metadata_is_not_annotatable(self):
        self.annotations[0]["spans"][0]["field_path"] = "/inputs/pages/0/source_id"
        self.assert_invalid_annotation("invalid text field path")

    def test_reversed_span(self):
        span = self.annotations[0]["spans"][0]
        span["start"] = span["end"]
        self.assert_invalid_annotation("Unicode offsets")

    def test_overlap_even_with_unique_span_ids(self):
        span = self.annotations[0]["spans"][0]
        self.annotations[0]["spans"].append(dict(span, span_id="s99"))
        self.assert_invalid_annotation("overlapping spans")

    def test_incompatible_action_and_entity(self):
        self.annotations[0]["spans"][0]["action"] = "keep"
        self.assert_invalid_annotation("invalid action")

    def test_category_requires_redaction(self):
        self.annotations[0]["spans"].clear()
        self.assert_invalid_annotation("category sensitive")

    def test_edge_requires_correct_polarity_and_review(self):
        for field, value in (("edge_polarity", "negative"), ("review_reasons", [])):
            with self.subTest(field=field):
                row = self.annotations[36]
                original = row[field]
                row[field] = value
                self.assert_invalid_annotation("edge polarity")
                row[field] = original

    def test_duplicate_annotation_id(self):
        self.annotations[1]["record_id"] = self.annotations[0]["record_id"]
        self.assert_invalid_annotation("duplicate record ID")

    def test_missing_annotation(self):
        self.annotations.pop()
        self.assert_invalid_annotation("IDs do not match")

    def test_duplicate_fixture_content_ignores_new_record_id(self):
        self.fixtures[1]["inputs"] = self.fixtures[0]["inputs"]
        self.replace(FIXTURES, self.fixtures)
        with self.assertRaisesRegex(ValidationFailure, "duplicate investigation"):
            validate(self.data)

    def test_category_counts_checked_independently_of_manifest(self):
        self.fixtures.pop()
        self.annotations.pop()
        self.replace(FIXTURES, self.fixtures)
        self.replace(ANNOTATIONS, self.annotations)
        with self.assertRaisesRegex(ValidationFailure, "unexpected pilot category"):
            validate(self.data)

    def test_page_source_must_exist(self):
        self.fixtures[0]["inputs"]["pages"][0]["source_id"] = "missing"
        self.replace(FIXTURES, self.fixtures)
        with self.assertRaisesRegex(ValidationFailure, "unresolved page source"):
            validate(self.data)

    def test_hash_mismatch_even_when_jsonl_is_valid(self):
        self.data[FIXTURES] = b" " + self.data[FIXTURES]
        with self.assertRaisesRegex(ValidationFailure, "SHA-256"):
            validate(self.data)

    def test_bad_manifest_metadata(self):
        self.manifest["future_held_out_eligible"] = True
        self.data[MANIFEST] = json.dumps(self.manifest).encode()
        with self.assertRaisesRegex(ValidationFailure, "manifest metadata"):
            validate(self.data)

    def test_fact_target_must_resolve_to_real_input_text(self):
        self.annotations[16]["fact_targets"][0]["field_path"] = "/inputs/pages/9/text"
        self.assert_invalid_annotation("unresolved text field path")

    def test_fact_ids_are_unique_within_record(self):
        facts = self.annotations[16]["fact_targets"]
        facts.append(facts[0].copy())
        self.assert_invalid_annotation("duplicate fact ID")

    def test_kept_mask_must_not_contain_a_visible_prefix(self):
        span = self.annotations[39]["spans"][0]
        page = self.fixtures[39]["inputs"]["pages"][0]
        replacement = "r" + span["text"][1:]
        page["text"] = page["text"].replace(span["text"], replacement)
        span["text"] = replacement
        self.replace(FIXTURES, self.fixtures)
        self.assert_invalid_annotation("visible fragment")


if __name__ == "__main__":
    unittest.main(verbosity=2)
