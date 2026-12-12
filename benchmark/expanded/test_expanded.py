"""Validate release policies and reject controlled annotation corruption."""

import copy
import json
import unittest
from pathlib import Path
from unittest.mock import patch

from build_expanded import build, family_plan
from development_data import load_inputs, load_supervised
from validate_expanded import ValidationFailure, private_fingerprint, similarities, validate_record


class ExpandedReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.development = load_supervised("development")

    def test_development_and_validation_are_supervised(self):
        self.assertEqual(len(self.development), 600)
        self.assertEqual(len(load_supervised("validation")), 200)

    def test_heldout_supervised_access_fails_before_read(self):
        with patch("development_data._read", side_effect=AssertionError("Unexpected read")):
            with self.assertRaisesRegex(ValueError, "limited"):
                load_supervised("held_out")

    def test_heldout_fixtures_have_no_annotation_objects(self):
        rows = load_inputs("held_out")
        self.assertEqual(len(rows), 200)
        self.assertTrue(all("spans" not in row and "source_labels" not in row for row in rows))
        self.assertFalse((Path(__file__).resolve().parent / "v1/held_out/annotations.jsonl").exists())

    def test_family_cannot_straddle_splits(self):
        release = [load_inputs(split) for split in ("development", "validation", "held_out")]
        families = [{row["group_id"] for row in fixtures} for fixtures in release]
        self.assertEqual(sum(map(len, families)), len(set.union(*families)))
        self.assertEqual(len(list(family_plan())), 50)

    def test_corrupt_offset_fails(self):
        fixture, annotation = copy.deepcopy(next(pair for pair in self.development if pair[1]["spans"]))
        annotation["spans"][0]["end"] += 1
        with self.assertRaisesRegex(ValidationFailure, "offsets"):
            validate_record(fixture, annotation)

    def test_wrong_relevance_link_fails(self):
        fixture, annotation = copy.deepcopy(self.development[0])
        annotation["source_labels"][0]["source_id"] = "missing"
        with self.assertRaisesRegex(ValidationFailure, "relevance"):
            validate_record(fixture, annotation)

    def test_private_phone_fingerprint_ignores_format(self):
        left = {"entity_type": "PHONE", "text": "+1 (503) 555-0130"}
        right = {"entity_type": "PHONE", "text": "503.555.0130"}
        self.assertEqual(private_fingerprint(left), private_fingerprint(right))

    def test_similarity_flags_cross_split_clone(self):
        fixture, annotation = self.development[0]
        clone = dict(fixture, record_id="synthetic-clone", split="held_out", group_id="clone")
        self.assertEqual(similarities([(fixture, annotation), (clone, annotation)])
                         ["groups"]["cross_split"]["at_or_above_0_80"], 1)

    def test_build_default_publishes_commitment_without_gold(self):
        artifacts = build()
        self.assertNotIn("held_out/annotations.jsonl", artifacts)
        item = json.loads(artifacts["manifest.json"])["held_out_gold_commitments"]["held_out/annotations.jsonl"]
        self.assertRegex(item, r"^[0-9a-f]{64}$")


if __name__ == "__main__":
    unittest.main(verbosity=2)
