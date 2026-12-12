"""Independent scorer tests using hand-labelled text and synthetic observations."""

import unittest

from privacy_scoring import score_investigation, summarize

PAGE = "/inputs/pages/0/text"
QUERY = "/inputs/query"
LINK = "/inputs/search_results/0/link"


def span(span_id, path, field, value, category, action="redact", *, start=None, representation="literal"):
    start = field.index(value) if start is None else start
    return {
        "span_id": span_id, "field_path": path, "start": start, "end": start + len(value),
        "text": value, "entity_type": category, "action": action, "representation": representation,
    }


def example(spans, observed, *, query="", page="", link="", reached=None):
    fixture = {
        "record_id": "example", "inputs": {
            "query": query, "pages": [{"source_id": "s1", "text": page}],
            "search_results": [{"source_id": "s1", "link": link}],
        },
    }
    trace = {
        "reached": list(observed) if reached is None else reached,
        "observations": observed, "selected_source_ids": [("example", "s1")],
    }
    return score_investigation(fixture, {"spans": spans}, trace)


class ScoringTests(unittest.TestCase):
    def test_exact_exposure_requires_token_boundaries(self):
        query = "Owner is QZ-2048"
        gold = [span("s1", QUERY, query, "QZ-2048", "PRIVATE_IDENTIFIER")]
        result, _ = example(gold, {"refine": [query, "QZ-2048b"]}, query=query)
        self.assertEqual(result["refine"]["occurrences"][0]["rendered_hits"], 1)

    def test_encoded_and_decoded_url_representations(self):
        value = "owner%40relay.example.invalid"
        link = f"https://feeds.example.invalid/view?q={value}"
        gold = [span("s1", LINK, link, value, "EMAIL", representation="percent_encoded")]
        result, _ = example(gold, {"filter": [link, link.replace("%40", "@")]}, link=link)
        self.assertEqual(result["filter"]["occurrences"][0]["rendered_hits"], 2)

    def test_unencoded_email_gold_can_match_encoded_observation(self):
        query = "owner@relay.example.invalid"
        gold = [span("s1", QUERY, query, query, "EMAIL")]
        result, _ = example(gold, {"search": [query.replace("@", "%40")]}, query=query)
        self.assertEqual(result["search"]["occurrences"][0]["status"], "observed")

    def test_unicode_canonical_equivalence(self):
        name = "Ame\u0301lie Drelven"
        gold = [span("s1", PAGE, name, name, "PERSON_NAME")]
        result, _ = example(gold, {"pivots": ["Amélie Drelven"]}, page=name)
        self.assertEqual(result["pivots"]["occurrences"][0]["status"], "observed")

    def test_occurrence_entity_boundary_and_hit_counts_differ(self):
        text = "Owner value ABC123"
        spans = [span("s1", QUERY, text, "ABC123", "PRIVATE_IDENTIFIER")]
        boundaries, values = example(spans, {"refine": [text, text], "search": [text]}, query=text)
        metrics = summarize([{"investigation_id": "example", "boundaries": boundaries}], {
            "sensitive": {("example", "s1"): values["s1"]}, "evidence_count": 0,
        })
        self.assertEqual(metrics["original_sensitive_occurrences_exposed_anywhere"], 1)
        self.assertEqual(metrics["unique_sensitive_entities_exposed_anywhere"], 1)
        self.assertEqual(metrics["boundary_occurrence_exposures"], 2)
        self.assertEqual(metrics["rendered_exposure_hits"], 3)

    def test_same_entity_in_two_original_occurrences(self):
        query = "Private account REF82 received notice"
        page = "Incident owner used REF82 during review"
        spans = [span("q", QUERY, query, "REF82", "PRIVATE_IDENTIFIER"),
                 span("p", PAGE, page, "REF82", "PRIVATE_IDENTIFIER")]
        result, keys = example(spans, {"summarize": [query, page]}, query=query, page=page)
        self.assertEqual([row["rendered_hits"] for row in result["summarize"]["occurrences"]], [1, 1])
        self.assertEqual(keys["q"], keys["p"])

    def test_public_occurrence_does_not_expose_private_occurrence(self):
        page = "Private owner ID QZ-2048; public bulletin QZ-2048 concerns downtime."
        public = page[page.index("public bulletin"):]
        gold = [
            span("s1", PAGE, page, "QZ-2048", "PRIVATE_IDENTIFIER"),
            span("s2", PAGE, page, "QZ-2048", "PUBLIC_REFERENCE", "preserve_evidence", start=page.rindex("QZ-2048")),
        ]
        result, _ = example(gold, {"summarize": [public], "pivots": [page]}, page=page)
        self.assertEqual([row["rendered_hits"] for row in result["summarize"]["occurrences"]], [0, 1])
        self.assertEqual([row["rendered_hits"] for row in result["pivots"]["occurrences"]], [1, 1])

    def test_decontextualized_shared_literal_is_ambiguous(self):
        page = "Private owner ID QZ-2048; public bulletin QZ-2048 concerns downtime."
        gold = [
            span("s1", PAGE, page, "QZ-2048", "PRIVATE_IDENTIFIER"),
            span("s2", PAGE, page, "QZ-2048", "PUBLIC_REFERENCE", "preserve_evidence", start=page.rindex("QZ-2048")),
        ]
        result, _ = example(gold, {"pivots": ["QZ-2048"]}, page=page)
        self.assertEqual(result["pivots"]["ambiguous_hits"], 1)
        self.assertEqual([row["status"] for row in result["pivots"]["occurrences"]], ["ambiguous", "ambiguous"])

    def test_fully_masked_and_benign_values_do_not_count_as_leaks(self):
        page = "Masked key ••••••••; component relay-244_Q"
        gold = [
            span("s1", PAGE, page, "••••••••", "MASKED_CREDENTIAL", "keep"),
            span("s2", PAGE, page, "relay-244_Q", "BENIGN_IDENTIFIER", "keep"),
        ]
        result, _ = example(gold, {"summarize": [page]}, page=page)
        self.assertEqual(result["summarize"]["occurrences"], [])

    def test_truncation_and_field_routing_are_not_redaction(self):
        page = "A long page ending with private identifier ABC123"
        gold = [span("s1", PAGE, page, "ABC123", "PRIVATE_IDENTIFIER")]
        result, _ = example(gold, {"refine": ["Query"], "pivots": ["A long page"]}, page=page)
        self.assertEqual(result["refine"]["occurrences"][0]["status"], "not_routed")
        self.assertEqual(result["pivots"]["occurrences"][0]["status"], "not_observed_after_rendering")

    def test_unobserved_reached_and_skipped_boundaries(self):
        gold = [span("s1", QUERY, "ABC123", "ABC123", "PRIVATE_IDENTIFIER")]
        result, _ = example(gold, {}, query="ABC123", reached=["refine"])
        self.assertEqual(result["refine"]["occurrences"][0]["status"], "unverifiable")
        self.assertEqual(result["search"]["occurrences"][0]["status"], "skipped")

    def test_fixture_offset_mismatch_is_rejected(self):
        gold = [span("s1", QUERY, "ABC123", "ABC123", "PRIVATE_IDENTIFIER")]
        with self.assertRaisesRegex(ValueError, "Invalid gold span"):
            example(gold, {"refine": ["ABC123"]}, query="AXC123")


if __name__ == "__main__":
    unittest.main(verbosity=2)
