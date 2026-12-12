"""Standalone guard tests using newly authored, fictional values."""

import unittest

from src.privacy_guard import (
    Detection, classify_context, detect, redact, resolve_overlaps, sanitize, validate_redaction,
)


class PrivacyGuardTests(unittest.TestCase):
    def assert_sanitized(self, text, expected):
        result = sanitize(text)
        self.assertFalse(result.blocked, result.issues)
        self.assertEqual(result.text, expected)
        self.assertEqual(validate_redaction(text, result.text, result.detections), ())
        return result

    def test_unicode_name_offsets_are_original_code_points(self):
        name = "Noe\u0308lie Rouvain"
        text = f"Owner: {name}; queue closed."
        result = self.assert_sanitized(text, "Owner: [REDACTED_PERSON_NAME]; queue closed.")
        self.assertEqual(result.detections, (Detection(7, 7 + len(name), "PERSON_NAME"),))

    def test_repeated_email_is_redacted_by_occurrence(self):
        text = "Mailbox: lena@alerts.example.invalid; copied lena@alerts.example.invalid."
        result = self.assert_sanitized(text, "Mailbox: [REDACTED_EMAIL]; copied [REDACTED_EMAIL].")
        self.assertEqual(len(result.detections), 2)

    def test_published_role_mailbox_and_private_personal_mailbox(self):
        text = "Published disclosure contact: psirt@org.example.invalid; private contact: jun@org.example.invalid."
        start = text.index("psirt")
        candidate = Detection(start, start + len("psirt@org.example.invalid"), "EMAIL")
        self.assertEqual(classify_context(text, candidate), "keep")
        self.assert_sanitized(
            text, "Published disclosure contact: psirt@org.example.invalid; private contact: [REDACTED_EMAIL].",
        )

    def test_phone_finance_and_incident_evidence(self):
        text = "Callback +1 (514) 555-0181; transaction reference TRX/47g-Z. Public incident IR-274A."
        self.assert_sanitized(
            text, "Callback [REDACTED_PHONE]; transaction reference [REDACTED_FINANCIAL_REFERENCE]. Public incident IR-274A.",
        )

    def test_role_contact_exception_requires_positive_publication_context(self):
        text = "Not a public contact: soc@issuer.example.invalid; Official contact: abuse@issuer.example.invalid."
        self.assert_sanitized(text, "Not a public contact: [REDACTED_EMAIL]; Official contact: [REDACTED_EMAIL].")

    def test_same_identifier_retained_in_public_context(self):
        text = "Private case ID XK-801; public bulletin XK-801 concerns an outage."
        self.assert_sanitized(text, "Private case ID [REDACTED_PRIVATE_IDENTIFIER]; public bulletin XK-801 concerns an outage.")

    def test_mixed_credentials_and_evidence(self):
        text = 'Password: "Winter ash!51"; API key=z9U.vB3_q; CVE-2020-0601, version 5.14.2, IOC 203.0.113.11.'
        self.assert_sanitized(
            text, 'Password: "[REDACTED_PASSWORD]"; API key=[REDACTED_API_TOKEN]; CVE-2020-0601, version 5.14.2, IOC 203.0.113.11.',
        )

    def test_overlapping_password_and_email_choose_credential(self):
        text = "Password: word@fiction.example.invalid;"
        result = self.assert_sanitized(text, "Password: [REDACTED_PASSWORD];")
        self.assertEqual(len(result.detections), 1)
        self.assertEqual(result.detections[0].entity_type, "PASSWORD")

    def test_partial_overlap_removes_union_and_adjacent_span_stays_separate(self):
        detections = [Detection(0, 4, "EMAIL"), Detection(2, 6, "PASSWORD"), Detection(6, 8, "PHONE")]
        self.assertEqual(resolve_overlaps(detections), (Detection(0, 6, "PASSWORD"), detections[2]))
        self.assertEqual(redact("abcdefgh", detections), "[REDACTED_PASSWORD][REDACTED_PHONE]")

    def test_encoded_url_values_keep_origin_and_structure(self):
        encoded = "N%C3%A9lia%20Tarvine"
        link = f"https://edge.example.invalid:8443/report?owner={encoded}&page=7&token=b4%26z#evidence"
        result = self.assert_sanitized(
            link,
            "https://edge.example.invalid:8443/report?owner=%5BREDACTED_PERSON_NAME%5D&page=7"
            "&token=%5BREDACTED_API_TOKEN%5D#evidence",
        )
        self.assertEqual(link[result.detections[0].start:result.detections[0].end], encoded)
        self.assertEqual(sanitize(result.text).text, result.text)

    def test_encoded_email_in_path_and_unstructured_text(self):
        encoded = "sora%40msg.example.invalid"
        self.assert_sanitized(
            f"See https://node.example.invalid/export/{encoded}/info.",
            "See https://node.example.invalid/export/%5BREDACTED_EMAIL%5D/info.",
        )
        self.assert_sanitized(f"Reply to {encoded}.", "Reply to [REDACTED_EMAIL].")

    def test_fully_masked_credential_and_benign_values_unchanged(self):
        text = "API key: ••••••; component relay-888; IOC 2001:db8::90; service restart succeeded."
        self.assertEqual(self.assert_sanitized(text, text).detections, ())

    def test_partially_masked_value_is_redacted(self):
        self.assert_sanitized("Token: c8••••••;", "Token: [REDACTED_API_TOKEN];")

    def test_compact_phone_requires_an_explicit_label(self):
        self.assert_sanitized(
            "Telephone: +15145550181; release 2026120909.",
            "Telephone: [REDACTED_PHONE]; release 2026120909.",
        )

    def test_encoded_parameter_name_and_fragment_preserve_structure(self):
        self.assert_sanitized(
            "https://node.example.invalid/report?%74oken=a9B#email=mira%40box.example.invalid",
            "https://node.example.invalid/report?%74oken=%5BREDACTED_API_TOKEN%5D#email=%5BREDACTED_EMAIL%5D",
        )

    def test_fail_closed_on_unsafe_url_and_encoding(self):
        for text, code in (
            ("https://owner:secret@node.example.invalid/r", "unsafe_url_authority"),
            ("https://node.example.invalid/r?name=%C0%AF", "invalid_percent_encoding"),
            ("https://node.example.invalid/r?token=abc%25%34%31", "nested_percent_encoding"),
            ("https://node.example.invalid/r?token=abc%xx", "invalid_url_encoding"),
        ):
            with self.subTest(code=code):
                result = sanitize(text)
                self.assertIsNone(result.text)
                self.assertIn(code, result.issues)

    def test_fail_closed_on_incomplete_or_ambiguous_credential(self):
        for text in ('Password: "unfinished', "Password: two words", "Password: p!nea 92."):
            with self.subTest(text=text):
                result = sanitize(text)
                self.assertTrue(result.blocked)
                self.assertIn("ambiguous_credential_extent", result.issues)

    def test_validator_rejects_tampered_plan_or_output(self):
        original = "Contact mira@desk.example.invalid."
        plan = detect(original)
        self.assertIn("redaction_plan_mismatch", validate_redaction(original, original, ()))
        self.assertIn("residual_supported_signal", validate_redaction(original, original, plan))


if __name__ == "__main__":
    unittest.main(verbosity=2)
