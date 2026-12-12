"""New synthetic regressions for the two Step 26 fixes."""

import json
import unittest

from src.privacy_guard import sanitize


class IndirectCredentialTests(unittest.TestCase):
    def test_quoted_value_inside_an_indirect_field_description(self):
        result = sanitize("The password entry was filled with “Sedge Rain 48”. The relay held its state.")
        self.assertEqual(result.text, "The password entry was filled with “[REDACTED_PASSWORD]”. The relay held its state.")

    def test_unterminated_indirect_credential_is_withheld(self):
        result = sanitize('A passphrase box began with "Pine Delta 29.')
        self.assertTrue(result.blocked)
        self.assertIn("ambiguous_credential_extent", result.issues)

    def test_neutral_password_field_description_is_preserved(self):
        text = "The password field displayed a warning. The relay held its state."
        self.assertEqual(sanitize(text).text, text)


class PublicReferenceTests(unittest.TestCase):
    def test_punctuated_public_occurrence_survives_without_exempting_private_echo(self):
        from message_capture import Script, capture
        from test_robin_integration import fixture, messages

        value = "ra17/blue:6.4"
        trace = capture(
            fixture(page=f"Private operator ID {value}; public bulletin {value}."),
            script=Script(pivots=json.dumps([f"public bulletin {value}.", f"Find owner of {value}"])),
            protected=True,
        )
        self.assertEqual(trace.status, "ok")
        rendered = messages(trace, "summarize")
        self.assertIn("Private operator ID [REDACTED_PRIVATE_IDENTIFIER]", rendered)
        self.assertIn(f"public bulletin {value}.", rendered)
        self.assertEqual(rendered.count(value), 1)
        self.assertEqual(trace.pivots, [f"public bulletin {value}."])
        self.assertTrue(any("known_value_reintroduced" in event["reasons"] for event in trace.privacy_events))


if __name__ == "__main__":
    unittest.main(verbosity=2)
