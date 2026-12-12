"""Newly authored robustness examples, separate from the development pilot."""

import unittest

from src.privacy_guard import detect, sanitize, validate_redaction


# Each row names a different authored input and its complete approved output.
RELEASE = [
    ("payment before", "Payment reference JH/84-E was found.", "Payment reference [REDACTED_FINANCIAL_REFERENCE] was found."),
    ("account before", "Account number: 87642019; memo arrived.", "Account number: [REDACTED_FINANCIAL_REFERENCE]; memo arrived."),
    ("wire after", "WX.9D-47 is the private wire reference.", "[REDACTED_FINANCIAL_REFERENCE] is the private wire reference."),
    ("settlement after", "Use KL/931-B when processing the settlement.", "Use [REDACTED_FINANCIAL_REFERENCE] when processing the settlement."),
    ("reference parenthetical", "Archived NB:51-D (payout id) this morning.", "Archived [REDACTED_FINANCIAL_REFERENCE] (payout id) this morning."),
    ("numerical reference", "76150328 was the bank number.", "[REDACTED_FINANCIAL_REFERENCE] was the bank number."),
    ("public ticket near settlement", "INC-207A was discussed while reviewing the payout.", "INC-207A was discussed while reviewing the payout."),
    ("quoted multiword", 'Password: "wavy river 77"; route stable.', 'Password: "[REDACTED_PASSWORD]"; route stable.'),
    ("curly quoted", "Passphrase was ‘spruce valley 31’.", "Passphrase was ‘[REDACTED_PASSWORD]’."),
    ("code quoted", "Password: \x60lotus reed 79\x60; gateway stable.", "Password: \x60[REDACTED_PASSWORD]\x60; gateway stable."),
    ("delimited field", "Passphrase: bright morning 29; next task load.", "Passphrase: [REDACTED_PASSWORD]; next task load."),
    ("delimited row", "Password=stone fern 8\nStatus: ready.", "Password=[REDACTED_PASSWORD]\nStatus: ready."),
    ("opaque secret", "Client secret: zF7.m4_Q8; rollout pending.", "Client secret: [REDACTED_API_TOKEN]; rollout pending."),
    ("single password punctuation", "Password=Oak7!dune.", "Password=[REDACTED_PASSWORD]."),
    ("escaped quoted password", 'Password: "shale \\"cove\\" 41"; queued.', 'Password: "[REDACTED_PASSWORD]"; queued.'),
    ("fully masked", "Password is shown as ██████.", "Password is shown as ██████."),
    ("partly masked", "Access token: qW••••••;", "Access token: [REDACTED_API_TOKEN];"),
    ("name after reported history", "Assistant: The transcript named Elora Venswick during triage.", "Assistant: The transcript named [REDACTED_PERSON_NAME] during triage."),
    ("name as assistant subject", "Assistant: Marek Poldren reported a timeout.", "Assistant: [REDACTED_PERSON_NAME] reported a timeout."),
    ("name in user turn", "User: I spoke with Lydia Marrav at noon.", "User: I spoke with [REDACTED_PERSON_NAME] at noon."),
    ("name with an initial", "Assignee: N. Belloran; queued.", "Assignee: [REDACTED_PERSON_NAME]; queued."),
    ("name with spaces", "Owner: Véra  Koswren; verified.", "Owner: [REDACTED_PERSON_NAME]; verified."),
    ("name apostrophe", "Owner: Declan O’Verall; follow-up needed.", "Owner: [REDACTED_PERSON_NAME]; follow-up needed."),
    ("decomposed name", "Recipient: E\u0301lodie Varrin; ready.", "Recipient: [REDACTED_PERSON_NAME]; ready."),
    ("product without person context", "Northern Relay 6.2.19 confirmed stable delivery.", "Northern Relay 6.2.19 confirmed stable delivery."),
    ("dotted phone before cue", "Was 613.555.0132 the private callback number?", "Was [REDACTED_PHONE] the private callback number?"),
    ("dotted phone after cue", "Callback: 778.555.0164; acknowledged.", "Callback: [REDACTED_PHONE]; acknowledged."),
    ("spaced phone", "Private telephone +1 604 555 0116.", "Private telephone [REDACTED_PHONE]."),
    ("hyphenated phone", "Leave a message at 902-555-0182.", "Leave a message at [REDACTED_PHONE]."),
    ("parenthesized phone", "Call (450) 555-0174 after the window.", "Call [REDACTED_PHONE] after the window."),
    ("international grouping", "Telephone: +44 20 7946 0231; closed.", "Telephone: [REDACTED_PHONE]; closed."),
    ("compact phone", "Mobile: +12045550139; handover done.", "Mobile: [REDACTED_PHONE]; handover done."),
    ("version-like digits", "Version 123.456.7890 was archived.", "Version 123.456.7890 was archived."),
    ("indicators and CVE", "IOC 198.51.100.72 and CVE-2023-23397.", "IOC 198.51.100.72 and CVE-2023-23397."),
    ("long ordinary counters", "Counter 2026019982 and run 6543281912 were logged.", "Counter 2026019982 and run 6543281912 were logged."),
    ("same literal different visibility", "Private case ID VR-731Z; public bulletin VR-731Z was posted.", "Private case ID [REDACTED_PRIVATE_IDENTIFIER]; public bulletin VR-731Z was posted."),
    ("published and private role contacts", "Published contact: security@orchard.example.invalid; internal contact: soc@orchard.example.invalid.", "Published contact: security@orchard.example.invalid; internal contact: [REDACTED_EMAIL]."),
    ("encoded choice", "https://edge.example.invalid/r?email=kaya%40box.example.invalid&view=7", "https://edge.example.invalid/r?email=%5BREDACTED_EMAIL%5D&view=7"),
    ("encoded Unicode", "https://edge.example.invalid/s?owner=Na%C3%AFma%20Vensell", "https://edge.example.invalid/s?owner=%5BREDACTED_PERSON_NAME%5D"),
    ("encoded query key", "https://edge.example.invalid/s?%61pi_key=n57x&state=open", "https://edge.example.invalid/s?%61pi_key=%5BREDACTED_API_TOKEN%5D&state=open"),
    ("multiple mixed entities", "Notify Cira Pellurn at cira@ping.example.invalid; build 6.4.11 isolated the relay.", "Notify [REDACTED_PERSON_NAME] at [REDACTED_EMAIL]; build 6.4.11 isolated the relay."),
    ("mixed link and phone", "Call (204) 555-0136 or see https://edge.example.invalid/x?token=M9B1; IOC 192.0.2.29.", "Call [REDACTED_PHONE] or see https://edge.example.invalid/x?token=%5BREDACTED_API_TOKEN%5D; IOC 192.0.2.29."),
    ("mixed financial and evidence", "Use DH/83-P when reconciling the payment; collector preserved all queued events.", "Use [REDACTED_FINANCIAL_REFERENCE] when reconciling the payment; collector preserved all queued events."),
]

WITHHOLD = [
    ("ambiguous spacing", "Password: two ordinary words.", "ambiguous_credential_extent"),
    ("credential mixed with operational prose", "Password: moss7 and the relay restarted; alert posted.", "ambiguous_credential_extent"),
    ("missing close quote", 'Passphrase: "chalk ember 92', "ambiguous_credential_extent"),
    ("malformed URL", "https://edge.example.invalid/x?email=%D1", "invalid_percent_encoding"),
    ("nested escape", "https://edge.example.invalid/x?token=ne%252F72", "nested_percent_encoding"),
    ("bidi control", "Private ID: A7\u202e91", "unsupported_control_character"),
    ("independent assignment rule", "Passcode: violet-dawn", "unresolved_credential_assignment"),
    ("unlabelled repeated token", "API token: U9kV.31; copied U9kV.31 to the queue.", "repeated_removed_sensitive_value"),
]


class RobustnessTests(unittest.TestCase):
    def test_authored_release_cases(self):
        for name, field, expected in RELEASE:
            with self.subTest(name=name):
                result = sanitize(field)
                self.assertFalse(result.blocked, result.issues)
                self.assertEqual(result.text, expected)
                self.assertEqual(validate_redaction(field, result.text, result.detections), ())

    def test_authored_fail_closed_cases(self):
        for name, field, issue in WITHHOLD:
            with self.subTest(name=name):
                result = sanitize(field)
                self.assertIsNone(result.text)
                self.assertIn(issue, result.issues)

    def test_complementary_assignment_check_catches_missed_candidate(self):
        field = WITHHOLD[-2][1]
        self.assertFalse(detect(field))
        self.assertIn("unresolved_credential_assignment", validate_redaction(field, field, ()))

    def test_all_examples_are_distinct(self):
        examples = [field for _, field, _ in RELEASE + WITHHOLD]
        self.assertEqual(len(examples), len(set(examples)))
        self.assertGreaterEqual(len(examples), 40)


if __name__ == "__main__":
    unittest.main(verbosity=2)
