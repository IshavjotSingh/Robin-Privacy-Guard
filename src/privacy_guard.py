"""Local, rule-based privacy guard for text fields and HTTP(S) source links."""

import re
import unicodedata
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote, urlsplit

EMAIL = re.compile(r"(?<![\w.+%-])[\w.!#$%&'*+/=?^_`{|}~-]+@(?:[\w-]+\.)+[^\W\d_]{2,}(?![\w-])")
PHONE = re.compile(
    r"(?<![\w.+-])(?:\+\d{1,3}[ .-]?)?(?:\(\d{2,4}\)[ .-]?|\d{2,4}[ .-])"
    r"\d{2,4}[ .-]\d{3,4}(?![\w]|[.-]\d)"
)
URL = re.compile(r"""https?://[^\s<>"'“”]+""", re.IGNORECASE)
PERCENT_RUN = re.compile(r"(?:%[0-9A-Fa-f]{2})+")
PLACEHOLDER = re.compile(r"\[REDACTED_[A-Z_]+\]")
NAME_WORD = re.compile(r"[^\W\d_]+(?:[’'-][^\W\d_]+)*")
IDENTIFIER = re.compile(r"[\w\d][\w./:–-]*")
MASK = re.compile(r"[*•●█×]{2,}")
PUBLIC_CONTACT = re.compile(r"\b(?:published|public)\b[^.;\n]{0,45}\b(?:contact|mailbox|email|address)\b", re.I)
NONPUBLIC_CUE = re.compile(r"\b(?:private|internal|unpublished|not|non-public)\b", re.I)
ROLE_MAILBOXES = {"abuse", "cert", "disclosure", "helpdesk", "info", "psirt", "security", "soc", "support"}
PHONE_CUE = re.compile(r"\b(?:phone|telephone|callback|mobile|dial|call)\b[^.;\n]{0,20}$", re.I)
PHONE_AFTER = re.compile(
    r"^[ \t]*(?:[,;][ \t]*)?(?:(?:is|was|as|for)[ \t]+)?"
    r"(?:(?:the|a|my|our|their|private|office|emergency)[ \t]+){0,3}"
    r"(?:phone|telephone|callback|mobile)(?:[ \t]+number)?\b",
    re.I,
)
BARE_PHONE = re.compile(r"\b(?:phone|telephone|callback|mobile)\s*(?:(?:is|was)\s+|[:=]\s*)\s*(\+?\d{7,15})(?!\w)", re.I)
NAME_CUE = re.compile(
    r"\b(?:name|(?:account |case |private |service )?owner|assignee|recipient|contact|notify|assigned to|"
    r"shared with|delivery to|request for|access for|email for|named|spoke (?:with|to)|heard from)\b"
    r"(?!\s+(?:id|identifier|locator|reference|mailbox|number|email)\b)\s*(?:(?:is|was)\s+|[:=]\s*)?",
    re.I,
)
NAME_SUBJECT = re.compile(
    r"(?:^|[.!?][ \t]+|\n)[ \t]*(?:(?i:user|assistant|agent|analyst|operator):[ \t]*)?"
    r"(?P<candidate>[^\n!?]{1,70}?)[ \t]+(?:confirmed|reported|disclosed|requested|replied|said)\b",
    re.MULTILINE,
)
FINANCIAL_SCOPE = r"(?:bank|payout|payment|settlement|wire|transaction|financial)"
FINANCIAL_CUE = re.compile(
    rf"\b(?:{FINANCIAL_SCOPE}\s+(?:ref(?:erence)?|id|number)"
    r"|(?:bank\s+)?account\s+(?:number|no\.)|iban|routing number)\s*(?:(?:is|was)\s+|[:=#]\s*)?",
    re.I,
)
FINANCIAL_AFTER = re.compile(
    rf"\b(?P<value>[\w][\w./:–-]*)"
    rf"(?:[ \t]*\((?:private[ \t]+)?{FINANCIAL_SCOPE}[ \t]+(?:reference|ref|id|number)\)"
    rf"|[ \t]+(?:is|was)[ \t]+(?:the[ \t]+|an?[ \t]+)?(?:private[ \t]+)?{FINANCIAL_SCOPE}[ \t]+(?:reference|ref|id|number)\b"
    rf"|[ \t]+(?:when|while|for)[ \t]+(?:reconciling|processing|reviewing|settling)[ \t]+"
    rf"(?:the[ \t]+|an?[ \t]+)?(?:private[ \t]+)?{FINANCIAL_SCOPE}\b)",
    re.I,
)
PRIVATE_CUE = re.compile(
    r"\b(?:(?:private\s+(?:case|recovery|account|record)|customer|subscriber|operator|badge owner|"
    r"account owner|internal account)\s+(?:id|identifier|locator|reference))"
    r"\b\s*(?:(?:is|was)\s+|[:=#]\s*)?",
    re.I,
)
CREDENTIAL_CUE = re.compile(
    r"\b(?P<label>(?:(?:api|access|bearer|operator|auth|refresh)\s+)?(?:token|key)|"
    r"password|passphrase|client\s+secret)\b"
    r"(?P<delimiter>[ \t]+(?:field|entry|box|value)[ \t]+"
    r"(?:(?:opened|started|began)[ \t]+with|(?:was[ \t]+)?(?:set|filled)[ \t]+(?:to|with)|"
    r"contained|displayed|showed)[ \t]+(?=[\"'‘“\x60])"
    r"|\s*[:=][ \t]*|\s+(?:is|was)\s+(?:displayed|shown)\s+(?:only\s+)?as\s+|"
    r"\s+(?:is|was|equals)\s+|\s+)",
    re.I,
)
QUOTED_CUE = re.compile(
    r"""\b(?:recorded|wrote|entered|copied)\s+(['"‘“])(?P<value>[^'"’”\n]+)['"’”]"""
    r"(?=[^\n.!?]{0,35}\b(?:password|passphrase)\b)",
    re.I,
)
QUOTED_CLOSE = {"'": "'", '"': '"', "‘": "’", "“": "”", chr(96): chr(96)}
STRUCTURAL_CREDENTIAL = re.compile(
    r"\b(?:password|passphrase|passcode|(?:api|access|client)[ _-]?(?:key|token|secret))"
    r"[ \t]*[:=][ \t]*(?P<value>[^;,&?#\r\n]*)",
    re.I,
)
PASSWORD_PROSE = re.compile(r"\b(?:and|or|then|because|appears?|was|were|is|are|after|before|should|sent|copied|stored|changed)\b", re.I)
SENSITIVE_LITERALS = {"PASSWORD", "API_TOKEN", "PHONE"}
PRIORITY = {
    "PERSON_NAME": 0, "EMAIL": 1, "PHONE": 2, "PRIVATE_IDENTIFIER": 3,
    "FINANCIAL_REFERENCE": 4, "API_TOKEN": 5, "PASSWORD": 6,
}
URL_FIELDS = {
    "name": "PERSON_NAME", "fullname": "PERSON_NAME", "owner": "PERSON_NAME",
    "email": "EMAIL", "mailbox": "EMAIL", "phone": "PHONE", "telephone": "PHONE",
    "password": "PASSWORD", "passwd": "PASSWORD", "passphrase": "PASSWORD",
    "token": "API_TOKEN", "apikey": "API_TOKEN", "accesstoken": "API_TOKEN",
    "secret": "API_TOKEN", "clientsecret": "API_TOKEN",
    "customerid": "PRIVATE_IDENTIFIER", "privateid": "PRIVATE_IDENTIFIER",
    "accountid": "PRIVATE_IDENTIFIER", "transactionid": "FINANCIAL_REFERENCE",
    "bankaccount": "FINANCIAL_REFERENCE", "iban": "FINANCIAL_REFERENCE",
}


@dataclass(frozen=True)
class Detection:
    start: int
    end: int
    entity_type: str
    in_url: bool = False


@dataclass(frozen=True)
class GuardResult:
    text: str | None
    detections: tuple[Detection, ...]
    issues: tuple[str, ...]

    @property
    def blocked(self) -> bool:
        return self.text is None


def _normalized(text, *, decode_percent=False):
    """Return a canonical view and the raw source range of each character."""
    units = []
    cursor = 0
    for encoded in PERCENT_RUN.finditer(text) if decode_percent else ():
        for index in range(cursor, encoded.start()):
            units.append((text[index], index, index + 1))
        decoded = bytes.fromhex(encoded[0].replace("%", "")).decode("utf-8")
        index = encoded.start()
        for char in decoded:
            end = index + 3 * len(char.encode("utf-8"))
            units.append((char, index, end))
            index = end
        cursor = encoded.end()
    units.extend((text[index], index, index + 1) for index in range(cursor, len(text)))
    clusters = []
    for char, start, end in units:
        if clusters and (
            unicodedata.category(char).startswith("M")
            or unicodedata.normalize("NFC", clusters[-1][0] + char)
            != unicodedata.normalize("NFC", clusters[-1][0]) + char
        ):
            previous, first, _ = clusters[-1]
            clusters[-1] = previous + char, first, end
        else:
            clusters.append((char, start, end))
    normalized = []
    offsets = []
    for value, start, end in clusters:
        canonical = unicodedata.normalize("NFC", value)
        normalized.append(canonical)
        offsets.extend([(start, end)] * len(canonical))
    return "".join(normalized), offsets


def classify_context(text: str, candidate: Detection) -> str:
    """Classify one candidate locally as redact or keep under the supported policy."""
    value = text[candidate.start:candidate.end]
    if PLACEHOLDER.fullmatch(value):
        return "keep"
    if candidate.entity_type in {"PASSWORD", "API_TOKEN"} and MASK.fullmatch(value):
        return "keep"
    if candidate.entity_type == "EMAIL":
        context_start = max(
            text.rfind("\n", 0, candidate.start),
            text.rfind(";", 0, candidate.start),
            text.rfind(".", 0, candidate.start),
        )
        context = text[max(context_start + 1, candidate.start - 85):candidate.start]
        if (
            value.split("@", 1)[0].casefold() in ROLE_MAILBOXES
            and PUBLIC_CONTACT.search(context) and not NONPUBLIC_CUE.search(context)
        ):
            return "keep"
    return "redact"


def _name_end(text, start):
    end = start
    words = 0
    full_words = 0
    while words < 4:
        gap = re.match(r"[ \t]+", text[end:]) if words else None
        if words and not gap:
            break
        position = end + len(gap[0]) if gap else end
        word = NAME_WORD.match(text, position)
        if not word or not word[0][0].isupper():
            break
        if len(word[0]) == 1 and text[word.end():word.end() + 1] == ".":
            end = word.end() + 1
        elif any(char.islower() for char in word[0]):
            end = word.end()
            full_words += 1
        else:
            break
        words += 1
    return end if words >= 2 and full_words and text[end - 1:end] != "." else start


def _value_like(value):
    return (
        any(char.isdigit() or char in "!_+/@$*•●█×" for char in value)
        or any(char.isupper() for char in value[1:])
    )


def _credential(text, cue):
    start = cue.end()
    explicit = bool(cue["delimiter"].strip())
    if PLACEHOLDER.match(text, start):
        return None, False
    quote_mark = text[start:start + 1]
    if quote_mark in QUOTED_CLOSE:
        closing = re.search(r"(?<!\\)" + re.escape(QUOTED_CLOSE[quote_mark]), text[start + 1:])
        if not closing:
            return None, True
        end = start + 1 + closing.start()
        if "\n" in text[start:end] or "\r" in text[start:end]:
            return None, True
        return (start + 1, end) if end > start + 1 else None, False
    value = re.match(r"""[^\s,;"“”<>]+""", text[start:])
    if not value:
        return None, explicit
    token = value[0].rstrip(".)]’")
    if not token:
        return None, explicit
    if not explicit and not _value_like(token):
        return None, False
    end = start + len(token)
    assignment = cue["delimiter"].strip() in {":", "="}
    if assignment and cue["label"].casefold() in {"password", "passphrase"}:
        terminated = re.match(r"([^;\r\n]{1,128})(?=;|\r?\n)", text[start:])
        if terminated:
            phrase = terminated[1].rstrip()
            words = phrase.split()
            if (
                2 <= len(words) <= 6
                and not PASSWORD_PROSE.search(phrase)
                and any(char.isdigit() or char in "!_+/@$*" for char in phrase)
            ):
                return (start, start + len(phrase)), False
    if re.match(r"[ \t]+\d+(?:[.,;]|$)", text[end:]) or (
        assignment
        and re.match(r"[ \t]+[^ \t\r\n,;]", text[value.end() + start:])
    ):
        return None, True
    return (start, end), False


def _text_candidates(text):
    candidates = []
    issues = set()
    candidates.extend(Detection(*match.span(), "EMAIL") for match in EMAIL.finditer(text))
    candidates.extend(Detection(*match.span(1), "PHONE") for match in BARE_PHONE.finditer(text))
    for match in PHONE.finditer(text):
        value = match[0]
        digits = sum(char.isdigit() for char in value)
        if 7 <= digits <= 15 and (
            value.startswith(("+", "("))
            or re.fullmatch(r"\d{3}[ -]\d{3}[ -]\d{4}", value)
            or PHONE_CUE.search(text[max(0, match.start() - 50):match.start()])
            or PHONE_AFTER.match(text[match.end():])
        ):
            candidates.append(Detection(*match.span(), "PHONE"))
    for cue in NAME_CUE.finditer(text):
        end = _name_end(text, cue.end())
        if cue.end() < end:
            candidates.append(Detection(cue.end(), end, "PERSON_NAME"))
    for subject in NAME_SUBJECT.finditer(text):
        start, end = subject.span("candidate")
        if _name_end(text, start) == end:
            candidates.append(Detection(start, end, "PERSON_NAME"))
    for cue_pattern, category in ((FINANCIAL_CUE, "FINANCIAL_REFERENCE"), (PRIVATE_CUE, "PRIVATE_IDENTIFIER")):
        for cue in cue_pattern.finditer(text):
            value = IDENTIFIER.match(text, cue.end())
            if value and any(char.isdigit() for char in value[0]):
                end = value.start() + len(value[0].rstrip("."))
                candidates.append(Detection(value.start(), end, category))
    for match in FINANCIAL_AFTER.finditer(text):
        value = match["value"]
        if any(char.isdigit() for char in value) and (any(char.isalpha() for char in value) or value.isdigit() and len(value) >= 7):
            if not re.fullmatch(r"(?:CVE|INC|ADV)-[\w-]+", value, re.I):
                candidates.append(Detection(*match.span("value"), "FINANCIAL_REFERENCE"))
    for cue in CREDENTIAL_CUE.finditer(text):
        span, uncertain = _credential(text, cue)
        if uncertain:
            issues.add("ambiguous_credential_extent")
        if span:
            category = "PASSWORD" if cue["label"].casefold() in {"password", "passphrase"} else "API_TOKEN"
            candidates.append(Detection(*span, category))
    for cue in QUOTED_CUE.finditer(text):
        candidates.append(Detection(*cue.span("value"), "PASSWORD"))
    return candidates, issues


def _inspect_part(raw, offset, *, url=False, field_type=None):
    if url and re.search(r"%(?![0-9A-Fa-f]{2})", raw):
        return [], {"invalid_url_encoding"}
    try:
        text, positions = _normalized(raw, decode_percent=True)
    except UnicodeDecodeError:
        return [], {"invalid_percent_encoding"}
    if PERCENT_RUN.search(text):
        return [], {"nested_percent_encoding"}
    if any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} and char not in "\r\n\t" for char in text):
        return [], {"unsupported_control_character"}
    if url and any(char in "\r\n\t" for char in text):
        return [], {"invalid_url_control_character"}
    candidates, issues = _text_candidates(text)
    if field_type and text and not PLACEHOLDER.fullmatch(text):
        email = EMAIL.fullmatch(text)
        category = "EMAIL" if email and field_type == "PERSON_NAME" else field_type
        candidates.append(Detection(0, len(text), category))
    detections = []
    for candidate in candidates:
        if classify_context(text, candidate) == "redact":
            start = positions[candidate.start][0] + offset
            end = positions[candidate.end - 1][1] + offset
            detections.append(Detection(start, end, candidate.entity_type, url))
    return detections, issues


def _urls(text):
    for match in URL.finditer(text):
        raw = match[0].rstrip(".,;!?")
        while raw.endswith(")") and raw.count(")") > raw.count("("):
            raw = raw[:-1]
        yield match.start(), raw


def _url_parts(raw):
    """Yield value components without decoding structural delimiters."""
    authority_end = re.search(r"[/#?]", raw[raw.index("://") + 3:])
    start = raw.index("://") + 3
    start += authority_end.start() if authority_end else len(raw) - start
    for segment in re.finditer(r"[^/?#&]+", raw[start:]):
        yield start + segment.start(), segment[0]


def _inspect_url(raw, offset):
    try:
        parsed = urlsplit(raw)
        if not parsed.hostname or parsed.port == 0 or parsed.username is not None or "%" in parsed.netloc:
            return [], {"unsafe_url_authority"}
    except ValueError:
        return [], {"invalid_url"}
    detections, issues = [], set()
    query_start = raw.find("?")
    fragment_start = raw.find("#")
    for start, part in _url_parts(raw):
        field_type = None
        in_parameters = (query_start >= 0 and start > query_start) or (fragment_start >= 0 and start > fragment_start)
        if "=" in part and in_parameters:
            key, part = part.split("=", 1)
            key_findings, key_issues = _inspect_part(key, offset + start, url=True)
            if key_findings:
                issues.add("sensitive_url_parameter_name")
            issues.update(key_issues)
            if not key_issues:
                decoded_key, _ = _normalized(key, decode_percent=True)
                field_type = URL_FIELDS.get(re.sub(r"[^a-z]", "", decoded_key.casefold()))
            start += len(key) + 1
        found, problems = _inspect_part(part, offset + start, url=True, field_type=field_type)
        detections.extend(found)
        issues.update(problems)
    return detections, issues


def resolve_overlaps(detections):
    """Merge overlapping intervals so replacing one value cannot leave a suffix behind."""
    resolved = []
    for candidate in sorted(detections, key=lambda item: (item.start, item.end)):
        if resolved and candidate.start < resolved[-1].end:
            previous = resolved.pop()
            strongest = max((previous, candidate), key=lambda item: PRIORITY[item.entity_type])
            resolved.append(replace(strongest, start=previous.start, end=max(previous.end, candidate.end)))
        else:
            resolved.append(candidate)
    return tuple(resolved)


def _inspect(text):
    detections, issues = [], set()
    cursor = 0
    for start, url in _urls(text):
        for found, problems in (_inspect_part(text[cursor:start], cursor), _inspect_url(url, start)):
            detections.extend(found)
            issues.update(problems)
        cursor = start + len(url)
    found, problems = _inspect_part(text[cursor:], cursor)
    return resolve_overlaps(detections + found), issues | problems


def detect(text: str) -> tuple[Detection, ...]:
    """Return exact half-open source offsets. Use sanitize to enforce fail-closed handling."""
    return _inspect(text)[0]


def redact(text: str, detections) -> str:
    """Apply category-specific placeholders to a verified inspection plan."""
    cursor = 0
    pieces = []
    for detection in resolve_overlaps(detections):
        if not 0 <= detection.start < detection.end <= len(text):
            raise ValueError("Invalid redaction offsets")
        placeholder = f"[REDACTED_{detection.entity_type}]"
        pieces.extend((text[cursor:detection.start], quote(placeholder, safe="") if detection.in_url else placeholder))
        cursor = detection.end
    return "".join(pieces) + text[cursor:]


def _url_shape(text):
    shapes = []
    for _, raw in _urls(text):
        parts = urlsplit(raw)
        # Keep origin, path structure, and parameter names. Sensitive values can change.
        query_keys = tuple(part.split("=", 1)[0] for part in parts.query.split("&"))
        fragment_keys = tuple(part.split("=", 1)[0] for part in parts.fragment.split("&") if "=" in part)
        shapes.append((parts.scheme, parts.netloc, parts.path.count("/"), query_keys, fragment_keys))
    return shapes


def _complementary_checks(original, output, detections):
    """Check structural assignments and repeated removed values independently of detection."""
    canonical = unicodedata.normalize("NFC", unquote(output))
    issues = set()
    for assignment in STRUCTURAL_CREDENTIAL.finditer(canonical):
        raw = assignment["value"].strip().rstrip(".!?")
        if raw[:1] in QUOTED_CLOSE and raw.endswith(QUOTED_CLOSE[raw[0]]):
            raw = raw[1:-1]
        if not PLACEHOLDER.fullmatch(raw) and not MASK.fullmatch(raw):
            issues.add("unresolved_credential_assignment")
    for hit in detections:
        if hit.entity_type in SENSITIVE_LITERALS:
            prior = unicodedata.normalize("NFC", unquote(original[hit.start:hit.end]))
            if re.search(r"(?<!\w)" + re.escape(prior) + r"(?!\w)", canonical):
                issues.add("repeated_removed_sensitive_value")
    return issues


def _validate_plan(original, output, detections, expected_detections, issues):
    if tuple(detections) != expected_detections or redact(original, expected_detections) != output:
        issues.add("redaction_plan_mismatch")
    remaining, output_issues = _inspect(output)
    issues.update(output_issues)
    if remaining:
        issues.add("residual_supported_signal")
    issues.update(_complementary_checks(original, output, expected_detections))
    if not issues and _url_shape(original) != _url_shape(output):
        issues.add("source_url_structure_changed")
    return tuple(sorted(issues))


def validate_redaction(original: str, output: str, detections) -> tuple[str, ...]:
    """Check edit provenance, source structure, and complementary residual signals."""
    expected, issues = _inspect(original)
    return _validate_plan(original, output, detections, expected, issues)


def sanitize(text: str) -> GuardResult:
    """Return safe text under the supported policy, or no publishable text."""
    detections, issues = _inspect(text)
    if issues:
        return GuardResult(None, detections, tuple(sorted(issues)))
    output = redact(text, detections)
    problems = _validate_plan(text, output, detections, detections, issues)
    return GuardResult(None if problems else output, detections, problems)
