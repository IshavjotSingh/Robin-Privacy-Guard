"""Evaluate a complete robots file for a fixed ASCII article path."""

import re
from urllib.parse import quote


USER_AGENT = "PrivacyGuard-ExperimentC/1.0"
PRODUCT = USER_AGENT.split("/", 1)[0].lower()
UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


def normalize(pattern):
    def normalize_escape(match):
        char = chr(int(match[0][1:], 16))
        return char if char in UNRESERVED else match[0].upper()

    pattern = quote(pattern, safe="/%:*$?=+&;,@!~'()[]")
    return re.sub(r"%[0-9a-fA-F]{2}", normalize_escape, pattern)


def match(path, pattern):
    # A wildcard can expand only as far as the fixed article path allows.
    positions = {0}
    anchored = pattern.endswith("$")
    for char in pattern.removesuffix("$"):
        if not positions:
            return False
        if char == "*":
            positions = set(range(min(positions), len(path) + 1))
        else:
            positions = {pos + 1 for pos in positions if path[pos:pos + 1] == char}
    return len(path) in positions if anchored else bool(positions)


def evaluate(body, article_path):
    text = body.decode("utf-8-sig", errors="strict")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise ValueError("Invalid control character")

    groups = []
    agents, rules, rates = [], [], []
    for line in text.splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        key, colon, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not colon or not re.fullmatch(r"[a-z][a-z0-9_-]*", key):
            raise ValueError("Unrecognized robots line")
        if key == "user-agent":
            if not re.fullmatch(r"\*|[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_.-]+)?", value):
                raise ValueError("Invalid user-agent value")
            if rules or rates:
                groups.append((agents, rules, rates))
                agents, rules, rates = [], [], []
            agents.append(value.lower())
        elif key in {"allow", "disallow"}:
            if not agents or (value and (not value.startswith(("/", "*")) or any(c.isspace() for c in value))):
                raise ValueError("Invalid path rule")
            rules.append({"directive": key, "pattern": value})
        elif key in {"crawl-delay", "request-rate"}:
            if not agents or not re.fullmatch(r"[0-9]+(?:[./][0-9]+)?", value):
                raise ValueError("Invalid request pacing directive")
            rates.append({"directive": key, "value": value})
    groups.append((agents, rules, rates))

    selected = [group for group in groups if {PRODUCT, USER_AGENT.lower()}.intersection(group[0])]
    if not selected:
        selected = [group for group in groups if "*" in group[0]]
    applicable_rules = [rule for _, rules, _ in selected for rule in rules]
    matches = []
    for rule in applicable_rules:
        pattern = normalize(rule["pattern"])
        if pattern and match(article_path, pattern):
            matches.append((len(pattern), rule["directive"] == "allow", rule))
    effective = max(matches, key=lambda item: item[:2], default=None)
    return dict(
        robots_article_permitted=effective is None or effective[1],
        applicable_agents=sorted({agent for agents, _, _ in selected for agent in agents}),
        applicable_rules=applicable_rules,
        effective_rule=effective[2] if effective else None,
        pacing_directives=[rule for _, _, rates in selected for rule in rates],
    )
