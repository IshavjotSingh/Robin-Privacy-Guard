"""Render a demonstration to the attached local console only."""

from scrape import scrub_untrusted_text


# Reviewed against the publisher's public Tor Project Community overview.
# Display only exact spans from this list, without neighboring response text.
REVIEWED_EXCERPTS = (
    "Onion services are services that can only be accessed over Tor.",
    "introduction points",
    "picks a Tor relay",
)


def reviewed_excerpts(original, guard):
    if guard.blocked:
        return []
    safe = []
    for excerpt in REVIEWED_EXCERPTS:
        start = original.find(excerpt)
        end = start + len(excerpt)
        if start >= 0 and not any(hit.start < end and start < hit.end for hit in guard.detections):
            safe.append(original[start:end])
    return safe


def display(row, original, guard, console):
    def show(text):
        print(text, file=console, flush=True)

    def metric(label, key, unit=""):
        value = row.get(key)
        formatted = "Unavailable" if value is None else f"{value}{unit}"
        show(f"{label:<31} {formatted}")

    show("\nExperiment C live demonstration")
    show(f"Target  {row['url']}\n")
    metric("HTTP status", "http_status")
    metric("Response header latency", "response_headers_ms", " ms")
    metric("Response body size", "body_bytes", " bytes")
    metric("Extracted text length", "extracted_chars", " characters")
    metric("Privacy Guard processing time", "privacy_guard_ms", " ms")
    metric("Detections", "detection_count")
    if guard is None:
        show(f"\nCapture outcome  {row['outcome']}")
        return

    for category, count in sorted(row["detection_categories"].items()):
        show(f"  {category}  {count}")
    metric("Redactions", "redaction_count")
    metric("Withheld text length", "withheld_chars", " characters")
    show(f"Validation issues               {len(row['validation_issues'])}")
    show("\nPublic security evidence")
    show(f"  Preserved  {row['evidence_preserved']} of {row['evidence_comparable']} comparable phrases")
    for label in row["evidence"]:
        show(f"  {label['anchor_id']}  original {label['original']}  protected {label['protected']}")
    if guard.blocked:
        show("\nPrivacy Guard withheld the page. Text display suppressed.")
        return

    show("\nOriginal text — reviewed public excerpts")
    excerpts = reviewed_excerpts(original, guard)
    for excerpt in excerpts:
        show(f"  {excerpt}")
    if not excerpts:
        show("No reviewed excerpt matched the released page.")
    show("\nPrivacy Guard output")
    show(scrub_untrusted_text(guard.text))
