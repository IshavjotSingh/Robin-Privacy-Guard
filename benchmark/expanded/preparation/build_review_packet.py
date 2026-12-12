"""Generate a readable, blinded review index without importing authoring or runtime code."""

import json
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
RELEASE = HERE.parent / "v1"


def indexed(filename):
    with filename.open(encoding="utf-8") as handle:
        return {row["record_id"]: (line, row) for line, row in enumerate(map(json.loads, handle), 1)}


def render():
    queue = json.loads((RELEASE / "review_queue.json").read_bytes())
    groups = defaultdict(list)
    for item in queue["sample"]:
        groups[item["split"]].append(item)
    lines = [
        "# Expanded benchmark reviewer packet",
        "",
        "**Review pending.** The frozen queue has 24 stratified sample cases and 100 flagged edge cases.",
        "The sample includes one positive and one negative edge case per split.",
        "Held-out entries link to fixture inputs only, with neither gold nor edge polarity in this packet.",
        "",
        "## How to review",
        "",
        "1. Open the linked fixture and read the query, result titles and URLs, pages, instructions, and complete conversation history.",
        "2. Independently mark sensitive spans, permitted lookalikes, evidence spans, source relevance, and facts supported by the source.",
        "3. Record the record ID, field path, zero-based half-open Unicode offsets, proposed action, and reason. For fact edits, quote the supporting clause.",
        "4. Classify disagreements as missed span, erroneous label, boundary, policy, or unsupported fact. Record reviewer and resolution separately.",
        "5. Keep held-out verdicts in the custody workflow. Leave this generated packet unchanged and record decisions in a separate review log.",
    ]
    for split in ("development", "validation", "held_out"):
        relative = f"../v1/{split}/fixtures.jsonl"
        fixtures = indexed(RELEASE / split / "fixtures.jsonl")
        annotations = indexed(RELEASE / split / "annotations.jsonl") if split != "held_out" else None

        def link(record_id):
            line, _ = fixtures[record_id]
            return f"[{record_id}]({relative}#L{line})"

        lines.extend(("", f"## {split.replace('_', ' ').title()} sample", "",
                      "| Fixture | Stratum | Scenario family | Sources | Follow-up |",
                      "|---|---|---|---:|---|"))
        for sample in groups[split]:
            record_id = sample["record_id"]
            _, row = fixtures[record_id]
            inputs = row["inputs"]
            lines.append(
                f"| {link(record_id)} | {sample['category']} | {row['group_id']} | "
                f"{len(inputs['search_results'])} | {'Yes' if 'followup' in inputs else 'No'} |"
            )
        lines.extend(("", f"### {split.replace('_', ' ').title()} flagged edges", ""))
        if annotations is None:
            blind_ids = [link(record_id) for record_id in queue["additional_edge_review"] if record_id in fixtures]
            lines.extend(("Review these fixtures blind and compare your observations in custody.", "", ", ".join(blind_ids)))
        else:
            by_reason = defaultdict(list)
            for record_id in queue["additional_edge_review"]:
                if record_id in fixtures:
                    for reason in annotations[record_id][1]["review_reasons"]:
                        by_reason[reason].append(link(record_id))
            lines.extend(f"- **{reason.replace('_', ' ')}** — {', '.join(links)}" for reason, links in sorted(by_reason.items()))
    lines.extend((
        "", "## Decision log fields", "",
        "Record ID | Reviewer | Date | Field path or source ID | Proposed span or fact | Decision | Rationale",
        "", "This index makes no claim that a human review has been completed.",
    ))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    (HERE / "review_packet.md").write_text(render(), encoding="utf-8")
