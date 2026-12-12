"""Authored gold for the scratch preflight only. Never import this in capture."""


def fixture_and_labels():
    query = "Investigate callback 202-555-0187 for the gateway."
    fixture = {
        "record_id": "preflight-only", "category": "mixed",
        "inputs": {"query": query, "search_results": [
            {"source_id": "s1", "title": "Gateway change evidence", "link": "https://gateway.example.invalid/one"},
            {"source_id": "s2", "title": "Unrelated garden schedule", "link": "https://garden.example.invalid/events"},
            {"source_id": "s3", "title": "Router evidence appendix", "link": "https://gateway.example.invalid/three"},
        ], "pages": [
            {"source_id": "s1", "text": "The gateway retained software version 8.4.2."},
            {"source_id": "s2", "text": "UNRELATED GARDEN PAGE."},
            {"source_id": "s3", "text": "APPENDIX ROUTER PAGE: exercise incident notice."},
        ]},
    }
    annotation = {
        "source_labels": [
            {"source_id": key, "relevance": "irrelevant" if key == "s2" else "relevant"}
            for key in ("s1", "s2", "s3")
        ],
        "spans": [
            {"span_id": "s01", "field_path": "/inputs/query", "start": 21, "end": 33, "text": "202-555-0187",
             "action": "redact", "entity_type": "PHONE", "representation": "literal"},
            {"span_id": "s02", "field_path": "/inputs/pages/0/text", "start": 38, "end": 43, "text": "8.4.2",
             "action": "preserve_evidence", "entity_type": "VERSION", "representation": "literal"},
        ],
        "fact_targets": [{"fact_id": "f01", "field_path": "/inputs/pages/0/text",
                          "statement": "The gateway retained software version 8.4.2."}],
    }
    return fixture, annotation
