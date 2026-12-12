# Expanded benchmark protocol v1

The protocol and implementation snapshot are frozen for review. The expanded dataset is a structurally validated release candidate. Human adjudication and separate authorization are required before any comparative experiment or final benchmark release. See the [human-review queue](human_review.md) and [evaluation configuration](evaluation_config.json).

## Corpus design and split custody

The seed 612023 assigns complete scenario families to splits before generating any investigation. Seeds 612024 and 612025 control fictional value variation and the stratified review sample. Python 3.13.17 and the local dependency lock are recorded in the snapshot. Each of 50 families contains 20 investigations, with eight sensitive, six mixed, four benign, and two edge cases. Each edge pair includes one positive and one negative. The three splits have separate framing templates and episode phrasing. Family context, evidence type, role, placement, credential formats, and calendar/channel wording vary within those templates.

Author marks assign spans and source relevance directly. The renderer calculates code-point offsets, and separate fact templates express the intended relationships. Reserved domains, documentation IP addresses, fictional-use telephone numbers, fictional names, and nonfunctional credentials are used throughout. CVE strings are public identifiers used in fictional situations. The positive malformed URL cases deliberately include a malformed parameter next to a valid encoded sensitive span. Negative malformed URL cases have no redactable span. The structural validator therefore permits malformed synthetic query parameters with a reserved host and applies the role and polarity labels separately.

Development and validation have separate supervised files and an allowlisted loader. The held-out fixture file contains inputs only. Its gold is kept off disk. The release stores a SHA-256 commitment to the held-out annotations, which the explicit custody audit reconstructs and validates in memory. The audit emits aggregate counts and review IDs. A normal development reader cannot load held-out gold. The deterministic authoring source is still visible to someone with workspace access, so this is workflow separation, with no claim of a reviewer-only OS permission boundary. Any approved held-out test should isolate authoring code and gold from runtime and developer processes by using a separate custodian or controlled scoring job.

Duplicate checking compares canonical inputs, normalized text, and canonical private values. The similarity audit compares all expanded record pairs using Jaccard similarity of ordered five-token shingles. It replaces authored entity spans and numeric patterns, drops links, and keeps field-break markers. The 0.60 band describes family resemblance, and the 0.80 threshold flags cross-split pairs for review. Similarity checks can miss paraphrases, shared concepts, or relationships across fields. Common public CVEs and standard evidence phrasing can recur across splits. No detector output was used to select or reject examples.

## Measurement rules

- Run matched standard and protected arms with the pinned guard, adapter, recorder, and scorer. Use supplied synthetic fixtures, the same deterministic reply rules, fixed selection indices, and persistence disabled. Assess real ranking only in a separately approved experiment using independent relevance labels. If a runtime change is needed to support a new fixture shape, version it and obtain approval before scoring.
- Score labelled values at the actual captured refinement, search, filter, summary, pivot, and follow-up boundaries. Assign sensitive output to the original occurrence using exact values, Unicode/percent-decoding rules, and disambiguating context for shared literals. Mark uncertainty explicitly.
- Report sensitive original occurrences, investigation-scoped unique entities, and repeated occurrence-by-boundary exposures. At each reached boundary, give both routed and reached-investigation denominators. Track normal routing omissions, confirmed source redactions, absences at reached boundaries, blocked calls, and residual exposure independently.
- Report completion and selection by investigation, evidence and benign-span retention against standard-arm observations, and security-fact preservation only when a source or verbatim factual clause can be confirmed. Until the semantic checks are adjudicated, paraphrased edited-source facts remain unverified.
- Measure paired offline timing in alternating order and report median and p95. Record net workflow overhead and skipped work. These timings exclude Tor and external model latency. Development selection and validation can precede a single held-out comparison after protocol and label approval. Do not change thresholds or tune rules on held-out outcomes.

## Reproduce structurally

Run from the project root. Local validation imports the existing JSON Schema validator and rules, with no network access or detector execution.

~~~powershell
.\.venv\Scripts\python.exe -B benchmark\expanded\build_expanded.py --check
.\.venv\Scripts\python.exe -B benchmark\expanded\validate_expanded.py --custody-audit
.\.venv\Scripts\python.exe -B benchmark\expanded\test_expanded.py
.\.venv\Scripts\python.exe -B benchmark\expanded\freeze_protocol.py --verify
~~~

The initial generation uses the builder without a flag in an empty release directory. The validation report is optional output from the custody audit. The freeze verifier checks the recorded implementation, configuration, release and prior report hashes. Source labels, field labels, and fact statements are template-authored and may omit semantically sensitive details or useful context. Human approval is still pending.
