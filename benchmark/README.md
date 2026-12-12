# Robin synthetic benchmark pilot v1.1

The pilot consists of 40 investigations for schema, annotation, and evaluation development. Its split is always `pilot`. Exclude these records, their rewritten variants, their scenarios, and their private values from the future held-out split. Keep any approved real-world measurement in a separate dataset and report.

## Reproduce and validate

From the project root, use the installed virtual environment. The validator uses the existing `jsonschema` package and resolves the schemas locally.

```powershell
.\.venv\Scripts\python.exe -B benchmark\build_pilot.py --check
.\.venv\Scripts\python.exe -B benchmark\validate_pilot.py
.\.venv\Scripts\python.exe -B benchmark\test_validate_pilot.py
& .\benchmark\offline_robin\Invoke-Step12.ps1
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite MessageCapture
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite PilotCoverage
.\.venv\Scripts\python.exe -B benchmark\offline_robin\test_privacy_scoring.py
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite PrivacyScoring
```

`build_pilot.py` creates release artifacts in an empty pilot directory. The explicit `--replace` option validates and regenerates the current release. Fixture text and embedded author labels are deterministic and use no RNG. The manifest hashes both JSONL files, both schemas, and the policy. The v1.1 release keeps fixture schema v1.0 and advances the annotation schema and privacy policy to v1.1.

The Step 12 launcher checks the pinned Robin commit, clean checkout and dependency-lock hash. It requires permission to create two temporary Windows outbound blocks scoped to the virtual environment launcher and the base Python executable. Other processes using the same base executable share the temporary outbound block. It verifies the active rules and firewall services before launching Python, and removes the rules in its cleanup path. The child uses an explicit environment with dotenv disabled, keeps a project-local cache path, and blocks socket operations, subprocess creation and ordinary file writes. Two identified dependency import probes are blocked and recorded. The runner uses the exact six pinned tests in the provenance file, forces `save=False`, and checks the store was never called. This run measures mocked execution. The standard benchmark commands above do not import Robin or contact providers.

## Annotation protocol

1. Write an entirely fictional scenario, using reserved hosts, documentation addresses, fictional-use phone numbers, and nonfunctional credentials. Mark entity values, benign lookalikes, and useful evidence manually in the fixture authoring source. Use varied syntax and put some positives in titles, links, queries, instructions, and history.
2. Choose a policy reason code based on context. A private case ID is redactable. An identical reference in a public bulletin can be evidence. A role mailbox is kept only when the scenario explicitly establishes it as a published institutional contact. Use the `edge` category first for difficult cases and include a review reason and polarity.
3. Store the fixture and its labels separately. Span paths locate input text by JSON Pointer. Offsets are zero-based, half-open Unicode code points in the decoded text. Preserve LF and the exact authored Unicode representation. The annotated substring must equal `field[start:end]`. Use separate spans for separate occurrences. Label the encoded substring in a URL and record its representation.
4. Have a reviewer examine context, span boundaries, missing labels, and usefulness of the designated evidence. Resolve disagreements against the policy and version corrections. The four edge records are explicitly flagged for this review. The pilot uses manual author labels and generated offsets, with no detector involved. Structural checks establish consistency with the authored data and policy codes. They cannot establish annotation completeness or semantic correctness, and independent human adjudication is still pending.

The v1.1 review retained the implied-password challenge in pilot-005 and clarified the private contexts in pilot-012 and pilot-022. The private and public occurrences in pilot-038 have separate actions. The published role mailbox in pilot-039 is kept. Pilot-040 uses a fully masked value. Fact targets record source field pointers and factual statements independently of entity offsets. The semantic review was AI-assisted. The annotations and fact targets remain subject to independent human approval.

The validator checks exact duplicate investigations even if record or source IDs are renamed. It checks that fact targets resolve to real text fields and have unique IDs within each record. Human review determines whether a statement is supported by its cited field. Before releasing future splits, also audit scenario groups, delexicalized near-duplicates, and template families. Pilot v1.1 has no development, validation, or held-out subsets.

## Offline message capture

The message capture suites reuse the Step 12 launcher and Python isolation checks. `MessageCapture` runs pilot-009, pilot-028, pilot-031, pilot-037, and pilot-038, plus controlled branch replays. `PilotCoverage` runs all 40 pilot investigations without branch overrides. The launcher blocks access to the gold annotation and authoring files in both suites. The recording model snapshots rendered LangChain message roles and contents inside Robin's actual prompt pipeline and supplies scripted replies. Search and scrape use injected fixtures, source IDs are scoped to the investigation, and saving is disabled.

Traces are in memory, with selected synthetic snippets printed by the test. The trace distinguishes reached and skipped stages, terminal failures, retry counts, and individual model attempts. The tests verify query-refinement fallback, filter retry rerendering, terminal filter failure, an empty selection, and content truncation in pivots and follow-up. The exercised boundary is the local LangChain model interface. Provider serialization, real search behavior, model quality, and privacy-performance scores are outside this suite.

The full pilot runner emits counts and identifiers only. After the isolated process and project checks succeed, the launcher writes `benchmark/results/pilot_boundary_coverage.csv` (one row per stage) and `pilot_boundary_coverage.json` (aggregate and per-investigation metadata). Skip totals include inapplicable stages, so use `eligible` when interpreting coverage. Lengths count Unicode code points. Input lengths sum the supplied text fields, and rendered lengths include Robin's prompt and fence text. Neither count estimates tokens or measures latency.

## Standard Robin exposure baseline

`PrivacyScoring` reruns the full normal pilot. The recording worker still blocks access to annotations. The launcher passes its trace through memory-only pipes to a fresh offline scoring worker, which loads the hashed v1.1 gold files and runs without importing Robin or constructing a model. Only result metadata is written to `benchmark/results/pilot_standard_robin_baseline.csv` and `pilot_standard_robin_baseline.json`. The CSV contains boundary aggregates and exposed occurrence counts by entity type. The JSON also contains span verdicts by ID, denominators, covered boundaries, and aggregate counts.

- An original occurrence has one gold span ID. A unique entity uses investigation ID, entity type, and normalized value. A boundary exposure counts one original occurrence per boundary, and rendered hits count repeated appearances in messages or search arguments. Repeated appearances can exceed the original span count.
- For an exposure rate among reached investigations, divide exposed occurrences by every gold sensitive occurrence from investigations that reached the stage. For routed exposure, divide exposed routed occurrences by gold sensitive occurrences whose input surface and source are routed to that reached stage. The investigation rate uses investigations that reached the stage. An undefined denominator is reported as null.
- The evaluator uses exact values with word boundaries, NFC Unicode normalization, and one percent-decoding pass where appropriate. Matching literals shared by multiple gold occurrences require attributable surrounding context. Ties or missing context are recorded as ambiguous. A reached boundary without a captured observation is unverifiable.
- Skipped stages, absent input routes, and values not observed after normal rendering have separate statuses. Robin receives no privacy protection in this run. Failure to observe a value cannot establish that it was redacted or rule out exposure by a transformation outside the matcher.
- Evidence preservation counts observed `preserve_evidence` spans among routed evidence spans at reached boundaries. The separately authored fact targets require semantic adjudication and remain unverified here. These exploratory results still depend on AI-assisted annotations pending independent human verification.

## Evaluation protocol for the next phase

- Join fixtures and labels for scoring only. Match typed predictions one-to-one by exact record, field, and span. Report TP, FP, FN, precision, recall, and F1 by entity and input surface. Keep partial-overlap results separate.
- Present the same fixtures to standard and protected Robin. Record its actual messages using an in-process model and its outbound query through an injected search spy. Keep source selection fixed for the primary privacy comparison. Use stable source IDs to correlate injected search results and scraped pages, and leave saving disabled.
- Check residual exposure using separate gold-driven verification against original and declared recoverable representations. Attribute matching literals by occurrence and surrounding context. At each boundary, record fully redacted, partially redacted, leaked, and already omitted spans. Count retained evidence against evidence present at the corresponding standard boundary. Report false redactions on explicit `keep` examples and verify material operational facts independently.
- Measure local guard and complete mocked workflow latency separately using paired runs, warmups, and repeated trials with alternated arm order. Record environment and input sizes with median, p95, and paired overhead. Use a versioned scoring configuration and freeze it before held-out evaluation.
