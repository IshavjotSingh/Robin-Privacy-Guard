# Step 22 full paired pilot

Both arms use the 40 pilot v1.1 fixtures, the same pinned Robin checkout, the same threads and content limits, and the same deterministic reply rules. Default refinement echoes the query received by the recorder. The protected echo therefore reflects the sanitized query. Result selection uses the same scripted source indices, so selection agreement verifies source mapping under replay. It does not measure whether a real model would rank sanitized sources the same way.

## Reproduce

Run from the project root in the existing Windows environment.

~~~powershell
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite FullRobinPair
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite RobinIntegrationTests
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite MessageCapture
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite Step12
.\.venv\Scripts\python.exe -B -m unittest benchmark.test_privacy_guard benchmark.test_privacy_guard_robustness -v
.\.venv\Scripts\python.exe -B benchmark\offline_robin\test_privacy_scoring.py
.\.venv\Scripts\python.exe -B benchmark\test_validate_pilot.py
~~~

The integration-test-only mode preserves the Step 21 reports. The full paired runner uses the existing firewall, process-environment, and audit controls. A capture worker with no gold access runs both arms and passes in-memory observations to a separate scoring worker. That worker verifies the previous reports, fixture and annotation hashes, and Step 18 metric parity. The reports contain aggregate counts and case metadata. The previous reports, original Robin checkout, hardened guard, and adapter are preserved.

- [Aggregate paired comparison CSV](results/pilot_robin_paired_full.csv)
- [Detailed aggregate JSON](results/pilot_robin_paired_full.json)
- [Per-investigation comparison CSV](results/pilot_robin_paired_full_investigations.csv)
- [Boundary-level comparison CSV](results/pilot_robin_paired_full_boundaries.csv)

## Privacy and investigation utility

The standard arm exposed 39 original labelled occurrences and 39 investigation-scoped unique entities across 30 of 40 investigations. This produced 75 distinct occurrence-by-boundary exposures. It also recorded 123 gold occurrence-by-boundary pairs outside the routes of reached stages and no additional routed misses in normal rendering. The standard results match Step 18 on all comparable aggregate and per-boundary metrics and the 162 model calls.

In the protected arm, the independent scorer confirmed 38 source redactions of 39 labelled occurrences by requiring matching original offsets, entity type, a returned field, and absence in the returned text. One unquoted password field was withheld. Of the 75 standard exposures, 71 were absent at reached protected boundaries and four corresponded to two blocked model calls. Boundary absences may reflect local redaction, source aliasing, or withholding. The blocked exposures receive no redaction credit. The scorer observed zero labelled residual exposures at the captured protected boundaries or in released outputs. These are synthetic local observations.

The protected arm completed 39 of 40 investigations compared with 40 of 40 in the standard arm. The ambiguous credential in pilot-009 left no releasable page and stopped its summary and pivot stages. The protected arm made 160 model calls compared with 162 and released 80 outputs compared with 82. Both arms selected the same 41 ordered, investigation-scoped sources. Model-facing aliases remove host and path information, which may affect real relevance judgements or URL-derived evidence.

The protected arm retained 43 of 43 evidence-span observations and six of six explicit benign-span observations at corresponding boundaries. The independently checkable fact metric confirms an unchanged source passage or a verbatim annotated fact after word normalization. The standard arm confirmed all 10 fact targets at least once, with 20 boundary observations. The protected arm confirmed eight targets and 16 of the 20 observations. In pilot-017 and pilot-020, the guard altered the source passages and the authored fact statements were paraphrases. The check could no longer independently confirm those facts in summary and pivot inputs. The four unmatched observations remain unverified. This check measures visible wording. It cannot establish truth or summary accuracy.

## Latency and interpretation

Timing covers local Robin orchestration, the adapter, the guard, and the recorder, including scripted responses and injected fixture functions. Fixture loading, gold scoring, report writing, Tor, and external inference are outside the timed section. After three warmup batches per arm, 20 paired batches ran in alternating order. For a batch of 40 investigations, standard Robin took 174.99 ms median and 182.37 ms p95. Protected Robin took 303.92 ms median and 314.58 ms p95. The paired median overhead was 129.50 ms per batch. Blocking can reduce work in the protected arm, so this is net workflow overhead under the observed completion difference.

Relative changes use the standard-arm count or time as the denominator. Undefined relative changes from zero are empty in CSV and null in JSON. Fact and span retention denominators count standard-arm boundary observations. Model behavior, real search relevance, unknown sensitive formats, and independent human annotation quality remain outside the conclusions of this development pilot.
