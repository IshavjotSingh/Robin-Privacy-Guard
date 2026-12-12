# Step 27 held-out synthetic comparison

Both arms ran the same 200 fixtures and scripted model responses with the frozen Step 26 code. The split contains 80 sensitive, 60 mixed, 40 benign, and 20 edge investigations across ten scenario families. Independent human annotation review remains pending. The families were separated from development and validation, but the deterministic authoring source is available in the project, so the held-out split is only partially blinded. The results describe this synthetic benchmark.

## Comparison

| Measure | Standard Robin | Privacy-enhanced Robin |
| --- | ---: | ---: |
| Investigations completed | 200/200 (100%) | 198/200 (99%) |
| Original sensitive occurrences exposed at any scored boundary | 190/190 (100%) | 35/190 (18.42%) |
| Unique labelled sensitive entities exposed | 190/190 | 35/190 |
| Investigations with exposure | 150/200 (75%) | 35/200 (17.5%) |
| Occurrence-by-boundary exposures | 501 | 86 |
| Confirmed runtime redactions of original occurrences | 0 | 145 |
| Withheld fields / blocked calls | 0 / 0 | 8 / 5 |
| Labelled evidence observations | 265/265 | 265/265 |
| Standard benign observations retained | 63/63 | 63/63 |
| Standard literal fact observations retained | 259/259 | 229/259 |
| Model calls / generated outputs | 959 / 559 | 952 / 552 |
| Selected relevant / irrelevant sources | 250 / 130 | 250 / 130 |
| Labelled sensitive occurrences observed in released outputs | 0 | 0 |

Exposure means a gold value appeared in a simulated model message or outbound search argument. The protected arm reduced original occurrence exposure by 155/190 (81.58%) and occurrence-by-boundary exposure by 415/501 (82.83%). Of the 415 fewer boundary exposures, 407 were absent at reached boundaries, six corresponded to directly blocked calls, and two occurred at follow-up boundaries unavailable after an earlier block. Separately, 589 standard occurrence-by-boundary pairs were outside normal routing. Repeated boundary absences, unavailable calls, and normal routing omissions do not enter the count of 145 confirmed redactions. The scorer raised no ambiguous or unverifiable sensitive matches at reached boundaries. Released outputs were scripted. Unchanged source selections reflect identical scripted indices.

| Boundary | Reached, standard / protected | Exposed occurrences, standard / protected | Protected residual types |
| --- | ---: | ---: | --- |
| Query refinement | 200 / 200 | 23 / 4 | 3 financial references, 1 password |
| Outbound search | 200 / 200 | 23 / 4 | 3 financial references, 1 password |
| Relevance filtering | 200 / 200 | 62 / 8 | 6 financial references, 2 passwords |
| Summarization | 200 / 198 | 132 / 23 | 15 financial references, 8 passwords |
| Pivot generation | 200 / 198 | 121 / 21 | 13 financial references, 8 passwords |
| Follow-up | 159 / 156 | 140 / 26 | 17 financial references, 9 passwords |

## Detection and failures

Exact typed-span diagnostic scores for the guard were 98.68% precision (149/151), 78.42% recall (149/190), and 87.39% F1 (298/341), with 149 true positives, two false positives, and 41 false negatives. Standard Robin has no corresponding detector. This diagnostic uses all original text fields. The boundary result depends on actual routing, transformations, and blocks.

| Entity | Exact misses / labelled occurrences | Original occurrences exposed after protection |
| --- | ---: | ---: |
| Financial reference | 25/25 | 23 |
| Password | 14/28 | 12 |
| API token | 2/26 | 0 |
| Email, name, phone, private identifier | 0/111 | 0 |

- Financial references leaked in all ten scenario families. For example, the generic wording “For the private payout, reconcile [value]” in the archive does not fit the guard’s value cues, and the URL parameter `payout` lacks a category mapping. Record `exp-0809` illustrates a residual financial reference at summarization.
- Passwords leaked in seven of ten families. The “Enter password [value] when asked” form can put a space inside an unquoted password. The nonassignment rule can stop at the first token or reject that token and leave the phrase. Record `exp-0829` illustrates a residual password at follow-up. The scorer measures complete annotated values, so partial remnants outside the defined match can escape this count.
- Both false positives classified the word “fully” in fully masked credential descriptions in follow-up history as an API token. The labelled mask remained visible at its scored boundaries. Financial reference and password misses accounted for 39 of the 41 diagnostic misses.
- Four malformed display URLs and four ambiguous credential fields were withheld. Two investigations, `exp-0879` and `exp-0979`, had no releasable page and could not produce summaries or pivots. One other follow-up was blocked because its question was withheld. There were no recorded stage exceptions. The guard produced seven fewer model calls and seven fewer outputs.
- The evidence spans and explicitly benign spans were retained. The literal fact check confirmed 229/259 standard observations (88.42%). Thirty were unconfirmed by this conservative source-text or exact-phrase check. This does not establish whether an underlying fact was lost or whether a summary conveyed it accurately.

Step 26 development and validation had no observed residual exposure. Their respective recalls were 94.91% and 94.74%, with F1 of 96.43% and 96.26%. The held-out reference cues and credential boundaries exposed generalization failures. Family-level coverage is reported descriptively because the 20 fixtures in each family share templates. The guard and adapter stayed fixed throughout.

## Local processing time

Timing used three warmup batches per arm and 20 alternating pairs of 200-fixture batches. The median was 736.56 ms standard vs. 1,711.11 ms protected. The difference between arm medians was +974.55 ms (+132.31% of the standard median). The median within-pair difference was +876.35 ms. The p95 was 1,192.43 ms vs. 2,519.40 ms, a difference of +1,326.98 ms (+111.28% of the standard p95). This measures scripted local processing, including protection, with zero live retrieval or remote model latency.

## Artifacts and reproduction

- [Aggregate and per-investigation JSON](expanded_held_out.json)
- [Arm comparison CSV](expanded_held_out.csv)
- [Boundary CSV](expanded_held_out_boundaries.csv)
- [Investigation category CSV](expanded_held_out_categories.csv)
- [Freeze and authorization record](../../step27_freeze.json)
- [Proposed live measurement protocol](../../step27_live_measurement_protocol.md)

From the project root in the existing offline environment:

```powershell
& .\benchmark\expanded\preparation\Invoke-ExpandedPair.ps1 -Mode Evaluate -Split held_out -Implementation Step26
& .\benchmark\expanded\preparation\Invoke-ExpandedPair.ps1 -Mode Preflight -Implementation Step26
.\.venv\Scripts\python.exe -B benchmark\offline_robin\test_privacy_scoring.py
```

The launcher preserves published files by rejecting overwrite. It verified the frozen source hashes, 62 original artifacts, prior Step 25 and Step 26 reports, and Robin commit `b5d4f5f509fac39d65d3a28fd1d78b56efbeeaf4` before and after evaluation. The capture worker verified that it could not read the generator or label file. The separate scoring process regenerated the held-out annotations in memory, verified the commitment, and scored the captured messages without loading the guard or Robin. No raw traces or regenerated labels were written. Temporary interpreter-scoped outbound blocks were verified and removed. All nine scratch preflight checks, including four targeted regressions, and all twelve independent scorer tests passed.
