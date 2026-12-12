# Standalone privacy guard development

The standard-library guard accepts a single text field at a time. It recognizes email addresses and some phone formats using regular expressions. It uses nearby cues and token structure for names, passwords, API tokens, financial references, and private identifiers. An NFC view and one UTF-8 percent-decoding pass map detections back to exact half-open Python code-point ranges in the original field. The guard keeps a fully masked credential and a supported institutional role address in a clearly published contact clause. CVEs, product versions, public references, and documentation addresses remain ordinary text unless their context makes them credential values or another supported sensitive type.

## Runtime contract

Use `sanitize(text)` before any disclosure. When `result.blocked` is true, `result.text` is `None`. The caller should withhold that field and handle the categorical issue, without logging the original. Detections contain offsets and categories, with no original substrings. `detect` and `redact` are lower-level functions. By themselves they do not enforce the validation result.

Overlaps are merged to remove the union, with a credential category taking priority over a coinciding email or name. Each replacement uses a category-specific placeholder. Within HTTP(S) URL value components, placeholders are percent-encoded. The guard verifies the URL origin, path segment count, and parameter names after editing. A sanitized link is suitable as an external-facing reference. Retain the original fixture or fetch URL only in a private, investigation-scoped source mapping. Use its opaque source ID to keep references stable.

The guard blocks recognised uncertainty, including malformed or nested percent encodings, unsupported control characters, sensitive URL parameter names, URL user information, ambiguous credential extents, incongruent edit plans, and residual supported detections. Post-redaction validation reapplies the local policy and verifies the edit plan. Complementary checks inspect structured credential assignments and search the output for surviving copies of removed passwords, tokens, and phone numbers. The latter check leaves context-dependent identifiers to occurrence-level classification. Unknown sensitive formats can still escape these checks.

## Supported scope and limitations

- The name rules rely on common role or attribution cues and capitalized multiword forms. Lowercase, unlabelled, single-token, and many mixed-script names can pass through. A public role address exception is a local wording rule and does not independently verify publication.
- Token, password, and reference detection depends on recognizable labels and syntax. Quote credentials containing spaces where possible. The guard can also handle a constrained unquoted password or passphrase assignment with a semicolon or line break boundary and recognizable credential characters. It withholds uncertain extents. Bare secrets, unsupported reference schemes, and some phone placements or international numbering styles can pass through.
- URL handling covers HTTP(S), common query and fragment assignments, and recognizable values within path segments. It does not interpret arbitrary data embedded in path labels, encoded structured blobs, application-specific URL syntax, HTML entities, or deliberate obfuscation. The validator conservatively blocks malformed UTF-8 and double-percent encoding it recognises.
- Validation is scoped to one field and the supported rules. It does not establish semantic confidentiality across fields, resolve aliases, or guarantee safety on real-world data.

## Evaluation

From the project root:

~~~powershell
.\.venv\Scripts\python.exe -B -m unittest benchmark.test_privacy_guard -v
.\.venv\Scripts\python.exe -B -m unittest benchmark.test_privacy_guard_robustness -v
.\.venv\Scripts\python.exe -B benchmark\offline_robin\test_privacy_scoring.py
.\.venv\Scripts\python.exe -B benchmark\compare_privacy_guards.py --write-report
~~~

The runtime guard has no dependency on Robin or benchmark labels. The development evaluator imports the independent gold matcher, counts exact typed span matches separately from output effectiveness, and records errors by record ID, field, and offset. A partial detection counts as a false positive for the prediction and a false negative for the original gold span. A redaction success requires a replacement covering the gold span plus absence in the independent output check. Blocked fields remain separate from confirmed redactions.

The comparison checks evidence spans separately from security facts. It reports an unchanged source field or a retained verbatim fact after case and punctuation normalization. It leaves edited sources with paraphrased fact targets unverified. This is a text-retention check and cannot verify whether the annotated claim is true. It does not measure summary accuracy.

The comparison reruns the SHA-256-verified Step 19 implementation and the current guard on the same pilot fields and separately authored robustness examples. The original Step 19 report and both Step 18 reports are verified before the comparison. Timings cover standalone sanitization of 169 preloaded fields, with three warmup batches per version and 24 paired batches in alternating order. The harness excludes fixture loading and metric computation from timing. These are local development timings. The development pilot and robustness examples are outside held-out evaluation, and the pilot's AI-assisted labels remain subject to independent human verification.
