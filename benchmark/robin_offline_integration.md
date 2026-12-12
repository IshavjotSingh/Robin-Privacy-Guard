# Five-investigation Robin privacy integration

Run from the project root using the existing verified launcher:

~~~powershell
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite RobinIntegration
~~~

The suite runs authored integration tests and a paired replay of only pilot-009, pilot-014, pilot-028, pilot-037, and pilot-038. The capture worker blocks access to annotation and authoring files. It passes in-memory traces to a separate scoring worker that verifies fixture and annotation hashes and uses the existing independent gold matcher. Its CSV and JSON contain counts, status codes, scoped source IDs, and annotation IDs. They omit raw inputs, model messages, and model replies.

## Adapter boundaries

- The adapter sanitizes the original query before Robin can use it for refinement or for its native refinement fallback. It checks the model's refined output and the argument at the injected search boundary. An unusable query blocks the corresponding call.
- Search results use guarded titles and synthetic alias URLs in Robin. The adapter keeps private mappings among original URLs, guard-checked display variants, and investigation-scoped model aliases. The injected scraper receives the original destination from that mapping. It receives only destinations selected by Robin. Any content returned from an unknown destination is withheld.
- Scraped pages and custom instructions are guarded before Robin assembles summary and pivot prompts. Every model-visible HTTP(S) link in adapter-owned input fields is replaced by an alias. If a withheld page leaves no usable text, Robin's normal \`nothing_readable\` status stops summary and pivots.
- The follow-up caller guards the question and each history turn before using Robin's follow-up context builder and prompt. Withheld history is omitted. A question that cannot be used cancels the follow-up call.
- The wrapper checks rendered messages for remaining internal URLs and previously redacted literals. For a private identifier that also has an explicit public occurrence in the input, the public contextual occurrence is allowed. Generated responses are checked before release. Robin parses pivot JSON locally and each decoded suggestion is guarded before its release. A previously removed value that reappears without an allowed public context causes withholding.
- The adapter uses guarded, completed replies and disables persistence. Raw tokens are never streamed to a caller. Logging is suppressed and restored during the protected call in an isolated, single-run worker. Injected backend exceptions are replaced by fixed diagnostics. Robin still receives a sanitized 429 signal for its built-in filtering retry.

## Interpreting the paired report

Redactions, aliases, withheld fields, and blocked calls are local action events. The independent scorer measures what actually reached the recording model or search spy and tracks output exposures separately. When a standard exposure disappears at a reached boundary, it may be due to a replacement, alias, or withheld individual field. A boundary made unavailable by upstream withholding gets its own count and earns no redaction credit. Paired evidence retention uses the evidence observed in standard Robin, so evidence lost at a skipped boundary would count as a utility loss.

Alias URLs preserve source association but remove model access to source host, path, and URL-based indicators. They can also weaken URL-specific searches and ranking. Suppressed diagnostics and streaming are additional tradeoffs. The string checks cover supported patterns and previously seen values. They cannot guarantee detection of unknown identities, obfuscated text, new unlabelled model inventions, or information that becomes sensitive across fields. The adapter is limited to the approved injected offline workflow. The pilot annotations were AI-assisted and remain subject to independent human verification.
