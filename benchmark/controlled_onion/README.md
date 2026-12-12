# Step 33 researcher-controlled onion fixture

The service is staged locally for owner approval. The saved Tor configuration has `DisableNetwork 1`. The fixture server validates its input by default and binds a socket only with `--serve`. There is no onion hostname or enabled collection job.

## Proposed Windows setup

Use the existing Tor Browser distribution's `tor.exe` for a separate, foreground hosting process with its own configuration and runtime directories. Run the standard-library Python fixture server on IPv4 loopback `127.0.0.1:8765`. The hosting process maps exactly onion port 80 to that socket and has no SOCKS or control listener. The separate Tor Browser client will provide the existing SOCKS proxy on port 9150 for Robin. This setup requires no Docker, dependency installation, inbound firewall exception, router forwarding, or changes to Proton VPN or Tor Browser settings. [Tor Project onion-service setup](https://community.torproject.org/onion-services/setup/)

After approval, verify port 8765 is free and that the hosting state directory is private to the lab account. Start the fixture server with an exclusive Windows loopback bind. Verify that it owns the port and rejects off-route requests before enabling the separate hosting process. Read only the generated `hostname` field to populate the five exact measurement URLs. Keep the service's key files outside the page directory, out of version control, and out of shared or synced locations. Stop hosting Tor if the fixture listener disappears or changes owner. After the study, stop hosting Tor before stopping the fixture server. Anyone who obtains the onion address can request the synthetic pages, so use the address only for the approved study.

## Serving boundary

The handler preloads only five named, hash-checked HTML files into memory. Requests are served from an exact path map. There is no document root, request-time file lookup, directory listing, upload, form, asset load, or request logging. Unknown paths return 404. The client-side Privacy Guard is applied after retrieval, so every fixture asset must already be safe to publish. All simulated passwords, credentials, tokens, identifiers, and contacts in these files are invented and nonfunctional. The email uses `example.invalid`, and the exercise address is in the TEST-NET-1 range.

## Measurement

After a local URL and isolation check, approve each exact onion URL and make one GET per page in each of three rounds. Round 1 establishes the start time. Rounds 2 and 3 follow at +30 and +60 minutes. The plan rotates the page order and caps the total at 15 sequential attempts, with at least 30 seconds between starts. Redirects end attempts and retries stay disabled. Verify the existing Tor-only client restrictions and owner approval before collecting.

Use Robin's `get_over_tor`, `read_capped`, `decode_capped`, and `extract_page_text` for collection. Score the extracted text in memory, then apply the frozen `sanitize` function locally and score that output against the same fixture labels. The two observations use one response. There is no search engine, model call, pivot, or investigation store in this comparison. The [study plan](study_plan.json) defines the expected facts and synthetic values separately from the guard. The repeated Debian fact tests duplicate counting both across pages and across rounds.

Save only measurement metadata. Record HTTP status, availability, time to response headers, fact IDs observed before and after protection, repeated fact IDs, detected and residual synthetic entity counts, substitutions, withheld pages, and evidence preservation. Separate request failures, missed labels, and withholding. Do not count a withheld page as a redaction. Keep unavailable measurements blank and report processing overhead separately from Tor latency. The study measures live Tor transport to one controlled host and privacy behavior on synthetic content.
