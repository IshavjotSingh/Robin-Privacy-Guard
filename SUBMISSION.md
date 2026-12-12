# University submission checklist

Use this as an inclusion list. Keep the working directory intact and copy the selected files into the submission.

## Include

| Material | Paths or references |
| --- | --- |
| Project guide and checklist | `README.md`, `SUBMISSION.md` |
| Project source | `src/`, including the frozen guard and adapter and the three legacy baseline scripts |
| Environment and upstream | `requirements-robin-lock.txt`, the Robin repository URL and pinned commit in the README, and `benchmark/offline_robin/step12.json` |
| Legacy baseline input | `data/synthetic/synthetic_dataset.csv` |
| Pilot data and verification | `benchmark/v1/`, the pilot builder and validator, and the related guard and validator tests in `benchmark/` |
| Offline evaluation code | `benchmark/offline_robin/`, `benchmark/expanded/` source, protocol, custody and approval records, and `benchmark/guard_reference/` |
| Expanded synthetic inputs | `benchmark/expanded/v1/`, including schemas, manifest, development and validation labels, and held-out inputs |
| Supporting offline results | `benchmark/results/` for the pilot, and `benchmark/expanded/preparation/reports/` for the frozen expanded runs and historical comparisons |
| Controlled live methods | `benchmark/controlled_onion/` contains `pages/`, `study_plan.json`, `torrc.staged`, `serve_fixtures.py`, `Run-Hosting.ps1`, `Invoke-LiveStudy.ps1`, `capture_live_round.py`, and `score_live_study.py`. Include `controlled_tor.py`, `Invoke-ControlledTor.ps1`, and `test_controlled_tor.py` from `benchmark/live_robin/`. |
| Controlled live results | `benchmark/controlled_onion/step35_summary.csv` and the privacy-screened live tables and figures in `reports/final_results/` |
| Main figures and evidence | The entire `reports/final_results/` folder, including `verification.json` |

For a full offline replay package, include each path in `benchmark/expanded/protocol_freeze.json` and every archived file named in `step26_snapshot.json` and `step27_freeze.json`. Keep their paths and bytes intact. Byte-preserving copies matter for the hashes, so avoid newline conversion. Some provenance links in the final results README point to the local audit sources named below. The exported tables and figures contain the submission data.

## Exclude

- `.venv/`, environment files such as `.env`, local tool state, API configuration and credentials. Rebuild the environment from the dependency lock.
- The local `robin/` checkout and its `.git/` metadata. The pinned upstream commit supplies the source for a separate replay checkout.
- `benchmark/controlled_onion/run/` in full, including Tor identity keys, process state, run logs, and consumed approval files. Keep the Tor Browser profile and VPN configuration out of the archive.
- Local records containing the researcher-controlled hostname, including `step34_scope.json`, `step34_connectivity.json`, `step35_results.json`, and `step35_results.csv` in `benchmark/controlled_onion/`. Use the final results tables and Step 35 summary CSV for submission. The detailed originals remain available locally for audit.
- Historical live connectivity metadata and endpoint approval or configuration files under `benchmark/live_robin/` unless needed as a separately reviewed audit appendix. The final README records the independent-site permission outcome. The Step 32 log is optional provenance.
- Raw request or prompt captures, unrelated personal files, `logs/`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, and other caches.
- Temporary plotting files such as `reports/.step36_preview.png` and `reports/.step36_mpl_cache/`. The derived legacy tables under `data/sanitized/` and top-level `results/` are optional if the baseline phase needs its own appendix.

## Before submitting

1. Check the copied archive against the inclusion and exclusion lists. Inspect filenames and the archived copies for secret material without opening local key files.
2. Open the final README and the six figures. Confirm the report distinguishes offline workflow exposure from live Tor retrieval and local sanitization.
3. Keep availability claims to the controlled evidence. The held-out annotations await independent human review. The independent-site study sent zero requests.
4. Rehearse the offline demonstration in the main README. Use the saved figures as the presentation fallback.
