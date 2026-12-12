Robin Privacy Guard
INSE 6120 – Cryptographic Protocols & Network Security
Concordia University
About our project
We started this project by looking at how Robin, an open-source dark web OSINT tool, processes information during an investigation. We noticed that sensitive information collected from webpages could be passed to model and search interfaces along with useful security information.

To address this problem, we developed a local Privacy Guard that detects and redacts information such as private emails, phone numbers, passwords, API tokens and private identifiers. We also added a mechanism that temporarily tracks detected values in memory to help prevent them from appearing again in later processing. Our local review utilities allow original detections to be inspected during a run. We did not implement permanent storage of extracted sensitive values.

We integrated these features through a separate adapter without changing Robin's original source code.
Main files
File or folder	Description
src/privacy_guard.py	Sensitive data detection, redaction and validation
src/robin_integration.py	Robin integration and temporary sensitive data tracking
benchmark/expanded/	Synthetic benchmark and offline evaluation
benchmark/controlled_onion/	Controlled live Tor experiment
benchmark/experiment_c/	Independent public onion page experiment and local review
benchmark/experiment_d/	Historical metadata experiment
reports/final_results/	Saved results, CSV files and graphs
requirements-robin-lock.txt	Python dependency versions
How to try the Privacy Guard
We developed the project on Windows 11 using Python 3.13 and PowerShell. Extract the ZIP and open PowerShell in the extracted project folder. With Python installed, run this simple offline example:
python -c "from src.privacy_guard import sanitize; print(sanitize('Password: DemoPass123! | CVE-2024-3094').text)"
Expected output:
Password: [REDACTED_PASSWORD] | CVE-2024-3094
The example uses a fictional password and shows how the guard hides a sensitive value while keeping a public vulnerability reference.

For the full offline integration tests, obtain Robin separately in the robin/ folder at commit b5d4f5f509fac39d65d3a28fd1d78b56efbeeaf4. Create a Python 3.13.17 virtual environment named .venv and install the dependencies from requirements-robin-lock.txt. From an administrator PowerShell session, run:
& .\benchmark\offline_robin\Invoke-Step12.ps1 -Suite RobinIntegrationTests
The offline tests use scripted model responses and do not require an external AI account or Tor connection. The launchers may need local configuration on a different machine. See START_HERE.md and the experiment-specific documentation for further details. The historical metadata experiment requires the separately available Dizzy dataset.
What we achieved
We carried out four experiments:
- Experiment A: On 200 held-out synthetic investigations, monitored boundary exposures decreased from 501 to 86 (82.83%). Precision was 98.68%, recall was 78.42%, and all 265 labelled security evidence observations were preserved.
- Experiment B: All 15 requests to our controlled onion service succeeded. The guard detected 27 labelled sensitive occurrences, redacted 21 and withheld three pages containing the remaining six.
- Experiment C: We successfully retrieved and processed one public Tor Project onion documentation page, preserving both selected evidence observations.
- Experiment D: We processed 39 historical metadata records and preserved all 234 evaluated fields. We did not evaluate original webpage content.
Limitations
The Privacy Guard did not detect every sensitive value, especially certain passwords and financial references. The offline evaluation used scripted models rather than external AI services. Our live measurements were limited in scope, so the results should not be interpreted as a guarantee of protection in real investigations.

We used fictional sensitive data for controlled testing and restricted live collection to selected public or researcher-controlled content. Private Tor keys, runtime files and the local Python environment are not included in the submission. Live experiments should not be replayed without fresh permission review and configuration.

The final project report is submitted separately as a PDF. The saved results in this archive can be reviewed without rerunning any live experiments.