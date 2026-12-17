# Phishing Email Analysis Workbench

An offline, explainable email triage portfolio project for practicing SOC investigation. It parses bounded `.eml` files, records evidence, applies deterministic rules, and produces a cautious verdict. A finding is not proof of malicious intent, and `no-obvious-indicators` never means safe.

## Quick start

Uses only the Python standard library. Python 3.10+ is intended; this build was verified with Python 3.14.6 on Windows 11 x64. From this directory:

```powershell
python -m phishing_workbench --help
python -m phishing_workbench demo --output-dir fresh-demo-output
python -m phishing_workbench serve --port 8766
```

Open `http://127.0.0.1:8766/`. The server binds to loopback, runs only while the command is active, and keeps no email inbox or uploaded file. Use the fictional samples for demonstrations. Do not submit personal or employer mail unless policy approves it.

To analyze a message with the CLI:

```powershell
python -m phishing_workbench analyze .\fixtures\credential_phishing.eml --output-dir .\reports
```

The CLI writes JSON, standalone HTML, and ticket text. Existing output files are refused; use a new directory or pass `--overwrite` when replacement is intended. Reports redact by default. `--raw` opts into potentially private content and adds a warning to each report. The `demo` command emits all three formats for each of eight fictional messages.

## What it shows

- Header values and duplicate headers, parser defects, bounded text excerpts, and Received hops.
- URLs found in text and HTML hrefs, shown as inert defanged text; no URL is fetched or opened.
- Attachment name, declared MIME type, decoded byte count, SHA-256, and risk indicators. Payloads are never executed, opened, extracted, or downloadable.
- Stable rule IDs, severity, evidence, caveat, recommended action, transparent heuristic score, and manual verification guidance.
- Local evidence sections, severity filtering, and JSON, standalone HTML, and ticket exports.

For design and operations see [architecture](docs/architecture.md), [analyst runbook](docs/analyst-runbook.md), [rule catalog](docs/rules-catalog.md), and [portfolio walkthrough](docs/portfolio-walkthrough.md). Fixture intent is documented in [fixtures/README.md](fixtures/README.md).

## Verification

Run the worker-owned suite and coordinator-owned black-box acceptance scripts:

```powershell
python -m unittest discover -s tests -v
python scripts/verify_acceptance.py
python scripts/verify_adversarial.py
python scripts/verify_http.py
```

See [BUILD_REPORT.md](BUILD_REPORT.md) for the recorded environment, exact commands, results, and limits.
