# Phishing Email Analysis Workbench

An offline, zero-dependency Python CLI and loopback web UI for practicing explainable SOC email triage. It parses bounded `.eml` files, extracts inert evidence, applies deterministic heuristic rules, and generates default-redacted reports without network access, payload execution, or persistent storage.

![Phishing Email Analysis Workbench: 170 verified checks and bounded offline rule engine](assets/phishing-workbench-overview.jpg)

> [!IMPORTANT]
> Findings are deterministic heuristic observations, not proof of malicious intent, and `no-obvious-indicators` never means a message is safe. No DNS lookups, reputation checks, or SPF/DKIM/DMARC cryptographic validations are performed.

## Key Capabilities

- **Bounded MIME & Header Parsing**: Caps raw input at 5 MiB and traversal at 200 MIME parts; surfaces header values, duplicate headers, `Received` hops, parser defects, and 4,000-character text excerpts.
- **Inert URL Inspection**: Extracts up to 300 URL evidence items from text and HTML `href` attributes as defanged plain text—no URL is ever fetched, resolved, or clickable.
- **Safe Attachment Inventory**: Measures decoded byte counts and SHA-256 digests in memory alongside declared MIME types and extension checks; payloads are never opened, extracted, executed, or downloadable.
- **Deterministic Rule Engine**: Evaluates 14 stable rules (`HDR-*`, `URL-*`, `ATT-*`, `AUTH-001`, `LANG-001`, `PARSE-001`) with severity weights, caveats, and manual verification guidance.
- **Privacy-First Reporting**: Outputs JSON, standalone HTML, and ticket-ready text redacted by default, with an explicit `--raw` opt-in that injects a private-data warning.

## Pipeline Architecture

```mermaid
flowchart LR
  A[CLI or Loopback UI] --> B[Bounded MIME Parser]
  B --> C[Evidence Model]
  C --> D[Deterministic Rules]
  D --> E[Verdict & Limitations]
  E --> F[Default-Redacted Report]
  F --> G[JSON / Standalone HTML / Ticket]
```

See [docs/architecture.md](docs/architecture.md) for trust boundaries, redaction rules, and design trade-offs.

## Quick Start

Requires Python 3.10+ using only the standard library (no external packages or `pip install` needed).

```powershell
# 1. Inspect available CLI commands
python -m phishing_workbench --help

# 2. Generate JSON, HTML, and ticket reports for all 8 fictional fixtures
python -m phishing_workbench demo --output-dir fresh-demo-output

# 3. Analyze a single .eml file (redacted by default)
python -m phishing_workbench analyze ./fixtures/credential_phishing.eml --output-dir ./reports

# 4. Launch the loopback-only web UI at http://127.0.0.1:8766/
python -m phishing_workbench serve --port 8766
```

> [!WARNING]
> The server binds exclusively to `127.0.0.1`, holds no inbox or uploaded files on disk, and runs only while the command is active. Use the included fictional `.eml` samples for demonstrations—do not submit personal or employer mail unless your security policy approves it.

## CLI Reference

| Command | Purpose | Key Options |
|---|---|---|
| `analyze <path>` | Analyze a single `.eml` file and write reports | `--output-dir` (default `reports`), `--format` (`json`, `html`, `ticket`, `all`), `--raw`, `--overwrite` |
| `demo` | Run triage across all 8 fixtures in `fixtures/` | `--output-dir` (default `demo-reports`), `--raw`, `--overwrite` |
| `serve` | Start the local-only HTTP triage interface | `--port` (default `8766`) |

Existing report files are never overwritten unless `--overwrite` is passed explicitly.

## Repository Layout

| Path | Contents |
|---|---|
| `phishing_workbench/` | Core package: `cli.py`, `core.py`, `parser.py`, `rules.py`, `reports.py`, `web.py` |
| `fixtures/` | 8 fictional `.eml` training samples using `.example`/`.test` domains ([fixtures/README.md](fixtures/README.md)) |
| `demo-reports/` | 24 pre-generated JSON, HTML, and ticket reports (3 per fixture) |
| `docs/` | [architecture.md](docs/architecture.md), [rules-catalog.md](docs/rules-catalog.md), [analyst-runbook.md](docs/analyst-runbook.md), [portfolio-walkthrough.md](docs/portfolio-walkthrough.md), [PRD.md](docs/PRD.md), [ACCEPTANCE.md](docs/ACCEPTANCE.md) |
| `scripts/` | Black-box acceptance, adversarial parser/privacy, and HTTP verification suites |
| `tests/` | Unit test suite (`test_workbench.py`) |
| `.github/workflows/ci.yml` | GitHub Actions CI matrix running on Python `3.11` and `3.13` (`ubuntu-latest`) |

## Verification

Run the unit tests and black-box verification scripts directly from the repository root:

```powershell
python -m compileall -q phishing_workbench tests
python -m unittest discover -s tests -v
python scripts/verify_acceptance.py
python scripts/verify_adversarial.py
python scripts/verify_http.py
```

Recorded verification results (verified on Python 3.14.6 / Windows 11 x64 in [BUILD_REPORT.md](BUILD_REPORT.md); also enforced in CI across Python 3.11 and 3.13):

| Check | Recorded Result |
|---|---|
| `python -m compileall -q phishing_workbench tests` | Passed |
| `python -m unittest discover -s tests -v` | 12 unit tests passed (patches DNS/network entry points to fail if invoked) |
| `python scripts/verify_acceptance.py` | 74 CLI acceptance checks passed |
| `python scripts/verify_adversarial.py` | 49 parser and privacy checks passed |
| `python scripts/verify_http.py` | 35 loopback HTTP, CSP, Host/Origin/CSRF, and upload checks passed |
