# Build and verification report

## Delivered

- Python standard-library CLI (`analyze`, `demo`, `serve`) and loopback-only web UI.
- Eight fictional `.eml` fixtures using reserved `.example` / `.test` hosts and inert attachment bytes.
- Deterministic rules, default-redacted JSON/standalone HTML/ticket reports, architecture, rules catalog, analyst runbook, portfolio walkthrough, and fixture index.
- 24 refreshed demo reports (eight each JSON, HTML, ticket text) under `demo-reports/`.

## Environment

- Windows 11 x64, Python 3.14.6 (`MSC v.1944 64 bit (AMD64)`).
- Python 3.10+ is intended by the source/API choices; other versions were not run in this build.
- No dependency installation, elevated privileges, external reputation service, DNS query, or external network lookup was used.

## Commands and results

| Command | Result |
|---|---|
| `python -m compileall -q phishing_workbench tests` | Passed. |
| `python -m unittest discover -s tests -v` | 12 tests passed. |
| `python scripts/verify_acceptance.py` | PASS: 74 coordinator-owned CLI checks; script was not modified. |
| `python scripts/verify_adversarial.py` | PASS: 49 coordinator-owned parser/privacy checks; script was not modified. |
| `python scripts/verify_http.py` | PASS: 35 coordinator-owned real loopback HTTP checks; script was not modified. |
| `python -m phishing_workbench demo --output-dir demo-reports --overwrite` | Generated 24 reports for eight fixtures. |

The root-owned HTTP checks include home page headers/CSP, sample analysis, all three export routes, filter validation and rendering, malformed filters, Host/Origin/CSRF rejection, multipart upload with exact-token checks, pre-read size rejection, and server cleanup. Unit and adversarial tests patch DNS/network entry points to fail if analysis attempts them.

## Known limits

- Findings are heuristic observations, not proof; no verdict establishes safety.
- There is no DNS, URL reputation, public-suffix, mailbox, SPF/DKIM/DMARC validation, or external threat-intelligence integration.
- Analysis is bounded to 5 MiB, 200 MIME parts, 4,000-character text excerpts, 300 URL evidence items, and a limited header set. Opaque nested `message/rfc822` attachments are inventoried, but exact decoded size/hash are unavailable and are shown as unavailable.
- The browser uses plain standard-library HTTP on loopback; this is a local demonstration interface, not a production service. It stores no inbox or persistent upload.
- Only Python 3.14.6 on Windows 11 x64 was executed. Other Python versions and operating systems remain untested.
- No external mailbox data, live detections, certifications, or employer process claims are represented.
