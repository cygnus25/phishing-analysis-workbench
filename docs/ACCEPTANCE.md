# Independent acceptance

Status: independently verified. Coordinator-owned; results below were executed against the implementation.

## Results

- `python -m unittest discover -s tests -v`: 12 tests passed.
- `python scripts/verify_acceptance.py`: 74 CLI acceptance checks passed.
- `python scripts/verify_adversarial.py`: 49 adversarial acceptance checks passed.
- `python scripts/verify_http.py`: 35 real-loopback HTTP acceptance checks passed.
- Total independent assertions: 158. These are assertions, not 158 separate unit tests.
- Eight fictional fixtures generate 24 JSON/HTML/ticket report artifacts.
- Root launched the documented CLI server, and GET `/` returned HTTP 200 on loopback port 8766.
- Refreshed the owned server to load final code, then tested the exact running process: GET `/` and POST `/sample` returned HTTP 200; `deceptive_href.eml` displayed URL-001 and the escaped local evidence view.
- Orca browser tab creation succeeded, but the subsequent snapshot failed with `runtime_unavailable`; visual browser QA is not claimed. HTTP behavior was tested directly.

Earlier review failures were reproduced and fixed: displayed-link mismatches, empty/image anchors, Received/authentication free-text leaks, IPv6 masking, octet-stream risky extensions, nested message attachment inventory, CSS template braces, double-read POST handling, exact multipart token matching, report-set collision preflight, and malformed filter payloads.

## Reproduce

```powershell
cd <repo-root>
python -m unittest discover -s tests -v
python scripts/verify_acceptance.py
python scripts/verify_adversarial.py
python scripts/verify_http.py
python -m phishing_workbench serve --port 8766
```

Open `http://127.0.0.1:8766/`. Stop a foreground server with Ctrl+C before starting another on the same port.

## Limits

Verified on Windows with Python 3.14.6; other Python versions and operating systems were not executed. This is a fictional training workbench, not production mail security software. Exact-host heuristics, bounded excerpts, and untrusted authentication assertions cannot establish that mail is safe. Redaction intentionally retains domains, fixed rule semantics, declared MIME types and hashes; review reports before sharing, and do not treat redaction as guaranteed anonymization. Raw mode contains private evidence. Opaque nested-message attachments are inventoried without pretending to hash original attachment bytes when unavailable.

## Checks

1. Run worker unit suite and record actual test counts and runtime.
2. Run CLI help, single benign analysis, and all fictional demo examples in fresh Python processes.
3. Inspect schemas, verdict/evidence caveats and standalone exports; no safe verdict, no verified authentication inferred from mail headers.
4. Analyze synthetic private data and adversarial HTML with filenames, URL path/query/credentials, IPv4/IPv6, names and identifiers. Search every default export for leaks; verify explicit raw opt-in separately.
5. Exercise malformed URLs/MIME, over-limit input, nested attached mail, output collisions and parser limitations.
6. Start a temporary loopback server, test sample and email upload workflows, report formats, Host/Origin/CSRF rejection, and early oversized-body rejection. Always stop the owned server.
7. Inspect implementation for network calls, rendered untrusted HTML, attachment execution/extraction, remote assets and arbitrary filesystem routes.
8. Verify documented quick start and update Obsidian with results and remaining limitations.

## Environment

- Windows, installed Python 3.14.6.
- Application worker: Orca dispatch `ctx_3fa1d0304941`, task `task_4feac1c4a696`, run `run_8ac1bd8891c8`.
- Requested and effective worker model: GPT-6 Luna, high reasoning.

No real mailbox or suspicious live infrastructure is needed for these tests.
