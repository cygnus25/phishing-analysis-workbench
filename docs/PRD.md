---
title: Phishing Email Analysis Workbench
status: implemented-and-verified
created: 2026-09-30
---

# Product requirements

## Outcome and audience

An offline, explainable email-triage portfolio project for entry-level cybersecurity/SOC analysts. Import an email, examine evidence, produce a defensible verdict and investigation report. A heuristic finding is not proof of malicious intent. No machine-learning, live reputation services, mailbox access, or simulated attack delivery in v1.

Delivered and independently verified on 2026-09-30. Evidence: [acceptance results](ACCEPTANCE.md) and [worker build report](../BUILD_REPORT.md).

## Delivery

Python standard library, runnable on this Windows machine without dependency installation. Provide a CLI and a polished loopback-only web interface. Keep parsing, rules, report generation, and transport separate. Main coordinator owns this PRD, independent acceptance checks, and Obsidian integration; GPT-6 Luna high worker owns application code, unit tests, fixtures, and other documentation.

## Functional requirements

1. Read bounded .eml bytes with Python email parser. Show subject, sender, reply-to, return-path, date, message ID, Received hops, duplicate headers, parser defects, plain-text excerpt, and safely rendered HTML-derived text. Missing or malformed fields must not crash or imply legitimacy.
2. Extract URLs from text and HTML href attributes without fetching anything. Preserve original evidence in opt-in raw reports, default to defanged visible URLs; identify display/href mismatch, IP literal hosts, punycode, credential-bearing URLs, and suspicious schemes. Use robust URL parsing. Without a public suffix dataset, do not pretend to know registrable domains: distinguish exact host mismatch from confirmed malicious domain.
3. Inventory MIME attachments: safe display name, MIME type, decoded size, SHA-256 when available, extension mismatch/double extension, executable/script/macro-capable types. Never execute, open, extract to disk, or provide downloads of attachment payloads.
4. Explain deterministic findings with stable rule ID, severity, observed evidence, caveat, and recommended action. Detect sender/reply-to domain mismatch and suspicious urgency/credential language conservatively. Authentication-Results headers are untrusted assertions; show SPF/DKIM/DMARC claims but never validate or trust them as authentication, nor infer failure from absence.
5. Verdicts: suspicious / needs-review / no-obvious-indicators, never safe. Score is transparent heuristic triage, not a probability. Every report includes parser/coverage limitations and manual verification/escalation guidance.
6. Local UI: upload .eml or choose fictional sample, evidence sections, finding filters, verdict summary, export JSON/standalone HTML/ticket text. CLI supports analyze and batch demo generation with clear help and error codes.
7. At least eight fictional fixtures: benign, credential phishing, reply-to mismatch, deceptive href, risky attachment, authentication-header spoofing, malformed email, international-domain case. Use reserved .example/.test hosts and inert attachment bytes. Include expected finding explanations.
8. Default report redaction masks mailbox local parts, identifiers, IP evidence, message text and subjects where they may contain private data; retain useful domain/rule semantics. Raw export is explicit and warns about private data. Redact across nested findings, attachment filenames, URL paths/query/credentials, and text/HTML/ticket outputs. Retain input SHA-256 for provenance. UI may show submitted content locally but warn against real employer/personal mail; never persist original mail by default.

## Safety and robustness

- Fully offline analysis: no network requests, DNS lookups, external assets/fonts/CDNs, browser navigation to extracted URLs, remote images, or automatic attachment opening.
- Treat every input field and email body as untrusted. HTML-escape in UI and reports, do not render email HTML, make indicators inert text, add restrictive CSP and nosniff headers.
- Bind web server to 127.0.0.1 only. Validate Host and browser Origin for POSTs; protect state-changing requests from cross-site submission using a generated CSRF token. No directory browsing or arbitrary filesystem path API. Cap input at 5 MiB, MIME parts and excerpt/evidence length; bounded output and graceful malformed-input responses. Reject over-limit requests before reading their payloads.
- No external upload, telemetry, stored email inbox, credentials, admin privileges, persistent services, or security-setting changes. Use safe output filenames and refuse report overwrite unless explicitly requested. Keep outputs within the chosen report directory. Never use supplied attachment names as filesystem paths.

## Observable acceptance

- Automated tests cover all fixtures, header variants/duplicates, URL parsing, malicious HTML/name escaping, attachment metadata, malformed MIME, input/part bounds, redaction in every format, authentication trust caveat, no network behavior, and report collision handling.
- Integration checks exercise CLI fresh-process invocation, demo batch outputs, real loopback HTTP upload/sample/report routes, CSRF/Origin/Host rejection, body bounds, and server cleanup. Root independently executes acceptance scenarios and tests.
- README quick start works exactly on installed Python; architecture, analyst runbook, rules catalog, limitations, resume bullet and interview walkthrough exist. A BUILD_REPORT records actual counts/environment and untested scope; no invented live detections or certification claims.
- Complete project and PRD are linked in the existing Obsidian portfolio/index/project state notes after verification.

## Definition of done

App and fixtures run locally, verification passes, known limitations are honest, sample outputs are ready to demonstrate, supervised worker settles explicitly, and project/KB logs contain reproducible evidence.
