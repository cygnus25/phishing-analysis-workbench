# Portfolio walkthrough

## Demonstration sequence

1. Start `python -m phishing_workbench serve --port 8766` and choose `benign.eml`. Point out the `no-obvious-indicators` verdict and explain that it does not mean safe.
2. Choose `credential_phishing.eml`. Walk through the Reply-To mismatch and conservative urgency phrase rule. Emphasize the caveat and independent verification action.
3. Choose `deceptive_href.eml`. Show that visible destination text is compared with the actual href host; no link is navigable or fetched.
4. Choose `risky_attachment.eml`. Show only safe filename, declared MIME type, byte count and digest. The workbench never opens or extracts payload bytes.
5. Use the severity filter, then export the redacted ticket. Explain input SHA-256 provenance and the report's coverage limits.

## Resume bullet

Built an offline Python email-triage workbench with bounded MIME parsing, deterministic explainable phishing indicators, privacy-redacted reporting, and a loopback-only web interface; verified CLI, parser edge cases, and local HTTP security flows with standard-library tests.

## Interview prompts

- Why is the verdict `no-obvious-indicators` rather than `safe`? The rules see only a bounded subset of evidence and cannot prove legitimacy.
- Why are `Authentication-Results` claims untrusted? A received message can contain an assertion; only trusted receiving-system processing can establish what checks were performed.
- Why no registrable-domain conclusion? There is no public-suffix dataset, so the rule reports exact-host differences without guessing domain boundaries.
- How are attachments handled? Metadata and hashes are computed in memory; payloads are not executed, opened, extracted, or offered for download.
- How does the local UI reduce exposure? It binds to loopback, validates Host and Origin, requires a generated CSRF token, applies CSP and nosniff, caps input, and does not store uploads.

## Honest scope

All sample domains and emails are fictional and use reserved example/test hosts. This project does not claim live threat detection, certification, external validation, or production incident-response suitability.
