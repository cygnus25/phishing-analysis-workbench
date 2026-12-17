# Architecture

## Context and goals

This is a local training tool for entry-level SOC analysts. It accepts RFC 5322 `.eml` input and turns it into bounded evidence, deterministic findings, and a report that explains both its limits and the analyst's next steps. It has no reputation service, DNS, mailbox integration, machine learning, network access, or persistent email store.

## Components and data flow

```mermaid
flowchart LR
  A[CLI or loopback UI] --> B[Bounded MIME parser]
  B --> C[Evidence model]
  C --> D[Deterministic rules]
  D --> E[Verdict and limitations]
  E --> F[Default-redacted report]
  F --> G[JSON / standalone HTML / ticket]
  A --> H[Loopback transport]
  H --> B
```

- `phishing_workbench/parser.py` caps raw input at 5 MiB and MIME traversal at 200 parts. It extracts headers, short text excerpts, visible HTML text, URL facts, and attachment metadata. It never renders original HTML or writes attachment bytes.
- `rules.py` contains stable rule IDs and static explanations. The score sums fixed weights; it is a triage aid, not a probability.
- `reports.py` emits redacted-by-default representations. Raw reports require the CLI `--raw` option and include an explicit private-data warning.
- `cli.py` provides `analyze` and `demo`. `web.py` provides a standard-library HTTP server bound to `127.0.0.1`, with same-origin checks and an unpredictable CSRF token.

## Decisions and trade-offs

- No public-suffix data is bundled. Rules compare exact hosts and do not claim to identify a registrable or malicious domain.
- URL and email indicators are plain text, not links. The UI applies HTML escaping, CSP, and `nosniff` headers.
- The browser's immediate analysis view displays escaped submitted headers and text locally for that response; it does not render original HTML. Filter submissions and exports use the redacted report. The CLI never stores input.
- Attachment payloads are decoded only in memory to measure size and hash bytes. No open, extract, execute, or download operation exists.
- Redaction favors privacy over full reconstruction: subject/body, display names, filenames, message identifiers, Received values, URL paths/query and IP literals are omitted or masked. Input SHA-256 remains for provenance.

## Trust boundaries

Every email field, header, MIME name, and body is untrusted. `Authentication-Results` values are preserved only as untrusted claims in raw mode; default output keeps allowlisted SPF/DKIM/DMARC status tokens with an untrusted label. Received headers are evidence supplied by the message and are not validated. No authenticated verdict is produced.
