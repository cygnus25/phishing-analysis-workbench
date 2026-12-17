# Analyst runbook

## When to use

Use this workbench to practice documenting email evidence from a saved `.eml` sample. It does not establish malicious intent or replace approved mail security tooling, incident response policy, or trusted receiving-system logs.

## Prerequisites

- Python 3.10 or newer; no packages or elevated permissions are needed.
- A fictional sample or a message whose handling is approved by your organization.
- A local report directory with enough space for generated text reports.

## Procedure

1. Start with the included fictional messages: `python -m phishing_workbench demo --output-dir demo-reports`.
2. Review the verdict, score explanation, rule IDs, observed evidence, caveats, and recommended actions. The score is not a probability.
3. Verify the sender and request through a known-good independent channel. For authentication results, use trusted receiving-system evidence, not the message's own `Authentication-Results` line.
4. Treat URLs as inert indicators. Do not paste them into a browser during review. This workbench does not fetch or check reputation.
5. Never open or extract an attachment from the report. Follow your organization's approved malware-handling process if deeper analysis is needed.
6. Share only a default-redacted report unless an approved procedure specifically requires raw data. Raw reports can contain personal or employer data.
7. Escalate suspected incidents through the organization's SOC or incident response procedure and preserve original evidence according to policy.

## Local UI lifecycle

Run `python -m phishing_workbench serve --port 8766`, use `http://127.0.0.1:8766/`, then stop the foreground process with Ctrl+C. The server is loopback-only and does not persist uploads. It rejects unapproved Host and Origin values, requires CSRF tokens for POSTs, and checks declared size before reading request bodies.

## Output handling and recovery

Outputs stay under the chosen report directory and use names derived from the input basename. The CLI refuses to replace existing files. Choose a new directory or deliberately pass `--overwrite`. If a report is incomplete, preserve the source email under approved controls, remove only the incomplete report set you created, and rerun after checking input size and MIME structure.

## Escalation

This repository has no organization-specific contacts. Use the SOC/on-call path and evidence retention process defined by your employer or training environment.
