# Rule catalog

Rules are deterministic indicators, not proof. High/medium/low/info labels express triage priority, not a calibrated likelihood. The weights are high=3, medium=2, low=1, info=0.

| ID | Severity | Observation | Caveat / next step |
|---|---|---|---|
| HDR-001 | medium | Sender and Reply-To domains differ | Confirm the destination through a known-good channel. |
| URL-001 | high | Visible link text host differs from href host | Do not open it; confirm the expected destination independently. |
| URL-002 | medium | URL host is an IP literal | Treat the address as unverified evidence. |
| URL-003 | medium | Host contains a punycode label | Carefully compare the internationalized name with the expected domain. |
| URL-004 | high | URL contains user information/credentials | Do not follow it; inspect only through approved tooling. |
| URL-005 | high | URL uses a non-HTTP or active-content scheme | Keep it inert and investigate context. |
| URL-006 | low | Message text and URL include differing exact hosts | Exact-host comparison only; no public-suffix or malicious-domain claim. |
| ATT-001 | high | Attachment type or extension suggests executable/script/macro content | Never open it from this tool; use approved malware handling. |
| ATT-002 | medium | Declared MIME type conflicts with selected extension | Verify in an isolated approved workflow. |
| ATT-003 | medium | Filename uses a deceptive double extension | Filename is a clue, not payload validation. |
| AUTH-001 | info | Authentication-Results header exists | Sender-supplied claims are untrusted and are not validated. |
| LANG-001 | medium | Conservative urgency or credential language match | Language alone does not establish malicious intent. |
| HDR-002 | info | Duplicate key headers exist | Review receiving-system interpretation. |
| PARSE-001 | low | Parser reports MIME defects | Malformation is not proof of intent. |

The tool does not infer authentication failure from a missing header, perform cryptographic validation, compare DMARC alignment, resolve DNS, or determine a registrable domain. Parser defects and coverage bounds are included in every report.
