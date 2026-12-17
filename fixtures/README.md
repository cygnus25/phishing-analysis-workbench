# Fictional sample index

All eight samples are invented training data. Domains use `.example` or `.test`; attachment bytes are inert text. Expected findings explain which behavior is illustrated, not an assertion that the message is malicious.

| File | Expected observations |
|---|---|
| `benign.eml` | No obvious rule indicators; still not a safe verdict. |
| `credential_phishing.eml` | Sender/Reply-To mismatch and urgency/credential language. |
| `reply_to_mismatch.eml` | Sender and Reply-To domains differ. |
| `deceptive_href.eml` | Visible link host differs from the href destination. |
| `risky_attachment.eml` | Executable-like MIME and deceptive double extension; inert bytes only. |
| `authentication_spoof.eml` | Untrusted Authentication-Results claims are present. |
| `malformed.eml` | Deliberately incomplete MIME structure for parser-defect review. |
| `international_domain.eml` | Punycode URL host for careful internationalized-domain review. |
