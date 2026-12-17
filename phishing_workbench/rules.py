"""Stable, deterministic, explainable heuristic rules."""
from email.utils import parseaddr
import re

RULES = [
 ("HDR-001", "medium", "Sender and reply-to domains differ", "Verify the reply destination through a known-good channel."),
 ("URL-001", "high", "Visible link text and destination host differ", "Inspect the destination without opening it; confirm with the purported organization."),
 ("URL-002", "medium", "URL contains an IP literal host", "Treat the IP destination as unverified and investigate its context."),
 ("URL-003", "medium", "URL uses a punycode host", "Compare the displayed internationalized name carefully with the genuine domain."),
 ("URL-004", "high", "URL includes embedded credentials", "Do not follow this URL; investigate its construction."),
 ("URL-005", "high", "URL uses a non-web or active-content scheme", "Do not open it. Treat the scheme as inert evidence."),
 ("URL-006", "low", "Text mentions a URL host that differs from its exact link host", "An exact host difference is evidence only; no public-suffix database is used."),
 ("ATT-001", "high", "Attachment type or filename indicates executable or macro-capable content", "Do not open or extract the attachment; follow your organization's malware handling process."),
 ("ATT-002", "medium", "Attachment filename extension and declared MIME type disagree", "Verify the actual file type in an isolated approved workflow."),
 ("ATT-003", "medium", "Attachment uses a deceptive double extension", "Treat the name as suspicious; payloads are never opened by this workbench."),
 ("AUTH-001", "info", "Authentication-Results contains untrusted sender-supplied claims", "Validate authentication results from trusted receiving-system logs; this header alone proves nothing."),
 ("LANG-001", "medium", "Message contains urgency or credential-request language", "Verify the request independently; this language alone does not establish malicious intent."),
 ("HDR-002", "info", "Message contains duplicate key headers", "Review raw message handling and receiving-system interpretation."),
 ("PARSE-001", "low", "Parser reported malformed or unusual MIME structure", "Review with a trusted mail client or specialist parser; malformed data is not proof of intent."),
]

def _domain(addr):
    _, address = parseaddr(addr or "")
    return address.rsplit("@", 1)[-1].lower().rstrip(".") if "@" in address else ""

def evaluate(data):
    findings = []
    def add(rule_id, evidence):
        definition = next(x for x in RULES if x[0] == rule_id)
        findings.append({"rule_id": rule_id, "severity": definition[1], "title": definition[2], "evidence": evidence[:1000], "caveat": "Heuristic observation; it is not proof of malicious intent.", "recommended_action": definition[3]})
    senders = [x["address"] for x in data["sender_addresses"] if x["address"]]
    replies = [x["address"] for x in data["reply_to_addresses"] if x["address"]]
    if senders and replies and any(_domain(a) != _domain(b) for a in senders for b in replies): add("HDR-001", "Sender domain differs from Reply-To domain.")
    if data["display_href_mismatches"]: add("URL-001", "Visible link text host conflicts with destination host.")
    for u in data["urls"]:
        if u["ip_literal"]: add("URL-002", "URL host is an IP literal; the address is untrusted input.")
        if u["punycode"]: add("URL-003", "URL host includes an internationalized punycode label.")
        if u["credentials"]: add("URL-004", "URL includes embedded user information; value withheld by default.")
        if u["suspicious_scheme"]: add("URL-005", u["scheme"])
    body = (data["body_excerpt"] + " " + data["html_text"]).lower()
    for u in data["urls"]:
        if u["host"] and re.search(r"(?<![\w.-])" + re.escape(u["host"]) + r"(?![\w.-])", body):
            text_hosts = set(re.findall(r"(?i)\b(?:https?://)?([a-z0-9.-]+\.[a-z]{2,63})\b", body))
            if any(h.lower().rstrip(".") != u["host"] for h in text_hosts): add("URL-006", "URL host differs from another exact host mentioned in message text."); break
    for a in data["attachments"]:
        if a["risky_type"]: add("ATT-001", f"Declared MIME type: {a['mime_type']}")
        if a["extension_mismatch"]: add("ATT-002", f"Declared MIME type: {a['mime_type']}")
        if a["double_extension"]: add("ATT-003", "Filename contains a document-like extension followed by an executable-like extension.")
    if data["headers"].get("authentication_results"): add("AUTH-001", "Authentication-Results header was present; its SPF/DKIM/DMARC claims are untrusted assertions.")
    if re.search(r"\b(urgent|immediately|within 24 hours|account (?:will be )?(?:suspended|locked)|verify (?:your )?(?:password|account)|confirm (?:your )?(?:password|credentials)|sign in to avoid)\b", body): add("LANG-001", "Urgency or credential-request wording was found in the bounded message excerpt.")
    if data["duplicate_headers"]: add("HDR-002", repr(data["duplicate_headers"]))
    if data["parser_defects"]: add("PARSE-001", ", ".join(data["parser_defects"]))
    severity_weight = {"high": 3, "medium": 2, "low": 1, "info": 0}
    score = sum(severity_weight[x["severity"]] for x in findings)
    verdict = "suspicious" if any(x["severity"] == "high" for x in findings) or score >= 5 else "needs-review" if findings else "no-obvious-indicators"
    return {"findings": findings, "verdict": verdict, "score": score, "score_note": "Transparent heuristic points (high=3, medium=2, low=1, info=0); not a probability or a safety rating.", "limitations": ["A heuristic finding is not proof of malicious intent. No verdict establishes that a message is safe.", "No DNS, reputation, mailbox, cryptographic authentication, or public-suffix lookup is performed.", "Authentication-Results is an untrusted assertion and is not validated.", "Analysis is limited to the bounded input, MIME parts, excerpts, and evidence counts shown.", "Manually verify sender intent and destinations using trusted independent channels; escalate suspected incidents per local procedure."]}
