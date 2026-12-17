"""Coordinator-owned adversarial parsing and export tests with inert data."""
from pathlib import Path
import json
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phishing_workbench.core import analyze, InputError
from phishing_workbench.reports import make_report, json_report, html_report, ticket_report

checks = 0


def require(condition, message):
    global checks
    if not condition:
        raise AssertionError(message)
    checks += 1


def email(body, extra="", content_type="text/html"):
    return ("From: analyst@company.example\r\nSubject: fictional\r\n"
            + extra + "MIME-Version: 1.0\r\nContent-Type: " + content_type + "\r\n\r\n" + body).encode()


def rule_ids(report):
    return {item["rule_id"] for item in report["findings"]}


def main():
    with patch("socket.getaddrinfo", side_effect=AssertionError("DNS forbidden")), \
         patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
        report = analyze(email('<a href="https://evil.example/login">https://company.example/login</a>'))
        require("URL-001" in rule_ids(report), "visible URL host mismatch")
        require(report["verdict"] == "suspicious", "mismatch is triaged suspicious")
        report = analyze(email('<a href="javascript:alert(1)"></a>'))
        require("URL-005" in rule_ids(report), "empty active-scheme anchor captured")
        report = analyze(email('<a href="https://xn--fictional-9za.example"><img src="never-fetch.example"></a>'))
        require("URL-003" in rule_ids(report), "image-only anchor captured")
        report = analyze(email('https://[2001:db8::47]/PrivateIPv6Secret', content_type="text/plain"))
        require("URL-002" in rule_ids(report), "IPv6 URL recognized")
        for render in (json_report, html_report, ticket_report):
            text = render(make_report(report))
            require("2001:db8::47" not in text, "IPv6 removed from default report")
            require("PrivateIPv6Secret" not in text, "IPv6 path removed")
        malicious = email('hello',
            'Authentication-Results: InternalAuthSecret; spf=pass smtp.mailfrom=AuthPrivateSecret@company.example; dmarc=pass\r\n'
            'Received: from ReceivedPrivateSecret [2001:db8::99] by internal.company.example\r\n')
        report = analyze(malicious)
        require("AUTH-001" in rule_ids(report), "authentication assertion caveat")
        require("safe" != report["verdict"], "pass claim does not prove safety")
        for render in (json_report, html_report, ticket_report):
            text = render(make_report(report))
            for private in ("InternalAuthSecret", "AuthPrivateSecret", "ReceivedPrivateSecret", "2001:db8::99"):
                require(private not in text, "authentication/Received free text removed: " + private)
        raw = make_report(report, raw=True)
        require(raw.get("report_mode") == "raw", "explicit raw mode")
        require(bool(raw.get("raw_warning")), "raw privacy warning")
        require("InternalAuthSecret" in json_report(raw), "raw evidence preserved")
        unrecognized_auth = analyze(email("hello", 'Authentication-Results: mx.example; spf=PrivateStatusSecret\r\n'))
        require("PrivateStatusSecret" not in json_report(make_report(unrecognized_auth)),
                "unknown authentication status not leaked")
        nested = (b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=nested\r\n\r\n'
                  b'--nested\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=forwarded.eml\r\n\r\n'
                  b'From: nested@company.example\r\nSubject: nested sample\r\n\r\nINERT\r\n--nested--\r\n')
        nested_report = analyze(nested)
        require(any(a.get("mime_type") == "message/rfc822" for a in nested_report["attachments"]),
                "nested email attachment inventoried")
        for name in ("payload.exe", "payload.ps1", "payload.cmd", "payload.docm"):
            message = email("INERT", f'Content-Disposition: attachment; filename="{name}"\r\n',
                            "application/octet-stream")
            report = analyze(message)
            require("ATT-001" in rule_ids(report), "risky filename extension: " + name)
            require(bool(report["attachments"]), "attachment inventoried: " + name)
        report = analyze(email('<script>alert("InertXSSSecret")</script><a href="https://evil.example">hello</a>'))
        require('<script>alert("InertXSSSecret")</script>' not in html_report(make_report(report, raw=True)),
                "raw HTML report escapes email script")
        require("https://evil.example" not in json_report(make_report(report)), "default indicators defanged")
        report = analyze(email("hello", "From: duplicate@other.example\r\n"))
        require("HDR-002" in rule_ids(report), "duplicate header observed")
        report = analyze(email("hello", "Reply-To: help@other.example\r\n"))
        require("HDR-001" in rule_ids(report), "reply mismatch")
        for body in ('https://example.test:bad/path', 'https://[bad]/path', '<a href="data:text/plain,PrivateDataSecret">open</a>'):
            report = analyze(email(body))
            require(isinstance(report, dict), "malformed/active URL handled gracefully")
            require("PrivateDataSecret" not in json_report(make_report(report)), "active URL private data omitted")
        many = 'Content-Type: multipart/mixed; boundary="b"\r\n\r\n' + ''.join(
            '--b\r\nContent-Type: text/plain\r\n\r\nINERT\r\n' for _ in range(201)) + '--b--\r\n'
        try:
            analyze(many.encode())
        except InputError:
            require(True, "MIME part bound")
        else:
            require(False, "MIME part bound")
    print(f"PASS: {checks} independent adversarial acceptance checks")


if __name__ == "__main__":
    main()
