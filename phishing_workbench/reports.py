"""Redacted-by-default JSON, standalone HTML and ticket exports."""
import copy, html, json, re

def _redact_string(value):
    s = str(value)
    s = re.sub(r"(?i)(https?|ftp)://[^\s<>\"']+", lambda m: re.sub(r"(?i)(https?|ftp)://([^/@]+@)?([^/:?#]+)(?::\d+)?(?:[^\s]*)", lambda x: x.group(1).lower()+"://"+x.group(3)+"/[REDACTED]", m.group(0)), s)
    s = re.sub(r"(?i)([\w.+-]+)@([\w.-]+\.[a-z]{2,63})", r"[REDACTED]@\2", s)
    s = re.sub(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", "[IP]", s)
    s = re.sub(r"(?i)(<[^>\s@]+@[^>\s]+>)", "[MESSAGE-ID]", s)
    return s[:1200]

def _walk(value, key=""):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if key == "headers":
                if k == "subject": out[k] = ["[REDACTED SUBJECT]" for _ in v]
                elif k in {"from", "to", "reply_to", "return_path", "date", "message_id", "received"}: out[k] = ["[REDACTED HEADER]"]
                elif k == "authentication_results":
                    claims = []
                    allowed = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy", "bestguesspass"}
                    for header in v:
                        for m in re.finditer(r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z_-]+)", header):
                            status = m.group(2).lower()
                            claims.append(f"{m.group(1).lower()}={status if status in allowed else 'unknown'} (untrusted claim)")
                    out[k] = claims[:20] or ["[UNTRUSTED AUTHENTICATION ASSERTION]"]
                else: out[k] = _walk(v, k)
            elif key in {"sender_addresses", "reply_to_addresses"}:
                out[k] = "[REDACTED NAME]" if k == "name" and v else _redact_string(v) if k == "address" else v
            elif key == "urls":
                if k == "raw": out[k] = "[REDACTED URL]"
                elif k == "display": out[k] = _defanged_host_view(value)
                elif k in {"path", "query"}: out[k] = "[REDACTED]" if v else ""
                elif k == "host": out[k] = "[IP]" if value.get("ip_literal") else v
                else: out[k] = _walk(v, k)
            elif k == "body_excerpt" or k == "html_text": out[k] = "[REDACTED MESSAGE TEXT]" if v else ""
            elif k in {"subject"}: out[k] = ["[REDACTED SUBJECT]" if x else "" for x in v] if isinstance(v, list) else "[REDACTED SUBJECT]"
            elif k in {"filename"}: out[k] = "[REDACTED FILENAME]"
            elif k in {"date", "message_id", "received"}: out[k] = "[REDACTED IDENTIFIER]"
            elif k == "received_hops": out[k] = ["[REDACTED HEADER]" for _ in v]
            elif k == "source": out[k] = "[REDACTED SOURCE]"
            elif key == "display_href_mismatches" and k == "display_text": out[k] = "[REDACTED LINK TEXT]"
            else: out[k] = _walk(v, k)
        return out
    if isinstance(value, list): return [_walk(v, key) for v in value]
    if isinstance(value, str): return _redact_string(value)
    return value

def _defanged_host_view(value):
    host = "[IP]" if value.get("ip_literal") else str(value.get("host", "" )).replace(".", "[.]")
    scheme = str(value.get("scheme", "url")).replace("http", "hxxp")
    return f"{scheme}[://]{host}/[REDACTED]" if host else "[REDACTED URL]"

def make_report(analysis, raw=False):
    report = copy.deepcopy(analysis)
    if "findings" not in report: report.update({"findings": [], "verdict": "needs-review", "score": 0, "limitations": []})
    if not raw: report = _walk(report)
    report["report_mode"] = "raw" if raw else "redacted"
    report["raw_warning"] = "RAW REPORT MAY CONTAIN PRIVATE DATA. Share only through approved channels." if raw else None
    return report

def json_report(report): return json.dumps(report, ensure_ascii=False, indent=2) + "\n"

def ticket_report(report):
    lines = ["EMAIL TRIAGE TICKET", f"Verdict: {report['verdict']}", f"Heuristic score: {report['score']} (not a probability)", f"Input SHA-256: {report['input_sha256']}", "", "Findings:"]
    lines += [f"- [{x['severity'].upper()}] {x['rule_id']} {x['title']}\n  Evidence: {x['evidence']}\n  Caveat: {x['caveat']}\n  Action: {x['recommended_action']}" for x in report["findings"]] or ["- No findings from this bounded heuristic scan."]
    lines += ["", "Limitations / next steps:"] + ["- " + x for x in report["limitations"]]
    if report.get("raw_warning"): lines.insert(0, "WARNING: " + report["raw_warning"])
    return "\n".join(lines) + "\n"

def html_report(report):
    payload = html.escape(json_report(report))
    warning = '<p class="warning">' + html.escape(report["raw_warning"]) + '</p>' if report.get("raw_warning") else ""
    return """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>Email triage report</title><style>body{font:16px system-ui;max-width:900px;margin:2rem auto;padding:0 1rem;color:#17202a}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f4f7;padding:1rem}.warning{color:#8b1e16;font-weight:bold}</style><h1>Email triage report</h1>""" + warning + "<pre>" + payload + "</pre></html>\n"
