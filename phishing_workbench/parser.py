"""Bounded RFC 5322 parsing and inert evidence extraction."""
from __future__ import annotations

from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

MAX_BYTES = 5 * 1024 * 1024
MAX_PARTS = 200
MAX_EXCERPT = 4000
MAX_EVIDENCE = 300
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"']{1,2048}|\b(?:javascript|data|vbscript):[^\s<>\"']{1,2048}")
EMAIL_RE = re.compile(r"(?i)(?<![\w.+-])[\w.+-]+@[\w.-]+\.[a-z]{2,63}")


class InputError(ValueError):
    """A bounded or malformed input rejected with a safe user message."""


class VisibleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text, self.links = [], []
        self._anchor = None

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = {k.lower(): v for k, v in attrs}.get("href", "")
            self.links.append({"text": "", "href": (href or "")[:2048]})
            self._anchor = len(self.links) - 1
    def handle_endtag(self, tag):
        if tag.lower() == "a": self._anchor = None
    def handle_data(self, data):
        data = data.strip()
        if data:
            self.text.append(data)
            if self._anchor is not None:
                current = self.links[self._anchor]
                current["text"] = (current["text"] + " " + data)[:500]


def _decode(part):
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            value = part.get_payload()
            return value.encode("utf-8", "replace") if isinstance(value, str) else b""
        return payload
    except Exception:
        return None


def _text(part):
    raw = _decode(part)
    if raw is None: return ""
    charset = part.get_content_charset() or "utf-8"
    try: return raw.decode(charset, "replace")
    except LookupError: return raw.decode("utf-8", "replace")


def _addresses(value):
    try: return [{"name": n[:200], "address": a[:320]} for n, a in getaddresses([value or ""]) if n or a]
    except Exception: return []


def safe_filename(value):
    value = str(value or "unnamed").replace("\\", "/").split("/")[-1]
    value = re.sub(r"[^\w.() -]", "_", value, flags=re.UNICODE).strip(" .")[:180]
    return value or "unnamed"


def _host(url):
    try:
        p = urlsplit(url.strip().strip("<>.,;)]}"))
        host = p.hostname or ""
        try: ipaddress.ip_address(host.strip("[]")); is_ip = True
        except ValueError: is_ip = False
        return p, host.lower().rstrip("."), is_ip
    except Exception: return None, "", False


def _defang(url):
    try:
        p = urlsplit(url)
        if p.scheme.lower() in ("http", "https", "ftp") and p.hostname:
            host = p.hostname.replace(".", "[.]")
            if ":" in host: host = "[" + host + "]"
            return p.scheme.replace("http", "hxxp") + "[://]" + host + (":" + str(p.port) if p.port else "") + ("/[path]" if p.path and p.path != "/" else "") + ("?[query]" if p.query else "")
    except Exception: pass
    return re.sub(r"(?i)(https?|ftp)://", r"\1[://]", url)


def analyze_bytes(data: bytes, source="upload"):
    if not isinstance(data, bytes): raise InputError("Email input must be bytes.")
    if len(data) > MAX_BYTES: raise InputError(f"Input exceeds {MAX_BYTES} byte limit.")
    digest = hashlib.sha256(data).hexdigest()
    try: msg = BytesParser(policy=policy.default).parsebytes(data)
    except (Exception, RecursionError) as exc: raise InputError("Could not parse this email safely.") from exc
    parts = []
    pending = [msg]
    try:
        while pending:
            part = pending.pop()
            parts.append(part)
            if len(parts) > MAX_PARTS: raise InputError(f"Email exceeds {MAX_PARTS} MIME part limit.")
            # Attached messages are inventoried as opaque attachments. Their
            # nested body is neither promoted into this message nor traversed.
            if part.get_content_type() == "message/rfc822": continue
            children = part.get_payload()
            if isinstance(children, list): pending.extend(reversed(children))
    except RecursionError as exc: raise InputError("Email MIME nesting exceeds parser safety limits.") from exc
    plain, html, attachments = [], [], []
    for part in parts:
        if part.get_content_type() == "message/rfc822":
            attachments.append({"filename": safe_filename(part.get_filename() or "attached-message.eml"), "mime_type": "message/rfc822", "decoded_size": None, "sha256": None, "extension_mismatch": False, "double_extension": False, "risky_type": False, "metadata_note": "Opaque nested message; original attachment bytes unavailable from the parser."})
            continue
        if part.is_multipart(): continue
        filename = part.get_filename()
        disp = part.get_content_disposition()
        if filename or disp == "attachment":
            name = safe_filename(filename)
            payload = _decode(part)
            ext = name.lower().rsplit(".", 1)[-1] if "." in name else ""
            mime = (part.get_content_type() or "application/octet-stream").lower()
            expected = {".jpg": {"image/jpeg"}, ".png": {"image/png"}, ".pdf": {"application/pdf"}, ".txt": {"text/plain"}, ".docm": {"application/vnd.ms-word.document.macroenabled.12"}, ".xlsm": {"application/vnd.ms-excel.sheet.macroenabled.12"}}
            mismatch = bool("." + ext in expected and mime not in expected["." + ext])
            ext_risk = ext in {"exe", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "docm", "xlsm", "pptm", "dotm", "xltm", "ppsm"}
            attachments.append({"filename": name, "mime_type": mime, "decoded_size": len(payload) if payload is not None else None, "sha256": hashlib.sha256(payload).hexdigest() if payload else None, "extension_mismatch": mismatch, "double_extension": bool(re.search(r"\.(?:pdf|docx?|xlsx?|jpe?g|png)\.(?:exe|scr|js|vbs|bat|cmd|com)$", name, re.I)), "risky_type": ext_risk or mime in {"application/x-msdownload", "application/x-dosexec", "application/javascript", "text/javascript", "application/x-sh", "application/vnd.ms-office.vbaProject"} or mime.endswith("macroenabled.12")})
        elif part.get_content_type() == "text/plain": plain.append(_text(part))
        elif part.get_content_type() == "text/html": html.append(_text(part))
    html_parser = VisibleText()
    for chunk in html[:10]:
        try: html_parser.feed(chunk[:500000])
        except Exception: pass
    body = "\n".join(plain)[:MAX_EXCERPT]
    html_text = " ".join(html_parser.text)[:MAX_EXCERPT]
    raw_urls = []
    for text in plain + html:
        raw_urls.extend(URL_RE.findall(text[:500000]))
    raw_urls.extend(x["href"] for x in html_parser.links if x.get("href"))
    urls, seen = [], set()
    for raw in raw_urls:
        raw = raw.rstrip(".,;)]}")
        if raw in seen: continue
        seen.add(raw)
        p, host, is_ip = _host(raw)
        if not p: continue
        urls.append({"raw": raw[:2048], "display": _defang(raw), "host": host[:253], "scheme": p.scheme.lower(), "ip_literal": is_ip, "punycode": "xn--" in host, "credentials": bool(p.username or p.password), "suspicious_scheme": p.scheme.lower() not in ("http", "https"), "path": p.path[:1024], "query": p.query[:1024]})
    mismatch = []
    for link in html_parser.links:
        _, actual, _ = _host(link["href"])
        shown_urls = URL_RE.findall(link["text"])
        shown_hosts = [_host(value)[1] for value in shown_urls]
        shown_hosts += [_host("http://" + value.split("@")[-1])[1] for value in EMAIL_RE.findall(link["text"])]
        if actual and any(shown_host and shown_host != actual for shown_host in shown_hosts):
            mismatch.append({"display_text": link["text"][:200], "href_host": actual})
    headers = {}
    for name in ("Subject", "From", "Reply-To", "Return-Path", "Date", "Message-ID", "Received", "Authentication-Results"):
        values = msg.get_all(name, [])
        if values: headers[name.lower().replace("-", "_")] = [str(v)[:1000] for v in values[:20]]
    defects = [type(d).__name__ for p in parts for d in getattr(p, "defects", [])][:50]
    sender = _addresses(", ".join(headers.get("from", [])))
    reply = _addresses(", ".join(headers.get("reply_to", [])))
    return {"source": str(source)[:100], "input_sha256": digest, "input_bytes": len(data), "headers": headers, "sender_addresses": sender, "reply_to_addresses": reply, "received_hops": headers.get("received", [])[:20], "duplicate_headers": {k: len(msg.get_all(k, [])) for k in ("from", "to", "subject", "reply-to", "return-path", "message-id") if len(msg.get_all(k, [])) > 1}, "parser_defects": defects, "body_excerpt": body, "html_text": html_text, "urls": urls[:MAX_EVIDENCE], "display_href_mismatches": mismatch[:50], "attachments": attachments[:MAX_PARTS], "coverage": {"mime_parts": len(parts), "part_limit": MAX_PARTS, "excerpt_char_limit": MAX_EXCERPT, "url_evidence_limit": MAX_EVIDENCE}}
