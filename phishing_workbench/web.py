"""Loopback-only, in-memory UI with host/origin/CSRF checks."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from email import policy
from email.parser import BytesParser
from pathlib import Path
import html, secrets, threading
from .core import analyze, InputError
from .reports import make_report, json_report, html_report, ticket_report
from .cli import FIXTURES
from .parser import MAX_BYTES

PAGE = """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'><title>Email Triage Workbench</title><style>body{{font:16px system-ui;max-width:960px;margin:auto;padding:2rem;color:#17202a}}header{{background:#142536;color:white;padding:1.5rem;border-radius:12px}}section{{border:1px solid #ccd4dc;padding:1rem;margin:1rem 0;border-radius:8px}}button{{padding:.65rem 1rem}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f5f7;padding:1rem}}.warn{{color:#8b1e16;font-weight:bold}}</style><header><h1>Email triage workbench</h1><p>Offline heuristic analysis. Findings are evidence for review, never a safe verdict.</p></header><p class=warn>Use fictional samples for demonstrations. Do not submit real employer or personal mail unless approved. Submitted content remains in memory only for this response.</p><section><h2>Analyze an email</h2><form method=post action=/upload enctype=multipart/form-data><input type=hidden name=csrf value={csrf}><input type=file name=email accept='.eml,message/rfc822' required><button>Analyze locally</button></form></section><section><h2>Fictional samples</h2><form method=post action=/sample><input type=hidden name=csrf value={csrf}><select name=sample>{samples}</select><button>Analyze sample</button></form></section>{result}</html>"""
CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    def __init__(self, address, handler):
        super().__init__(address, handler); self.csrf = secrets.token_urlsafe(32)

class Handler(BaseHTTPRequestHandler):
    server_version = "TriageWorkbench/1.0"
    def log_message(self, *_): pass
    def send(self, status, body, content_type="text/html; charset=utf-8", extra=()):
        encoded = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status); self.send_header("Content-Type", content_type); self.send_header("Content-Length", str(len(encoded))); self.send_header("X-Content-Type-Options", "nosniff"); self.send_header("Content-Security-Policy", CSP); self.send_header("Cache-Control", "no-store")
        for k,v in extra: self.send_header(k,v)
        self.end_headers(); self.wfile.write(encoded)
    def valid_host(self):
        return self.headers.get("Host", "").lower() in {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}", f"[::1]:{self.server.server_port}"}
    @staticmethod
    def valid_report(report):
        if not isinstance(report, dict): return False
        if not {"verdict", "score", "findings", "headers", "urls", "attachments", "limitations", "input_sha256"}.issubset(report): return False
        if report.get("verdict") not in {"suspicious", "needs-review", "no-obvious-indicators"}: return False
        if not isinstance(report.get("score"), int) or isinstance(report.get("score"), bool): return False
        if not isinstance(report.get("headers"), dict): return False
        if not all(isinstance(report.get(key), list) for key in ("findings", "urls", "attachments", "limitations")): return False
        if not isinstance(report.get("input_sha256"), str) or len(report["input_sha256"]) > 100: return False
        if any(not isinstance(line, str) for line in report["limitations"]): return False
        if any(not isinstance(key, str) or not isinstance(value, list) or any(not isinstance(line, str) for line in value) for key,value in report["headers"].items()): return False
        finding_keys={"rule_id", "severity", "title", "evidence", "caveat", "recommended_action"}
        if any(not isinstance(finding, dict) or not finding_keys.issubset(finding) or any(not isinstance(finding[key], str) for key in finding_keys) for finding in report["findings"]): return False
        if any(not isinstance(item, dict) or any(not isinstance(item.get(key, ""), str) for key in ("display", "host", "scheme")) for item in report["urls"]): return False
        if any(not isinstance(item, dict) or any(not isinstance(item.get(key, ""), str) for key in ("filename", "mime_type")) or item.get("decoded_size") is not None and not isinstance(item.get("decoded_size"), int) for item in report["attachments"]): return False
        if report.get("raw_warning") is not None and not isinstance(report.get("raw_warning"), str): return False
        return True
    def do_GET(self):
        if not self.valid_host(): return self.send(400, "Invalid Host")
        if self.path != "/": return self.send(404, "Not found")
        samples = "".join(f'<option value="{html.escape(p.name)}">{html.escape(p.stem.replace("_", " "))}</option>' for p in sorted(FIXTURES.glob("*.eml")))
        self.send(200, PAGE.format(csrf=html.escape(self.server.csrf), samples=samples, result=""))
    def _post_check(self):
        if not self.valid_host(): self.send(400,"Invalid Host"); return False
        allowed_origins = {f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}"}
        if self.headers.get("Origin") not in allowed_origins: self.send(403,"Invalid Origin"); return False
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > MAX_BYTES + 65536: self.send(413,"Request too large or missing length"); return False
        except ValueError: self.send(400,"Invalid Content-Length"); return False
        ctype = self.headers.get("Content-Type", "")
        if "application/x-www-form-urlencoded" not in ctype:
            self.send(400,"Unsupported form content type"); return False
        self._length = length
        self._ctype = ctype
        return True
    def _result(self, report, severity="all", local_view=None):
        safe = json_report(report)
        try: summary = __import__("json").loads(safe)
        except ValueError: summary = report
        visible = [item for item in summary.get("findings", []) if severity == "all" or item.get("severity") == severity]
        headers = summary.get("headers", {})
        header_rows = "".join(f"<tr><th>{html.escape(key.replace('_',' ').title())}</th><td>{html.escape(' | '.join(value) if isinstance(value,list) else str(value))}</td></tr>" for key,value in headers.items())
        url_rows = "".join(f"<tr><td>{html.escape(item.get('display',''))}</td><td>{html.escape(item.get('scheme',''))}</td><td>{html.escape(item.get('host',''))}</td><td>{html.escape(', '.join(signal for signal, active in [('IP literal',item.get('ip_literal')),('punycode',item.get('punycode')),('credentials',item.get('credentials')),('suspicious scheme',item.get('suspicious_scheme'))] if active) or 'none')}</td></tr>" for item in summary.get("urls", []))
        attachment_rows = "".join(f"<tr><td>{html.escape(item.get('filename',''))}</td><td>{html.escape(item.get('mime_type',''))}</td><td>{html.escape(str(item.get('decoded_size','unknown')))}</td><td>{html.escape(str(item.get('sha256') or 'unavailable'))}</td></tr>" for item in summary.get("attachments", []))
        finding_rows = "".join(f"<li><strong>{html.escape(item.get('rule_id',''))} · {html.escape(item.get('severity',''))} · {html.escape(item.get('title',''))}</strong><p>{html.escape(item.get('evidence',''))}</p><p>{html.escape(item.get('caveat',''))}</p><p>Action: {html.escape(item.get('recommended_action',''))}</p></li>" for item in visible) or "<li>No findings match this severity filter.</li>"
        local_evidence = ""
        if local_view is not None:
            local_headers = "".join(f"<tr><th>{html.escape(key.replace('_',' ').title())}</th><td>{html.escape(' | '.join(values))}</td></tr>" for key,values in local_view.get("headers",{}).items())
            local_evidence = f'<details><summary>Submitted header and text evidence (local view)</summary><table>{local_headers}</table><h4>Plain text excerpt</h4><pre>{html.escape(local_view.get("body_excerpt", ""))}</pre><h4>HTML-derived visible text (email markup is not rendered)</h4><pre>{html.escape(local_view.get("html_text", ""))}</pre><p>Header and body text is untrusted. Authentication-Results and Received values are not verified.</p></details>'
        actions = []
        for kind in ("json", "html", "ticket"):
            actions.append(f'<form method=post action="/export/{kind}"><input type=hidden name=csrf value="{html.escape(self.server.csrf)}"><input type=hidden name=data value="{html.escape(safe)}"><button>Export {kind.upper()}</button></form>')
        lim_items = "".join("<li>" + html.escape(x) + "</li>" for x in summary.get("limitations", []))
        content = f'<section><h2>Result: {html.escape(report["verdict"])}</h2><p>Heuristic score {report["score"]}; not a probability. No verdict establishes safety.</p><h3>Header evidence and trust</h3><table>{header_rows}</table><p>Authentication-Results values are untrusted claims and are never validated here.</p>{local_evidence}<h3>URLs (inert text)</h3><table><tr><th>Indicator</th><th>Scheme</th><th>Host</th><th>Signals</th></tr>{url_rows or "<tr><td colspan=4>No URLs observed</td></tr>"}</table><h3>Attachments (never opened)</h3><table><tr><th>Safe filename</th><th>MIME</th><th>Decoded size</th><th>SHA-256</th></tr>{attachment_rows or "<tr><td colspan=4>No attachments</td></tr>"}</table><h3>Findings</h3><form method=post action=/filter><input type=hidden name=csrf value="{html.escape(self.server.csrf)}"><input type=hidden name=data value="{html.escape(safe)}"><label>Severity <select name=severity><option>all</option><option>high</option><option>medium</option><option>low</option><option>info</option></select></label><button>Filter</button></form><ul>{finding_rows}</ul><h3>Manual actions and limitations</h3><ul>{lim_items}</ul>{"".join(actions)}<details><summary>Redacted full report</summary><pre>{html.escape(safe)}</pre></details></section>'
        samples = "".join(f'<option value="{html.escape(p.name)}">{html.escape(p.stem)}</option>' for p in sorted(FIXTURES.glob("*.eml")))
        self.send(200, PAGE.format(csrf=html.escape(self.server.csrf), samples=samples, result=content))
    def do_POST(self):
        if self.path == "/upload":
            if not self.valid_host(): return self.send(400,"Invalid Host")
            allowed_origins = {f"http://127.0.0.1:{self.server.server_port}", f"http://localhost:{self.server.server_port}"}
            if self.headers.get("Origin") not in allowed_origins: return self.send(403,"Invalid Origin")
            try: length=int(self.headers.get("Content-Length","-1"))
            except ValueError: return self.send(400,"Invalid Content-Length")
            if length < 0 or length > MAX_BYTES + 65536: return self.send(413,"Request too large")
            body=self.rfile.read(length)
            content_type=self.headers.get("Content-Type","")
            if "multipart/form-data" not in content_type or not content_type.lower().split("boundary=",1)[-1].strip('"'):
                return self.send(400,"Invalid multipart content type")
            try:
                entity=BytesParser(policy=policy.default).parsebytes(("MIME-Version: 1.0\r\nContent-Type: "+content_type+"\r\n\r\n").encode()+body)
                fields={}
                for part in entity.iter_parts():
                    name=part.get_param("name", header="content-disposition")
                    if name in {"csrf", "email"}:
                        fields[name]=part.get_payload(decode=True) or b""
                        if name == "email": fields["upload_filename"] = part.get_filename() or ""
            except Exception: return self.send(400,"Malformed multipart request")
            if fields.get("csrf",b"").decode("utf-8","replace") != self.server.csrf: return self.send(403,"Invalid CSRF token")
            if "email" not in fields: return self.send(400,"Missing email upload")
            if Path(fields.get("upload_filename", "")).suffix.lower() != ".eml": return self.send(400,"Upload must be an .eml file")
            data=fields["email"]
            if len(data)>MAX_BYTES: return self.send(413,"Email exceeds 5 MiB limit")
            try:
                analysis=analyze(data,"browser upload")
                return self._result(make_report(analysis),local_view=analysis)
            except InputError as exc: return self.send(400,html.escape(str(exc)))
        if not self._post_check(): return
        body=self.rfile.read(self._length)
        fields=parse_qs(body.decode("utf-8","replace"), keep_blank_values=True)
        if fields.get("csrf",[""])[0] != self.server.csrf: return self.send(403,"Invalid CSRF token")
        if self.path == "/sample":
            name=fields.get("sample",[""])[0]
            samples={p.name:p for p in FIXTURES.glob("*.eml")}
            if name not in samples: return self.send(404,"Unknown sample")
            try: data=samples[name].read_bytes()
            except OSError: return self.send(404,"Unknown sample")
            analysis=analyze(data,name)
            return self._result(make_report(analysis),local_view=analysis)
        if self.path == "/filter":
            import json
            try: report=json.loads(fields.get("data",[""])[0])
            except Exception: return self.send(400,"Invalid filter payload")
            if not self.valid_report(report): return self.send(400,"Invalid filter payload")
            severity=fields.get("severity",["all"])[0]
            if severity not in {"all","high","medium","low","info"}: return self.send(400,"Invalid severity filter")
            return self._result(report,severity)
        if self.path.startswith("/export/"):
            kind=self.path.rsplit("/",1)[-1]
            if kind not in {"json","html","ticket"}: return self.send(404,"Not found")
            try:
                import json
                report=json.loads(fields.get("data",[""])[0])
                if not self.valid_report(report): return self.send(400,"Invalid export payload")
                payload={"json":json_report,"html":html_report,"ticket":ticket_report}[kind](report)
            except Exception: return self.send(400,"Invalid export payload")
            content_type={"json":"application/json; charset=utf-8","html":"text/html; charset=utf-8","ticket":"text/plain; charset=utf-8"}[kind]
            return self.send(200,payload,content_type,(("Content-Disposition",f'attachment; filename="triage-report.{"txt" if kind=="ticket" else kind}"'),))
        self.send(404,"Not found")

def serve(port=8766):
    if not 1 <= port <= 65535: raise ValueError("Port must be between 1 and 65535.")
    server=LocalServer(("127.0.0.1",port),Handler)
    print(f"Serving local-only workbench at http://127.0.0.1:{port}/ (Ctrl+C to stop)",flush=True)
    try: server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt: pass
    finally: server.shutdown(); server.server_close()
