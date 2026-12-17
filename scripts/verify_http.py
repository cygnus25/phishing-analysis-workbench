"""Independent real-loopback HTTP acceptance; owned server always closed."""
from pathlib import Path
import html
import http.client
import json
import re
import sys
import threading
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishing_workbench.web import LocalServer, Handler

checks = 0


def require(condition, message):
    global checks
    if not condition:
        raise AssertionError(message)
    checks += 1


def main():
    server = LocalServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"

    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read().decode("utf-8")
        finally:
            connection.close()

    try:
        status, headers, page = request("GET", "/")
        require(status == 200, "home page")
        require("nosniff" == headers.get("X-Content-Type-Options"), "nosniff header")
        require("default-src 'none'" in headers.get("Content-Security-Policy", ""), "restrictive CSP")
        require("no-store" in headers.get("Cache-Control", ""), "no persistent cache")
        csrf = re.search(r'name=["\']?csrf["\']?\s+value=["\']?([^"\' >]+)', page)
        require(csrf is not None, "CSRF field")
        token = html.unescape(csrf.group(1))
        samples = re.findall(r'<option value="([^"]+)"', page)
        require(len(samples) >= 8, "eight sample options")
        form_headers = {"Origin": origin, "Content-Type": "application/x-www-form-urlencoded"}
        body = urlencode({"csrf": token, "sample": samples[0]})
        status, _, result = request("POST", "/sample", body, form_headers)
        require(status == 200, "sample analysis")
        require("no-obvious-indicators" in result or "needs-review" in result or "suspicious" in result, "verdict shown")
        payload = re.search(r'name=["\']?data["\']?\s+value="([^"]*)"', result)
        require(payload is not None, "export data field")
        data = html.unescape(payload.group(1))
        require(isinstance(json.loads(data), dict), "export payload is JSON object")
        for kind in ("json", "html", "ticket"):
            status, headers, exported = request("POST", "/export/" + kind,
                urlencode({"csrf": token, "data": data}), form_headers)
            require(status == 200, kind + " export")
            require("attachment" in headers.get("Content-Disposition", ""), kind + " download disposition")
            require(bool(exported), kind + " nonempty")
        for invalid in ("null", "[]", "{}", '{"verdict":"suspicious"}'):
            require(request("POST", "/filter", urlencode({"csrf": token, "data": invalid}),
                            form_headers)[0] == 400, "invalid filter schema rejected: " + invalid)
        status, _, filtered = request("POST", "/filter", urlencode({"csrf": token, "data": data, "severity": "high"}),
                                      form_headers)
        require(status == 200, "finding filter works")
        require("Header evidence" in filtered and "Attachments" in filtered, "readable evidence sections")
        require(request("GET", "/", headers={"Host": "evil.example"})[0] == 400, "Host rejected")
        require(request("POST", "/sample", body,
                        {**form_headers, "Origin": "https://evil.example"})[0] == 403, "Origin rejected")
        require(request("POST", "/sample", body,
                        {"Content-Type": "application/x-www-form-urlencoded"})[0] == 403, "missing Origin rejected")
        require(request("POST", "/sample", urlencode({"csrf": "wrong", "sample": samples[0]}),
                        form_headers)[0] == 403, "CSRF rejected")
        require(request("POST", "/sample", urlencode({"csrf": token, "sample": "../docs/PRD.md"}),
                        form_headers)[0] in (400, 404), "sample path traversal rejected")
        require(request("GET", "/docs/PRD.md")[0] == 404, "no arbitrary file route")
        require(request("POST", "/upload", b"",
                        {"Origin": origin, "Content-Length": str(6 * 1024 * 1024)})[0] == 413,
                "oversized request rejected before body read")
        boundary = "rootAcceptanceBoundary"
        email = b'From: tester@company.example\r\nSubject: safe synthetic\r\n\r\nHello.'
        upload = (f'--{boundary}\r\nContent-Disposition: form-data; name="csrf"\r\n\r\n{token}\r\n'
                  f'--{boundary}\r\nContent-Disposition: form-data; name="email"; filename="sample.eml"\r\n'
                  'Content-Type: message/rfc822\r\n\r\n').encode() + email + f'\r\n--{boundary}--\r\n'.encode()
        upload_headers = {"Origin": origin, "Content-Type": "multipart/form-data; boundary=" + boundary}
        require(request("POST", "/upload", upload, upload_headers)[0] == 200, "real multipart upload")
        wrong_upload = upload.replace(token.encode(), (token + "extra").encode())
        require(request("POST", "/upload", wrong_upload, upload_headers)[0] == 403,
                "multipart token must match exactly, not prefix")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
    require(not thread.is_alive(), "owned server stopped")
    print(f"PASS: {checks} independent HTTP acceptance checks")


if __name__ == "__main__":
    main()
