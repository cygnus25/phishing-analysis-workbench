import hashlib, http.client, json, os, re, socket, subprocess, sys, tempfile, threading, unittest
from unittest import mock
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from phishing_workbench import analyze, InputError
from phishing_workbench.parser import MAX_BYTES, MAX_PARTS, analyze_bytes, safe_filename
from phishing_workbench.reports import make_report, json_report, html_report, ticket_report
from phishing_workbench.web import LocalServer, Handler

FIXTURES = ROOT / "fixtures"

class CoreTests(unittest.TestCase):
    def test_all_eight_fixtures_parse_and_have_documented_outcomes(self):
        expected = {
            "benign.eml": set(), "credential_phishing.eml": {"HDR-001", "LANG-001", "URL-001"},
            "reply_to_mismatch.eml": {"HDR-001"}, "deceptive_href.eml": {"URL-001"},
            "risky_attachment.eml": {"ATT-001", "ATT-003"},
            "authentication_spoof.eml": {"AUTH-001"}, "malformed.eml": {"PARSE-001"},
            "international_domain.eml": {"URL-003"},
        }
        self.assertEqual(len(list(FIXTURES.glob("*.eml"))), 8)
        for name, rules in expected.items():
            with self.subTest(name=name):
                result = analyze((FIXTURES / name).read_bytes(), name)
                self.assertTrue(rules.issubset({f["rule_id"] for f in result["findings"]}))
                self.assertEqual(result["input_sha256"], hashlib.sha256((FIXTURES/name).read_bytes()).hexdigest())
                self.assertTrue(result["limitations"])

    def test_header_variants_duplicates_received_and_untrusted_auth_claim(self):
        raw = b"fRoM: One <a@one.example>\r\nFrom: Two <b@one.example>\r\nSUBJECT: x\r\nSubject: y\r\nReceived: from relay.test [192.0.2.9]\r\nAuthentication-Results: mx.test; spf=fail\r\n\r\nbody"
        result = analyze(raw)
        self.assertIn("from", result["headers"])
        self.assertEqual(result["duplicate_headers"]["from"], 2)
        self.assertIn("AUTH-001", {f["rule_id"] for f in result["findings"]})
        self.assertIn("relay.test", " ".join(result["received_hops"]))
        self.assertTrue(any("not validated" in x.lower() or "untrusted" in x.lower() for x in result["limitations"]))

    def test_url_parsing_and_malformed_ports_ipv6(self):
        msg = b"Content-Type: text/plain\r\n\r\nhttps://192.0.2.4/a https://user:pass@host.example:99999/path http://[2001:db8::1]/x javascript://alert.test/x https://xn--bcher-kva.example/"
        result = analyze(msg)
        rules = {f["rule_id"] for f in result["findings"]}
        self.assertTrue({"URL-002", "URL-003", "URL-004", "URL-005"}.issubset(rules))
        self.assertTrue(any(x["ip_literal"] and ":" in x["host"] for x in result["urls"]))
        self.assertTrue(any(x["credentials"] for x in result["urls"]))

    def test_duplicate_headers_bad_mime_bounds_and_names(self):
        self.assertEqual(safe_filename(r"C:\\Users\\private\\evil.exe"), "evil.exe")
        with self.assertRaises(InputError): analyze_bytes(b"x" * (MAX_BYTES + 1))
        multipart = b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n" + b"--x\r\nContent-Type: text/plain\r\n\r\na\r\n" * MAX_PARTS
        with self.assertRaises(InputError): analyze_bytes(multipart)
        malformed = analyze(b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nbroken")
        self.assertIsInstance(malformed["parser_defects"], list)

    def test_attachment_metadata_without_persisting_payload(self):
        result = analyze((FIXTURES / "risky_attachment.eml").read_bytes())
        item = result["attachments"][0]
        self.assertEqual(item["filename"], "Quarterly_Report.pdf.exe")
        self.assertGreater(item["decoded_size"], 0)
        self.assertEqual(len(item["sha256"]), 64)
        self.assertTrue(item["risky_type"] and item["double_extension"])

    def test_nested_message_attachment_is_opaque_and_auth_status_allowlisted(self):
        nested = (b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=nested\r\n\r\n'
                  b'--nested\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename="PersonalName.eml"\r\n\r\n'
                  b'From: private@company.example\r\nSubject: PrivateNestedSubject\r\n\r\nINERT\r\n--nested--\r\n')
        result = analyze(nested)
        self.assertTrue(any(a["mime_type"] == "message/rfc822" and a["decoded_size"] is None for a in result["attachments"]))
        report = make_report(result)
        self.assertNotIn("PrivateName", json_report(report))
        self.assertNotIn("PersonalName", json_report(report))
        untrusted = analyze(b"Authentication-Results: internal-secret; spf=PrivateStatusSecret\r\n\r\nbody")
        self.assertNotIn("PrivateStatusSecret", json_report(make_report(untrusted)))

    def test_redaction_in_every_export_and_nested_locations(self):
        raw = b"From: Jane Doe <jane.private@people.example>\r\nSubject: Jane Doe private subject\r\nMessage-ID: <private-uuid@people.example>\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nJane Doe https://host.example/private/jane?token=secret and 192.0.2.4\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=Jane_Doe_personal.pdf\r\nContent-Transfer-Encoding: base64\r\n\nYWJj\r\n--x--\r\n"
        report = make_report(analyze(raw), raw=False)
        for output in (json_report(report), html_report(report), ticket_report(report)):
            for private in ("Jane Doe", "Jane_Doe_personal", "private-uuid", "secret", "192.0.2.4", "private subject"):
                self.assertNotIn(private, output)
        self.assertEqual(report["report_mode"], "redacted")
        raw_report = make_report(analyze(raw), raw=True)
        self.assertIn("RAW REPORT MAY CONTAIN PRIVATE DATA", ticket_report(raw_report))
        self.assertIn("jane.private", json_report(raw_report))

    def test_html_escaping_and_inert_url_strings(self):
        raw = b"Subject: <img src=x onerror=alert(1)>\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script><a href='javascript://evil.test'>click</a>"
        report = make_report(analyze(raw))
        page = html_report(report)
        self.assertNotIn("<img src=x", page)
        self.assertNotIn("<script>", page)
        self.assertIn("javascript", json_report(report))

    def test_analyzer_makes_no_network_calls(self):
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS forbidden")), mock.patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            analyze((FIXTURES / "credential_phishing.eml").read_bytes())

class CliTests(unittest.TestCase):
    def test_fresh_process_help_demo_and_overwrite_refusal(self):
        help_result = subprocess.run([sys.executable, "-m", "phishing_workbench", "--help"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0); self.assertIn("analyze", help_result.stdout)
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "out"
            run = subprocess.run([sys.executable, "-m", "phishing_workbench", "demo", "--output-dir", str(output)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(len(list(output.iterdir())), 24)
            self.assertIn("no-obvious-indicators", (output / "benign.json").read_text())
            again = subprocess.run([sys.executable, "-m", "phishing_workbench", "demo", "--output-dir", str(output)], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(again.returncode, 2); self.assertIn("Refusing to overwrite", again.stderr)

class HttpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True); cls.thread.start()
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close(); cls.thread.join(timeout=3)
    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse(); data = response.read(); result=(response.status, response.getheaders(), data); conn.close(); return result
    def test_home_security_headers_and_csrf(self):
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status,200); self.assertIn(b"fictional samples",body.lower())
        response_headers = {k.lower(): v for k,v in headers}
        self.assertEqual(response_headers["x-content-type-options"], "nosniff")
        self.assertIn("default-src 'none'", response_headers["content-security-policy"])
        token = re.search(rb'name=csrf value=([^ >]+)', body).group(1).decode()
        request_body = f"csrf={token}&sample=benign.eml"
        headers = {"Host":f"127.0.0.1:{self.port}","Origin":f"http://127.0.0.1:{self.port}","Content-Type":"application/x-www-form-urlencoded","Content-Length":str(len(request_body))}
        status,_,response=self.request("POST","/sample",request_body,headers)
        self.assertEqual(status,200); self.assertIn(b"no-obvious-indicators",response)
        self.assertEqual(self.request("POST","/sample",request_body,{**headers,"Origin":"http://attacker.test"})[0],403)
        self.assertEqual(self.request("POST","/sample",request_body,{**headers,"Host":"attacker.test"})[0],400)
        bad=f"csrf=no&sample=benign.eml"
        self.assertEqual(self.request("POST","/sample",bad,{**headers,"Content-Length":str(len(bad))})[0],403)
        for invalid in ("null", "[]", "{}", '{"verdict":"suspicious"}', '{"headers":[]}'):
            invalid_body = f"csrf={token}&data={invalid}&severity=all"
            self.assertEqual(self.request("POST","/filter",invalid_body,{**headers,"Content-Length":str(len(invalid_body))})[0],400)
    def test_multipart_upload_export_and_oversize_rejected(self):
        status,_,home=self.request("GET","/"); token=re.search(rb'name=csrf value=([^ >]+)',home).group(1).decode()
        boundary="boundary-test-4732"
        email=(FIXTURES/"benign.eml").read_bytes()
        body=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{token}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"email\"; filename=\"sample.eml\"\r\nContent-Type: message/rfc822\r\n\r\n".encode()+email+f"\r\n--{boundary}--\r\n".encode())
        headers={"Host":f"127.0.0.1:{self.port}","Origin":f"http://127.0.0.1:{self.port}","Content-Type":f"multipart/form-data; boundary={boundary}","Content-Length":str(len(body))}
        status,_,response=self.request("POST","/upload",body,headers)
        self.assertEqual(status,200); self.assertIn(b"no-obvious-indicators",response); self.assertIn(b"/export/json",response)
        too_big={**headers,"Content-Length":str(MAX_BYTES+65537)}
        self.assertEqual(self.request("POST","/upload",b"",too_big)[0],413)

if __name__ == "__main__": unittest.main()
