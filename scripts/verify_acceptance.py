"""Coordinator-owned black-box CLI checks; run from any working directory."""
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
checks = 0


def require(condition, detail):
    global checks
    if not condition:
        raise AssertionError(detail)
    checks += 1


def cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "phishing_workbench", *map(str, args)],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )


def main():
    require(cli("--help").returncode == 0, "CLI help")
    with tempfile.TemporaryDirectory(prefix="phishing-acceptance-") as tmp:
        base = Path(tmp)
        demo_dir = base / "demo"
        demo = cli("demo", "--output-dir", demo_dir)
        require(demo.returncode == 0, f"demo failed: {demo.stderr} {demo.stdout}")
        reports = list(demo_dir.rglob("*.json"))
        require(len(reports) >= 8, "eight JSON demo reports")
        require(len(list(demo_dir.rglob("*.html"))) >= 8, "eight HTML demo reports")
        require(len(list(demo_dir.rglob("*.txt"))) >= 8, "eight ticket reports")
        for report in reports:
            data = json.loads(report.read_text(encoding="utf-8"))
            require(isinstance(data, dict), f"report object: {report.name}")
            require(data.get("verdict") != "safe", "no safe verdict")
        source = base / "private.eml"
        source.write_bytes(
            b'From: AliceSecret <alice-secret@company.example>\r\n'
            b'To: bob-secret@company.example\r\n'
            b'Subject: PatientSecret-739482 account\r\n'
            b'Message-ID: <private-secret@company.example>\r\n'
            b'Received: from [203.0.113.47] by mail.company.example\r\n'
            b'MIME-Version: 1.0\r\n'
            b'Content-Type: multipart/mixed; boundary="abc"\r\n\r\n'
            b'--abc\r\nContent-Type: text/html\r\n\r\n'
            b'<script>alert("XSSSecret")</script>'
            b'<a href="https://user-secret:pass-secret@evil.example/'
            b'PathSecret?token=QuerySecret">https://company.example</a>'
            b'BodySecret urgent verify your password\r\n'
            b'--abc\r\nContent-Type: application/octet-stream\r\n'
            b'Content-Disposition: attachment; filename="FilenameSecret-739482.pdf.exe"\r\n'
            b'Content-Transfer-Encoding: base64\r\n\r\nSU5FUlQ=\r\n--abc--\r\n'
        )
        private_dir = base / "private"
        result = cli("analyze", source, "--output-dir", private_dir)
        require(result.returncode == 0, f"private analysis: {result.stderr} {result.stdout}")
        exported = list(private_dir.rglob("*"))
        text_reports = [p for p in exported if p.suffix in (".json", ".html", ".txt")]
        require(len(text_reports) >= 3, "three private report formats")
        secrets = (
            "AliceSecret", "alice-secret", "bob-secret", "PatientSecret",
            "739482", "private-secret", "203.0.113.47", "XSSSecret",
            "user-secret", "pass-secret", "PathSecret", "QuerySecret",
            "BodySecret", "FilenameSecret",
        )
        for report in text_reports:
            text = report.read_text(encoding="utf-8")
            for secret in secrets:
                require(secret.casefold() not in text.casefold(),
                        f"default privacy leak {secret} in {report.name}")
            if report.suffix == ".html":
                require('<script>alert("XSSSecret")</script>' not in text, "no email script rendering")
        before = {p: p.read_bytes() for p in text_reports}
        cli("analyze", source, "--output-dir", private_dir)
        require(all(p.read_bytes() == content for p, content in before.items()),
                "existing reports must not be overwritten by default")
        collision_dir = base / "collision"
        collision_dir.mkdir()
        sentinel = collision_dir / "private.html"
        sentinel.write_text("existing user report", encoding="utf-8")
        collision = cli("analyze", source, "--output-dir", collision_dir)
        require(collision.returncode != 0, "partial set collision rejected")
        require(sentinel.read_text(encoding="utf-8") == "existing user report", "existing collision file preserved")
        require(not (collision_dir / "private.json").exists(), "collision preflight prevents partial report set")
        oversize = base / "oversize.eml"
        oversize.write_bytes(b"A" * (5 * 1024 * 1024 + 1))
        result = cli("analyze", oversize, "--output-dir", base / "oversize")
        require(result.returncode != 0, "oversized input rejected")
        require("Traceback" not in result.stderr, "oversized input graceful error")
        missing = cli("analyze", base / "absent.eml", "--output-dir", base / "missing")
        require(missing.returncode != 0, "missing input rejected")
        require("Traceback" not in missing.stderr, "missing input graceful error")
    print(f"PASS: {checks} independent CLI acceptance checks")


if __name__ == "__main__":
    main()
