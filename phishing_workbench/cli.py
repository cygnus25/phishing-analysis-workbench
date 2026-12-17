import argparse, json, os, re, sys
from pathlib import Path
from .core import analyze, InputError
from .parser import MAX_BYTES
from .reports import make_report, json_report, html_report, ticket_report

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"

def _write(path, content, overwrite):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink(): raise FileExistsError(f"Refusing symbolic-link report path: {path}")
    mode = "wb" if overwrite else "xb"
    try:
        with path.open(mode) as stream: stream.write(content.encode("utf-8"))
    except FileExistsError as exc: raise FileExistsError(f"Refusing to overwrite {path}; pass --overwrite explicitly.") from exc

def _read_limited(path):
    try:
        with path.open("rb") as stream: data = stream.read(MAX_BYTES + 1)
    except OSError as exc: raise InputError(f"Cannot read input file: {path}") from exc
    if len(data) > MAX_BYTES: raise InputError(f"Input exceeds {MAX_BYTES} byte limit.")
    return data

def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m phishing_workbench", description="Offline, explainable email triage. No network, attachment execution, or mailbox access.")
    sub = ap.add_subparsers(dest="command", required=True)
    an = sub.add_parser("analyze", help="analyze one .eml file")
    an.add_argument("path", type=Path); an.add_argument("--output-dir", type=Path, default=Path("reports")); an.add_argument("--format", choices=("json", "html", "ticket", "all"), default="all"); an.add_argument("--raw", action="store_true", help="include private data; output carries a warning"); an.add_argument("--overwrite", action="store_true")
    demo = sub.add_parser("demo", help="analyze all fictional .eml fixtures into an output directory")
    demo.add_argument("--output-dir", type=Path, default=Path("demo-reports")); demo.add_argument("--raw", action="store_true"); demo.add_argument("--overwrite", action="store_true")
    serve = sub.add_parser("serve", help="serve the local-only interface")
    serve.add_argument("--port", type=int, default=8766)
    args = ap.parse_args(argv)
    if args.command == "serve":
        from .web import serve as serve_app
        serve_app(args.port); return 0
    try:
        files = sorted(FIXTURES.glob("*.eml")) if args.command == "demo" else [args.path]
        if not files: raise InputError("No .eml fixtures found.")
        plans=[]
        for file in files:
            if file.suffix.lower() != ".eml": raise InputError("Input must have the .eml extension.")
            data = _read_limited(file)
            report = make_report(analyze(data, file.name), args.raw)
            safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", file.stem).strip("._") or "email"
            base = args.output_dir / safe_stem
            formats = ("json", "html", "ticket") if args.command == "demo" or args.format == "all" else (args.format,)
            for kind in formats:
                content = {"json": json_report, "html": html_report, "ticket": ticket_report}[kind](report)
                plans.append((base.with_suffix({"json": ".json", "html": ".html", "ticket": ".txt"}[kind]), content))
            print(f"{file.name}: {report['verdict']} ({len(report['findings'])} findings)")
        if not args.overwrite:
            existing = [str(path) for path, _ in plans if path.exists()]
            if existing: raise FileExistsError(f"Refusing to overwrite {existing[0]}; pass --overwrite explicitly.")
        created=[]
        try:
            for path, content in plans:
                _write(path, content, args.overwrite)
                if not args.overwrite: created.append(path)
        except Exception:
            for path in created:
                try: path.unlink()
                except OSError: pass
            raise
    except (OSError, InputError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr); return 2
    return 0

if __name__ == "__main__": raise SystemExit(main())
