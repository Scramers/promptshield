"""PromptShield command-line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from typing import Iterable, List, Optional, Sequence

from . import __version__
from .detectors import CATEGORIES, DETECTORS, SEVERITY_RANK, Finding, detect
from .redactor import redact, restore, vault_from_json, vault_to_json

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".mypy_cache", ".pytest_cache", ".tox", ".next", "target"}
MAX_FILE_BYTES = 5 * 1024 * 1024


def _read_input(path: Optional[str]) -> str:
    if path in (None, "-"):
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return b"\0" in fh.read(8192)
    except OSError:
        return True


def iter_files(paths: Sequence[str]) -> Iterable[str]:
    for p in paths:
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for f in sorted(files):
                    fp = os.path.join(root, f)
                    if os.path.islink(fp):
                        continue
                    try:
                        if os.path.getsize(fp) > MAX_FILE_BYTES:
                            continue
                    except OSError:
                        continue
                    if not _is_binary(fp):
                        yield fp
        else:
            print("promptshield: no such file or directory: %s" % p, file=sys.stderr)


def _cats(args) -> Optional[List[str]]:
    return args.categories.split(",") if getattr(args, "categories", None) else None


def cmd_scan(args) -> int:
    results = []
    all_findings: List[Finding] = []
    scanned = 0
    for fp in iter_files(args.paths):
        try:
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            print("promptshield: cannot read %s: %s" % (fp, exc), file=sys.stderr)
            continue
        scanned += 1
        fs = detect(text, categories=_cats(args))
        if args.min_severity:
            fs = [f for f in fs if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[args.min_severity]]
        if fs:
            results.append((fp, fs))
            all_findings.extend(fs)

    secrets = [f for f in all_findings if f.category != "pii" or args.include_pii]
    if args.json:
        payload = {
            "tool": "promptshield",
            "version": __version__,
            "files_scanned": scanned,
            "total_findings": len(all_findings),
            "by_category": dict(Counter(f.category for f in all_findings)),
            "by_type": dict(Counter(f.type for f in all_findings)),
            "findings": [
                {"file": fp, "line": f.line, "column": f.column, "detector": f.detector, "type": f.type,
                 "category": f.category, "severity": f.severity, "masked": f.masked}
                for fp, fs in results for f in fs
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for fp, fs in results:
            for f in fs:
                print("%s:%d:%d  [%s] %s  %s" % (fp, f.line, f.column, f.severity.upper(), f.type, f.masked))
        print("Scanned %d file(s); %d finding(s) in %d file(s)." % (scanned, len(all_findings), len(results)))
        if all_findings:
            print("Tip: run 'promptshield redact <file> --map vault.json' to scrub before pasting into an LLM.")
    if args.fail_on_secrets and secrets:
        return 1
    return 0


def cmd_redact(args) -> int:
    text = _read_input(args.input)
    existing = None
    if args.map and args.merge and os.path.exists(args.map):
        with open(args.map, "r", encoding="utf-8") as fh:
            existing = vault_from_json(fh.read())
    red, vault, findings = redact(text, categories=_cats(args), existing_map=existing)
    if args.map:
        with open(args.map, "w", encoding="utf-8") as fh:
            fh.write(vault_to_json(vault))
        try:
            os.chmod(args.map, 0o600)
        except OSError:
            pass
    elif args.show_map:
        sys.stderr.write(vault_to_json(vault))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(red)
    else:
        sys.stdout.write(red)
    if args.stats:
        print("promptshield: redacted %d occurrence(s), %d unique value(s)" % (len(findings), len(set(f.value for f in findings))), file=sys.stderr)
    return 0


def cmd_restore(args) -> int:
    if not args.map or not os.path.exists(args.map):
        print("promptshield: restore needs --map <vault.json>", file=sys.stderr)
        return 2
    with open(args.map, "r", encoding="utf-8") as fh:
        vault = vault_from_json(fh.read())
    text = _read_input(args.input)
    out, n = restore(text, vault)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)
    if args.stats:
        print("promptshield: restored %d placeholder(s)" % n, file=sys.stderr)
    return 0


def cmd_patterns(args) -> int:
    if args.json:
        print(json.dumps([
            {"id": d.id, "type": d.type, "category": d.category, "severity": d.severity,
             "description": d.description, "regex": d.pattern.pattern}
            for d in DETECTORS], indent=2))
        return 0
    print("%d built-in detectors:" % len(DETECTORS))
    for cat in CATEGORIES:
        ds = [d for d in DETECTORS if d.category == cat]
        print("\n[%s] (%d)" % (cat, len(ds)))
        for d in ds:
            print("  %-26s <%s_N>  %-8s %s" % (d.id, d.type, d.severity, d.description))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="promptshield", description="Scrub secrets & PII from prompts before they reach ChatGPT / Claude / Cursor / Codex, then restore them locally.")
    p.add_argument("--version", action="version", version="promptshield " + __version__)
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="Audit files or directories for secrets & PII (values are masked in output)")
    s.add_argument("paths", nargs="+")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--fail-on-secrets", action="store_true", help="exit 1 if any secret (non-PII) is found; for CI")
    s.add_argument("--include-pii", action="store_true", help="also count PII findings for --fail-on-secrets")
    s.add_argument("--min-severity", choices=list(SEVERITY_RANK))
    s.add_argument("--categories", help="comma list: " + ",".join(CATEGORIES))
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("redact", help="Replace secrets/PII with reversible <TYPE_N> placeholders")
    r.add_argument("input", nargs="?", default="-")
    r.add_argument("--map", help="write the local vault map JSON here (keep it private!)")
    r.add_argument("--merge", action="store_true", help="extend an existing --map instead of overwriting numbering")
    r.add_argument("--show-map", action="store_true", help="print the vault map to stderr when --map is not given")
    r.add_argument("-o", "--output")
    r.add_argument("--stats", action="store_true")
    r.add_argument("--categories", help="comma list: " + ",".join(CATEGORIES))
    r.set_defaults(func=cmd_redact)

    t = sub.add_parser("restore", help="Restore original values in an AI reply using the vault map")
    t.add_argument("input", nargs="?", default="-")
    t.add_argument("--map", help="vault map JSON written by redact")
    t.add_argument("-o", "--output")
    t.add_argument("--stats", action="store_true")
    t.set_defaults(func=cmd_restore)

    q = sub.add_parser("patterns", help="List all built-in detectors")
    q.add_argument("--json", action="store_true")
    q.set_defaults(func=cmd_patterns)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
