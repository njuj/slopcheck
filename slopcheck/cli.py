"""Command-line entry point. Exit codes: 0 nothing at/above --fail-on · 1 findings at/above it · 2 error."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import traceback
import unicodedata
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .model import SEVERITIES, Dependency, rank
from .sbom import FORMATS, export
from .scanner import Report, scan

COLORS = {"critical": "1;31", "high": "31", "medium": "33", "low": "36"}
UNICODE = {"sep": "·", "fix": "└"}
ASCII = {"sep": "|", "fix": "`-"}
SECTIONS = (("dependency", "DEPENDENCIES"), ("secret", "SECRETS"), ("code", "CODE"), ("config", "CONFIG"))
SCHEMA_VERSION = 2
# Control characters, format characters that reorder or hide text (bidi overrides, zero-width marks, tag
# characters), line and paragraph separators and lone surrogates, by Unicode category: file names, code lines and
# advisory summaries are not ours, and must not drive the terminal. Printable ASCII is never looked up.
_CANDIDATE = re.compile("[^\x20-\x7e]")
_UNPRINTABLE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Cn"))   # Cn: unassigned in this Python's Unicode


def _escape(m: re.Match) -> str:
    c = m.group()
    return c.encode("unicode_escape").decode() if unicodedata.category(c) in _UNPRINTABLE else c


def clean(text: str) -> str:
    return _CANDIDATE.sub(_escape, text)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(clean(message))     # argparse quotes the offending argument (a file name can start with -)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="slopcheck",
        description="Catch hallucinated packages, typosquats, leaked secrets and the classic security slips of "
                    "AI-written code.")
    ap.add_argument("path", nargs="?", default=".", type=Path, help="project directory, or a CycloneDX or SPDX 2 JSON file to check (default: .)")
    ap.add_argument("--offline", action="store_true",
                    help="no network: skip the registry and OSV.dev lookups; name, secret and code checks only")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="high",
                    help="lowest severity that makes the exit code 1 (default: high)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip paths matching this glob, relative to PATH (repeatable)")
    output = ap.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="machine-readable output")
    output.add_argument("--sbom", choices=FORMATS,
                        help="print what the lockfiles pin as CycloneDX 1.6 or SPDX 2.3 JSON instead of checking it "
                             "(no network, exit code 0)")
    ap.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def _glyphs(stream) -> dict:
    try:
        "".join(UNICODE.values()).encode(getattr(stream, "encoding", None) or "ascii")
        return UNICODE
    except (UnicodeEncodeError, LookupError):
        return ASCII


def render(report: Report, elapsed: float, color: bool, g: dict) -> str:
    def paint(text, code):
        return f"\033[{code}m{text}\033[0m" if color else text

    sep = f"  {g['sep']}  "
    mode = "online" if report.online else "offline"
    lines = [paint(f" slopcheck v{__version__}", "1;35") + paint(
        f"{sep}{len(report.dependencies)} dependencies" + (f" + {len(report.locked)} locked" if report.locked else "") +
        f"{sep}{report.files_scanned} files{sep}{mode}{sep}{elapsed:.1f}s",
        "2"), ""]
    for category, heading in SECTIONS:
        items = [f for f in report.findings if f.category == category]
        if not items:
            continue
        lines.append(paint(f" {heading}", "1"))
        width = max(len(f"{clean(f.file)}:{f.line}") for f in items)
        for f in items:
            badge = paint(f"{f.severity.upper():<8}", COLORS[f.severity])
            where = paint(f"{clean(f.file)}:{f.line}".ljust(width), "2")
            subject = paint(clean(f.subject), "1") + "  " if f.subject else ""
            lines.append(f"  {badge} {where}  {subject}{clean(f.title)}")
            if f.detail:
                lines.append(paint(f"  {' ' * 8} {' ' * width}  {clean(f.detail)}", "2"))
            if f.fix:
                lines.append(f"  {' ' * 8} {' ' * width}  " + paint(f"{g['fix']} fix: {clean(f.fix)}", "32"))
        lines.append("")
    if report.skipped:
        lines.append(paint(" NOT SCANNED", "1"))
        lines += [f"  {clean(file)}  " + paint(clean(reason), "2") for file, reason in report.skipped[:10]]
        if len(report.skipped) > 10:
            lines.append(paint(f"  {g['sep']} and {len(report.skipped) - 10} more (all of them in --json)", "2"))
        lines.append("")
    if not report.findings:
        lines.append(paint(" nothing found: no hallucinated packages, no leaked secrets, no classic slips"
                           + ("" if report.complete else ", in the files that were read"), "32"))
    else:
        counts = [paint(f"{sum(f.severity == s for f in report.findings)} {s}", COLORS[s]) for s in reversed(SEVERITIES)]
        lines.append(" " + paint(sep, "2").join(counts))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug: Python's traceback, escaped (it can quote the input); 2, as 1 means findings
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(clean(line), file=sys.stderr)
        return 2


def _row(dep: Dependency) -> dict:
    return {key: value for key, value in vars(dep).items() if key != "lock"}


def _export(args) -> int:
    if not args.path.is_dir():
        print(f"slopcheck: --sbom needs a project directory: {clean(str(args.path))}", file=sys.stderr)
        return 2
    report = scan(args.path, online=False, exclude=args.exclude)
    try:
        text, gaps = export(report, args.sbom)
    except ValueError as e:                       # SOURCE_DATE_EPOCH
        print(f"slopcheck: {clean(str(e))}", file=sys.stderr)
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")      # the same bytes on Windows
    print(text)
    for gap in gaps:
        print(f"slopcheck: incomplete inventory: {clean(gap)}", file=sys.stderr)
    return 0


def _main(argv: list[str] | None) -> int:
    args = build_parser().parse_args(argv)
    if args.sbom:
        return _export(args)
    if not args.path.is_dir() and not args.path.is_file():
        print(f"slopcheck: not a directory: {clean(str(args.path))}", file=sys.stderr)
        return 2
    started = time.perf_counter()
    report = scan(args.path, online=not args.offline, exclude=args.exclude)
    elapsed = time.perf_counter() - started
    if args.path.is_file():
        for f in report.findings:
            if f.rule == "parse-error":
                print(f"slopcheck: {clean(f.title)}: {clean(f.file)}: {clean(f.detail)}", file=sys.stderr)
                return 2

    if args.json:
        print(json.dumps({"version": __version__, "schema_version": SCHEMA_VERSION, "root": report.root,
                          "online": report.online, "complete": report.complete,
                          "skipped": [{"file": file, "reason": reason} for file, reason in report.skipped],
                          "dependencies": [_row(d) for d in report.dependencies],
                          "locked": [_row(d) for d in report.locked],
                          "findings": [asdict(f) for f in report.findings]}, indent=2))
    else:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(errors="replace")
        color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()
        print(render(report, elapsed, color, _glyphs(sys.stdout)))

    worst = report.worst()
    return 1 if worst and rank(worst) >= rank(args.fail_on) else 0
