import argparse
import os
import sys
from pathlib import Path

from . import __version__, report
from .model import ScanResult
from .scanner import scan_jar
from .scoring import LEVELS, THRESHOLDS


def _collect(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            for root, dirs, files in os.walk(path):
                dirs.sort()
                found.extend(Path(root) / f for f in sorted(files) if f.lower().endswith(".jar"))
        elif path.is_file():
            found.append(path)
        else:
            raise FileNotFoundError(raw)
    return list(dict.fromkeys(found))


def _check_output(target: str, inputs: list[Path]):
    out = Path(target)
    if out.suffix.lower() == ".jar" or (out.exists() and any(out.samefile(p) for p in inputs)):
        raise ValueError(f"refusing to write a report over a jar: {target}")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(
        prog="modjar-scan", description="Read-only static scanner for Java/Minecraft mod jars.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan jar files or folders")
    scan.add_argument("paths", nargs="+", metavar="PATH")
    scan.add_argument("--json", metavar="FILE", help="write a JSON report")
    scan.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    scan.add_argument("--min-level", choices=LEVELS, default="clean",
                      help="only list files at or above this level (unscanned files always listed)")
    args = parser.parse_args(argv)

    try:
        inputs = _collect(args.paths)
        if not inputs:
            print("no .jar files found", file=sys.stderr)
            return 2
        for target in (args.json, args.html):
            if target:
                _check_output(target, inputs)
        result = ScanResult(__version__, [scan_jar(p) for p in inputs])
        minimum = LEVELS.index(args.min_level)
        shown = [r for r in result.reports if not r.scanned or LEVELS.index(r.level) >= minimum]
        print(report.console(result, shown))
        if args.json:
            Path(args.json).write_text(report.to_json(result, shown), encoding="utf-8")
        if args.html:
            Path(args.html).write_text(report.to_html(result, shown), encoding="utf-8",
                                       errors="replace")
    except (OSError, ValueError) as exc:
        print(f"error: {report.printable(str(exc))}", file=sys.stderr)
        return 2
    if any(r.score >= THRESHOLDS["suspicious"] for r in result.reports):
        return 1
    return 2 if any(not r.scanned for r in result.reports) else 0
