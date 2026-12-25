import html
import json
from dataclasses import asdict

from .model import JarReport, ScanResult
from .scoring import THRESHOLDS

_MAX_NOTES = 20
DISCLAIMER = ("Static, read-only checks only. A score below the suspicious threshold does not "
              "show that a file is harmless.")


def printable(text: str) -> str:
    """Neutralise control characters so jar-controlled names cannot drive the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def status(report: JarReport) -> str:
    return report.level.upper() if report.scanned else "NOT SCANNED"


def _checked(report: JarReport) -> str:
    s = report.stats
    return (f"checked {s.get('entries', 0)} entries in {s.get('archives', 0)} archive(s): "
            f"{s.get('classes', 0)} classes, {s.get('images', 0)} images, "
            f"{s.get('text', 0)} text files, {s.get('other', 0)} other binaries")


def console(result: ScanResult, shown: list[JarReport]) -> str:
    lines = []
    for r in shown:
        lines.append(f"[{status(r)}] score {r.score}  {r.path}")
        lines.extend(f"  mod: {m}" for m in r.mod_info)
        for f in r.findings:
            attack = f" [{f.attack_id}]" if f.attack_id else ""
            lines.append(f"  {f.rule_id} (+{f.severity_weight}) {f.title}{attack}")
            lines.extend(f"      {e}" for e in f.evidence)
        lines.append(f"  {_checked(r)}")
        if r.coverage_notes:
            lines.append(f"  coverage gaps: {len(r.coverage_notes)}")
            lines.extend(f"      {n}" for n in r.coverage_notes[:_MAX_NOTES])
            if len(r.coverage_notes) > _MAX_NOTES:
                lines.append(f"      ... {len(r.coverage_notes) - _MAX_NOTES} more (see JSON report)")
    flagged = sum(r.score >= THRESHOLDS["suspicious"] for r in result.reports)
    unscanned = sum(not r.scanned for r in result.reports)
    lines.append(f"{len(result.reports)} file(s); {flagged} at or above 'suspicious'; "
                 f"{unscanned} not scanned.")
    lines.append(DISCLAIMER)
    return "\n".join(printable(line) for line in lines)


def to_json(result: ScanResult, shown: list[JarReport]) -> str:
    reports = []
    for r in shown:
        data = asdict(r)
        del data["entries"]
        reports.append(data)
    return json.dumps({"tool": "modjar-scan", "version": result.version,
                       "disclaimer": DISCLAIMER, "reports": reports}, indent=2)


def to_html(result: ScanResult, shown: list[JarReport]) -> str:
    def e(value) -> str:
        return html.escape(printable(str(value)), quote=True)

    parts = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
             'style-src \'unsafe-inline\'">',
             "<title>modjar-scan report</title><style>body{font:14px system-ui;margin:2em;"
             "max-width:70em}section{border-top:1px solid #999;padding:1em 0}"
             "li{overflow-wrap:anywhere}</style></head><body>",
             f"<h1>modjar-scan {e(result.version)}</h1><p>{e(DISCLAIMER)}</p>"]
    for r in shown:
        parts.append(f"<section><h2>{e(status(r))} (score {e(r.score)})</h2><p>{e(r.path)}</p>"
                     f"<p>SHA-256 {e(r.sha256)}</p><p>{e(_checked(r))}</p>")
        parts.extend(f"<p>mod: {e(m)}</p>" for m in r.mod_info)
        for f in r.findings:
            link = f' <a href="{e(f.reference)}">{e(f.attack_id)}</a>' if f.reference else ""
            items = "".join(f"<li>{e(x)}</li>" for x in f.evidence)
            parts.append(f"<h3>{e(f.rule_id)} (+{e(f.severity_weight)}) {e(f.title)}{link}</h3>"
                         f"<ul>{items}</ul>")
        if r.coverage_notes:
            items = "".join(f"<li>{e(n)}</li>" for n in r.coverage_notes)
            parts.append(f"<h3>Coverage gaps ({len(r.coverage_notes)})</h3><ul>{items}</ul>")
        parts.append("</section>")
    parts.append("</body></html>")
    return "".join(parts)
