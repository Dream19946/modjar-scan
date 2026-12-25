"""Scans eval/corpus/ with modjarscan and writes eval/REPORT.md. Read-only; executes no sample.

    python -I eval/run_eval.py [--tuned-on JAR ...]

--tuned-on JAR ... also scans the jar paths you pass after it (for example the samples the rules
were tuned on); no sample path is stored in this file. Run make_corpus.py first.
"""
import sys
from pathlib import Path

EVAL = Path(__file__).resolve().parent
sys.path.insert(0, str(EVAL.parent / "src"))

from modjarscan.scanner import scan_jar  # noqa: E402
from modjarscan.scoring import THRESHOLDS  # noqa: E402

CUTOFF = THRESHOLDS["suspicious"]

CAVEATS = """## What these numbers do and do not mean

- The synthetic positives are inert reproductions of known techniques. They are not obfuscated, so
  they **overstate** real-world detection: real malware renames, encrypts and restructures code
  and will slip past string and structure rules.
- This is a held-out set only in that these exact files were not used for tuning. Its author had
  read the scanner's rules, so it is **not a blind test**.
- False positives are measured on synthetic benign files only, until real known-good mods are
  added to `eval/corpus/benign_real/`. Synthetic benign files are far smaller and simpler than
  real mods.
- The scanner has **not** been evaluated against real, unseen malware, because we do not collect
  malware samples. No detection rate for real-world threats is claimed.
"""


def scan(path: Path) -> dict:
    report = scan_jar(path)
    return {"name": path.name, "score": report.score, "level": report.level,
            "scanned": report.scanned, "rules": [f.rule_id for f in report.findings],
            "gaps": len(report.coverage_notes)}


def table(rows: list[dict], label: str) -> list[str]:
    lines = ["| file | label | score | level | rules | coverage gaps |",
             "|---|---|---|---|---|---|"]
    for row in rows:
        level = row["level"] if row["scanned"] else "NOT SCANNED"
        lines.append(f"| {row['name']} | {label} | {row['score']} | {level} | "
                     f"{', '.join(row['rules']) or '-'} | {row['gaps']} |")
    return lines


def rate(rows: list[dict]) -> str:
    if not rows:
        return "n/a (no files)"
    hit = sum(r["score"] >= CUTOFF for r in rows)
    return f"{hit}/{len(rows)} ({100 * hit / len(rows):.0f}%)"


def listing(rows: list[dict]) -> list[str]:
    return [f"- {r['name']}: score {r['score']} ({r['level']}), "
            f"rules: {', '.join(r['rules']) or 'none'}" for r in rows] or ["- none"]


def main() -> int:
    groups = {label: [scan(p) for p in sorted((EVAL / "corpus" / label).glob("*.jar"))]
              for label in ("malicious", "benign", "benign_real")}
    bad, synthetic, real = groups["malicious"], groups["benign"], groups["benign_real"]
    if not bad or not synthetic:
        print("corpus missing: run make_corpus.py first", file=sys.stderr)
        return 2
    hard = [r for r in synthetic if r["name"].startswith("hard_")]
    basic = [r for r in synthetic if r not in hard]
    benign = synthetic + real
    missed = [r for r in bad if r["score"] < CUTOFF]
    tripped = [r for r in benign if r["score"] >= CUTOFF]

    summary = [
        f"- Detection recall (synthetic malicious scored >= {CUTOFF}, suspicious): {rate(bad)}",
        f"- False-positive rate, all benign: {rate(benign)}",
        f"  - basic synthetic benign: {rate(basic)}",
        f"  - harder synthetic probes (`hard_*`): {rate(hard)}",
        f"  - real known-good mods (`benign_real/`): {rate(real)}",
    ]
    out = ["# modjar-scan evaluation", "", CAVEATS, "## Summary", "", *summary, "",
           "The sets are tiny; each file moves a rate by many points.", "",
           "## Missed malicious files", "", *listing(missed), "",
           "## Benign files at or above suspicious", "", *listing(tripped), "",
           "## Malicious (synthetic, inert)", "", *table(bad, "malicious"), "",
           "## Benign (synthetic)", "", *table(synthetic, "benign"), ""]
    if real:
        out += ["## Benign (real known-good)", "", *table(real, "benign"), ""]
    if "--tuned-on" in sys.argv:
        tuned = [Path(a) for a in sys.argv[sys.argv.index("--tuned-on") + 1:]
                 if not a.startswith("-")]
        out += ["## Tuned-on real samples (NOT evidence of generalization)", "",
                "The rules were adjusted using these files, so their scores only show that the "
                "tuning still holds. They are not counted in any rate above.", ""]
        present = [scan(p) for p in tuned if p.is_file()]
        out += table(present, "tuned-on")
        out += [f"\n- {p.name}: not found, not scanned" for p in tuned if not p.is_file()]
        out.append("")

    (EVAL / "REPORT.md").write_text("\n".join(out), encoding="utf-8")
    print("\n".join(summary))
    for title, rows in (("MISSED", missed), ("FALSE POSITIVES", tripped)):
        print(title, *listing(rows), sep="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
