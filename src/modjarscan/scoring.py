"""Turns per-location signals into findings and a score. Combinations matter; lone traits do not."""
from .model import Finding

LEVELS = ("clean", "low", "suspicious", "high")
THRESHOLDS = {"low": 15, "suspicious": 50, "high": 80}
# Traits that legitimate mods commonly have. Together they can never exceed this.
WEAK_CAP = 40

_ATTACK_URLS = {
    "T1027.003": "https://attack.mitre.org/techniques/T1027/003/",
    "T1620": "https://attack.mitre.org/techniques/T1620/",
    "T1555": "https://attack.mitre.org/techniques/T1555/",
    "T1071.001": "https://attack.mitre.org/techniques/T1071/001/",
}

# rule id: (title, weight, weak, ATT&CK id)
RULES = {
    "MJ-REFLECT": ("Uses Java reflection (common in normal mods)", 5, True, None),
    "MJ-LOADER": ("Can define or load classes at runtime", 15, True, "T1620"),
    "MJ-EXEC": ("Can launch external processes", 10, True, None),
    "MJ-NET": ("Has code that opens network connections", 3, True, None),
    "MJ-CRYPTO": ("Uses encryption APIs", 3, True, None),
    "MJ-SCRIPT": ("Uses a scripting engine", 8, True, None),
    "MJ-SESSION": ("Reads the Minecraft session token", 10, True, None),
    "MJ-URL": ("Contains web addresses", 2, True, None),
    "MJ-IPURL": ("Contains a web address that points at a raw public IP", 15, True, None),
    "MJ-PASTE": ("References a paste or raw-file hosting service", 10, True, None),
    "MJ-WEBHOOK-REF": ("Mentions the Discord webhook API", 5, True, None),
    "MJ-AGENT": ("Manifest declares a Java agent", 15, True, None),
    "MJ-EXE": ("Ships a Windows executable", 15, True, None),
    "MJ-IMG-TRAIL": ("Image has extra data after its end marker", 10, True, None),
    "MJ-OPAQUE": ("Has a random-looking resource of unknown format", 10, True, None),
    "MJ-BUILT": ("Code assembles data from number arrays, out of reach of string checks", 10, True, None),
    "MJ-BUILT-NET": ("Network code assembles its data from number arrays", 3, True, None),
    "MJ-HIDDEN-NATIVE": ("Native program disguised as another file type", 3, True, None),
    "MJ-IMG-PAYLOAD": ("Executable or archive data appended after an image", 45, False, "T1027.003"),
    "MJ-IMG-BLOB": ("Large random-looking data appended after an image", 30, False, "T1027.003"),
    "MJ-MISMATCH": ("File named as an image is really code or an archive", 55, False, None),
    "MJ-HIDDEN": ("Code or archive stored under an unrelated file name", 30, False, None),
    "MJ-WEBHOOK": ("Contains a complete, hardcoded Discord webhook", 35, False, "T1071.001"),
    "MJ-CREDPATH": ("References where other programs keep credentials", 20, False, "T1555"),
    "MJ-B64": ("Sensitive address or path hidden with base64", 25, False, None),
    "MJ-C-STEGO-LOAD": ("Data hidden in an image AND code that can load classes", 40, False, "T1620"),
    "MJ-C-IMAGE-LOADER": ("One class both handles images and defines classes", 40, False, "T1620"),
    "MJ-C-FETCH-LOAD": ("One class both uses the network and loads classes", 25, False, "T1620"),
    "MJ-C-DECRYPT-LOAD": ("One class both decrypts data and loads classes", 30, False, "T1620"),
    "MJ-C-BUILT-LOAD": ("One class loads classes and assembles hidden data", 45, False, "T1620"),
    "MJ-C-BUILT-NET-LOAD": ("Network code hides its data, and the mod can load classes", 25, False, "T1620"),
    "MJ-C-DROPPER": ("Disguised native program together with code that launches processes", 35, False, None),
    "MJ-C-HIDDEN-LOAD": ("Disguised payload AND code that can load classes", 35, False, "T1620"),
    "MJ-C-AGENT-PAYLOAD": ("Java agent together with a disguised payload", 40, False, None),
    "MJ-C-EXFIL": ("Credential access together with a way to send data out", 45, False, "T1071.001"),
}

_MAX_EVIDENCE = 8


class Signals:
    def __init__(self):
        self._hits: dict[str, list[str]] = {}

    def add(self, rule_id: str, evidence: str):
        items = self._hits.setdefault(rule_id, [])
        if evidence not in items:
            items.append(evidence)

    def has(self, *rule_ids: str) -> bool:
        return any(r in self._hits for r in rule_ids)

    def evidence(self, rule_id: str) -> list[str]:
        return self._hits.get(rule_id, [])


def _combine(signals: Signals):
    def combo(rule_id, *sources):
        parts = [f"{s} at {signals.evidence(s)[0]}" for s in sources if signals.has(s)]
        signals.add(rule_id, "combines " + "; ".join(parts))

    stego = ("MJ-IMG-PAYLOAD", "MJ-IMG-BLOB", "MJ-MISMATCH")
    disguised = stego + ("MJ-HIDDEN",)
    if signals.has("MJ-LOADER"):
        if signals.has(*stego):
            combo("MJ-C-STEGO-LOAD", *stego, "MJ-LOADER")
        if signals.has("MJ-HIDDEN"):
            combo("MJ-C-HIDDEN-LOAD", "MJ-HIDDEN", "MJ-LOADER")
    if signals.has("MJ-AGENT") and signals.has(*disguised):
        combo("MJ-C-AGENT-PAYLOAD", "MJ-AGENT", *disguised)

    if signals.has("MJ-BUILT-NET") and signals.has("MJ-LOADER") and not signals.has("MJ-C-BUILT-LOAD"):
        combo("MJ-C-BUILT-NET-LOAD", "MJ-BUILT-NET", "MJ-LOADER")
    if signals.has("MJ-HIDDEN-NATIVE") and signals.has("MJ-EXEC"):
        combo("MJ-C-DROPPER", "MJ-HIDDEN-NATIVE", "MJ-EXEC")

    outbound = ("MJ-WEBHOOK", "MJ-WEBHOOK-REF", "MJ-IPURL", "MJ-PASTE")
    if signals.has("MJ-CREDPATH") and signals.has(*outbound, "MJ-URL", "MJ-NET"):
        combo("MJ-C-EXFIL", "MJ-CREDPATH", *outbound, "MJ-URL", "MJ-NET")
    elif signals.has("MJ-SESSION") and signals.has("MJ-WEBHOOK", "MJ-PASTE", "MJ-IPURL"):
        combo("MJ-C-EXFIL", "MJ-SESSION", *outbound)


def evaluate(signals: Signals, credential_categories: int) -> tuple[list[Finding], int, str]:
    _combine(signals)
    findings, weak, strong = [], 0, 0
    for rule_id, (title, weight, is_weak, attack) in RULES.items():
        evidence = signals.evidence(rule_id)
        if not evidence:
            continue
        # Several unrelated credential stores in one mod has no ordinary explanation.
        if rule_id == "MJ-CREDPATH" and credential_categories > 1:
            weight = 55
        if is_weak:
            weak += weight
        else:
            strong += weight
        shown = evidence[:_MAX_EVIDENCE]
        if len(evidence) > _MAX_EVIDENCE:
            shown.append(f"and {len(evidence) - _MAX_EVIDENCE} more")
        findings.append(Finding(rule_id, title, weight, shown, attack, _ATTACK_URLS.get(attack)))
    score = min(100, min(weak, WEAK_CAP) + strong)
    level = "clean"
    for name, threshold in THRESHOLDS.items():
        if score >= threshold:
            level = name
    findings.sort(key=lambda f: -f.severity_weight)
    return findings, score, level
