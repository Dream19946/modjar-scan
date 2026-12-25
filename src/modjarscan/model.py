from dataclasses import dataclass, field


@dataclass
class Finding:
    rule_id: str
    title: str
    severity_weight: int
    evidence: list[str]
    attack_id: str | None = None
    reference: str | None = None


@dataclass
class EntryReport:
    name: str
    size: int
    kind: str


@dataclass
class JarReport:
    path: str
    sha256: str = ""
    findings: list[Finding] = field(default_factory=list)
    coverage_notes: list[str] = field(default_factory=list)
    score: int = 0
    level: str = "clean"
    scanned: bool = False
    entries: list[EntryReport] = field(default_factory=list)
    mod_info: list[str] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)


@dataclass
class ScanResult:
    version: str
    reports: list[JarReport] = field(default_factory=list)
