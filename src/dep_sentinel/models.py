from __future__ import annotations

from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"unknown": 0, "low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}


def normalize_severity(value: str | None) -> str:
    if not value:
        return "unknown"
    v = value.strip().lower()
    if v in ("moderate", "medium"):
        return "moderate"
    return v if v in SEVERITY_ORDER else "unknown"


def severity_rank(value: str | None) -> int:
    return SEVERITY_ORDER.get(normalize_severity(value), 0)


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str  # OSV ecosystem name: PyPI, npm, Go, crates.io, RubyGems
    source: str = ""
    pinned: bool = True
    spec: str = ""
    direct: bool = True

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name.lower()}@{self.version}"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    dependency: Dependency
    vuln_id: str
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: str = "unknown"
    score: float | None = None
    fixed_versions: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published: str = ""
    modified: str = ""
    ignored: bool = False
    ignore_reason: str = ""

    @property
    def key(self) -> str:
        return f"{self.dependency.key}:{self.vuln_id}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["key"] = self.key
        return d


@dataclass
class ScanResult:
    root: str
    dependencies: list[Dependency]
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    scanned_at: str = ""
    scan_id: int | None = None

    @property
    def active_findings(self) -> list[Finding]:
        return [f for f in self.findings if not f.ignored]

    def summary(self) -> dict:
        counts: dict[str, int] = {}
        for f in self.active_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "root": self.root,
            "scanned_at": self.scanned_at,
            "scan_id": self.scan_id,
            "dependencies": len(self.dependencies),
            "pinned": sum(1 for d in self.dependencies if d.pinned),
            "unpinned": sum(1 for d in self.dependencies if not d.pinned),
            "findings": len(self.active_findings),
            "ignored": len(self.findings) - len(self.active_findings),
            "by_severity": counts,
            "warnings": self.warnings,
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "dependencies": [d.to_dict() for d in self.dependencies],
            "findings": [f.to_dict() for f in self.findings],
        }
