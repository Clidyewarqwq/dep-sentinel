"""Scan policy: severity gate plus expiring, reasoned ignore entries."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .models import Finding, severity_rank


@dataclass
class IgnoreRule:
    vuln_id: str
    reason: str = ""
    expires: str = ""  # ISO date; empty means no expiry
    package: str = ""  # optional package-name scope

    def matches(self, finding: Finding, today: date) -> bool:
        ids = {finding.vuln_id, *finding.aliases}
        if self.vuln_id not in ids:
            return False
        if self.package and self.package.lower() != finding.dependency.name.lower():
            return False
        if self.expires:
            try:
                if date.fromisoformat(self.expires) < today:
                    return False  # expired ignores stop suppressing findings
            except ValueError:
                return False
        return True


@dataclass
class Policy:
    fail_on: str = "high"
    ignores: list[IgnoreRule] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path | None) -> "Policy":
        if not path:
            return cls()
        data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        section = data.get("dep-sentinel", data)
        ignores = [
            IgnoreRule(
                vuln_id=str(item.get("id", "")),
                reason=str(item.get("reason", "")),
                expires=str(item.get("expires", "")),
                package=str(item.get("package", "")),
            )
            for item in section.get("ignore", []) or []
            if item.get("id")
        ]
        return cls(fail_on=str(section.get("fail_on", "high")), ignores=ignores)

    def apply(self, findings: list[Finding], today: date | None = None) -> list[Finding]:
        today = today or date.today()
        for finding in findings:
            for rule in self.ignores:
                if rule.matches(finding, today):
                    finding.ignored = True
                    finding.ignore_reason = rule.reason or "ignored by policy"
                    break
        return findings

    def gate_failed(self, findings: list[Finding]) -> bool:
        threshold = severity_rank(self.fail_on)
        if threshold == 0:
            return False
        return any(not f.ignored and severity_rank(f.severity) >= threshold for f in findings)
