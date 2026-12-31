"""OSV.dev client plus an offline advisory-file source with the same shape."""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Callable

from .cvss import cvss3_base_score, score_to_severity
from .models import Dependency, Finding, normalize_severity

OSV_BASE = "https://api.osv.dev/v1"
Opener = Callable[[urllib.request.Request], bytes]


def _default_opener(req: urllib.request.Request) -> bytes:
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https host
        return resp.read()


def _request(url: str, payload: dict | None) -> urllib.request.Request:
    data = json.dumps(payload).encode() if payload is not None else None
    return urllib.request.Request(url, data=data, headers={
        "Content-Type": "application/json",
        "User-Agent": "dep-sentinel/0.1 (+https://github.com/Clidyewarqwq/dep-sentinel)",
    })


def vuln_to_finding(dep: Dependency, vuln: dict) -> Finding:
    score: float | None = None
    severity = "unknown"
    for entry in vuln.get("severity", []) or []:
        if str(entry.get("type", "")).startswith("CVSS_V3"):
            score = cvss3_base_score(str(entry.get("score", "")))
            if score is not None:
                severity = score_to_severity(score)
                break
    db_specific = vuln.get("database_specific") or {}
    if severity == "unknown" and db_specific.get("severity"):
        severity = normalize_severity(str(db_specific["severity"]))
    fixed: list[str] = []
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package") or {}
        if pkg.get("name", "").lower() not in ("", dep.name.lower()):
            continue
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if event.get("fixed") and str(event["fixed"]) not in fixed:
                    fixed.append(str(event["fixed"]))
    refs = [str(r["url"]) for r in vuln.get("references", []) or [] if r.get("url")]
    return Finding(
        dependency=dep,
        vuln_id=str(vuln.get("id", "UNKNOWN")),
        summary=str(vuln.get("summary") or vuln.get("details") or "")[:300],
        aliases=[str(a) for a in vuln.get("aliases", []) or []],
        severity=severity,
        score=score,
        fixed_versions=fixed,
        references=refs[:5],
        published=str(vuln.get("published", "")),
        modified=str(vuln.get("modified", "")),
    )


class OsvClient:
    """Queries OSV in batches, then hydrates each unique vulnerability once."""

    def __init__(self, opener: Opener | None = None, base_url: str = OSV_BASE, chunk: int = 100):
        self.opener = opener or _default_opener
        self.base_url = base_url.rstrip("/")
        self.chunk = chunk
        self._vuln_cache: dict[str, dict] = {}

    def _post(self, path: str, payload: dict) -> dict:
        return json.loads(self.opener(_request(f"{self.base_url}{path}", payload)))

    def _get_vuln(self, vuln_id: str) -> dict:
        if vuln_id not in self._vuln_cache:
            raw = self.opener(_request(f"{self.base_url}/vulns/{vuln_id}", None))
            self._vuln_cache[vuln_id] = json.loads(raw)
        return self._vuln_cache[vuln_id]

    def query(self, deps: list[Dependency]) -> list[Finding]:
        pinned = [d for d in deps if d.pinned and d.version]
        findings: list[Finding] = []
        for start in range(0, len(pinned), self.chunk):
            batch = pinned[start:start + self.chunk]
            payload = {"queries": [
                {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                for d in batch
            ]}
            results = self._post("/querybatch", payload).get("results", [])
            for dep, result in zip(batch, results):
                for stub in (result or {}).get("vulns", []) or []:
                    vuln_id = str(stub.get("id", ""))
                    if not vuln_id:
                        continue
                    try:
                        vuln = self._get_vuln(vuln_id)
                    except Exception:
                        vuln = {"id": vuln_id, "modified": stub.get("modified", "")}
                    findings.append(vuln_to_finding(dep, vuln))
        return findings


class OfflineAdvisories:
    """Local JSON advisory DB for air-gapped runs and deterministic tests.

    Format: ``[{"ecosystem": "PyPI", "name": "requests", "versions": ["2.19.0"],
    "vuln": { ...OSV record... }}]``. A record without ``versions`` matches
    every version of that package.
    """

    def __init__(self, path: str | Path):
        self.records = json.loads(Path(path).read_text(encoding="utf-8"))

    def query(self, deps: list[Dependency]) -> list[Finding]:
        findings = []
        for dep in deps:
            if not dep.pinned or not dep.version:
                continue
            for record in self.records:
                if record.get("ecosystem") != dep.ecosystem:
                    continue
                if str(record.get("name", "")).lower() != dep.name.lower():
                    continue
                versions = record.get("versions")
                if versions is not None and dep.version not in [str(v) for v in versions]:
                    continue
                findings.append(vuln_to_finding(dep, record.get("vuln", {})))
        return findings
