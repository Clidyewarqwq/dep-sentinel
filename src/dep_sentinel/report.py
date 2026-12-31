"""Text, Markdown, JSON, self-contained HTML and SARIF report renderers."""
from __future__ import annotations

import html
import json

from .models import ScanResult, severity_rank

_ICON = {"critical": "CRITICAL", "high": "HIGH", "moderate": "MODERATE",
         "low": "LOW", "unknown": "UNKNOWN"}


def _sorted(result: ScanResult):
    return sorted(result.findings,
                  key=lambda f: (-severity_rank(f.severity), -(f.score or 0),
                                 f.dependency.name.lower()))


def render_text(result: ScanResult) -> str:
    s = result.summary()
    lines = [
        f"dep-sentinel scan of {s['root']} at {s['scanned_at']}",
        f"dependencies: {s['dependencies']} ({s['pinned']} pinned, {s['unpinned']} unpinned)",
        f"findings: {s['findings']} active, {s['ignored']} ignored  {s['by_severity']}",
        "",
    ]
    for f in _sorted(result):
        tag = " [ignored]" if f.ignored else ""
        score = f" CVSS {f.score}" if f.score is not None else ""
        fixed = f" -> fix: {', '.join(f.fixed_versions)}" if f.fixed_versions else ""
        lines.append(f"[{_ICON.get(f.severity, 'UNKNOWN')}{score}] "
                     f"{f.dependency.ecosystem}:{f.dependency.name}@{f.dependency.version} "
                     f"{f.vuln_id}{fixed}{tag}")
        if f.summary:
            lines.append(f"    {f.summary}")
    for warning in result.warnings:
        lines.append(f"warning: {warning}")
    if not result.findings:
        lines.append("No known vulnerabilities in pinned dependencies.")
    return "\n".join(lines) + "\n"


def render_markdown(result: ScanResult) -> str:
    s = result.summary()
    lines = [
        "# dep-sentinel report",
        "",
        f"- Root: `{s['root']}`",
        f"- Scanned: {s['scanned_at']}",
        f"- Dependencies: {s['dependencies']} ({s['pinned']} pinned, {s['unpinned']} unpinned)",
        f"- Active findings: {s['findings']} (ignored: {s['ignored']})",
        "",
        "| Severity | Package | Version | Vulnerability | Fixed in |",
        "|---|---|---|---|---|",
    ]
    for f in _sorted(result):
        lines.append(
            f"| {f.severity} | {f.dependency.ecosystem}:{f.dependency.name} "
            f"| {f.dependency.version} | {f.vuln_id} | {', '.join(f.fixed_versions) or '-'} |"
        )
    if result.warnings:
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in result.warnings]
    return "\n".join(lines) + "\n"


def render_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2) + "\n"


def render_html(result: ScanResult) -> str:
    s = result.summary()
    rows = []
    for f in _sorted(result):
        rows.append(
            "<tr>"
            f"<td class='sev-{html.escape(f.severity)}'>{html.escape(f.severity)}</td>"
            f"<td>{html.escape(f.dependency.ecosystem)}:{html.escape(f.dependency.name)}</td>"
            f"<td>{html.escape(f.dependency.version)}</td>"
            f"<td>{html.escape(f.vuln_id)}</td>"
            f"<td>{html.escape(', '.join(f.fixed_versions) or '-')}</td>"
            f"<td>{html.escape(f.summary)}</td>"
            "</tr>"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>dep-sentinel report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;font-size:.9rem}}
.sev-critical{{background:#7f1d1d;color:#fff}}.sev-high{{background:#dc2626;color:#fff}}
.sev-moderate{{background:#f59e0b}}.sev-low{{background:#fde68a}}
</style></head><body>
<h1>dep-sentinel report</h1>
<p>Root <code>{html.escape(str(s['root']))}</code> &middot; {html.escape(str(s['scanned_at']))}
&middot; {s['dependencies']} dependencies &middot; {s['findings']} active findings</p>
<table><thead><tr><th>Severity</th><th>Package</th><th>Version</th>
<th>Vulnerability</th><th>Fixed in</th><th>Summary</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
</body></html>
"""


def render_sarif(result: ScanResult) -> str:
    rules, seen, results = [], set(), []
    for f in _sorted(result):
        if f.vuln_id not in seen:
            seen.add(f.vuln_id)
            rules.append({
                "id": f.vuln_id,
                "name": f.vuln_id,
                "shortDescription": {"text": f.summary or f.vuln_id},
                "properties": {"severity": f.severity, "tags": ["security", "dependencies"]},
            })
        level = {"critical": "error", "high": "error", "moderate": "warning"}.get(f.severity, "note")
        results.append({
            "ruleId": f.vuln_id,
            "level": level,
            "message": {"text": f"{f.dependency.ecosystem}:{f.dependency.name}@"
                                f"{f.dependency.version} is affected by {f.vuln_id}. "
                                f"{f.summary}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.dependency.source or result.root},
            }}],
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "dep-sentinel", "version": "0.1.0", "rules": rules}},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2) + "\n"


RENDERERS = {
    "text": render_text,
    "markdown": render_markdown,
    "json": render_json,
    "html": render_html,
    "sarif": render_sarif,
}
