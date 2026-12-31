"""Command line interface.

Exit codes: 0 = gate passed, 1 = findings at/above the fail-on severity,
2 = usage or runtime error.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import ScanResult
from .osv import OfflineAdvisories, OsvClient
from .parsers import discover
from .policy import Policy
from .report import RENDERERS
from .storage import History

DEFAULT_DB = ".dep-sentinel.db"


def scan(root: Path, source, policy: Policy) -> ScanResult:
    deps, warnings = discover(root)
    findings = policy.apply(source.query(deps))
    unpinned = [d for d in deps if not d.pinned]
    if unpinned:
        warnings.append(
            f"{len(unpinned)} unpinned dependencies were not queried "
            f"(pin exact versions or commit a lockfile): "
            + ", ".join(f"{d.ecosystem}:{d.name}" for d in unpinned[:10])
        )
    return ScanResult(
        root=str(root),
        dependencies=deps,
        findings=findings,
        warnings=warnings,
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dep-sentinel",
                                     description="Scan dependency manifests for known vulnerabilities (OSV).")
    parser.add_argument("--version", action="version", version=f"dep-sentinel {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a project directory")
    p_scan.add_argument("path", nargs="?", default=".")
    p_scan.add_argument("--format", choices=sorted(RENDERERS), default="text")
    p_scan.add_argument("--output", help="write report to this file instead of stdout")
    p_scan.add_argument("--db", default=DEFAULT_DB, help="history database path")
    p_scan.add_argument("--no-history", action="store_true", help="do not record this scan")
    p_scan.add_argument("--offline", metavar="ADVISORIES.json",
                        help="use a local advisory file instead of api.osv.dev")
    p_scan.add_argument("--config", help="policy TOML (fail_on, ignore rules)")
    p_scan.add_argument("--fail-on", choices=["low", "moderate", "high", "critical", "never"],
                        help="override policy fail-on severity")

    p_hist = sub.add_parser("history", help="list recorded scans")
    p_hist.add_argument("--db", default=DEFAULT_DB)
    p_hist.add_argument("--limit", type=int, default=20)

    p_diff = sub.add_parser("diff", help="diff findings between two scans (default: latest two)")
    p_diff.add_argument("--db", default=DEFAULT_DB)
    p_diff.add_argument("--newer", type=int)
    p_diff.add_argument("--older", type=int)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "history":
            history = History(args.db)
            for row in history.list_scans(args.limit):
                print(f"#{row['id']} {row['scanned_at']} root={row['root']} "
                      f"deps={row['dep_count']} findings={row['finding_count']}")
            history.close()
            return 0
        if args.command == "diff":
            history = History(args.db)
            result = history.diff(args.newer, args.older)
            history.close()
            print(json.dumps(result, indent=2))
            return 0

        root = Path(args.path)
        if not root.exists():
            print(f"error: path does not exist: {root}", file=sys.stderr)
            return 2
        policy = Policy.load(args.config)
        if args.fail_on:
            policy.fail_on = "" if args.fail_on == "never" else args.fail_on
        source = OfflineAdvisories(args.offline) if args.offline else OsvClient()
        result = scan(root, source, policy)
        if not args.no_history:
            history = History(args.db)
            history.record(result)
            history.close()
        rendered = RENDERERS[args.format](result)
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
            print(f"report written to {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(rendered)
        return 1 if policy.gate_failed(result.findings) else 0
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
