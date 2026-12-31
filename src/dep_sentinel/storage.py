"""SQLite scan history with new / fixed / persisting diffs between scans."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Finding, ScanResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    dep_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    key TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    vuln_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    ignored INTEGER NOT NULL DEFAULT 0,
    payload TEXT NOT NULL,
    PRIMARY KEY (scan_id, key)
);
"""


class History:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(_SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def record(self, result: ScanResult) -> int:
        cur = self.conn.execute(
            "INSERT INTO scans (root, scanned_at, dep_count, finding_count) VALUES (?,?,?,?)",
            (result.root, result.scanned_at, len(result.dependencies), len(result.active_findings)),
        )
        scan_id = int(cur.lastrowid)
        self.conn.executemany(
            "INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?)",
            [
                (scan_id, f.key, f.dependency.name, f.dependency.version,
                 f.dependency.ecosystem, f.vuln_id, f.severity, int(f.ignored),
                 json.dumps(f.to_dict()))
                for f in result.findings
            ],
        )
        self.conn.commit()
        result.scan_id = scan_id
        return scan_id

    def list_scans(self, limit: int = 20) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def _keys(self, scan_id: int) -> dict[str, dict]:
        rows = self.conn.execute(
            "SELECT key, payload FROM findings WHERE scan_id=? AND ignored=0", (scan_id,)
        ).fetchall()
        return {r["key"]: json.loads(r["payload"]) for r in rows}

    def diff(self, newer_id: int | None = None, older_id: int | None = None) -> dict:
        scans = self.list_scans(limit=2)
        if newer_id is None:
            if not scans:
                return {"new": [], "fixed": [], "persisting": [], "newer": None, "older": None}
            newer_id = scans[0]["id"]
        if older_id is None:
            older = [s for s in self.list_scans(limit=50) if s["id"] < newer_id]
            older_id = older[0]["id"] if older else None
        new_map = self._keys(newer_id)
        old_map = self._keys(older_id) if older_id else {}
        return {
            "newer": newer_id,
            "older": older_id,
            "new": [new_map[k] for k in sorted(new_map.keys() - old_map.keys())],
            "fixed": [old_map[k] for k in sorted(old_map.keys() - new_map.keys())],
            "persisting": [new_map[k] for k in sorted(new_map.keys() & old_map.keys())],
        }
