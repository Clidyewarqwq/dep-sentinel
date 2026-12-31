# Design notes

Pipeline: `discover -> query -> policy -> record -> render`.

- **parsers.py** walks the tree (skipping `node_modules`, `.venv`, `target`, ...)
  and parses manifests/lockfiles. When a lockfile and its manifest sit in the
  same directory the lockfile wins, because it carries resolved exact versions.
- **osv.py** sends pinned dependencies to `POST /v1/querybatch` in chunks of
  100, then hydrates each unique vulnerability once via `GET /v1/vulns/{id}`.
  The offline source implements the same `query(deps) -> [Finding]` interface.
- **cvss.py** computes CVSS 3.0/3.1 base scores so severity does not depend on
  the advisory carrying a label.
- **policy.py** applies expiring ignore rules (an expired ignore stops
  suppressing) and decides the CI gate.
- **storage.py** keeps every scan in SQLite; `diff` compares finding keys
  (`ecosystem:name@version:vuln`) between two scans.
- **report.py** renders text/Markdown/JSON/HTML/SARIF from one `ScanResult`.

Deliberate non-goals: resolving version ranges, building dependency graphs,
auto-fixing/upgrading packages, scanning container images or binaries. Use
osv-scanner / Dependabot for those; dep-sentinel stays a small, auditable,
zero-dependency checker you can vendor into any repo.
