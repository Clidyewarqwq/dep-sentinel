# dep-sentinel

Scan dependency manifests and lockfiles for known vulnerabilities via
[OSV.dev](https://osv.dev) — zero dependencies, pure-stdlib Python, with scan
history diffs and a CI severity gate.

It answers three questions for a repo: *what is pinned, what is known-bad,
and what changed since the last scan?*

## Features

- **6 ecosystems, 8 file formats**: `requirements.txt`, `pyproject.toml`
  (PEP 621 + Poetry), `package.json`, `package-lock.json` (v1 + v3, scoped
  packages), `go.mod`, `Cargo.toml`, `Cargo.lock`, `Gemfile.lock`.
  Lockfiles win over manifests in the same directory.
- **OSV batch querying** (`/v1/querybatch`, chunks of 100) with each unique
  vulnerability hydrated once; fixed versions extracted from affected ranges.
- **CVSS 3.x base scores computed locally** from vectors, so severity works
  even when an advisory has no label.
- **Unpinned ranges are flagged, not silently skipped** — a `>=` spec cannot
  be queried reliably, and the report says so.
- **Policy file**: `fail_on` severity gate plus ignore rules with a reason
  and an expiry date (expired ignores stop suppressing findings).
- **SQLite history**: every scan is recorded; `diff` shows new / fixed /
  persisting findings between scans.
- **Reports**: text, Markdown, JSON, self-contained HTML, and SARIF for
  GitHub code scanning.
- **Offline mode**: scan against a local advisory JSON file (air-gapped CI,
  deterministic tests).
- **Exit codes for CI**: `0` gate passed, `1` findings at/above `fail_on`,
  `2` error.

## Install

```bash
git clone https://github.com/Clidyewarqwq/dep-sentinel
cd dep-sentinel
pip install .          # or just use PYTHONPATH=src, there are no dependencies
```

Requires Python 3.11+.

## Usage

```bash
dep-sentinel scan .                          # live OSV scan of the current repo
dep-sentinel scan path/to/app --format sarif --output results.sarif
dep-sentinel scan . --config policy.toml --fail-on critical
dep-sentinel history                         # list recorded scans
dep-sentinel diff                            # new/fixed/persisting vs previous scan
```

Offline demo shipped in this repo (no network needed):

```bash
PYTHONPATH=src python -m dep_sentinel scan examples/vulnerable-app \
  --offline examples/advisories.json --no-history
```

Real output:

```text
dep-sentinel scan of examples/vulnerable-app at 2026-12-31T04:47:39+00:00
dependencies: 5 (3 pinned, 2 unpinned)
findings: 2 active, 0 ignored  {'moderate': 1, 'high': 1}

[HIGH] npm:lodash@4.17.20 GHSA-35jh-r3h4-6jhm -> fix: 4.17.21
    lodash command injection via template (demo record)
[MODERATE CVSS 6.5] PyPI:requests@2.19.0 GHSA-x84v-xcm2-53pg -> fix: 2.20.0
    requests before 2.20.0 leaks Authorization header on redirect (demo record)
warning: 2 unpinned dependencies were not queried (pin exact versions or commit a lockfile): PyPI:flask, npm:express
```

The same example against live OSV (2026-12-31) reports **41 findings**
(3 high, 13 moderate, 25 unknown-severity) across the three pinned
packages — old pins accumulate advisories fast, which is the point.

## Policy file

```toml
[dep-sentinel]
fail_on = "high"

[[dep-sentinel.ignore]]
id = "CVE-2018-18074"        # matches the vuln id or any alias
package = "requests"         # optional scope
reason = "not reachable in our deployment"
expires = "2026-06-01"       # after this date it stops suppressing
```

## How it compares

| | dep-sentinel | osv-scanner | pip-audit | Dependabot |
|---|---|---|---|---|
| Ecosystems | 6 | many | PyPI only | many |
| Runtime deps | none (stdlib) | Go binary | Python packages | GitHub-hosted |
| Resolves version ranges | no (flags them) | yes | yes | yes |
| Auto-fix / upgrade PRs | no | guided | fix mode | yes |
| Scan history + diff | yes (SQLite) | no | no | alerts UI |
| Offline advisory file | yes | yes | partial | no |
| SARIF output | yes | yes | no | n/a |

dep-sentinel is deliberately the small, auditable option: vendor it into a
repo, read it in one sitting, run it anywhere Python runs. For full graph
resolution and auto-remediation, use osv-scanner or Dependabot.

## Limitations

- Only exact/pinned versions are queried; ranges are reported as unpinned.
- Transitive dependencies appear only when a lockfile is committed.
- Severity is `unknown` when an advisory has neither a CVSS 3.x vector nor a
  database severity label.
- A clean scan means *no known advisories matched*, not "this code is safe".

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v   # 23 tests
```

See [docs/design.md](docs/design.md) for the pipeline overview.

## Support

If this saved you time, USDT (TRC20) tips are welcome:
`TTdkQmdTAsDrD5cFfNEP3iV3W8T7P7sphG`

## License

MIT
