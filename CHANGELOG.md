# Changelog

## 0.1.0 - 2026-12-31

- Initial release: parsers for requirements.txt, pyproject.toml (PEP 621 + Poetry), package.json/package-lock.json, go.mod, Cargo.toml/Cargo.lock, Gemfile.lock.
- OSV querybatch client with per-vulnerability hydration, CVSS 3.x base-score calculation, fixed-version extraction.
- Offline advisory file mode, expiring ignore policy, severity gate exit codes.
- SQLite scan history with new/fixed/persisting diffs.
- Text, Markdown, JSON, HTML and SARIF reports.
