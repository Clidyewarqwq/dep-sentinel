import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dep_sentinel.cli import main, scan  # noqa: E402
from dep_sentinel.cvss import cvss3_base_score, score_to_severity  # noqa: E402
from dep_sentinel.models import Dependency, Finding, ScanResult  # noqa: E402
from dep_sentinel.osv import OfflineAdvisories, OsvClient, vuln_to_finding  # noqa: E402
from dep_sentinel.parsers import (  # noqa: E402
    discover, parse_cargo_lock, parse_cargo_toml, parse_gemfile_lock,
    parse_go_mod, parse_package_json, parse_package_lock, parse_pyproject,
    parse_requirements,
)
from dep_sentinel.policy import IgnoreRule, Policy  # noqa: E402
from dep_sentinel.report import RENDERERS  # noqa: E402
from dep_sentinel.storage import History  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


class ParserTests(unittest.TestCase):
    def test_requirements_pinned_and_range(self):
        deps = parse_requirements("requests==2.19.0\nflask>=2.0  # web\n# note\n-r other.txt\n", "r.txt")
        self.assertEqual([(d.name, d.pinned) for d in deps],
                         [("requests", True), ("flask", False)])

    def test_requirements_extras(self):
        deps = parse_requirements("uvicorn[standard]==0.30.0\n", "r.txt")
        self.assertEqual(deps[0].name, "uvicorn")
        self.assertTrue(deps[0].pinned)

    def test_pyproject_pep621_and_poetry(self):
        text = ('[project]\nname="x"\ndependencies=["httpx==0.27.0", "rich>=13"]\n'
                '[tool.poetry.dependencies]\npython="^3.11"\nclick="8.1.7"\n')
        deps = {d.name: d for d in parse_pyproject(text, "pyproject.toml")}
        self.assertTrue(deps["httpx"].pinned)
        self.assertFalse(deps["rich"].pinned)
        self.assertTrue(deps["click"].pinned)
        self.assertNotIn("python", deps)

    def test_package_json_ranges(self):
        deps = {d.name: d for d in parse_package_json(
            '{"dependencies":{"lodash":"4.17.20","express":"^4.18.0"}}', "package.json")}
        self.assertTrue(deps["lodash"].pinned)
        self.assertFalse(deps["express"].pinned)
        self.assertEqual(deps["express"].version, "4.18.0")

    def test_package_lock_v3_and_scoped(self):
        text = json.dumps({"packages": {"": {"name": "app"},
                                        "node_modules/@scope/pkg": {"version": "1.2.3"},
                                        "node_modules/a/node_modules/b": {"version": "2.0.0"}}})
        deps = parse_package_lock(text, "package-lock.json")
        self.assertEqual(sorted(d.name for d in deps), ["@scope/pkg", "b"])
        self.assertTrue(all(d.pinned and not d.direct for d in deps))

    def test_go_mod_block_and_single(self):
        deps = parse_go_mod("module x\nrequire golang.org/x/net v0.17.0\n"
                            "require (\n github.com/a/b v1.2.3 // indirect\n)\n", "go.mod")
        self.assertEqual([d.version for d in deps], ["0.17.0", "1.2.3"])

    def test_cargo_toml_and_lock(self):
        deps = parse_cargo_toml('[dependencies]\nserde="1.0"\ntokio={version="=1.38.0"}\n', "Cargo.toml")
        self.assertEqual({d.name: d.pinned for d in deps}, {"serde": False, "tokio": True})
        lock = parse_cargo_lock('[[package]]\nname="serde"\nversion="1.0.219"\n', "Cargo.lock")
        self.assertTrue(lock[0].pinned)

    def test_gemfile_lock(self):
        text = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.2.1)\n      dep (>= 1)\n\nPLATFORMS\n"
        deps = parse_gemfile_lock(text, "Gemfile.lock")
        self.assertEqual([(d.name, d.version) for d in deps], [("rake", "13.2.1")])

    def test_discover_prefers_lockfile_and_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / "package.json").write_text('{"dependencies":{"lodash":"^4.17.0"}}')
            (p / "package-lock.json").write_text(json.dumps(
                {"packages": {"node_modules/lodash": {"version": "4.17.20"}}}))
            (p / "requirements.txt").write_text("requests==2.19.0\n")
            (p / "pyproject.toml").write_text("not [valid toml")
            deps, warnings = discover(p)
            lodash = [d for d in deps if d.name == "lodash"]
            self.assertEqual(len(lodash), 1)
            self.assertEqual(lodash[0].version, "4.17.20")
            self.assertTrue(warnings)


class CvssTests(unittest.TestCase):
    def test_known_vectors(self):
        # Reference scores from the FIRST CVSS 3.1 calculator examples.
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N"), 6.5)
        self.assertEqual(cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"), 0.0)

    def test_bad_vector_and_labels(self):
        self.assertIsNone(cvss3_base_score("nonsense"))
        self.assertEqual(score_to_severity(9.8), "critical")
        self.assertEqual(score_to_severity(7.0), "high")
        self.assertEqual(score_to_severity(None), "unknown")


class OsvTests(unittest.TestCase):
    def test_vuln_to_finding_extracts_fix_and_severity(self):
        dep = Dependency("requests", "2.19.0", "PyPI")
        vuln = {"id": "GHSA-1", "aliases": ["CVE-1"], "summary": "bad",
                "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"name": "requests"},
                              "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}],
                "references": [{"url": "https://example.com"}]}
        f = vuln_to_finding(dep, vuln)
        self.assertEqual((f.severity, f.fixed_versions), ("high", ["2.20.0"]))

    def test_client_batches_and_hydrates_once(self):
        calls = []

        def opener(req):
            calls.append(req.full_url)
            if req.full_url.endswith("/querybatch"):
                body = json.loads(req.data)
                return json.dumps({"results": [
                    {"vulns": [{"id": "GHSA-1"}]} for _ in body["queries"]]}).encode()
            return json.dumps({"id": "GHSA-1", "summary": "bad",
                               "database_specific": {"severity": "CRITICAL"}}).encode()

        deps = [Dependency("a", "1.0", "PyPI"), Dependency("b", "2.0", "npm"),
                Dependency("c", ">=1", "PyPI", pinned=False)]
        findings = OsvClient(opener=opener).query(deps)
        self.assertEqual(len(findings), 2)  # unpinned skipped
        self.assertEqual(calls.count("https://api.osv.dev/v1/vulns/GHSA-1"), 1)

    def test_offline_advisories_example(self):
        deps, _ = discover(ROOT / "examples" / "vulnerable-app")
        findings = OfflineAdvisories(ROOT / "examples" / "advisories.json").query(deps)
        self.assertEqual(sorted(f.vuln_id for f in findings),
                         ["GHSA-35jh-r3h4-6jhm", "GHSA-x84v-xcm2-53pg"])


class PolicyTests(unittest.TestCase):
    def _finding(self, severity="high"):
        return Finding(Dependency("requests", "2.19.0", "PyPI"), "GHSA-1",
                       aliases=["CVE-1"], severity=severity)

    def test_ignore_by_alias_and_expiry(self):
        policy = Policy(ignores=[IgnoreRule("CVE-1", reason="accepted", expires="2099-01-01")])
        f = policy.apply([self._finding()], today=date(2026, 12, 31))[0]
        self.assertTrue(f.ignored)
        expired = Policy(ignores=[IgnoreRule("CVE-1", expires="2020-01-01")])
        f2 = expired.apply([self._finding()], today=date(2026, 12, 31))[0]
        self.assertFalse(f2.ignored)

    def test_gate(self):
        self.assertTrue(Policy(fail_on="high").gate_failed([self._finding("critical")]))
        self.assertFalse(Policy(fail_on="high").gate_failed([self._finding("low")]))
        self.assertFalse(Policy(fail_on="").gate_failed([self._finding("critical")]))

    def test_load_example_policy(self):
        policy = Policy.load(ROOT / "examples" / "policy.toml")
        self.assertEqual(policy.fail_on, "high")
        self.assertEqual(policy.ignores[0].package, "requests")


class StorageAndReportTests(unittest.TestCase):
    def _result(self, vuln_ids):
        dep = Dependency("requests", "2.19.0", "PyPI", source="requirements.txt")
        return ScanResult(root=".", dependencies=[dep],
                          findings=[Finding(dep, v, severity="high", summary="bad")
                                    for v in vuln_ids],
                          scanned_at="2026-12-31T00:00:00+00:00")

    def test_history_diff(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = History(Path(tmp) / "h.db")
            history.record(self._result(["GHSA-1", "GHSA-2"]))
            history.record(self._result(["GHSA-2", "GHSA-3"]))
            diff = history.diff()
            self.assertEqual([f["vuln_id"] for f in diff["new"]], ["GHSA-3"])
            self.assertEqual([f["vuln_id"] for f in diff["fixed"]], ["GHSA-1"])
            self.assertEqual([f["vuln_id"] for f in diff["persisting"]], ["GHSA-2"])
            self.assertEqual(len(history.list_scans()), 2)
            history.close()

    def test_all_renderers(self):
        result = self._result(["GHSA-1"])
        for name, render in RENDERERS.items():
            out = render(result)
            self.assertIn("GHSA-1", out, name)
        sarif = json.loads(RENDERERS["sarif"](result))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")


class CliTests(unittest.TestCase):
    def test_scan_offline_exit_codes_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "h.db")
            out = Path(tmp) / "report.json"
            code = main(["scan", str(ROOT / "examples" / "vulnerable-app"),
                         "--offline", str(ROOT / "examples" / "advisories.json"),
                         "--format", "json", "--output", str(out), "--db", db])
            self.assertEqual(code, 1)  # high finding trips the default gate
            data = json.loads(out.read_text())
            self.assertEqual(data["summary"]["findings"], 2)
            self.assertEqual(main(["history", "--db", db]), 0)
            self.assertEqual(main(["diff", "--db", db]), 0)

    def test_scan_with_policy_ignore_passes_gate(self):
        code = main(["scan", str(ROOT / "examples" / "vulnerable-app"),
                     "--offline", str(ROOT / "examples" / "advisories.json"),
                     "--config", str(ROOT / "examples" / "policy.toml"),
                     "--fail-on", "critical", "--no-history", "--format", "text"])
        self.assertEqual(code, 0)

    def test_missing_path_is_error_2(self):
        self.assertEqual(main(["scan", "/nonexistent-xyz", "--no-history"]), 2)

    def test_scan_warns_about_unpinned(self):
        deps, _ = discover(ROOT / "examples" / "vulnerable-app")
        result = scan(ROOT / "examples" / "vulnerable-app",
                      OfflineAdvisories(ROOT / "examples" / "advisories.json"), Policy())
        self.assertTrue(any("unpinned" in w for w in result.warnings))
        self.assertGreater(len(deps), 3)


if __name__ == "__main__":
    unittest.main()
