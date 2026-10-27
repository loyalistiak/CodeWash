"""F186: Reject incomplete scans, new advisories and unreviewed Git sources."""

from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from unittest.mock import patch

import dependency_audit as audit


NOW = datetime(2026, 10, 27, 12, tzinfo=timezone.utc)
DB = "a" * 40
ROOT = Path(__file__).resolve().parents[1]
PASTE = ("paste", "1.0.15", audit.REGISTRY)
GLIB = ("glib", "0.18.5", audit.REGISTRY)


def cargo_report(identities):
    return {"database": {"last-commit": DB, "last-updated": NOW.isoformat(), "advisory-count": 10},
            "lockfile": {"dependency-count": len(identities)},
            "settings": {"ignore": [], "severity": None, "target_arch": [], "target_os": [],
                         "informational_warnings": ["notice", "unmaintained", "unsound"]},
            "vulnerabilities": {"found": False, "count": 0, "list": []}, "warnings": {}}


def warning(identity=PASTE, advisory="RUSTSEC-2024-0436", kind="unmaintained"):
    name, version, source = identity
    return {"kind": kind, "package": {"name": name, "version": version, "source": source},
            "advisory": {"id": advisory}}


def npm_report(identities=frozenset({("fixture", "1.0.0")})):
    return {"results": [{"source": {"path": "package-lock.json", "type": "lockfile"},
                         "packages": [{"package": {"name": name, "version": version, "ecosystem": "npm"},
                                       "vulnerabilities": []} for name, version in identities]}]}


class Clock(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for name in audit.INPUTS:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)

    def test_git_projection_uses_reviewed_published_versions(self):
        inventories, projected, fingerprints = audit.inventory(self.root)
        packages = tomllib.loads(projected)["package"]
        self.assertEqual({p["name"]: p["version"] for p in packages}, audit.PROJECTION)
        self.assertEqual(len(inventories["git-registry-projection"]), 5)
        self.assertEqual(set(fingerprints), set(audit.INPUTS))

    def test_changed_or_floating_patch_cannot_use_backport_evidence(self):
        path = self.root / "desktop/src-tauri/Cargo.toml"
        text = path.read_text()
        for revision in ("main", "0" * 40):
            with self.subTest(revision=revision):
                path.write_text(text.replace(audit.GLIB_REV, revision))
                with self.assertRaisesRegex(ValueError, "Git patch"):
                    audit.inventory(self.root)

    def test_changed_git_lock_revision_is_rejected(self):
        path = self.root / "desktop/src-tauri/Cargo.lock"
        path.write_text(path.read_text().replace(audit.GLIB_REV, "0" * 40))
        with self.assertRaisesRegex(ValueError, "dependency source"):
            audit.inventory(self.root)

    def test_new_path_dependency_requires_source_review(self):
        path = self.root / "Cargo.lock"
        path.write_text(path.read_text() + '\n[[package]]\nname="unreviewed"\nversion="1.0.0"\n')
        with self.assertRaisesRegex(ValueError, "path dependency"):
            audit.inventory(self.root)

    def test_known_maintenance_stays_visible(self):
        report = cargo_report({PASTE})
        report["warnings"]["unmaintained"] = [warning()]
        findings, errors = audit.rust_findings(report, {PASTE}, "backend", DB, NOW)
        self.assertEqual(errors, [])
        self.assertEqual(findings[0]["classification"], "open-maintenance")

    def test_new_advisory_and_changed_version_are_blocked(self):
        for identity, advisory_id in ((PASTE, "RUSTSEC-2026-9999"),
                                       (("paste", "1.0.16", audit.REGISTRY), "RUSTSEC-2024-0436")):
            with self.subTest(identity=identity, advisory=advisory_id):
                report = cargo_report({identity})
                report["warnings"]["unmaintained"] = [warning(identity, advisory_id)]
                findings, errors = audit.rust_findings(report, {identity}, "backend", DB, NOW)
                self.assertTrue(errors)
                self.assertEqual(findings[0]["classification"], "blocked")

    def test_vulnerability_never_inherits_maintenance_baseline(self):
        report = cargo_report({PASTE})
        report["vulnerabilities"] = {"found": True, "count": 1, "list": [warning()]}
        _, errors = audit.rust_findings(report, {PASTE}, "backend", DB, NOW)
        self.assertTrue(errors)

    def test_backport_classification_is_only_for_the_git_projection(self):
        report = cargo_report({GLIB})
        report["warnings"]["unsound"] = [warning(GLIB, audit.BACKPORT[0], "unsound")]
        findings, errors = audit.rust_findings(report, {GLIB}, "git-registry-projection", DB, NOW)
        self.assertFalse(errors)
        self.assertEqual(findings[0]["classification"], "reviewed-backport-pin")
        _, errors = audit.rust_findings(report, {GLIB}, "desktop", DB, NOW)
        self.assertTrue(errors)

    def test_missing_projected_advisory_requires_review(self):
        with self.assertRaisesRegex(ValueError, "GLib advisory absent"):
            audit.rust_findings(cargo_report({GLIB}), {GLIB}, "git-registry-projection", DB, NOW)

    def test_filters_and_incomplete_warning_categories_are_rejected(self):
        changes = {"ignore": ["RUSTSEC-2024-0436"], "severity": "high",
                   "target_os": ["linux"], "target_arch": ["x86_64"],
                   "informational_warnings": ["unmaintained"]}
        for field, value in changes.items():
            with self.subTest(field=field):
                report = cargo_report({PASTE})
                report["settings"][field] = value
                with self.assertRaises(ValueError):
                    audit.rust_findings(report, {PASTE}, "backend", DB, NOW)

    def test_missing_fields_and_inconsistent_counts_fail_closed(self):
        missing = cargo_report({PASTE})
        del missing["vulnerabilities"]
        inconsistent = cargo_report({PASTE})
        inconsistent["vulnerabilities"]["found"] = 0
        partial = cargo_report({PASTE})
        partial["lockfile"]["dependency-count"] = 0
        for report in (missing, inconsistent, partial):
            with self.assertRaises((ValueError, KeyError)):
                audit.rust_findings(report, {PASTE}, "backend", DB, NOW)

    def test_database_revision_age_and_population_are_checked(self):
        changes = [("last-commit", "b" * 40), ("advisory-count", 0),
                   ("last-updated", (NOW - timedelta(days=8)).isoformat()),
                   ("last-updated", (NOW + timedelta(days=2)).isoformat())]
        for key, value in changes:
            report = cargo_report({PASTE})
            report["database"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                audit.rust_findings(report, {PASTE}, "backend", DB, NOW)

    def test_no_fetch_null_metadata_requires_independent_clean_binding(self):
        report = cargo_report({PASTE})
        report["database"].update({"last-commit": None, "last-updated": None})
        good = {"commit": DB, "committed_at": NOW.isoformat(), "clean": True}
        for snapshot in (None, {**good, "commit": "b" * 40}, {**good, "clean": False},
                         {**good, "committed_at": (NOW - timedelta(days=8)).isoformat()}):
            with self.subTest(snapshot=snapshot), self.assertRaises(ValueError):
                audit.rust_findings(report, {PASTE}, "backend", DB, NOW, snapshot)
        self.assertEqual(audit.rust_findings(report, {PASTE}, "backend", DB, NOW, good), ([], []))
        self.assertIsNone(report["database"]["last-commit"])
        report["database"]["last-commit"] = DB
        with self.assertRaises(ValueError):
            audit.rust_findings(report, {PASTE}, "backend", DB, NOW, good)

    def test_database_checkout_rejects_dirty_untracked_and_stale_state(self):
        for dirty, timestamp in ((" M crates/fixture.md", NOW), ("?? extra.md", NOW),
                                 ("!! ignored.md", NOW), ("", NOW - timedelta(days=8))):
            outputs = [subprocess.CompletedProcess([], 0, f"{DB}\n{timestamp.isoformat()}\n"),
                       subprocess.CompletedProcess([], 0, dirty)]
            with self.subTest(dirty=dirty), patch.object(audit.subprocess, "run", side_effect=outputs), \
                    self.assertRaises(ValueError):
                audit.database_snapshot(self.root, NOW)

    def test_maintenance_baseline_expires_without_silent_renewal(self):
        future = NOW + timedelta(days=31)
        report = cargo_report({PASTE})
        report["database"]["last-updated"] = future.isoformat()
        report["warnings"]["unmaintained"] = [warning()]
        _, errors = audit.rust_findings(report, {PASTE}, "backend", DB, future)
        self.assertTrue(any("review overdue" in error for error in errors))

    def test_yanked_crate_is_not_a_maintenance_exception(self):
        report = cargo_report({PASTE})
        item = warning(kind="yanked")
        item["advisory"] = None
        report["warnings"]["yanked"] = [item]
        _, errors = audit.rust_findings(report, {PASTE}, "backend", DB, NOW)
        self.assertTrue(errors)

    def test_duplicate_json_keys_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            json.loads('{"count":1,"count":0}', object_pairs_hook=audit.unique_object)

    def test_npm_reports_all_severities_and_rejects_empty_scans(self):
        identities = {("fixture", "1.0.0")}
        self.assertEqual(audit.npm_findings(npm_report(), identities), [])
        vulnerable = npm_report()
        vulnerable["results"][0]["packages"][0]["vulnerabilities"] = [{"id": "GHSA-fixture", "severity": "low"}]
        self.assertTrue(audit.npm_findings(vulnerable, identities))
        with self.assertRaises(ValueError):
            audit.npm_findings(npm_report(set()), identities)
        with self.assertRaises(ValueError):
            audit.npm_findings(npm_report(), identities | {("missing", "2.0.0")})

    def test_npm_unreviewed_sources_are_rejected(self):
        self.assertTrue(audit.npm_inventory(self.root))
        path = self.root / "desktop/package-lock.json"
        data = json.loads(path.read_text())
        entry = next(p for name, p in data["packages"].items() if name)
        entry["resolved"] = "git+https://example.invalid/unreviewed"
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "npm dependency source"):
            audit.npm_inventory(self.root)

    def test_network_failure_cannot_be_parsed_as_clean_output(self):
        process = subprocess.CompletedProcess([], 1, stdout='{"error":"offline"}', stderr="")
        with patch.object(audit.subprocess, "run", return_value=process):
            report, code, stderr = audit.command_json(["scanner-fixture"], self.root)
        self.assertEqual(code, 1)
        self.assertEqual(stderr, "")
        with self.assertRaises((ValueError, KeyError)):
            audit.npm_findings(report, {("fixture", "1.0.0")})

    def mocked_audit(self, fail_tool=False, mutate_lock=False, mutate_database=False, fail_osv=False):
        inventories, _, _ = audit.inventory(self.root)
        identities = audit.npm_inventory(self.root)
        observed = []

        def scan(command, cwd, env=None):
            observed.append(command)
            if command[0] == "cargo-audit":
                self.assertIn("--no-fetch", command)
                self.assertIn("--no-yanked", command)
                lock = command[command.index("--file") + 1]
                scope = "git-registry-projection" if lock.endswith("projection.lock") else (
                    "desktop" if "src-tauri" in lock else "backend")
                report = cargo_report(inventories[scope])
                report["database"].update({"last-commit": None, "last-updated": None})
                if scope == "git-registry-projection":
                    report["warnings"]["unsound"] = [warning(GLIB, audit.BACKPORT[0], "unsound")]
                return report, int(fail_tool), ""
            self.assertEqual(command[:3], ["/fixture/osv-scanner", "scan", "source"])
            self.assertIn("--offline", command)
            self.assertNotIn("--offline-vulnerabilities", command)
            self.assertNotIn("--download-offline-databases", command)
            self.assertIn("--all-packages", command)
            self.assertTrue(env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"].startswith(str(cwd)))
            config = Path(command[command.index("--config") + 1]).read_text()
            self.assertEqual(config, "# No package or vulnerability overrides.\n")
            if mutate_lock:
                path = self.root / "desktop/package-lock.json"
                path.write_text(path.read_text() + "\n")
            return npm_report(identities), 127 if fail_osv else 0, "missing database" if fail_osv else ""

        snapshots = 0
        def tool(command, **kwargs):
            nonlocal snapshots
            if command[0] == "cargo-audit":
                output = "cargo-audit 0.22.2"
            elif "show" in command:
                snapshots += 1
                revision = "b" * 40 if mutate_database and snapshots > 1 else DB
                output = f"{revision}\n{NOW.isoformat()}\n"
            else:
                self.assertIn("--ignored", command)
                output = ""
            return subprocess.CompletedProcess(command, 0, stdout=output, stderr="")

        output = self.root / "audit.json"
        with patch.object(audit, "datetime", Clock), patch.object(audit, "command_json", side_effect=scan), \
                patch.object(audit.subprocess, "run", side_effect=tool), \
                patch.object(audit, "file_sha256", return_value=audit.OSV_SHA256), \
                patch.object(audit, "npm_database", return_value={"url": audit.OSV_NPM_URL}), \
                patch("sys.stdout", new=io.StringIO()):
            code = audit.audit(self.root, self.root, output, "cargo-audit", Path("/fixture/osv-scanner"))
        return code, json.loads(output.read_text()), observed

    def test_orchestrator_keeps_package_matching_offline(self):
        code, report, commands = self.mocked_audit()
        self.assertEqual(code, 0)
        self.assertEqual(len(commands), 4)
        self.assertEqual(report["status"], "PASS_WITH_OPEN_MAINTENANCE")
        self.assertFalse(report["release_qualified"])

    def test_nonzero_tool_exit_cannot_pass_with_clean_json(self):
        code, report, _ = self.mocked_audit(fail_tool=True)
        self.assertEqual(code, 1)
        self.assertTrue(any("exited 1" in error for error in report["errors"]))

    def test_osv_extraction_failure_retains_diagnostics_and_fails(self):
        code, report, _ = self.mocked_audit(fail_osv=True)
        self.assertEqual(code, 1)
        self.assertTrue(any("exited 127" in error for error in report["errors"]))
        self.assertEqual(report["tool_diagnostics"]["npm"]["stderr"], "missing database")

    def test_database_change_during_scan_is_rejected(self):
        code, report, _ = self.mocked_audit(mutate_database=True)
        self.assertEqual(code, 1)
        self.assertTrue(any("database changed" in error for error in report["errors"]))

    def test_input_mutation_is_rejected(self):
        code, report, _ = self.mocked_audit(mutate_lock=True)
        self.assertEqual(code, 1)
        self.assertTrue(any("inputs changed" in error for error in report["errors"]))

    def test_unreviewed_source_stops_before_network_and_writes_failure_report(self):
        path = self.root / "desktop/src-tauri/Cargo.toml"
        path.write_text(path.read_text().replace(audit.GLIB_REV, "main"))
        output = self.root / "audit.json"
        with patch.object(audit, "command_json") as scan, patch("sys.stdout", new=io.StringIO()):
            code = audit.audit(self.root, self.root, output, "cargo-audit")
        scan.assert_not_called()
        self.assertEqual(code, 1)
        report = json.loads(output.read_text())
        self.assertEqual(report["status"], "FAIL")
        self.assertFalse(report["release_qualified"])


if __name__ == "__main__":
    unittest.main()
