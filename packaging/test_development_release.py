"""F190: Regressions for preview provenance, archive integrity and publication."""

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import unittest
import urllib.request
import warnings
import zipfile
from unittest.mock import patch

import development_release as release


COMMIT = "a" * 40
TAG = "v0.1.0-preview.1"
ROOT = Path(__file__).resolve().parents[1]


def reports():
    dependency = {"reported_commit": COMMIT, "status": "PASS_WITH_OPEN_MAINTENANCE", "errors": [],
                  "release_qualified": False, "input_sha256": {p: release.sha256(ROOT / p) for p in release.INPUTS},
                  "tool_diagnostics": {p: {"exit_code": 0} for p in ("backend", "desktop", "git-registry-projection", "npm")}}
    workflow = {"commit": COMMIT, "status": "PASS", "checks": [str(i) for i in range(7)],
                "release_qualified": False, "real_model_qualified": False,
                "independent_human_review_qualified": False}
    return dependency, workflow


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_only_explicit_preview_versions_are_accepted(self):
        self.assertEqual(release.tag_name(TAG), TAG)
        for tag in ("v0.1.0", "latest", "v0.1.0-preview.0", "v0.1.0-preview.1\n", "../v0.1.0-preview.1"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release.tag_name(tag)

    def test_debian_package_identity_uses_packaged_name_and_exact_version(self):
        good = "Package: code-wash\nVersion: 0.1.0\nArchitecture: amd64\n"
        release.debian_identity(good, "0.1.0")
        for bad in (good.replace("code-wash", "codewash-desktop"),
                    good.replace("0.1.0", "0.2.0"), good.replace("amd64", "arm64"),
                    good + "Package: code-wash\n", good + "Extra: field\n"):
            with self.subTest(metadata=bad), self.assertRaises(ValueError):
                release.debian_identity(bad, "0.1.0")

    def test_duplicate_json_cannot_change_a_report_decision(self):
        with self.assertRaises(ValueError):
            release.decode('{"status":"FAIL","status":"PASS"}')

    def test_shared_git_license_is_copied_as_bytes_with_its_source(self):
        checkout = self.root / "checkout"
        package = checkout / "glib" / "sys"
        package.mkdir(parents=True)
        (checkout / "LICENSE").write_bytes(b"Shared fixture license\n")
        (package / "LICENSE").symlink_to("../../LICENSE")
        with patch.object(release.subprocess, "check_output", side_effect=[str(checkout) + "\n", COMMIT + "\n"]):
            boundary = release.notice_boundary(package, "git+https://example.invalid/fixture#" + COMMIT)
        data, source = release.notice_content(package / "LICENSE", boundary)
        self.assertEqual(data, b"Shared fixture license\n")
        self.assertEqual(source, "LICENSE")

    def test_notice_links_cannot_escape_or_hide_missing_targets(self):
        package = self.root / "package"
        package.mkdir()
        (self.root / "outside").write_bytes(b"must not be exported")
        (package / "LICENSE").symlink_to("../outside")
        with self.assertRaisesRegex(ValueError, "escapes"):
            release.notice_content(package / "LICENSE", package)
        (package / "LICENSE").unlink()
        (package / "LICENSE").symlink_to("missing")
        with self.assertRaises(FileNotFoundError):
            release.notice_content(package / "LICENSE", package)
        (package / "LICENSE").unlink()
        (package / "LICENSE").write_bytes(b"x" * (1024 * 1024 + 1))
        with self.assertRaisesRegex(ValueError, "size bound"):
            release.notice_content(package / "LICENSE", package)

    def test_git_notice_boundary_requires_the_cargo_revision(self):
        with patch.object(release.subprocess, "check_output", side_effect=[str(self.root) + "\n", "b" * 40 + "\n"]):
            with self.assertRaisesRegex(ValueError, "does not match"):
                release.notice_boundary(self.root, "git+https://example.invalid/fixture#" + COMMIT)
        with self.assertRaisesRegex(ValueError, "exact revision"):
            release.notice_boundary(self.root, "git+https://example.invalid/fixture#main")

    def test_notice_archive_materializes_shared_license_and_copyright(self):
        checkout = self.root / "checkout"
        package = checkout / "glib"
        package.mkdir(parents=True)
        (checkout / "LICENSE").write_bytes(b"Fixture license\n")
        (checkout / "COPYRIGHT").write_bytes(b"Fixture attribution\n")
        (package / "LICENSE").symlink_to("../LICENSE")
        (package / "COPYRIGHT").symlink_to("../COPYRIGHT")
        (self.root / "desktop").mkdir()
        (self.root / "desktop/package-lock.json").write_text('{"packages": {}}')
        metadata = {"packages": [{"name": "glib", "version": "0.18.5",
            "manifest_path": str(package / "Cargo.toml"), "license": "MIT",
            "source": "git+https://example.invalid/fixture#" + COMMIT}]}
        with patch.object(release.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(metadata))):
            with patch.object(release.subprocess, "check_output", side_effect=[str(checkout) + "\n", COMMIT + "\n"]):
                with patch.dict(os.environ, {"GITHUB_SHA": COMMIT}):
                    release.notices(self.root, self.root / "output")
        with tarfile.open(self.root / "output/desktop-third-party-notices.tar.gz") as archive:
            self.assertTrue(all(m.isfile() or m.isdir() for m in archive.getmembers()))
            prefix = "desktop-third-party-notices/"
            self.assertEqual(archive.extractfile(prefix + "rust-glib-0.18.5/LICENSE").read(), b"Fixture license\n")
            self.assertEqual(archive.extractfile(prefix + "rust-glib-0.18.5/COPYRIGHT").read(), b"Fixture attribution\n")
            inventory = json.load(archive.extractfile(prefix + "dependencies.json"))
            self.assertEqual(inventory["source_commit"], COMMIT)
            self.assertEqual({f["resolved_source"] for f in inventory["packages"][0]["notice_files"]}, {"LICENSE", "COPYRIGHT"})

    def test_unsafe_archive_names_are_rejected(self):
        for name in ("", ".", "../outside", "/absolute", "root/../outside", "root//file", "root\\file", "a\nb"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                release.safe_name(name)

    def test_cross_host_redirect_drops_authorization(self):
        handler = release.SafeRedirect()
        request = urllib.request.Request("https://api.github.com/fixture", headers={"Authorization": "Bearer fixture"})
        redirected = handler.redirect_request(request, None, 302, "", {}, "https://storage.example/asset")
        self.assertIsNone(redirected.get_header("Authorization"))
        same = handler.redirect_request(request, None, 302, "", {}, "https://api.github.com/asset")
        self.assertEqual(same.get_header("Authorization"), "Bearer fixture")
        with self.assertRaises(ValueError):
            handler.redirect_request(request, None, 302, "", {}, "http://storage.example/asset")

    def test_ci_must_be_successful_same_commit_main_and_same_repository(self):
        path = next(iter(release.CHECKS))
        good = {"path": path, "head_sha": COMMIT, "head_branch": "main", "event": "push",
                "head_repository": {"full_name": release.REPOSITORY}, "status": "completed", "conclusion": "success"}
        release.bound_run(good, path, COMMIT)
        for key, value in (("head_sha", "b" * 40), ("head_branch", "preview/fixture"), ("event", "pull_request"),
                           ("head_repository", {"full_name": "other/CodeWash"}), ("status", "in_progress"),
                           ("conclusion", "failure"), ("path", ".github/workflows/other.yml")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                release.bound_run({**good, key: value}, path, COMMIT)

    def test_missing_duplicate_or_skipped_jobs_cannot_satisfy_checks(self):
        jobs = [{"name": name, "status": "completed", "conclusion": "success"} for name in ("one", "two")]
        release.bound_jobs(jobs, {"one", "two"})
        for bad in (jobs[:1], [jobs[0], jobs[0]], [jobs[0], {**jobs[1], "conclusion": "skipped"}]):
            with self.assertRaises(ValueError):
                release.bound_jobs(bad, {"one", "two"})

    def test_partial_rerun_preserves_the_actual_artifact_attempt(self):
        run = {"id": 42, "run_attempt": 2}
        earlier = {"name": "cli-42-1"}
        latest = {"name": "cli-42-2"}
        self.assertEqual(release.select_artifact([earlier], "cli", run), (earlier, 1))
        self.assertEqual(release.select_artifact([earlier, latest], "cli", run), (latest, 2))
        for artifacts in ([], [latest, latest], [{"name": "cli-42-3"}], [{"name": "cli-43-2"}]):
            with self.assertRaises(ValueError):
                release.select_artifact(artifacts, "cli", run)

    def test_zip_rejects_traversal_duplicate_and_symbolic_link(self):
        path = self.root / "artifact.zip"
        for names, symlink in ((("../escape",), False), (("file", "file"), False), (("link",), True)):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(path, "w") as archive:
                    for name in names:
                        info = zipfile.ZipInfo(name)
                        info.external_attr = ((stat.S_IFLNK | 0o777) if symlink else (stat.S_IFREG | 0o644)) << 16
                        archive.writestr(info, b"fixture")
            with self.assertRaises(ValueError):
                release.zipped_members(path)

    def test_zip_selects_one_exact_artifact_member(self):
        path = self.root / "artifact.zip"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("first.deb", b"one")
            archive.writestr("second.deb", b"two")
        with self.assertRaises(ValueError):
            release.take_member(path, lambda n: n.endswith(".deb"), self.root / "selected")
        release.take_member(path, lambda n: n == "first.deb", self.root / "selected")
        self.assertEqual((self.root / "selected").read_bytes(), b"one")

    def archive(self, tamper=False, extra=False, link=False, duplicate=False, qualified=False):
        prefix = "codewash-0.1.0-dev-x86_64-unknown-linux-gnu"
        contents = {"release-status.json": json.dumps({"distribution": "development", "release_qualified": qualified}).encode(),
                    "bin/codewash": b"executable-fixture"}
        manifest = {"schema_version": "0.1.0", "files": [{"path": p, "bytes": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()} for p, data in contents.items()]}
        contents["distribution-manifest.json"] = json.dumps(manifest).encode()
        if tamper:
            contents["bin/codewash"] = b"changed"
        if extra:
            contents["undeclared"] = b"extra"
        path = self.root / "cli.tar.gz"
        with tarfile.open(path, "w:gz") as archive:
            for name, data in contents.items():
                member = tarfile.TarInfo(prefix + "/" + name)
                member.size = len(data)
                if link and name == "bin/codewash":
                    member.type = tarfile.SYMTYPE
                    member.linkname = "/outside"
                archive.addfile(member, io.BytesIO(data))
                if duplicate and name == "bin/codewash":
                    archive.addfile(member, io.BytesIO(data))
        return path

    def test_cli_distribution_contents_are_verified_before_extracting(self):
        directory = release.verify_cli(self.archive(), self.root / "extracted")
        self.assertEqual((directory / "bin/codewash").read_bytes(), b"executable-fixture")

    def test_tampered_extra_linked_duplicate_or_certified_archives_are_rejected(self):
        for field in ("tamper", "extra", "link", "duplicate", "qualified"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                release.verify_cli(self.archive(**{field: True}), self.root / field)
            self.assertFalse((self.root / field).exists())

    def test_dependency_and_native_reports_bind_current_source_without_overclaiming(self):
        dependency, workflow = reports()
        release.bind_reports(dependency, workflow, COMMIT, ROOT)
        alterations = [lambda d, w: d.update(reported_commit="b" * 40),
                       lambda d, w: d.update(errors=["failed"]),
                       lambda d, w: d["input_sha256"].pop("Cargo.toml"),
                       lambda d, w: d["input_sha256"].update({"Cargo.lock": "0" * 64}),
                       lambda d, w: d["tool_diagnostics"]["npm"].update(exit_code=127),
                       lambda d, w: w.update(checks=["duplicate"] * 7),
                       lambda d, w: w.update(release_qualified=True),
                       lambda d, w: w.update(independent_human_review_qualified=True)]
        for alter in alterations:
            d, w = copy.deepcopy((dependency, workflow))
            alter(d, w)
            with self.assertRaises(ValueError):
                release.bind_reports(d, w, COMMIT, ROOT)

    def candidate(self):
        candidate = self.root / "candidate"
        candidate.mkdir()
        for name in ("codewash-linux-amd64.deb", "codewash-cli-linux-amd64.tar.gz", "desktop-third-party-notices.tar.gz",
                     "desktop-light.png", "desktop-dark.png", "first-use.json", "release-notes.md"):
            (candidate / name).write_bytes(b"fixture")
        dependency, workflow = reports()
        release.write_json(candidate / "verification-evidence.json", {"source_commit": COMMIT, "tag": TAG,
            "release_qualified": False, "constitution_sha256": release.FROZEN,
            "dependency_audit": dependency, "packaged_workflow": workflow})
        release.write_json(candidate / "installation-checks.json", {"status": "PASS", "commit": COMMIT, "release_qualified": False})
        (candidate / "source-commit.txt").write_text(COMMIT + "\n")
        self.seal(candidate)
        return candidate

    def seal(self, candidate):
        files = [{"name": p.name, "bytes": p.stat().st_size, "sha256": release.sha256(p)}
                 for p in sorted(candidate.iterdir()) if p.name not in ("release-manifest.json", "SHA256SUMS")]
        release.write_json(candidate / "release-manifest.json", {"schema_version": 1, "tag": TAG,
            "source_commit": COMMIT, "prerelease": True, "release_qualified": False, "files": files})
        (candidate / "SHA256SUMS").write_text("".join(f"{release.sha256(p)}  {p.name}\n"
            for p in sorted(candidate.iterdir()) if p.name != "SHA256SUMS"))

    def test_complete_candidate_binds_all_assets(self):
        result = release.verify_candidate(self.candidate(), TAG, COMMIT)
        self.assertEqual(len(result), 12)

    def test_candidate_tamper_or_additional_assets_cannot_publish(self):
        candidate = self.candidate()
        (candidate / "codewash-linux-amd64.deb").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "asset changed"):
            release.verify_candidate(candidate, TAG, COMMIT)
        self.seal(candidate)
        (candidate / "extra").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "assets are missing or unexpected"):
            release.verify_candidate(candidate, TAG, COMMIT)

    def test_rehashed_candidate_cannot_change_evidence_commit_or_qualification(self):
        candidate = self.candidate()
        path = candidate / "verification-evidence.json"
        evidence = release.decode(path.read_bytes())
        evidence["source_commit"] = "b" * 40
        release.write_json(path, evidence)
        self.seal(candidate)
        with self.assertRaisesRegex(ValueError, "evidence binding"):
            release.verify_candidate(candidate, TAG, COMMIT)

    def test_missing_installation_evidence_is_not_publishable(self):
        candidate = self.candidate()
        (candidate / "installation-checks.json").unlink()
        self.seal(candidate)
        with self.assertRaises(ValueError):
            release.verify_candidate(candidate, TAG, COMMIT)

    def test_candidate_checksum_list_is_verified(self):
        candidate = self.candidate()
        (candidate / "SHA256SUMS").write_text("wrong\n")
        with self.assertRaisesRegex(ValueError, "checksum list"):
            release.verify_candidate(candidate, TAG, COMMIT)

    def test_published_asset_digest_size_state_and_completeness_are_checked(self):
        expected = {"fixture": {"sha256": "a" * 64, "bytes": 42}}
        good = {"name": "fixture", "digest": "sha256:" + "a" * 64, "size": 42, "state": "uploaded"}
        release.uploaded_assets([good], expected, complete=True)
        release.uploaded_assets([], expected, complete=False)
        for assets in ([], [good, good], [{**good, "digest": "sha256:" + "b" * 64}],
                       [{**good, "size": 43}], [{**good, "state": "starter"}], [{**good, "name": "unexpected"}]):
            with self.assertRaises(ValueError):
                release.uploaded_assets(assets, expected, complete=True)

    def test_existing_draft_is_found_when_tag_endpoint_omits_it(self):
        draft = {"tag_name": TAG, "draft": True}
        class GitHub:
            def api(self, endpoint, **kwargs):
                return [draft] if "?per_page" in endpoint else None
        self.assertIs(release.find_release(GitHub(), TAG), draft)

    def mock_publication(self, bad_digest=False):
        candidate = self.candidate()
        archive_path = self.root / "candidate-fixture.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            for path in candidate.iterdir():
                archive.write(path, path.name)
        events = []
        class GitHub:
            release_data = None
            def api(self, endpoint, data=None, method="GET", optional=False):
                events.append((method, endpoint))
                if endpoint == "branches/main":
                    return {"commit": {"sha": COMMIT}}
                if endpoint.startswith("releases/tags/"):
                    return None
                if endpoint.startswith("releases?"):
                    return []
                if endpoint.startswith("git/ref/tags/"):
                    return None if optional else {"object": {"type": "commit", "sha": COMMIT}}
                if endpoint == "releases" and method == "POST":
                    assert data["draft"] is True and data["prerelease"] is True
                    self.release_data = {**data, "id": 55, "assets": [], "html_url": "https://github.com/fixture"}
                    return self.release_data
                if endpoint == "releases/55":
                    if method == "PATCH":
                        assert len(self.release_data["assets"]) == 12
                        self.release_data.update(data)
                    return self.release_data
                raise AssertionError(endpoint)
            def collection(self, endpoint, key):
                assert endpoint == "actions/runs/42/artifacts"
                return [{"name": "codewash-preview-candidate-42", "workflow_run": {"head_sha": COMMIT}}]
            def archive(self, artifact, destination):
                destination.write_bytes(archive_path.read_bytes())
            def request(self, endpoint, data, method, upload):
                events.append((method, endpoint))
                name = endpoint.split("?name=")[1]
                asset = {"name": name, "size": len(data), "state": "uploaded",
                         "digest": "sha256:" + ("0" * 64 if bad_digest else hashlib.sha256(data).hexdigest())}
                self.release_data["assets"].append(asset)
                return io.BytesIO(json.dumps(asset).encode())
        with patch.object(release, "GitHub", GitHub), patch("sys.stdout", new=io.StringIO()):
            if bad_digest:
                with self.assertRaisesRegex(ValueError, "asset differs"):
                    release.publish(self.root / "publication", TAG, COMMIT, 42)
            else:
                release.publish(self.root / "publication", TAG, COMMIT, 42)
        return events

    def test_publication_occurs_only_after_every_uploaded_asset_is_verified(self):
        events = self.mock_publication()
        writes = [(method, endpoint) for method, endpoint in events if method != "GET"]
        self.assertEqual(writes[0], ("POST", "releases"))
        self.assertEqual(writes[-1], ("PATCH", "releases/55"))
        self.assertEqual(len(writes), 14)

    def test_upload_digest_mismatch_leaves_release_unpublished(self):
        events = self.mock_publication(bad_digest=True)
        self.assertNotIn(("PATCH", "releases/55"), events)


if __name__ == "__main__":
    unittest.main()
