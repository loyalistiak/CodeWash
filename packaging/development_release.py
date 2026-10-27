#!/usr/bin/env python3
"""F189: Promote verified development artifacts without certifying a release.

Bind successful main-branch checks, artifact digests, package contents and a
fresh-host installation report to one commit. Only the publish subcommand
writes to GitHub; it stages a prerelease and verifies every uploaded asset.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile


REPOSITORY = "loyalistiak/CodeWash"
MAX_ARCHIVE = 1024 * 1024 * 1024
FROZEN = "8438638f2eb682ef301149cc61e61ff6d70ab193fff11aff563b8d9c113ae055"
CHECKS = {
    ".github/workflows/runner-qualification.yml": {
        "Rust backend checks", "Linux native desktop build", "Measured rootless runner and wash"},
    ".github/workflows/governance.yml": {"Governance document checks"},
    ".github/workflows/dependency-audit.yml": {"Dependency regression checks"},
}
FIRST_USE_CHECKS = {"keyboard-navigation-and-focus", "light-theme-first-use", "dark-theme-first-use"}
INPUTS = ("Cargo.toml", "Cargo.lock", "desktop/src-tauri/Cargo.toml",
          "desktop/src-tauri/Cargo.lock", "desktop/package.json", "desktop/package-lock.json")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def decode(data):
    return json.loads(data, object_pairs_hook=unique_object)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def tag_name(value):
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-preview\.[1-9][0-9]*", value),
            "an explicit vX.Y.Z-preview.N tag is required")
    return value


def safe_name(name):
    path = PurePosixPath(name.rstrip("/"))
    require(name and not path.is_absolute() and "\\" not in name
            and not any(ord(c) < 32 for c in name)
            and all(p not in ("", ".", "..") for p in name.rstrip("/").split("/")),
            "unsafe archive member")
    return path.as_posix()


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        require(urllib.parse.urlsplit(newurl).scheme == "https", "insecure download redirect")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if urllib.parse.urlsplit(req.full_url).netloc != urllib.parse.urlsplit(newurl).netloc:
            redirected.remove_header("Authorization")
        return redirected


class GitHub:
    def __init__(self):
        require(os.environ.get("GITHUB_REPOSITORY") == REPOSITORY, "unexpected repository")
        self.token = os.environ["GH_TOKEN"]
        self.opener = urllib.request.build_opener(SafeRedirect())

    def request(self, endpoint, data=None, method="GET", optional=False, upload=False):
        host = "uploads.github.com" if upload else "api.github.com"
        url = f"https://{host}/repos/{REPOSITORY}/{endpoint}"
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "CodeWash-development-release"}
        if data is not None:
            headers["Content-Type"] = "application/octet-stream" if upload else "application/json"
            if not upload:
                data = json.dumps(data).encode()
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            return self.opener.open(request, timeout=180)
        except urllib.error.HTTPError as error:
            if optional and error.code == 404:
                return None
            raise ValueError(f"GitHub {method} {endpoint.split('?')[0]} returned HTTP {error.code}") from error

    def api(self, endpoint, data=None, method="GET", optional=False):
        response = self.request(endpoint, data, method, optional)
        if response is None:
            return None
        with response:
            return decode(response.read(16 * 1024 * 1024))

    def collection(self, endpoint, key):
        entries = []
        separator = "&" if "?" in endpoint else "?"
        for page in range(1, 21):
            result = self.api(f"{endpoint}{separator}per_page=100&page={page}")
            entries.extend(result[key])
            if len(entries) >= result["total_count"]:
                require(len(entries) == result["total_count"], "inconsistent GitHub collection")
                return entries
        raise ValueError("GitHub collection exceeds inspection bound")

    def archive(self, artifact, destination):
        require(not artifact["expired"] and artifact["size_in_bytes"] <= MAX_ARCHIVE,
                "artifact expired or exceeds size limit")
        require(re.fullmatch(r"sha256:[0-9a-f]{64}", artifact.get("digest", "")),
                "artifact lacks an authoritative SHA-256")
        with self.request(f"actions/artifacts/{artifact['id']}/zip") as response, destination.open("xb") as output:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                require(size <= MAX_ARCHIVE, "artifact download exceeds size limit")
                output.write(chunk)
        require(size == artifact["size_in_bytes"] and "sha256:" + sha256(destination) == artifact["digest"],
                "artifact size or digest mismatch")


def bound_run(run, path, commit):
    require(run["path"] == path and run["head_sha"] == commit
            and run["head_branch"] == "main" and run["event"] in ("push", "workflow_dispatch")
            and run["head_repository"]["full_name"] == REPOSITORY
            and run["status"] == "completed" and run["conclusion"] == "success",
            "CI run does not bind successful trusted-main execution to the selected commit")


def bound_jobs(jobs, names):
    require(len(jobs) == len(names) and {j["name"] for j in jobs} == names
            and all(j["status"] == "completed" and j["conclusion"] == "success" for j in jobs),
            "required CI jobs are missing, skipped, or unsuccessful")


def select_artifact(artifacts, prefix, run):
    pattern = re.compile(re.escape(f"{prefix}-{run['id']}-") + r"([1-9][0-9]*)")
    matches = [(int(match[1]), artifact) for artifact in artifacts
               if (match := pattern.fullmatch(artifact["name"]))]
    require(matches, f"missing artifact: {prefix}")
    attempt = max(a for a, _ in matches)
    selected = [artifact for a, artifact in matches if a == attempt]
    require(len(selected) == 1 and attempt <= run["run_attempt"], "duplicate or future-attempt artifact")
    return selected[0], attempt


def zipped_members(path):
    with zipfile.ZipFile(path) as archive:
        seen, total = set(), 0
        for item in archive.infolist():
            name = safe_name(item.filename)
            require(name not in seen, "duplicate ZIP member")
            seen.add(name)
            mode = item.external_attr >> 16
            require(stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR), "special ZIP member")
            total += item.file_size
            require(total <= MAX_ARCHIVE, "expanded artifact exceeds size limit")
        return [i.filename for i in archive.infolist() if not i.is_dir()]


def take_member(archive_path, select, destination):
    names = [n for n in zipped_members(archive_path) if select(n)]
    require(len(names) == 1, "artifact must contain exactly one selected member")
    with zipfile.ZipFile(archive_path) as archive, archive.open(names[0]) as source, destination.open("xb") as target:
        shutil.copyfileobj(source, target)


def verify_cli(path, destination):
    with tarfile.open(path, "r:gz") as archive:
        members = archive.getmembers()
        require(members and sum(m.size for m in members) <= MAX_ARCHIVE, "invalid distribution size")
        names = [safe_name(m.name) for m in members]
        require(len(names) == len(set(names)) and all(m.isfile() or m.isdir() for m in members),
                "distribution has duplicate, linked, or special members")
        roots = {PurePosixPath(n).parts[0] for n in names}
        require(len(roots) == 1, "distribution has multiple roots")
        root = next(iter(roots))
        require(re.fullmatch(r"codewash-[0-9.]+-dev-x86_64-unknown-linux-gnu", root),
                "unexpected development distribution name")
        manifest_name = root + "/distribution-manifest.json"
        manifest = decode(archive.extractfile(manifest_name).read())
        require(manifest["schema_version"] == "0.1.0", "unexpected distribution manifest")
        actual = {n for n, m in zip(names, members) if m.isfile()}
        expected = {manifest_name}
        for entry in manifest["files"]:
            member = root + "/" + safe_name(entry["path"])
            require(member not in expected, "duplicate distribution manifest entry")
            expected.add(member)
            data = archive.extractfile(member).read()
            require(len(data) == entry["bytes"] and hashlib.sha256(data).hexdigest() == entry["sha256"],
                    "distribution content does not match its manifest")
        require(actual == expected, "distribution manifest omits or invents files")
        status = decode(archive.extractfile(root + "/release-status.json").read())
        require(status["distribution"] == "development" and status["release_qualified"] is False,
                "distribution misrepresents release qualification")
        archive.extractall(destination, filter="data")
        return destination / root


def bind_reports(dependency, workflow, commit, root):
    require(dependency["reported_commit"] == commit
            and dependency["status"] in ("PASS", "PASS_WITH_OPEN_MAINTENANCE")
            and dependency["errors"] == [] and dependency["release_qualified"] is False,
            "dependency report is not a passing development audit for this commit")
    require(set(dependency["input_sha256"]) == set(INPUTS)
            and all(sha256(root / p) == dependency["input_sha256"][p] for p in INPUTS),
            "dependency report inputs do not match the selected source")
    require(set(dependency["tool_diagnostics"]) == {"backend", "desktop", "git-registry-projection", "npm"}
            and all(t["exit_code"] == 0 for t in dependency["tool_diagnostics"].values()),
            "dependency scanners did not all complete successfully")
    require(workflow["commit"] == commit and workflow["status"] == "PASS"
            and len(workflow["checks"]) == 7 and len(set(workflow["checks"])) == 7
            and workflow["release_qualified"] is False and workflow["real_model_qualified"] is False
            and workflow["independent_human_review_qualified"] is False,
            "packaged workflow proof is incomplete or overclaims qualification")


def debian_identity(metadata, version):
    fields = {}
    for line in metadata.splitlines():
        name, separator, value = line.partition(": ")
        require(separator and name not in fields, "invalid or duplicate Debian identity field")
        fields[name] = value
    require(fields == {"Package": "code-wash", "Version": version, "Architecture": "amd64"},
            "unexpected Debian package identity")


def prepare(root, output, tag, commit):
    tag_name(tag)
    require(re.fullmatch(r"[0-9a-f]{40}", commit), "invalid source commit")
    require(sha256(root / "CONSTITUTION.md") == FROZEN, "frozen Constitution changed")
    version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
    require(version.endswith("-dev") and tag.startswith(f"v{version.removesuffix('-dev')}-preview."),
            "preview tag and application development version disagree")
    require(not output.exists(), "preview destination already exists")
    github = GitHub()
    require(github.api("branches/main")["commit"]["sha"] == commit, "selected commit is no longer main")
    output.mkdir(parents=True)
    for name in ("candidate", "downloads", "tools", "cli"):
        (output / name).mkdir()
    runs = github.collection(f"actions/runs?head_sha={commit}", "workflow_runs")
    verified, selected = {}, {}
    for path, names in CHECKS.items():
        matches = [r for r in runs if r["path"] == path and r["head_branch"] == "main"]
        require(matches, f"no main-branch run for {path}")
        run = max(matches, key=lambda r: r["id"])
        bound_run(run, path, commit)
        jobs = github.collection(f"actions/runs/{run['id']}/jobs", "jobs")
        bound_jobs(jobs, names)
        selected[path] = run
        verified[path] = {"run_id": run["id"], "attempt": run["run_attempt"], "url": run["html_url"],
                          "jobs": [{k: job[k] for k in ("id", "name", "conclusion")} for job in jobs]}
    qualification = selected[".github/workflows/runner-qualification.yml"]
    audit = selected[".github/workflows/dependency-audit.yml"]
    artifacts = []
    archives = {}
    for label, prefix, run, producer in (
        ("desktop", "codewash-linux-desktop", qualification, "Linux native desktop build"),
        ("cli", "codewash-development", qualification, "Rust backend checks"),
        ("support", "codewash-desktop-support", qualification, "Linux native desktop build"),
        ("workflow", "codewash-desktop-workflow", qualification, "Linux native desktop build"),
        ("audit", "dependency-audit", audit, "Dependency regression checks"),
    ):
        artifact, attempt = select_artifact(github.collection(f"actions/runs/{run['id']}/artifacts", "artifacts"), prefix, run)
        # A partial rerun preserves artifacts from already successful jobs.
        # Verify the actual producing attempt instead of relabeling old bytes.
        producer_jobs = github.collection(f"actions/runs/{run['id']}/attempts/{attempt}/jobs", "jobs")
        producer_jobs = [j for j in producer_jobs if j["name"] == producer]
        bound_jobs(producer_jobs, {producer})
        require(artifact["workflow_run"]["head_sha"] == commit, "artifact source commit mismatch")
        archive = output / "downloads" / f"{label}.zip"
        github.archive(artifact, archive)
        archives[label] = archive
        artifacts.append({**{k: artifact[k] for k in ("id", "name", "digest", "size_in_bytes")},
                          "producer_job": producer_jobs[0]["id"], "producer_attempt": attempt})
    candidate = output / "candidate"
    take_member(archives["desktop"], lambda n: "/" not in n and n.endswith(".deb"), candidate / "codewash-linux-amd64.deb")
    metadata = subprocess.check_output(["dpkg-deb", "--field", str(candidate / "codewash-linux-amd64.deb"),
                                        "Package", "Version", "Architecture"], text=True)
    debian_identity(metadata, decode((root / "desktop/src-tauri/tauri.conf.json").read_bytes())["version"])
    take_member(archives["cli"], lambda n: "/" not in n and n.endswith(".tar.gz"), candidate / "codewash-cli-linux-amd64.tar.gz")
    checksum = output / "downloads" / "original-SHA256SUMS"
    take_member(archives["cli"], lambda n: n == "SHA256SUMS", checksum)
    require(checksum.read_text().split()[0] == sha256(candidate / "codewash-cli-linux-amd64.tar.gz"),
            "CLI archive differs from its build checksum")
    cli = verify_cli(candidate / "codewash-cli-linux-amd64.tar.gz", output / "cli")
    (output / "cli-root.txt").write_text(str(cli) + "\n")
    take_member(archives["support"], lambda n: n == "tauri-driver", output / "tools/tauri-driver")
    (output / "tools/tauri-driver").chmod(0o700)
    take_member(archives["support"], lambda n: n == "desktop-third-party-notices.tar.gz",
                candidate / "desktop-third-party-notices.tar.gz")
    take_member(archives["workflow"], lambda n: n == "workflow.json", output / "downloads/workflow.json")
    take_member(archives["audit"], lambda n: n == "report.json", output / "downloads/dependency.json")
    dependency = decode((output / "downloads/dependency.json").read_bytes())
    workflow = decode((output / "downloads/workflow.json").read_bytes())
    bind_reports(dependency, workflow, commit, root)
    proof = {"schema_version": 1, "tag": tag, "source_commit": commit, "release_qualified": False,
             "constitution_sha256": FROZEN, "ci": verified, "artifacts": artifacts,
             "dependency_audit": dependency, "packaged_workflow": workflow}
    write_json(candidate / "verification-evidence.json", proof)
    (candidate / "source-commit.txt").write_text(commit + "\n")
    print(f"Prepared {tag} from {commit}; fresh-host installation is still required.")


def notice_boundary(source, source_id=None):
    source = source.resolve(strict=True)
    if not source_id or not source_id.startswith("git+"):
        return source
    revision = source_id.rsplit("#", 1)[-1]
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "Git notice source has no exact revision")
    boundary = Path(subprocess.check_output(
        ["git", "-C", str(source), "rev-parse", "--show-toplevel"], text=True).strip()).resolve(strict=True)
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    require(source.is_relative_to(boundary) and head == revision, "Git notice checkout does not match Cargo source")
    return boundary


def notice_content(path, boundary):
    # Git packages can link LICENSE to their checkout's shared license. Copy
    # its bytes, never the link, and reject targets outside that supplying tree.
    resolved = path.resolve(strict=True)
    require(resolved.is_relative_to(boundary) and resolved.is_file(),
            f"dependency notice escapes its source or is not a file: {path.name}")
    with resolved.open("rb") as source:
        data = source.read(1024 * 1024 + 1)
    require(len(data) <= 1024 * 1024, f"dependency notice exceeds size bound: {path.name}")
    return data, resolved.relative_to(boundary).as_posix()


def notices(root, output):
    """Preserve license/notice files supplied with installed desktop dependencies."""
    require(not output.exists(), "support destination already exists")
    output.mkdir(parents=True)
    cargo = subprocess.run(["cargo", "metadata", "--manifest-path", str(root / "desktop/src-tauri/Cargo.toml"),
        "--format-version=1", "--locked", "--offline", "--filter-platform", "x86_64-unknown-linux-gnu"],
        check=True, capture_output=True, text=True, timeout=120)
    packages = []
    for p in decode(cargo.stdout)["packages"]:
        if p["name"] in ("codewash", "codewash-desktop"):
            continue
        source = Path(p["manifest_path"]).parent
        packages.append(("rust", p["name"], p["version"], source,
                         p.get("license"), p.get("repository"), p.get("license_file"),
                         notice_boundary(source, p.get("source"))))
    lock = decode((root / "desktop/package-lock.json").read_bytes())
    for path, item in lock["packages"].items():
        if not path:
            continue
        source = root / "desktop" / safe_name(path)
        require(source.resolve().is_relative_to((root / "desktop").resolve()), "npm notice path escapes source")
        if not source.exists() and item.get("optional"):
            continue
        metadata = decode((source / "package.json").read_bytes())
        packages.append(("npm", metadata["name"], metadata["version"], source,
                         metadata.get("license"), metadata.get("repository"), None, notice_boundary(source)))
    with tempfile.TemporaryDirectory(prefix="codewash-notices-") as temporary:
        stage = Path(temporary) / "desktop-third-party-notices"
        stage.mkdir()
        records = []
        for ecosystem, name, version, source, license_name, repository, license_file, boundary in packages:
            key = re.sub(r"[^A-Za-z0-9_.-]", "_", f"{ecosystem}-{name}-{version}")
            paths = set()
            for pattern in ("LICENSE*", "LICENCE*", "COPYING*", "COPYRIGHT*", "NOTICE*",
                            "license*", "licence*", "copying*", "copyright*", "notice*"):
                paths.update(p for p in source.glob(pattern) if p.is_file() or p.is_symlink())
            if license_file:
                paths.add(source / license_file)
            saved = []
            for path in sorted(paths):
                data, resolved_source = notice_content(path, boundary)
                target = stage / key / path.name
                target.parent.mkdir(exist_ok=True)
                require(not target.exists(), "duplicate dependency notice destination")
                target.write_bytes(data)
                saved.append({"path": target.relative_to(stage).as_posix(), "sha256": sha256(target),
                              "resolved_source": resolved_source})
            records.append({"ecosystem": ecosystem, "name": name, "version": version,
                            "declared_license": license_name, "repository": repository, "notice_files": saved})
        require(records, "empty desktop dependency notice inventory")
        write_json(stage / "dependencies.json", {"source_commit": os.environ["GITHUB_SHA"], "packages": records,
                   "scope": "License and notice files supplied by resolved Rust and installed npm packages; not a legal certification."})
        with tarfile.open(output / "desktop-third-party-notices.tar.gz", "w:gz") as archive:
            archive.add(stage, arcname=stage.name)
    print(f"Retained desktop dependency metadata and supplied notices for {len(records)} packages.")


def finish_installation(output, commit):
    candidate = output / "candidate"
    proof = decode((candidate / "verification-evidence.json").read_bytes())
    require(proof["source_commit"] == commit and proof["release_qualified"] is False, "candidate commit mismatch")
    ui = decode((candidate / "first-use.json").read_bytes())
    require(ui["commit"] == commit and ui["status"] == "PASS"
            and len(ui["checks"]) == 3 and set(ui["checks"]) == FIRST_USE_CHECKS,
            "fresh-host native first-use proof is incomplete")
    package = candidate / "codewash-linux-amd64.deb"
    metadata = subprocess.check_output(["dpkg-deb", "--field", str(package), "Package", "Version", "Architecture"], text=True)
    root = Path(__file__).resolve().parents[1]
    debian_identity(metadata, decode((root / "desktop/src-tauri/tauri.conf.json").read_bytes())["version"])
    installed = subprocess.check_output(["dpkg-query", "-W", "-f=${Status}", "code-wash"], text=True)
    require(installed == "install ok installed", "desktop package is not installed")
    payload = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", str(package)])
    installed_files = []
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        for item in archive:
            if not item.isfile():
                continue
            name = item.name.removeprefix("./")
            safe_name(name)
            target = Path("/") / name
            data = archive.extractfile(item).read()
            require(target.is_file() and sha256(target) == hashlib.sha256(data).hexdigest(),
                    "installed package content differs from release artifact")
            installed_files.append(name)
    require("usr/bin/codewash-desktop" in installed_files and "usr/bin/codewash" in installed_files
            and any(p.endswith(".desktop") for p in installed_files)
            and any(p.startswith("usr/share/icons/") and p.endswith(".png") for p in installed_files),
            "desktop package omits its application, sidecar, launcher, or icon")
    require(proof["packaged_workflow"]["application_digest"] == "sha256:" + sha256(Path("/usr/bin/codewash-desktop"))
            and proof["packaged_workflow"]["sidecar_digest"] == "sha256:" + sha256(Path("/usr/bin/codewash")),
            "installed application differs from the binary that passed the packaged workflow")
    cli = Path((output / "cli-root.txt").read_text().strip())
    checks = []
    for binary, arguments in (("codewash", ["--help"]), ("codewash", ["--version"]),
                              ("codewash-model-bridge", ["--version"]),
                              ("codewash-runner-probe", ["--version"]),
                              ("codewash-schema", ["--check", str(cli / "schemas/0.1.0")])):
        result = subprocess.run([str(cli / "bin" / binary), *arguments], check=True,
                                capture_output=True, text=True, timeout=30)
        checks.append({"binary": binary, "arguments": arguments, "exit_code": result.returncode})
    write_json(candidate / "installation-checks.json", {
        "status": "PASS", "commit": commit, "scope": "fresh-ubuntu-24.04-ci-host-install-and-first-use",
        "os_release": Path("/etc/os-release").read_text(), "package": metadata,
        "installed_files_verified": installed_files, "cli_checks": checks, "native_ui": ui,
        "limitations": ["A fresh GitHub-hosted VM, not every Linux distribution or a minimal operating system.",
                        "Managed model and checker bundles are provisioned separately.",
                        "Automated verification does not establish independent human review."],
        "release_qualified": False})
    notes = f"""# CodeWash {proof['tag']} — Development Preview

Linux x86_64 desktop and CLI packages from `{commit}`.

The linked backend, rootless runner, native workflow, governance and dependency checks passed at this commit. The downloaded packages also passed installation, native first-use light/dark and keyboard checks, CLI startup and schema checks on a fresh Ubuntu 24.04 GitHub runner. See `verification-evidence.json` and `installation-checks.json` for exact scope and run links.

Download the assets together and run `sha256sum --check SHA256SUMS`. Install the desktop with `sudo apt install ./codewash-linux-amd64.deb`, then launch `codewash-desktop` or CodeWash from the application menu. Extract `codewash-cli-linux-amd64.tar.gz` to use the CLI. Linux runtime dependencies are resolved by apt; rootless runner and model bundles require the explicit setup described in README.

`desktop-third-party-notices.tar.gz` retains supplied desktop dependency notices; the CLI archive contains its own third-party inventory and notices. Checksums detect changes but are not a detached publisher signature.

This is a development preview. `release_qualified` remains false. The known paste/proc-macro-error maintenance findings, GLib end-of-life migration, server-side merge enforcement, both real-model matrices, nine full cold runs and independent human review remain open. The accepted full model qualification target remains four CPU cores and 16 GiB RAM. No model weights or credentials are included.
"""
    (candidate / "release-notes.md").write_text(notes, encoding="utf-8")
    files = [{"name": p.name, "bytes": p.stat().st_size, "sha256": sha256(p)} for p in sorted(candidate.iterdir())]
    write_json(candidate / "release-manifest.json", {"schema_version": 1, "tag": proof["tag"],
        "source_commit": commit, "prerelease": True, "release_qualified": False, "files": files})
    (candidate / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.name}\n" for p in sorted(candidate.iterdir()) if p.name != "SHA256SUMS"))
    verify_candidate(candidate, proof["tag"], commit)
    print(f"Fresh-host installation and candidate integrity PASS for {commit}.")


def verify_candidate(candidate, tag, commit):
    require(all(p.is_file() and not p.is_symlink() for p in candidate.iterdir()), "candidate contains a nonregular asset")
    manifest = decode((candidate / "release-manifest.json").read_bytes())
    require(manifest["tag"] == tag and manifest["source_commit"] == commit
            and manifest["prerelease"] is True and manifest["release_qualified"] is False,
            "candidate manifest binding or development status mismatch")
    names = {"release-manifest.json", "SHA256SUMS"}
    for item in manifest["files"]:
        require(safe_name(item["name"]) == item["name"] and "/" not in item["name"] and item["name"] not in names,
                "duplicate or unsafe candidate asset")
        names.add(item["name"])
        path = candidate / item["name"]
        require(path.is_file() and not path.is_symlink() and path.stat().st_size == item["bytes"]
                and sha256(path) == item["sha256"], "candidate asset changed")
    required = {"codewash-linux-amd64.deb", "codewash-cli-linux-amd64.tar.gz", "desktop-third-party-notices.tar.gz",
                "verification-evidence.json", "installation-checks.json", "first-use.json",
                "desktop-light.png", "desktop-dark.png", "source-commit.txt", "release-notes.md"}
    require(names == required | {"release-manifest.json", "SHA256SUMS"}
            and {p.name for p in candidate.iterdir()} == names, "candidate assets are missing or unexpected")
    require((candidate / "source-commit.txt").read_text() == commit + "\n", "source commit file mismatch")
    proof = decode((candidate / "verification-evidence.json").read_bytes())
    require(proof["source_commit"] == commit and proof["tag"] == tag and proof["release_qualified"] is False
            and proof["constitution_sha256"] == FROZEN, "verification evidence binding mismatch")
    bind_reports(proof["dependency_audit"], proof["packaged_workflow"], commit, Path(__file__).resolve().parents[1])
    install = decode((candidate / "installation-checks.json").read_bytes())
    require(install["commit"] == commit and install["status"] == "PASS" and install["release_qualified"] is False,
            "installation proof is not valid for this commit")
    expected = "".join(f"{sha256(p)}  {p.name}\n" for p in sorted(candidate.iterdir()) if p.name != "SHA256SUMS")
    require((candidate / "SHA256SUMS").read_text() == expected, "release checksum list mismatch")
    return {p.name: {"sha256": sha256(p), "bytes": p.stat().st_size} for p in sorted(candidate.iterdir())}


def uploaded_assets(assets, expected, complete):
    names = [a["name"] for a in assets]
    require(len(names) == len(set(names)) and set(names) <= set(expected), "unexpected or duplicate release assets")
    for asset in assets:
        wanted = expected[asset["name"]]
        require(asset["state"] == "uploaded" and asset["size"] == wanted["bytes"]
                and asset.get("digest") == "sha256:" + wanted["sha256"], "uploaded release asset differs")
    if complete:
        require(set(names) == set(expected), "release upload is incomplete")


def find_release(github, tag):
    release = github.api("releases/tags/" + tag, optional=True)
    if release is not None:
        return release
    # The by-tag endpoint may omit drafts. Preserve and resume only a matching
    # draft instead of creating another release after an interrupted upload.
    for page in range(1, 21):
        releases = github.api(f"releases?per_page=100&page={page}")
        matches = [r for r in releases if r["tag_name"] == tag]
        require(len(matches) <= 1, "duplicate preview release")
        if matches:
            return matches[0]
        if len(releases) < 100:
            return None
    raise ValueError("release inventory exceeds inspection bound")


def publish(output, tag, commit, run_id):
    tag_name(tag)
    github = GitHub()
    require(github.api("branches/main")["commit"]["sha"] == commit, "main changed before publication")
    matches = [a for a in github.collection(f"actions/runs/{run_id}/artifacts", "artifacts")
               if a["name"] == f"codewash-preview-candidate-{run_id}"]
    require(len(matches) == 1 and matches[0]["workflow_run"]["head_sha"] == commit, "candidate artifact binding mismatch")
    output.mkdir(parents=True, exist_ok=False)
    archive_path = output / "candidate.zip"
    github.archive(matches[0], archive_path)
    candidate = output / "candidate"
    candidate.mkdir()
    names = zipped_members(archive_path)
    require(all("/" not in n for n in names), "unexpected candidate archive layout")
    for name in names:
        take_member(archive_path, lambda n, wanted=name: n == wanted, candidate / name)
    expected = verify_candidate(candidate, tag, commit)
    body = (candidate / "release-notes.md").read_text()
    release = find_release(github, tag)
    if release is None:
        # A separate existing tag must never be silently moved to this commit.
        existing_tag = github.api("git/ref/tags/" + tag, optional=True)
        require(existing_tag is None, "tag already exists without the expected preview release")
        release = github.api("releases", {"tag_name": tag, "target_commitish": commit,
            "name": "CodeWash " + tag + " — Development Preview", "body": body,
            "draft": True, "prerelease": True, "make_latest": "false"}, method="POST")
    require(release["target_commitish"] == commit and release["prerelease"] is True and release["body"] == body,
            "existing release does not match this candidate; nothing was overwritten")
    uploaded_assets(release["assets"], expected, complete=not release["draft"])
    if release["draft"]:
        existing = {a["name"] for a in release["assets"]}
        for name in sorted(set(expected) - existing):
            query = urllib.parse.urlencode({"name": name})
            with github.request(f"releases/{release['id']}/assets?{query}",
                                (candidate / name).read_bytes(), method="POST", upload=True) as response:
                uploaded_assets([decode(response.read())], expected, complete=False)
        release = github.api(f"releases/{release['id']}")
        uploaded_assets(release["assets"], expected, complete=True)
        release = github.api(f"releases/{release['id']}", {"draft": False, "prerelease": True, "make_latest": "false"}, method="PATCH")
    require(release["draft"] is False and release["prerelease"] is True, "preview was not published")
    ref = github.api("git/ref/tags/" + tag)
    require(ref["object"]["type"] == "commit" and ref["object"]["sha"] == commit, "published tag target mismatch")
    uploaded_assets(github.api(f"releases/{release['id']}")["assets"], expected, complete=True)
    print(release["html_url"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "notices", "finalize", "publish"))
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tag", default=os.environ.get("PREVIEW_TAG", ""))
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            prepare(args.root.resolve(), args.output.resolve(), args.tag, args.commit)
        elif args.command == "notices":
            notices(args.root.resolve(), args.output.resolve())
        elif args.command == "finalize":
            finish_installation(args.output.resolve(), args.commit)
        else:
            publish(args.output.resolve(), args.tag, args.commit, int(os.environ["GITHUB_RUN_ID"]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile) as error:
        raise SystemExit(f"Development preview blocked: {error}") from error
