#!/usr/bin/env python3
"""F185: Detect dependency regressions without hiding known maintenance debt.

Audit both Cargo lockfiles and the complete npm lockfile. Cargo Audit excludes
Git sources, so also scan the registry identities of the five reviewed GLib
packages. That projection is advisory matching, not a replacement lockfile or
proof about arbitrary forks. Runtime backport evidence remains in D27.
"""

from __future__ import annotations

import argparse
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import tomllib
import urllib.request


REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
GLIB_REPO = "https://github.com/gtk-rs/gtk-rs-core"
GLIB_REV = "ea720152f28e293ef4362ee844ee5cc499f32d2a"
GLIB_SOURCE = f"git+{GLIB_REPO}?rev={GLIB_REV}#{GLIB_REV}"
# D27 compared these published sources with the pinned Git packages. The sys
# packages only changed version metadata; their Rust source was identical.
PROJECTION = {"glib": "0.18.5", "glib-macros": "0.18.5",
              "glib-sys": "0.18.1", "gobject-sys": "0.18.0", "gio-sys": "0.18.1"}
MAINTENANCE = {("RUSTSEC-2024-0436", "paste", "1.0.15"),
               ("RUSTSEC-2024-0370", "proc-macro-error", "1.0.4")}
BACKPORT = ("RUSTSEC-2024-0429", "glib", "0.18.5")
REVIEW_BY = date(2026, 11, 26)
OSV_SHA256 = "160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b"
OSV_NPM_URL = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip"
INPUTS = ("Cargo.toml", "Cargo.lock", "desktop/src-tauri/Cargo.toml",
          "desktop/src-tauri/Cargo.lock", "desktop/package.json", "desktop/package-lock.json")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def inventory(root: Path) -> tuple[dict, str, dict]:
    """Bind the audit inputs and reject unreviewed sources before scanning."""
    content = {name: (root / name).read_bytes() for name in INPUTS}
    fingerprints = {name: hashlib.sha256(data).hexdigest() for name, data in content.items()}
    manifest = tomllib.loads(content["desktop/src-tauri/Cargo.toml"].decode())
    patches = manifest.get("patch", {}).get("crates-io", {})
    require(set(patches) == set(PROJECTION), "reviewed GLib patch set changed")
    for name in PROJECTION:
        require(patches[name] == {"git": GLIB_REPO, "rev": GLIB_REV},
                f"unreviewed or floating Git patch: {name}")
    inventories = {}
    for scope, lock in (("backend", "Cargo.lock"), ("desktop", "desktop/src-tauri/Cargo.lock")):
        packages = tomllib.loads(content[lock].decode())["package"]
        require(isinstance(packages, list) and packages, f"empty lockfile: {lock}")
        identities, git_packages = set(), set()
        for package in packages:
            name, version, source = package["name"], package["version"], package.get("source")
            identity = (name, version, source)
            require(identity not in identities, f"duplicate package identity: {name}")
            identities.add(identity)
            if source is None:
                local = {"codewash"} if scope == "backend" else {"codewash", "codewash-desktop"}
                require(name in local, f"unreviewed path dependency: {name}")
            elif source == GLIB_SOURCE and scope == "desktop":
                require(name in PROJECTION and version == "0.18.5", f"unreviewed Git package: {name}")
                git_packages.add(name)
            else:
                require(source == REGISTRY, f"unreviewed dependency source: {name}")
        require(git_packages == (set(PROJECTION) if scope == "desktop" else set()),
                f"reviewed Git inventory changed: {scope}")
        inventories[scope] = identities
    projected = {(name, version, REGISTRY) for name, version in PROJECTION.items()}
    inventories["git-registry-projection"] = projected
    lock = "version = 4\n" + "".join(
        f'\n[[package]]\nname = "{name}"\nversion = "{version}"\nsource = "{REGISTRY}"\n'
        for name, version in PROJECTION.items())
    return inventories, lock, fingerprints


def recent(timestamp: str, now: datetime) -> None:
    require(isinstance(timestamp, str), "missing advisory database timestamp")
    updated = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    require(updated.tzinfo is not None and -timedelta(days=1) <= now - updated <= timedelta(days=7),
            "advisory database is stale or future-dated")


def database_snapshot(database: Path, now: datetime) -> dict:
    """Bind the no-fetch scan to an independently inspected, clean Git checkout."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(database), *args], capture_output=True,
                              text=True, timeout=10, check=True).stdout.strip()

    commit, committed_at = git("show", "-s", "--format=%H%n%cI", "HEAD").splitlines()
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "invalid advisory database revision")
    require(git("status", "--porcelain=v1", "--untracked-files=all", "--ignored") == "",
            "advisory database checkout is not clean")
    recent(committed_at, now)
    return {"commit": commit, "committed_at": committed_at, "clean": True}


def rust_findings(report: dict, identities: set, scope: str, db_commit: str,
                  now: datetime, snapshot: dict | None = None) -> tuple[list[dict], list[str]]:
    """Fail on incomplete/filtered reports and classify every reported finding."""
    require(report["lockfile"]["dependency-count"] == len(identities), "incomplete lockfile scan")
    settings = report["settings"]
    require(settings["ignore"] == [] and settings["severity"] is None
            and settings["target_arch"] == [] and settings["target_os"] == [],
            "advisory exclusions or target/severity filters are not permitted")
    require(set(settings["informational_warnings"]) == {"notice", "unmaintained", "unsound"},
            "informational advisory categories were filtered")
    database = report["database"]
    require(type(database["advisory-count"]) is int and database["advisory-count"] > 0,
            "empty advisory database")
    if database["last-commit"] is None and database["last-updated"] is None:
        # Cargo Audit 0.22.2 uses Database::open under --no-fetch, which does not
        # populate Git metadata. Keep its raw nulls; bind the checkout separately.
        require(snapshot is not None and snapshot["commit"] == db_commit and snapshot["clean"] is True,
                "no-fetch report lacks independent database binding")
        recent(snapshot["committed_at"], now)
    else:
        require(database["last-commit"] == db_commit, "unexpected advisory database revision")
        recent(database["last-updated"], now)
    vulnerabilities = report["vulnerabilities"]
    require(isinstance(vulnerabilities["list"], list), "invalid vulnerability list")
    require(type(vulnerabilities["count"]) is int
            and vulnerabilities["count"] == len(vulnerabilities["list"])
            and vulnerabilities["found"] is bool(vulnerabilities["list"]),
            "inconsistent vulnerability count")
    findings, errors = [], []
    groups = [("vulnerability", vulnerabilities["list"])]
    require(isinstance(report["warnings"], dict), "invalid warnings object")
    for kind, entries in report["warnings"].items():
        require(kind in {"notice", "unmaintained", "unsound", "yanked"}
                and isinstance(entries, list), "unknown warning category or invalid list")
        groups.append((kind, entries))
    for kind, entries in groups:
        for entry in entries:
            if kind != "vulnerability":
                require(entry["kind"] == kind, "warning kind mismatch")
            package = entry["package"]
            name, version = package["name"], package["version"]
            require((name, version, package.get("source")) in identities,
                    "finding is outside the scanned inventory")
            advisory = entry.get("advisory") or {}
            advisory_id = advisory.get("id", "YANKED" if kind == "yanked" else "UNKNOWN")
            key = (advisory_id, name, version)
            classification = "blocked"
            if kind == "unmaintained" and scope != "git-registry-projection" and key in MAINTENANCE:
                classification = "open-maintenance"
            elif kind == "unsound" and scope == "git-registry-projection" and key == BACKPORT:
                classification = "reviewed-backport-pin"
            findings.append({"scope": scope, "kind": kind, "advisory": advisory_id,
                             "package": name, "version": version, "classification": classification})
            if classification == "blocked":
                errors.append(f"{scope}: {kind} {advisory_id} in {name}@{version}")
            elif now.date() > REVIEW_BY:
                errors.append(f"{scope}: baseline review overdue ({REVIEW_BY}): {advisory_id}")
    if scope == "git-registry-projection":
        require(any(f["classification"] == "reviewed-backport-pin" for f in findings),
                "expected GLib advisory absent; review the projection or advisory withdrawal")
    return findings, errors


def npm_inventory(root: Path) -> set[tuple[str, str]]:
    lock = json.loads((root / "desktop/package-lock.json").read_text(), object_pairs_hook=unique_object)
    require(lock["lockfileVersion"] == 3, "review the changed npm lockfile format")
    identities = set()
    for path, package in lock["packages"].items():
        if not path:
            continue
        require("node_modules/" in path and not package.get("link"), "unreviewed npm path dependency")
        require(package.get("resolved", "").startswith("https://registry.npmjs.org/"),
                "unreviewed npm dependency source")
        name = package.get("name") or path.rsplit("node_modules/", 1)[1]
        identities.add((name, package["version"]))
    require(bool(identities), "empty npm dependency inventory")
    return identities


def npm_findings(report: dict, identities: set) -> list[str]:
    """Check full OSV output, including packages without vulnerabilities."""
    results = report["results"]
    require(isinstance(results, list) and len(results) == 1, "invalid OSV scan sources")
    seen, errors = set(), []
    for entry in results[0]["packages"]:
        package = entry["package"]
        require(package["ecosystem"] == "npm", "unexpected OSV ecosystem")
        name, version = package["name"], package["version"]
        seen.add((name, version))
        vulnerabilities = entry.get("vulnerabilities", [])
        require(isinstance(vulnerabilities, list), "invalid OSV vulnerability list")
        for vulnerability in vulnerabilities:
            errors.append(f"npm: {vulnerability['id']} in {name}@{version}")
    require(seen == identities and bool(seen), "OSV output does not cover the complete npm lockfile")
    return errors


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def npm_database(work: Path, now: datetime) -> dict:
    """Download the public ecosystem dump; never query with package metadata."""
    # v2.7.0 delegates to OSV-SCALIBR, which appends this directory name.
    target = work / "osv-cache/osv-scalibr/npm/all.zip"
    target.parent.mkdir(parents=True)
    started, size = time.monotonic(), 0
    with urllib.request.urlopen(OSV_NPM_URL, timeout=60) as response:
        modified = parsedate_to_datetime(response.headers["Last-Modified"])
        require(-timedelta(days=1) <= now - modified <= timedelta(days=7), "stale npm advisory dump")
        with target.open("wb") as output:
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                require(size <= 512 * 1024 * 1024 and time.monotonic() - started <= 180,
                        "npm advisory download exceeded its size or time budget")
                output.write(chunk)
    require(size > 22, "empty npm advisory dump")
    return {"url": OSV_NPM_URL, "last_modified": modified.isoformat(),
            "sha256": file_sha256(target), "bytes": size}


def command_json(command: list[str], cwd: Path, env: dict | None = None) -> tuple[dict, int, str]:
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=300, check=False)
    try:
        payload = json.loads(result.stdout, object_pairs_hook=unique_object)
    except (ValueError, TypeError) as error:
        raise ValueError(f"{command[0]} produced no usable JSON (exit {result.returncode}): "
                         f"{result.stderr[:2000]}") from error
    require(isinstance(payload, dict), f"{command[0]} returned a non-object report")
    return payload, result.returncode, result.stderr


def audit(root: Path, database: Path, output: Path, cargo_audit: str, osv_scanner: Path | None = None) -> int:
    now = datetime.now(timezone.utc)
    result = {"schema_version": 1, "scope": "dependency-regression-audit", "status": "FAIL",
              "observed_at": now.isoformat(), "reported_commit": os.environ.get("GITHUB_SHA"),
              "baseline_review_by": REVIEW_BY.isoformat(), "release_qualified": False,
              "limitations": ["Registry yanked status is not checked; no package-specific registry queries are sent.",
                              "Advisory matching does not prove the absence of unknown vulnerabilities."],
              "findings": [], "errors": [], "reports": {}, "tool_diagnostics": {}}
    try:
        inventories, projection, fingerprints = inventory(root)
        result["input_sha256"] = fingerprints
        result["git_registry_projection"] = {"source": GLIB_SOURCE, "registry_versions": PROJECTION,
                                             "runtime_evidence": "GOVERNANCE_EVIDENCE.md#d27---glib-iterator-backport-and-dependency-maintenance"}
        version = subprocess.run([cargo_audit, "--version"], capture_output=True, text=True,
                                 timeout=10, check=True).stdout.strip()
        require(version == "cargo-audit 0.22.2", "use the reviewed cargo-audit 0.22.2 tool")
        result["cargo_audit_version"] = version
        snapshot = database_snapshot(database, now)
        result["advisory_database_checkout"] = snapshot
        with tempfile.TemporaryDirectory(prefix="codewash-audit-") as temporary:
            work = Path(temporary)
            # A controlled local config wins over global advisory filters.
            # Disable yanked-index lookups to keep the private inventory local.
            (work / ".cargo").mkdir()
            (work / ".cargo/audit.toml").write_text("[advisories]\nignore = []\n"
                'informational_warnings = ["notice", "unmaintained", "unsound"]\n'
                "[yanked]\nenabled = false\nupdate_index = false\n", encoding="utf-8")
            projected_lock = work / "git-registry-projection.lock"
            projected_lock.write_text(projection, encoding="utf-8")
            locks = {"backend": root / "Cargo.lock", "desktop": root / "desktop/src-tauri/Cargo.lock",
                     "git-registry-projection": projected_lock}
            for scope, lock in locks.items():
                try:
                    report, code, stderr = command_json([cargo_audit, "audit", "--json", "--no-fetch", "--no-yanked",
                                                "--db", str(database), "--file", str(lock)], work)
                    result["reports"][scope] = report
                    result["tool_diagnostics"][scope] = {"exit_code": code, "stderr": stderr}
                    findings, errors = rust_findings(report, inventories[scope], scope, snapshot["commit"], now, snapshot)
                    result["findings"].extend(findings)
                    result["errors"].extend(errors)
                    if code != 0:
                        result["errors"].append(f"{scope}: cargo-audit exited {code}")
                except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                    result["errors"].append(f"{scope}: {error}")
            try:
                require(osv_scanner is not None and file_sha256(osv_scanner) == OSV_SHA256,
                        "use the checksum-verified OSV-Scanner v2.7.0 Linux amd64 binary")
                identities = npm_inventory(root)
                result["npm_advisory_database"] = npm_database(work, now)
                result["osv_scanner"] = {"version": "2.7.0", "sha256": OSV_SHA256, "offline": True}
                config = work / "osv-scanner.toml"
                config.write_text("# No package or vulnerability overrides.\n", encoding="utf-8")
                locked = work / "package-lock.json"
                locked.write_bytes((root / "desktop/package-lock.json").read_bytes())
                env = dict(os.environ, OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=str(work / "osv-cache"))
                report, code, stderr = command_json([str(osv_scanner), "scan", "source", "--offline",
                    "--all-packages", "--format=json", "--config", str(config), "--lockfile", str(locked)], work, env)
                result["reports"]["npm"] = report
                result["tool_diagnostics"]["npm"] = {"exit_code": code, "stderr": stderr}
                result["errors"].extend(npm_findings(report, identities))
                if code != 0:
                    result["errors"].append(f"offline OSV scan exited {code}")
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                result["errors"].append(f"npm: {error}")
        # Scans may not rewrite any project manifest or lockfile.
        require(all(hashlib.sha256((root / name).read_bytes()).hexdigest() == digest
                    for name, digest in fingerprints.items()), "audit inputs changed during scanning")
        require(database_snapshot(database, now) == snapshot, "advisory database changed during scanning")
        if not result["errors"]:
            result["status"] = "PASS_WITH_OPEN_MAINTENANCE" if result["findings"] else "PASS"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        result["errors"].append(str(error))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: result[key] for key in ("status", "findings", "errors", "release_qualified")}))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--cargo-audit", default="cargo-audit")
    parser.add_argument("--osv-scanner", required=True, type=Path)
    args = parser.parse_args()
    raise SystemExit(audit(args.root.resolve(), args.database.resolve(), args.output.resolve(),
                          args.cargo_audit, args.osv_scanner.resolve()))
