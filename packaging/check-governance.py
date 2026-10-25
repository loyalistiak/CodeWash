#!/usr/bin/env python3
"""Check governance traceability without claiming runtime or human approval."""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]
FROZEN_SHA256 = "8438638f2eb682ef301149cc61e61ff6d70ab193fff11aff563b8d9c113ae055"
RULE_IDS = [f"CW-C{number:02}" for number in range(1, 11)]
DOCUMENTS = (
    "CONSTITUTION.md",
    "AGENTS.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".github/pull_request_template.md",
    "GOVERNANCE_EVIDENCE.md",
)
REPO_LINK = "https://github.com/loyalistiak/CodeWash/blob/main/"


def check(root: Path) -> list[str]:
    root = root.resolve()
    errors: list[str] = []
    documents: dict[str, str] = {}
    for name in DOCUMENTS:
        path = root / name
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                raise ValueError("document must be a repository file")
            data = path.read_bytes()
            text = data.decode("utf-8")
        except (OSError, UnicodeError, ValueError) as error:
            errors.append(f"{name}: {error}")
            continue
        documents[name] = text
        if not text.endswith("\n") or any(
            line != line.rstrip() for line in text.splitlines()
        ):
            errors.append(f"{name}: missing final newline or trailing whitespace")
        if name == "CONSTITUTION.md" and hashlib.sha256(data).hexdigest() != FROZEN_SHA256:
            errors.append("CONSTITUTION.md: frozen v0.1 digest changed; CW-C10 approval is required")

        for target in re.findall(r"\[[^\]]+\]\(([^)\s]+)\)", text):
            if target.startswith(REPO_LINK):
                target = target[len(REPO_LINK):]
                base = root
            elif urlsplit(target).scheme or target.startswith("//"):
                continue
            else:
                base = path.parent
            relative = unquote(target.split("#", 1)[0])
            if not relative:
                continue
            linked = (base / relative).resolve()
            if not linked.is_relative_to(root) or not linked.is_file():
                errors.append(f"{name}: broken or outside-repository link: {target}")

    constitution = documents.get("CONSTITUTION.md", "")
    if re.findall(r"^### (CW-C\d{2}) - ", constitution, re.M) != RULE_IDS:
        errors.append("CONSTITUTION.md: expected the ten adopted rule IDs")
    for name in ("AGENTS.md", "CONTRIBUTING.md", "SECURITY.md", ".github/pull_request_template.md"):
        if "CONSTITUTION.md" not in documents.get(name, ""):
            errors.append(f"{name}: missing Constitution reference")

    matrix = documents.get("GOVERNANCE_EVIDENCE.md", "")
    rows = re.findall(r"^\| (CW-C\d{2}) \|(.+)\|$", matrix, re.M)
    if [rule for rule, _ in rows] != RULE_IDS:
        errors.append("GOVERNANCE_EVIDENCE.md: each rule needs exactly one ordered status row")
    for rule, columns in rows:
        cells = [cell.strip() for cell in columns.split("|")]
        if len(cells) != 4 or not all(cells):
            errors.append(f"{rule}: adoption, implementation, verification, and evidence/gap cells required")
    header = "| Rule | Adopted | Implemented | Verified | Evidence / remaining gap |"
    if header not in matrix:
        errors.append("GOVERNANCE_EVIDENCE.md: keep the independent status columns")

    references = re.findall(r"`([\w./-]+\.rs)::([A-Za-z_]\w*)`", matrix)
    if not references:
        errors.append("GOVERNANCE_EVIDENCE.md: missing source test references")
    for name, function in references:
        path = (root / name).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            errors.append(f"missing referenced test source: {name}")
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as error:
            errors.append(f"{name}: {error}")
            continue
        if not re.search(r"\bfn\s+" + re.escape(function) + r"\s*\(", source):
            errors.append(f"missing referenced test function: {name}::{function}")
    return errors


if __name__ == "__main__":
    failures = check(ROOT)
    for failure in failures:
        print(f"ERROR: {failure}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print("Governance structure PASS: frozen Constitution, 10 rule rows, links, and test references.")
    print("This check does not establish runtime compliance, human approval, or release qualification.")
