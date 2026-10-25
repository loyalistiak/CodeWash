# Security Policy

## Status and supported scope

CodeWash is a development implementation. The current `main` branch is the supported development line; it is not represented as a production-certified release.

Security-sensitive scope includes the Rust control plane, evidence journal, policy and authorization checks, local model/runner boundaries, export and retention paths, desktop IPC, and build or release scripts.

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability and do not include credentials, source code, private evidence, or exploit payloads in a public report.

1. Use a private GitHub Security Advisory for this repository when that channel is available.
2. If a private advisory is unavailable, contact the repository owner privately through GitHub: `@loyalistiak`.
3. Include affected version or commit, impact, reproduction steps, and a minimal proof of concept that does not expose third-party data or secrets.

## Handling expectations

Reports are assessed privately. A confirmed issue is tracked to a fix, regression coverage, and release note or advisory as appropriate. Please allow time for a fix before public disclosure.

## Non-security bugs

Use a normal GitHub issue for reproducible defects that do not expose a security boundary, secret, authority bypass, integrity failure, or data-loss risk.
