# Security Policy

## Status and supported scope

CodeWash is a development implementation. The current `main` branch is the supported development line; it is not represented as a production-certified release.

Security-sensitive scope includes the Rust control plane, evidence journal, policy and authorization checks, local model/runner boundaries, export and retention paths, desktop IPC, and build or release scripts.

The adopted [Constitution](CONSTITUTION.md) governs these boundaries, including evidence integrity (CW-C06), maintainer approval and regression evidence (CW-C09), and amendments (CW-C10). Current verification and repository-control gaps are recorded in [GOVERNANCE_EVIDENCE.md](GOVERNANCE_EVIDENCE.md).

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability and do not include credentials, source code, private evidence, or exploit payloads in a public report.

1. Use the repository's private vulnerability reporting channel when it is available and confirmed to accept private reports.
2. If that channel is unavailable, ask maintainer `@loyalistiak` to establish a private reporting channel. A channel request must contain no vulnerability details. This repository has not published a verified fallback address; an account mention is not a private messaging channel. Keep the sensitive report private until a channel is confirmed.
3. In the confirmed private channel, include the affected version or commit, impact, reproduction steps, and a minimal proof of concept that does not expose third-party data or secrets.

## Handling expectations

Reports are assessed privately. A confirmed issue is tracked to a fix, regression coverage, and release note or advisory as appropriate. Please allow time for a fix before public disclosure.

## Non-security bugs

Use a normal GitHub issue for reproducible defects that do not expose a security boundary, secret, authority bypass, integrity failure, or data-loss risk.
