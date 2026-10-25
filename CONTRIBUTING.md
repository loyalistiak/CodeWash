# Contributing to CodeWash

Contributions are voluntary and reviewed by the repository maintainer. A submission does not guarantee acceptance or a release date. Submit only work you created or have permission to contribute, and describe its origin accurately.

Read the adopted [Constitution](CONSTITUTION.md), the [README](README.md) for current capabilities and limitations, and [AGENTS.md](AGENTS.md) for agent working instructions. [GOVERNANCE_EVIDENCE.md](GOVERNANCE_EVIDENCE.md) separates adopted rules, implementation mechanisms, and verified coverage. Report suspected vulnerabilities using [SECURITY.md](SECURITY.md), rather than a public issue or pull request.

AI-agent contributions are optional and must remain within their operator-authorized scope. Repository access is not submission or approval authority. Constitution v0.1 is frozen; amendments require explicit maintainer approval through CW-C10.

## Submit a focused change

1. Describe the problem and intended behavior in an issue or draft pull request. Discuss substantial features, dependencies, and protocol changes before implementing them; small fixes can go directly to a pull request.
2. Work from current `main` in a topic branch or an authorized fork. Keep each pull request focused on one capability or defect.
3. Read the affected modules, contracts, schemas, and tests. Update existing files when that keeps responsibilities clear; explain any new files or dependencies.
4. Validate the affected behavior, complete the pull request template, and include evidence and remaining limitations. Documentation-only changes need link, path, and instruction checks rather than an unrelated application build.
5. Request maintainer review and address feedback. A changed diff needs updated validation evidence. A draft or pending review is not acceptance.

Keep project planning and conversation transcripts outside the repository. Include implementation documentation and concise technical rationale needed to maintain the code.

## Declare provenance

Every pull request must distinguish original work, reused material, and AI-assisted work. Mixed origins are allowed; describe each applicable part.

| Material | What to include in the pull request |
| --- | --- |
| Original work | Affected paths and a statement that you created the material. |
| Copied or adapted code, assets, fixtures, or dependencies | Affected paths, upstream source URL and revision/version when available, license or permission basis, and required notices or attribution retained. |
| AI-assisted work | Tool/provider and model/version when known, its role, affected paths, and how you inspected and validated the output. State when a model identity is unavailable. |
| Cleanup or transformation | What was removed, modified, or preserved, why, and the policy or requirement that allows the change. |

Write `None` for categories that do not apply. Mark uncertain origin or permission explicitly and resolve it with the maintainer before merge. AI output still needs human review; a tool or model name alone does not establish origin, permission, or correctness.

Preserve required license notices, attribution, security evidence, and provenance records. Do not publish private prompts, credentials, customer code, model weights, or private evidence to demonstrate provenance. Use a minimal synthetic or redacted example that retains the facts needed for review.

This guide defines a submission workflow; it does not add a project license or replace the terms of included third-party material.

## Engineering and review boundaries

- Rust owns policy, authority, evidence, and execution. Model output is a proposal; the desktop submits typed requests and displays verified projections.
- Keep RUN, CHANGE, REVIEW, and EXPORT authority distinct. Preserve source immutability, fresh authorization for changed plans, and failure/recovery behavior.
- Keep Rust dispatch, TypeScript messages and decoding, JSON schemas, and contract tests aligned when a boundary changes. Explain compatibility or migration effects.
- Use module documentation and comments to explain responsibilities and non-obvious decisions. Avoid unrelated formatting or gratuitous file splits.
- Use synthetic fixtures. Keep secrets, private workspaces, generated bundles, and build output out of commits and review attachments.

## Validate the change

Run commands from the repository root. Use the Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml); the [CI workflow](.github/workflows/runner-qualification.yml) records the Node version and native prerequisites. Dependency fetching is an explicit setup step before offline checks.

For governance documentation changes, run `python3 packaging/check-governance.py`. This checks the frozen Constitution digest, rule coverage, links, and referenced test names; it does not verify runtime behavior or human approval.

For Rust backend changes, run the relevant focused tests and the backend checks:

```sh
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --all-targets --locked --offline -- -D warnings
cargo build --all-targets --locked --offline
cargo test --locked --offline
cargo run --bin codewash-schema --locked --offline -- --check
```

For desktop TypeScript or UI changes:

```sh
npm --prefix desktop ci --no-audit --no-fund
npm --prefix desktop run build
node --experimental-strip-types --test desktop/tests/screens.test.mjs
```

`npm run build` includes the TypeScript check. For native host or sidecar changes, use Linux with the workflow's native prerequisites installed:

```sh
bash packaging/desktop/build.sh --check
cargo fmt --manifest-path desktop/src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path desktop/src-tauri/Cargo.toml --all-targets --locked -- -D warnings
cargo test --manifest-path desktop/src-tauri/Cargo.toml --locked
```

For UI changes, include light/dark screenshots and keyboard/focus checks for affected screens. Identify whether evidence came from the native application or a browser preview. Changes to runner isolation, model integration, authorization, export, or recovery also need the relevant integration checks in the workflow; unit tests alone do not cover these boundaries.

Record the command, environment, outcome, and evidence for checks actually run. Label checks `Passed`, `Failed`, `Not run`, or `Not applicable`, and explain failures or missing prerequisites. Update results after relevant follow-up changes. A skipped check or a CI job that never started is not a pass. Successful development checks do not establish full release qualification.

## Maintainer review

The maintainer reviews scope, provenance and reuse terms, behavioral and authority changes, validation coverage, and compatibility before accepting a contribution. Significant architectural or security changes require explicit maintainer approval, impact assessment, and relevant regression evidence before merge (CW-C09). Review routing is recorded in [CODEOWNERS](.github/CODEOWNERS); routing alone does not enforce approval.

Unresolved provenance, failing required checks, or unverified security-sensitive behavior block acceptance of the affected change. Marking a required check as not applicable or reducing its declared scope does not waive that requirement. Removing the affected change requires reassessing and validating the remaining diff. Record the reviewed commit and approval evidence; do not present a draft, AI review, or skipped check as maintainer acceptance.

Constitutional amendments must identify the affected rule IDs, rationale, impact, migration requirements, verification evidence, maintainer approval, new version, and effective commit. An amendment proposal does not replace the adopted baseline.
