# CodeWash Agent Instructions

## Product boundary

CodeWash is a policy-driven code cleanup, provenance, review, and validation system. It may remove registered optional markers, generated-by markers, and allowlisted metadata only when the effective policy permits that action.

Do not silently remove required attribution, license notices, security evidence, provenance records, protected content, or user data. The source workspace remains unchanged; accepted output is staged and exported separately with its evidence.

## Architecture rules

- Keep Rust as the authoritative domain, policy, evidence, and control layer.
- Treat the desktop as an untrusted presentation client. It may display verified projections and submit typed requests, but it must not mint authority, secrets, receipts, or provenance records.
- Every UI action must call an implemented Rust control path. Do not add sample data, simulated outcomes, disabled-looking fake controls, or a UI-only feature.
- Keep authority distinct across RUN, CHANGE, REVIEW, and EXPORT. A new or narrowed plan always needs its own current authorization.
- Local and managed model output is a proposal, never execution authority.

## Change discipline

- Read nearby modules, tests, schemas, and workflow contracts before changing a boundary.
- Prefer focused edits to existing modules. Add files only when they own a concrete responsibility.
- Preserve immutable evidence and stable wire semantics. Version a public protocol deliberately.
- Keep UI protocol, TypeScript bridge validation, Rust dispatch, JSON schema, and tests aligned when changing desktop messages.
- Do not place credentials, model weights, source workspaces, private evidence, generated build output, or downloaded bundles in Git.

## Validation

Run the narrowest meaningful validation first, then the relevant regression checks. For desktop changes, run the screen test suite and TypeScript check when dependencies are available. For Rust changes, run formatting, tests, schema checks, and the targeted integration tests when the pinned toolchain is available.

If an environment cannot run a required check, report the exact missing prerequisite or external failure. Never claim a check passed when it did not run.
