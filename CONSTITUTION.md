# CodeWash Constitutional Architecture

- **Version:** 0.1
- **Status:** ADOPTED - FROZEN project-level governance baseline
- **Approved by:** Repository maintainer `@loyalistiak`
- **Approval date:** 2026-10-25
- **Effective commit:** The commit introducing this adopted version to `main`, recorded in this file's Git history.

## Purpose and scope

This constitution defines CodeWash's highest-level project engineering governance contract. It establishes architectural and security boundaries for maintainers, contributors, and AI coding agents working on the project. Implementation details and contribution procedures must remain consistent with these boundaries.

Adoption establishes project policy. It does not establish that every rule is implemented, verified, or enforced by GitHub. This Markdown file does not itself enforce runtime controls, repository permissions, or required checks.

## Constitutional rules

### CW-C01 - Authority separation

RUN, CHANGE, REVIEW, and EXPORT decisions and their bindings must remain distinct. A new, changed, or narrowed plan requires fresh CHANGE authorization bound to that exact plan.

Human-authorized bounded automation may issue application CHANGE grants only within its delegated scope. REVIEW and EXPORT require explicit human decisions. One gate's authority must not be treated as approval for another gate.

### CW-C02 - Source integrity

CodeWash must leave the original source workspace unchanged. Transformations must operate in separate staging. Export must target a separately authorized destination.

### CW-C03 - Provenance preservation

Source identity, required attribution, and required license notices must be preserved. Removing an optional marker must not erase its provenance: the record must retain what was removed, why, and under which authority.

### CW-C04 - AI non-authority

Regardless of provider, model output is a proposal. It must not grant itself execution authority, approve its own changes, weaken policy, or bypass an execution boundary.

### CW-C05 - Policy-governed transformation

Transformation requires a validated effective policy and exact artifact and plan bindings. Missing, ambiguous, or invalid prerequisites must not be interpreted as permission.

### CW-C06 - Evidence integrity

Retained records and verification evidence must not be silently rewritten or deleted. Corrections must be represented by new linked records.

Retention must be explicit, recorded, and preserve verification. The current implementation permits removal only of unreferenced orphan bytes; referenced records and retained evidence remain pinned.

### CW-C07 - Desktop trust boundary

UI state or confirmation alone is not authoritative. The Rust backend must validate the identity, current state, bindings, and authority of each request. The desktop must not bypass that boundary.

### CW-C08 - Voluntary contribution

Contribution invitations are optional. Human and AI-assisted submissions must declare their origin. An agent may submit a contribution only within the scope authorized by its operator; access to a repository alone does not grant submission or approval authority.

### CW-C09 - Human-governed evolution

Significant architectural or security changes require maintainer approval, impact assessment, and relevant regression evidence before merge. AI review may support that assessment but does not replace human approval.

### CW-C10 - Constitutional amendment

An amendment must identify the affected rule IDs, rationale, impact, migration requirements, verification evidence, and explicit maintainer approval. Record the new version and its effective commit.

A pending proposal does not replace adopted rules. Changes to this frozen baseline must follow this amendment process.

## Enforcement and evidence

Maintain traceability for each important rule using these fields:

| Field | Required information |
| --- | --- |
| Rule ID | The applicable constitutional rule. |
| Enforcement location | The code, configuration, repository control, or review procedure responsible for the rule. |
| Rejection or regression test | The check that exercises the boundary, including prohibited behavior where applicable. |
| Verification evidence | The tested commit, environment, result, and CI run or other inspectable evidence. |
| Remaining gap | Missing implementation, incomplete checks, unavailable controls, or limitations in coverage. |

For procedural rules such as voluntary submission and maintainer approval, use the contribution declaration and review record as evidence. Do not imply that a Rust test can establish a human approval.

Track these states separately:

- **Adopted:** The maintainer has approved the rule as project policy.
- **Implemented:** A concrete enforcement mechanism exists.
- **Verified:** Identified checks have passed for a specific commit and stated scope.

None of these states proves the others. Incomplete validation must not be presented as completed work or release certification.

## Related project documents

- [AGENTS.md](AGENTS.md) defines how AI coding agents work within these boundaries.
- [CONTRIBUTING.md](CONTRIBUTING.md) defines contribution submission, provenance declarations, and validation procedures.
- [SECURITY.md](SECURITY.md) defines vulnerability reporting and handling.
- [Pull request template](.github/pull_request_template.md) records scope, provenance, validation evidence, and review checks.
- [CODEOWNERS](.github/CODEOWNERS) records review routing; it does not itself enforce approval.
