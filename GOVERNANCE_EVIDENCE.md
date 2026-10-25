# Governance evidence

This is an evidence inventory, not an amendment to [Constitution v0.1](CONSTITUTION.md). Adoption, implementation, and verification are independent states. A source location or test name establishes traceability, not a passing test or complete enforcement.

## Baselines

- Constitution adoption: [24d64f8cd112423e9db62783aadce701a5eff167](https://github.com/loyalistiak/CodeWash/commit/24d64f8cd112423e9db62783aadce701a5eff167), 2026-10-25. All ten rules are adopted. Its frozen SHA-256 is `8438638f2eb682ef301149cc61e61ff6d70ab193fff11aff563b8d9c113ae055`.
- Source and repository-settings audit: the same commit, inspected on 2026-10-25. Relative source links below identify mechanisms inspected at this baseline; later edits require reassessment.
- **B64 - historical verification:** [run 64](https://github.com/loyalistiak/CodeWash/actions/runs/40169131420), commit `868014d7ceb5a19304ea28268919425d78fda3dc`. All three qualification jobs succeeded. The named tests below were observed as `ok` in [backend job 121096217802](https://github.com/loyalistiak/CodeWash/actions/runs/40169131420/job/121096217802). This is historical, scoped evidence, not verification of subsequent commits.
- **D64 - historical desktop verification:** [native job 121096217630](https://github.com/loyalistiak/CodeWash/actions/runs/40169131420/job/121096217630) passed first-use visual/keyboard checks and the packaged policy, wash, review, export, and verification workflow at the same B64 commit. Automated checks do not establish independent human review.
- **F68 - unresolved execution failure:** [run 68, attempt 3](https://github.com/loyalistiak/CodeWash/actions/runs/40193235861/attempts/3), commit `c6925315697bd85d19e67aa06d5dee6c8865992f`. All three jobs failed before any execution step; each reported `runner_id: 0` and an empty runner name. This is not a compiler/test result. The root cause is unconfirmed.

Changes after B64 include selected-proposal preservation, new plans and authority bindings, journal transitions, and desktop request handling. B64 cannot certify those changes. Verification of a later revision requires a run whose `head_sha` matches that revision, plus actual successful execution of the relevant steps.

## CW-C01-CW-C10 matrix

| Rule | Adopted | Implemented | Verified | Evidence / remaining gap |
| --- | --- | --- | --- | --- |
| CW-C01 | Yes, v0.1 | Scoped runtime mechanisms: [grant checks](src/policy/grants.rs), [typed records](src/domain/records.rs), [review/export binding](src/review/binding.rs). | Historical B64 tests T01; later revisions pending. | New-plan binding and bounded delegation are represented. W3 selected-preservation/replan regression coverage has not passed CI at the audited head. |
| CW-C02 | Yes, v0.1 | Scoped runtime mechanisms: [private staging](src/workspace/staging.rs), [mutation coordinator](src/app/authorization.rs), [export publication](src/export/publish.rs). | Historical B64 tests T02 and D64 workflow; later revisions pending. | These checks cover staged writes and tested source/destination boundaries, not every possible filesystem environment. |
| CW-C03 | Yes, v0.1 | Scoped runtime mechanisms: [protections](src/analysis/protections.rs), [policy evaluation](src/policy/evaluate.rs), [validation guards](src/validation/core.rs), [evidence journal](src/evidence/journal.rs). | Historical B64 tests T03; later revisions pending. | Coverage is registered protections and retained evidence; it does not prove arbitrary license interpretation or universal watermark detection. |
| CW-C04 | Yes, v0.1 | Scoped runtime mechanisms: [closed model proposals](src/domain/model.rs), [model session](src/model/session.rs), separate [authority checks](src/policy/grants.rs). | Historical B64 test T04 and T01; later revisions pending. | Proposal validation is covered. Full real-model matrices and future provider boundaries are not established by these tests. |
| CW-C05 | Yes, v0.1 | Scoped runtime mechanisms: [policy compiler](src/policy/compile.rs), [policy evaluation](src/policy/evaluate.rs), [whole-plan verification](src/wash/plan.rs). | Historical B64 tests T05 and T01; later revisions pending. | Ambiguity and stale bindings reject in those tests. Later selected-preservation changes require fresh verification. |
| CW-C06 | Yes, v0.1 | Scoped runtime mechanisms: [journal verification](src/evidence/journal.rs), [SQLite persistence](src/evidence/sqlite.rs), [orphan retention](src/evidence/retention.rs). | Historical B64 tests T06; later revisions pending. | Tampering and retention fixtures passed historically. Later journal transitions are not covered by that older result. |
| CW-C07 | Yes, v0.1 | Scoped runtime mechanisms: [Rust UI authority](src/ui/authority.rs), [local control](src/app/control.rs), [closed protocol](src/ui/protocol.rs). | Historical B64 test T07 and D64; later revisions pending. | The newer preservation request path still needs current-commit backend/native regression evidence. |
| CW-C08 | Yes, v0.1 | Procedure documented in [AGENTS.md](AGENTS.md), [CONTRIBUTING.md](CONTRIBUTING.md), and the [PR template](.github/pull_request_template.md). | Document structure can be checked; per-submission consent/authorization is not automatically verified. | Actual contributions need an accurate origin declaration and operator-authorized scope. No test can infer that permission from repository access. |
| CW-C09 | Yes, v0.1 | Partial: maintainer review and evidence procedure documented; [CODEOWNERS](.github/CODEOWNERS) routes review. Server-side review/required-check enforcement is not active on audited `main`. | Review enforcement not verified; branch metadata reports protection disabled. | The integration cannot administer protection. A checked template box or AI review is not a maintainer approval record. |
| CW-C10 | Yes, v0.1 | Partial: versioned adopted contract, amendment procedure, and [frozen-document checker](packaging/check-governance.py). | Baseline bytes are inspectable; an amendment process has not been exercised. | The checker detects drift, not approval authenticity. Authorized amendments must update the baseline only with the required rationale, evidence, approval, version, and effective commit. |

## Named historical tests

Each reference identifies a real test in the audited source and an observed B64 pass. The governance checker only verifies that references still exist; it does not execute Rust tests.

| Evidence | Test references |
| --- | --- |
| T01 | `src/policy/grants.rs::human_and_bounded_application_authority_bind_the_exact_plan`; `src/policy/grants.rs::stale_plan_policy_or_decision_sets_cannot_authorize_effects`; `src/domain/records.rs::grant_shapes_do_not_mix_run_change_and_export_authority` |
| T02 | `src/app/authorization.rs::real_private_staging_removes_marker_preserves_notice_and_original`; `src/app/authorization.rs::staging_rejects_source_overlap_and_nonprivate_roots` |
| T03 | `src/policy/evaluate.rs::protected_findings_preserve_and_overlapping_proposals_block`; `src/validation/core.rs::guards_preserve_whole_notices_and_detect_removed_notices_new_markers_and_secrets` |
| T04 | `src/domain/model.rs::proposal_rejects_stale_ids_hashes_intents_readonly_paths_and_duplicates` |
| T05 | `src/policy/evaluate.rs::human_review_and_ambiguous_or_incomplete_analysis_prevent_permission` |
| T06 | `src/domain/records.rs::required_attachments_cannot_be_pruned_and_retention_completion_needs_effective_time`; `src/app/coordinator.rs::terminal_orphan_retention_records_intent_and_result_and_keeps_export_verifiable`; `src/app/authorization.rs::sqlite_recovery_rejects_record_event_projection_schema_and_edge_tampering` |
| T07 | `tests/ui_bridge.rs::ui_wire_rejects_unknown_and_missing_authority_fields` |

## Repository enforcement audit

The following are observations from 2026-10-25, not a claim that settings will remain unchanged.

| Control | Observation | Inspection or change limitation |
| --- | --- | --- |
| `main` protection | `GET /repos/loyalistiak/CodeWash/branches/main` returned `protected: false` and `protection.enabled: false`. | No active protection was observed. |
| Required status checks | The same response reported `enforcement_level: off`, with empty `contexts` and `checks`. | Executing a workflow does not make it required for merge. |
| Detailed branch protection | `GET /repos/loyalistiak/CodeWash/branches/main/protection` returned HTTP 403, `Resource not accessible by integration`. | Detailed review counts, bypasses, and administrative settings cannot be inspected through this connection. No protection write tool is available. |
| Repository rulesets | `GET /repos/loyalistiak/CodeWash/rulesets?includes_parents=true` returned HTTP 403, `Upgrade to GitHub Pro or make this repository public to enable this feature.` | Rulesets cannot be audited or configured under the observed restriction. No plan or visibility change has been made. |
| Maintainer review | `* @loyalistiak` is present in CODEOWNERS; contribution rules require approval. | This is review routing and a procedure, not an enforced approval gate. |
| Actions failure diagnostics | F68 job metadata is available. The commit check-runs endpoint reports one annotation per failed job, but the connection rejects the annotation-content endpoint. Browser fallback reaches a signed-out page for this private repository. | The annotation message requires an authenticated browser session. Billing/quota/account restrictions cannot be confirmed or changed through the available connector. F68 alone does not identify the cause. |
| Vulnerability reporting | SECURITY.md no longer represents an account mention as a private channel. | No verified fallback reporting address is configured; the maintainer must establish a private channel when the repository reporting feature is unavailable. |

Qualification job names are `Rust backend checks`, `Linux native desktop build`, and `Measured rootless runner and wash`. The separate governance workflow defines `Governance document checks`. None is asserted to be a required status check. The qualification workflow is path-filtered; an owner configuring universally required checks must account for skipped workflows rather than leaving documentation-only pull requests waiting for a nonexistent result.

## Maintenance and verification procedure

Run `python3 packaging/check-governance.py` for document structure, local links, the frozen Constitution digest, and referenced test names. [Governance CI](.github/workflows/governance.yml) runs this lightweight check on every `main` push and pull request targeting `main`, without path filters. It does not certify runtime behavior, provenance declarations, or maintainer consent.

The [qualification workflow](.github/workflows/runner-qualification.yml) checks backend, native desktop, and runner behavior. Its push and pull-request filters cover the same source, model/runner packaging, release script, and README paths. Workflow changes also trigger qualification.

For a new verification claim, record the exact tested commit, run/job link, successful steps, environment, and covered rule IDs. Update affected rows and retain historical scope. A failed or unstarted run cannot close a verification gap. Do not replay an old commit's run and call it verification of current `main`.

F68 remains unresolved until actual execution succeeds on the relevant latest revision. The owner-visible Actions annotation is needed to diagnose restrictions that this connection cannot expose. Full real-model matrices, cold-run qualification, and independent human review remain separate release gates; this inventory does not claim production readiness or release certification.
