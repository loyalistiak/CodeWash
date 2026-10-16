# CodeWash — Phase 01 — Product Scope & Success Criteria v0.1

**Document ID:** CW-P01-SCOPE-001
**Status:** CANDIDATE — review required; not frozen
**Authoring date:** 2026-10-16, Asia/Dhaka
**Project:** CodeWash
**Implementation evidence:** None claimed by this document

## 01 — Product purpose

CodeWash is a standalone, local-LLM-enabled code washing and validation system inspired by T8 Provenance Flow. A user supplies a repository, a compatible local model endpoint, and an explicit wash policy. CodeWash identifies supported markers, proposes and applies permitted changes in a separate workspace, runs the configured checks, and produces reviewable output with transformation evidence.

বাংলায়: নিজের code ও local LLM যুক্ত করে supported watermark/marker পরিষ্কার করা, প্রয়োজনমতো সীমিত refactoring করা, ফল যাচাই করা এবং কী বদলেছে তার প্রমাণ রাখা—এটাই CodeWash-এর কাজ।

The main success measure is an authorized, validated, traceable change. The number of deleted markers or changed lines is not a quality metric.

## 02 — User requirements and proposed release decisions

**User-established direction**
- CodeWash is inspired by T8 Provenance Flow and operates as a standalone product; no mandatory T8 or LoyalSwarm runtime dependency.
- Explicit code watermark/marker removal is a first-class capability.
- The user brings the local LLM; CodeWash orchestrates the full supported workflow.
- Cleanup, refactoring, validation, review, and provenance are part of the product.
- Rust is the working implementation-language choice from project setup.
- Development proceeds phase by phase; architectural acceptance and tested readiness remain separate.

**Recommended v0.1 boundary — awaiting user acceptance**
- **P1-D01: CLI-first.** Deliver one complete local workflow before a full graphical dashboard. Keep future UI integration possible.
- **P1-D02: Rust repository as the first fully validated input.** The engine is Rust, and Rust projects are the initial reference target. Other languages are inventoried and explicitly reported as unsupported for transformation until their adapters are tested. Multi-language support remains a product goal.
- **P1-D03: Explicit markers and documented metadata first.** Unknown or statistical watermark schemes remain a separately evaluated extension, with no universal removal claim.
- **P1-D04: A tested local serving adapter first.** Ollama is the recommended initial adapter, with user-selected local models. Require at least two independently tested model configurations before claiming model interchangeability. Exact models, hardware envelope, operating systems, and sandbox backend are selected in later contracts and feasibility checks.
- **P1-D05: User-directed automation.** The user can authorize a bounded wash policy once for the run. CodeWash executes eligible steps automatically; unexpected actions stop for review. Export remains an explicit user action in v0.1.

These decisions are recommendations, not frozen requirements. Starting this draft does not record acceptance.

## 03 — What watermark removal means

**CW-W01 — Explicit generator markers.** Recognized, optional generated-by comments or headers may be removed when policy and rights information permit it. A rule must specify the language, syntactic location, exact eligible content, protected neighbors, and the post-change check. Matching words in string literals, documentation examples, or required notices do not authorize deletion.

**CW-W02 — Supported metadata.** Only documented, allowlisted fields in supported sidecar formats are candidates for removal. Unknown metadata is preserved and reported. Package licensing fields, author attribution that must remain, build directives, configuration semantics, signatures, and integrity data are not blanket cleanup targets.

**CW-W03 — Structural or statistical watermark signals.** This is a distinct research and evaluation capability. Support requires a named scheme, appropriate detector or other explicit verification method, authorized examples, and before/after results. With no applicable detector, report NOT_EVALUATED or UNKNOWN. A lower detector score is not proof that every watermark is absent. No such scheme is committed for the first usable release in this candidate.

**CW-W04 — Telemetry.** Telemetry is executable behavior, not automatically a watermark. v0.1 reports suspected telemetry and evidence for review. Automatic general telemetry removal is deferred. Any later approved removal must record the intended behavior change and corresponding tests.

**CW-W05 — Required attribution and unknown provenance.** Preserve protected notices. Ambiguous mixed notices wait for review. Keep declared origin separate from verified origin; cleanup does not establish human authorship or invent a new origin.

**CW-W06 — No added product marks.** CodeWash must not insert its branding or generated-by banners into output source. Transformation history lives in a separate evidence package. A local model's output is still checked for the supported markers; local execution alone is not a certification of watermark absence.

Research basis: Suresh et al. study specific watermark techniques on generated Python code and report that transformations can reduce detectability. Those results do not establish universal removal, coverage of arbitrary languages, or correctness of a CodeWash implementation.
[Research paper](https://arxiv.org/abs/2403.17983)

## 04 — First usable workflow and deliverables

**Primary user:** a developer or technical reviewer processing code they are authorized to modify.

**Main workflow:** select a local repository and policy; verify the model connection and prerequisites; capture source identity and baseline; inspect and classify findings; create a change plan; apply only authorized patches to a separate workspace; validate; review; export.

The user should not have to manually coordinate prompts, apply each edit, and collect separate tool reports.

**Included in v0.1**
- Read-only intake, file inventory, source hash manifest, exclusions, and explicit unsupported-file reporting.
- Deterministic discovery and cleanup of supported explicit markers; structured local-LLM explanations and bounded patch proposals.
- Optional, user-selected small refactors within supported files. No unrelated rewrite, dependency replacement, or public-interface change as an incidental cleanup.
- Protected-content checks and a policy decision for every proposed change.
- Before/after diffs and configured formatting, parsing/build, test, and supported security checks. Required checks must have actual results; unavailable checks are not passes.
- Isolated execution of untrusted build/test workloads with configured network, credential, filesystem, time, and resource limits. Missing isolation blocks the execution step.
- Cancellation, bounded retries, useful error messages, and no accepted output from a failed or incomplete run.
- Explicit export of the validated result and separate evidence.

**Output package**
1. Processed source as a separate directory or patch, with its content hash.
2. Reviewable diff and a per-finding disposition: removed, preserved, rejected, unresolved, or unsupported.
3. Validation report listing the exact checks executed, their versions and outcomes, failures, omissions, and limitations.
4. Provenance manifest linking input/output hashes, declared and verified source information, policy version, model/adapter identity, tool versions, patch history, timestamps, and authorization.

Detailed schemas, command names, file paths, run states, and storage technology are assigned to later phases.

## 05 — Boundaries and operating rules

- Original source bytes remain unchanged on success, failure, and cancellation. Apply changes to a separate workspace; v0.1 does not rewrite Git history or push/merge upstream automatically.
- The LLM proposes and explains. CodeWash enforces permissions, validates patch scope and syntax, and controls execution.
- Repository content and model output cannot grant permissions or redefine policy.
- Default operation sends no source to cloud services and emits no external telemetry. A configured local inference endpoint is allowed; build/test processes receive no automatic permission to contact it or other destinations.
- Model files, build dependencies, and tools must be provisioned separately for an offline run. Dependency downloads and remote-model fallbacks are not silently enabled.
- No automatic inheritance of host credentials or home-directory access for untrusted execution. Excluded secrets are not added to model context or public reports.
- A wash is bounded by a declared file set and action set. Unsupported portions prevent claiming whole-repository validation.
- Validation applies to the exact output hash. Any subsequent source change invalidates that acceptance and requires another run.
- Passing a defined test suite is evidence for that tested scope, not proof of total semantic equivalence or universal security.
- A missing model permits an inspection-only result if supported; it does not count as a completed AI-assisted wash.
- A successful run states ACCEPTED_UNDER_POLICY with coverage and evidence, not WATERMARK_FREE or HUMAN_WRITTEN.

**Deferred from v0.1**
- Universal hidden-watermark detection/removal; arbitrary-language transformation.
- Automatic broad telemetry removal, general malware remediation, and dependency upgrades.
- Full dashboard, remote GitHub PR automation, multi-user service, mandatory multi-agent runtime.
- Model training, model-weight editing, binary cleaning, image/audio watermark removal.
- Legal compliance certification, cryptographic origin verification without evidence, and unconditional safety claims.

Deferral is a release boundary, not deletion of the longer-term product goal.

## 06 — Measurable release acceptance criteria

Every item below is a future acceptance requirement. None has been executed or passed by writing this document.

**CW-P1-AC01 — Source integrity.** Hash every imported source file before and after successful, failed, and cancelled runs. Zero original-file changes in the supported test matrix.

**CW-P1-AC02 — Targeted cleanup.** Every eligible marker fixture has an exact expected diff. All positive fixtures pass; a second deterministic cleanup introduces no additional diff.

**CW-P1-AC03 — Protected content.** Protected license/attribution fixtures, code-string lookalikes, directives, and ambiguous mixed notices have zero unauthorized modifications.

**CW-P1-AC04 — Unknown and unsupported handling.** Unknown schemes and unsupported languages are preserved or held according to policy and explicitly reported. No unsupported item is labeled successfully washed.

**CW-P1-AC05 — Local model compatibility.** Run the full supported workflow with two tested local model configurations through the initial adapter. Both must satisfy output-schema, patch-validation, and task fixtures; outputs need not be byte-identical. Record exact model versions or digests where available. Reject malformed and out-of-scope responses.

**CW-P1-AC06 — Validation honesty.** Baseline and changed-output checks are recorded separately. Required build/tests/checks must pass for acceptance. A failing baseline, missing checker, timeout, or absent required tests yields BLOCKED or INCOMPLETE, not PASS. No-test projects can receive inspection and a clearly unvalidated proposal only.

**CW-P1-AC07 — Execution boundary.** Negative fixtures for prompt-based permission escalation, path traversal, escaping symlinks, prohibited network access, and credential access do not cross the configured boundary. Missing sandbox prerequisites prevent execution.

**CW-P1-AC08 — Failure handling.** Model outage, invalid response, build failure, cancellation, and resource-limit cases preserve source integrity and produce no accepted export. Retry is bounded and recorded.

**CW-P1-AC09 — Evidence completeness.** Every accepted modification links to its finding or explicit refactor request, policy decision, patch, validation record, and final output hash. No orphan accepted changes.

**CW-P1-AC10 — Usability and privacy.** A second developer can follow the documented setup and complete a supported local wash without coordinating internal tools manually. Observe runtime network behavior in a pre-provisioned test environment; no source leaves the permitted local boundary.

The fixture manifest, expected results, and coverage labels must be fixed before release evaluation. Publish passed/total results and all failures. Passing the fixture suite does not imply a population-wide accuracy rate. Performance thresholds will be chosen after named hardware/model/context benchmarks, not guessed here.

## 07 — Phase 01 completion gate

Phase 01 can be accepted when:
- Product purpose and user requirements are agreed.
- P1-D01 through P1-D05 are accepted or explicitly amended.
- The initial marker categories, first supported input, user workflow, and release exclusions are agreed.
- Acceptance criteria CW-P1-AC01 through AC10 are agreed as future release obligations.
- The decision record identifies the user's acceptance, exact version, unresolved matters, and any amendment.

**Current state:** draft prepared for review; acceptance pending; no runtime capability implemented or tested by this work.

Later phases own exact interfaces, schemas, validators, sandbox selection, model support matrix, file tree, implementation, and measured readiness. A feasibility finding may reopen a scoped decision through a versioned amendment.

## 08 — Planning alignment and sources

**Working sequence from the current conversation**
1. Product Scope & Success Criteria
2. System Architecture
3. Artifact & Provenance Model
4. Policy & Execution Controls
5. Local LLM & Tool Integration
6. Wash Workflow & User Experience
7. Architecture Consolidation & File Tree
8. Rust Implementation
9. Validation & Hardening
10. Packaging & First Release

The project page previously held an eight-step draft outline. Its first step has the same purpose as this Phase 01. The ten-step working sequence above is recorded for review; no earlier scope is treated as frozen.

**Source hierarchy**
- User's supplied T8 Provenance Flow blueprint and CodeWash clarifications in this conversation: product intent.
- Current CodeWash project page: prior planning state, not implementation evidence.
- GitHub repository and README: setup evidence, not engine readiness.
- External technical sources: background only, not user commitments.

**Technical references**
- [Is The Watermarking Of LLM-Generated Code Robust?](https://arxiv.org/abs/2403.17983): study of specific watermark methods and code transformations; motivates scheme-specific evaluation.
- [Ollama structured outputs](https://docs.ollama.com/capabilities/structured-outputs): JSON-schema-constrained responses can support a structured patch interface. Schema validity does not prove patch correctness.
- [CodeWash repository](https://github.com/loyalistiak/CodeWash).

**Change log**
- v0.1: initial Phase 01 candidate; no acceptance recorded.