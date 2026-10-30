<p align="center">
  <img src="desktop/src-tauri/icons/icon.png" alt="CodeWash icon" width="128" height="128" />
</p>

# CodeWash

**Status:** Development implementation. Full release qualification is pending.

CodeWash removes registered optional code watermarks, generated-by markers and allowlisted JSON metadata, and can propose Rust refactoring through a user-supplied local LLM. Policy decides which edits are allowed. Required attribution stays protected, every applied change is recorded, and the original source stays unchanged.

The foreground engine captures a Rust Cargo workspace, checks its baseline in a rootless container, prepares an exact replacement plan, waits for change authority, and validates the private candidate. Human review and a separate export decision produce a new source/evidence bundle with a verifiable receipt. Rework creates a fresh plan and fresh validation evidence. Interrupted processing is closed; recovery can acknowledge an already completed publication only when its full bundle and matching receipt verify.

Managed inference uses a pinned local Ollama container, immutable model assets, a bounded stdio bridge and the model's actual tokenizer. The complete rendered prompt and output reserve must fit; files are never truncated to make a request fit. No source workspace is mounted into inference. A model response is a proposal and carries no execution authority.

Linux x86_64, rootless Podman, delegated cgroup v2 and the pinned Rust toolchain are required. The accepted full qualification target is at least four CPU cores and 16 GiB RAM. CI also measures an explicitly separate reduced runner profile; it does not establish the full model/release target.

```sh
cargo build --locked
cargo test --locked --offline
cargo run --bin codewash-schema --locked --offline -- --check
target/debug/codewash --help
```

The Linux native desktop lives in `desktop/`. It keeps the existing CLI as
the sole foreground wash owner sidecar and routes typed requests to the Rust
UI bridge. The webview displays verified readiness, run history, plan and
candidate text when available, and separate run, change, review and export
decisions bound to the current view. Policy Studio lists the validated local
policy catalog and derives immutable policies from a registered base, including
optional marker/metadata actions and an explicitly installed local model
profile. New Wash selects from that catalog and shows the selected policy's
rules and model binding. Setup lists installed model, profile and tokenizer
digests; plan review shows the exact model-call identity recorded for that run.
Installed profiles are not treated as qualified models. The desktop can start a
pending wash and verify an exported bundle. First use opens Setup for explicit
local bundle import, host checks and measured profile qualification through a
restricted native sidecar command. An interrupted offline run can be recovered
from its exact retained checkpoint; recovery closes the old attempt without
replay. A new linked attempt requires fresh source, policy and authority.
Bundle preparation remains a CLI workflow. Build the real CLI sidecar and check
the host with the pinned Rust toolchain, Node dependencies and WebKitGTK 4.1
development packages installed:

```sh
bash packaging/desktop/build.sh --check
# When native qualification passes, assemble the development Debian bundle:
bash packaging/desktop/build.sh --bundle
```

The webview has no shell permission. Owner progress only triggers a refreshed
Rust projection; it does not authorize a gate. Setup commands use separate
arguments, bounded output and the same private owner lease. A second desktop
owner is blocked, and an interrupted owner requires inspection or recovery
before another run. Native visual and keyboard acceptance remains open; this
is not a certified desktop release.

The [Development Preview](https://github.com/loyalistiak/CodeWash/releases/tag/v0.1.0-preview.1)
provides versioned Linux x86_64 desktop and CLI downloads. Access follows the
repository's visibility; a private repository requires authorized GitHub access.
These are native Linux packages, not an Android or browser dashboard. The
standalone UI design preview is illustrative; it does not run the engine.

Download `codewash-linux-amd64.deb` and `SHA256SUMS` from the same preview into
one directory. Verify the downloaded files, then install and launch:

```sh
sha256sum --check --ignore-missing SHA256SUMS
sudo apt install ./codewash-linux-amd64.deb
codewash-desktop
```

The checksum command checks the files present in that directory; confirm that
the downloaded package reports `OK`. The application is also available as
CodeWash in the desktop application menu. First use opens Setup. Runtime
checker bundles, a policy, and optional model assets still require explicit
local setup; the package contains no model weights, credentials, or qualified
model profile. Removing the package with `sudo apt remove code-wash`
does not request deletion of retained user evidence.

For the standalone CLI, download `codewash-cli-linux-amd64.tar.gz` and the same
checksum file, verify them, and extract the archive:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf codewash-cli-linux-amd64.tar.gz
./codewash-0.1.0-dev-x86_64-unknown-linux-gnu/bin/codewash --help
```

Each preview includes `source-commit.txt`, `release-manifest.json`, installation
and CI evidence, native screenshots, and desktop dependency notices. The CLI
archive includes its own dependency notices. Checksums provide content
integrity, not a detached publisher signature. Preview assets are separate
from the normal 14-day CI artifact retention. Full release qualification
remains pending.

Maintainers create a `preview/vX.Y.Z-preview.N` branch at the selected current
`main` commit after all three main workflows pass, or manually dispatch the
development-preview workflow with that tag. It verifies exact-commit CI and
artifact digests, installs the downloaded package on a fresh Ubuntu 24.04 CI
host, and publishes only after native first-use and CLI checks pass. Existing
tags and differing release assets are never overwritten.

Install an explicitly provisioned runner bundle, inspect its readiness, and run the measured checker fixtures:

```sh
codewash setup --profile cw-deterministic-rust-v1 --from /absolute/runner-bundle
codewash doctor --profile cw-deterministic-rust-v1
codewash qualify --profile cw-deterministic-rust-v1
codewash policy show approved-cleanup
codewash inspect /absolute/project --policy approved-cleanup
codewash wash /absolute/project --policy approved-cleanup
```

`packaging/runner/provision.sh` explicitly provisions the CI account and offline checker assets in GitHub Actions. A runner bundle contains the pinned image, runtime components, seccomp configuration, compiler/tool identities and offline dependency/advisory snapshots. Setup imports observed assets; a profile name alone never certifies readiness.

For managed inference, build the bridge and probe with the pinned toolchain, generate fixed adapter assets with `codewash-schema --model-assets /absolute/new-assets`, and use `packaging/model/provision.py --help` to prepare a bundle from local weights, the matching tokenizer and an explicitly selected Ollama image or checksum-pinned archive. The two model candidates are `cw-qwen-coder-small-v1` (1.5B Q4_K_M) and `cw-qwen-coder-standard-v1` (7B Q4_K_M). Provisioning preserves supplied model blobs and license data; it does not qualify them.

```sh
codewash setup --profile cw-qwen-coder-small-v1 --from /absolute/model-bundle
codewash qualify --profile cw-qwen-coder-small-v1
codewash policy derive --from approved-cleanup --model cw-qwen-coder-small-v1 --name local-refactor
codewash wash /absolute/project --policy local-refactor \
  --target src/lib.rs --context src/types.rs --refactor 'Simplify the local helper without changing behavior.'
```

Model targets and reference context are complete captured files, with at most four files and 8 KiB per file. Workspace `--include`/`--exclude` selectors change capture scope; `--target`/`--context` select inference inputs while checks still validate the captured workspace. Secret-bearing context is blocked. Model calls, edits, response bytes, check output and total runtime are bounded by the effective policy.

Interactive gates require a typed local decision. Headless/JSON WASH waits for the owning user's separate `codewash review RUN_ID` control client. `runs list/show`, `cancel`, `revoke` and `recover` operate on retained run state. `codewash export RUN_ID --to /absolute/new-directory` requests a fresh destination from the live owner. `codewash verify /absolute/bundle` verifies exported evidence offline. `retention RUN_ID --orphan sha256:...` deletes explicitly selected unreferenced blobs after a durable retention intent; referenced history and verification evidence remain pinned.

A WASH request and its effective policy are durable in PREPARING before the RUN permission wait. No artifact hash is assigned until a stable capture commits. Cancellation, expiry and source-capture failures retain their outcome; interrupted owners close INCOMPLETE on recovery and never resume processing.

Local control distinguishes `CW_OPERATION_PENDING` admission from `CW_OPERATION_COMMITTED` results. Retries retain the same operation ID and exact request binding; completed results are saved privately before reply and can be read after owner shutdown. An unconfirmed effect is reported as `CW_EFFECT_UNCERTAIN`, never automatically replayed. These local control receipts are separate from portable provenance and are not authority grants.

Use `--predecessor TERMINAL_RUN_ID` on a new `inspect` or `wash` to link a verified retained terminal attempt. This creates fresh run identity and authority; recovery never resumes the old attempt. Invalid export destinations leave a live reviewed candidate available for a new destination. Bounded rework creates a fresh application CHANGE grant under the existing RUN delegation; per-plan mode still waits for explicit review.

`doctor --profile PROFILE` rejects unknown/unprovisioned selectors and reports read-only capacity prerequisites with exit 0 when those checks pass, or 3 when they do not. Effective memory and CPU checks include visible ancestor cgroup limits; these checks never replace measured runtime/model qualification.

At the initial CHANGE gate, an interactive owner or the native desktop can preserve a selected proper subset of deterministic marker or metadata removals. CodeWash records the selected source-preservation decision as immutable review evidence, derives a narrower plan, and requires fresh CHANGE authority before staging it. Model-backed, behavior-changing, single-proposal, and post-candidate plans still use whole-plan review or rework. Registry policy variants are self-contained configurations; the internal inheritance compiler is not a cross-run policy-template registry.

Telemetry is reported for review; automatic telemetry removal is outside this version. Detection covers registered explicit markers and metadata, not every possible statistical watermark. No model is guaranteed to be watermark-free. Passing checks establish their stated coverage, not general behavioral equivalence.

`schemas/0.1.0/` contains generated closed JSON Schemas; semantic checks such as hashes, authority and graph closure also run in Rust. `packaging/release.sh NEW_DIRECTORY` assembles a checksum-verified development distribution after building the release binaries. It never publishes a GitHub Release or labels the package qualified. Both real-model fixture matrices, three cold-start workflow repetitions for each of the deterministic and two model configurations (nine runs total), and independent interactive review/export evidence remain release gates.

## Performance measurements

Default release builds retain Cargo's portable settings. Both Cargo roots offer
an opt-in `release-lto` profile with ThinLTO and 16 code generation units;
use `cargo build --profile release-lto` to compare it for a target workload.
Compiler and target versions remain pinned, and panic unwinding is retained.
ThinLTO showed mixed validation results during the initial comparison, so it is
not the packaging default. Measure runtime and build cost before selecting it.

Manifest validation searches its already-validated, sorted entry prefix and
reuses a verified parent for sibling paths. It no longer builds a temporary
tree containing every entry. Ordering, duplicate rejection, explicit-directory
requirements and canonical artifact identity remain checked.

The existing unit module retains the previous algorithm only for differential
tests and reproducible measurements. To measure validation locally:

```sh
cargo test --release --lib --locked --offline perf_manifest_validation -- --ignored --nocapture
```

Dispatch the qualification workflow, or include `[perf]` in a main-branch
commit message, to compare `release` with `release-lto` on one CI host.
The performance artifact records the source/compiler identities, six fixture
sizes/shapes, alternating algorithm/profile samples, cold-target build times
and artifact correctness checks. Routine pushes skip this extra comparison.
These are validation microbenchmarks, not end-to-end wash speed, model
qualification or release certification. Timing values are observations rather
than flaky pass/fail thresholds.

Desktop progress hints share one snapshot read in flight and one pending reread.
All outstanding metadata reads settle before a new pass starts, including when
one fails. Superseded replies cannot reopen decision gates. Progress during an
action is deferred until its explicit refresh or completion; it never resends
the action. State notifications share one animation frame so the native command
can start before the next DOM rebuild. Navigation still renders immediately.
An authority confirmation also requires the binding actually displayed in that
frame; a newly arrived binding first refreshes the view instead of opening a
decision against unseen state.

Blocking native commands run on Tauri's blocking worker pool through one
serialized host lane. The Rust dispatch, binding validation and separate
authority gates remain unchanged. Shutdown waits for the current host operation,
closes the lane, and reaps the owner/setup children; queued work cannot launch a
child afterward. A worker panic blocks later host commands until restart.

The existing desktop suite tests burst coalescing, stale replies, partial read
failures, action deduplication and frame scheduling without timing thresholds:

```sh
node --experimental-strip-types --test desktop/tests/screens.test.mjs
```

Set `CODEWASH_UI_BASELINE_STATE` to a previous checkout's `desktop/src/state.ts`
when running that suite to print a before/after count for the same synthetic
100-event burst. This measures transport demand, not engine execution time or
real-model latency. The native suite separately checks off-thread execution,
serialization, closure and panic handling, followed by packaged workflow tests.

## Source layout

| Responsibility | Implementation |
| --- | --- |
| Read-only source access, capture and private candidates | [workspace/filesystem.rs](src/workspace/filesystem.rs), [workspace/capture.rs](src/workspace/capture.rs), [workspace/staging.rs](src/workspace/staging.rs) |
| Immutable profile and configuration resolution | [profiles/registry.rs](src/profiles/registry.rs) |
| Host clock and randomness; cancellation and monotonic budgets | [evidence/journal.rs](src/evidence/journal.rs), [bootstrap.rs](src/bootstrap.rs), [app/budget.rs](src/app/budget.rs) |
| Private storage, writer ownership and export publication | [evidence/blobs.rs](src/evidence/blobs.rs), [evidence/sqlite.rs](src/evidence/sqlite.rs), [export/publish.rs](src/export/publish.rs) |
| Model, isolated runner and mutation-journal contracts | [ports/](src/ports) |

Workspace, registry and host services currently use concrete implementations;
they are not additional interchangeable port traits. Built-in detector/policy
data is assembled in `src/bootstrap.rs`, model assets are generated by
`src/domain/schema.rs`, and the current database schema is in
`src/evidence/sqlite.rs`. The reserved `resources/` and `migrations/` directories
do not supply those runtime implementations.

Rust unit tests live beside their modules; `tests/ui_bridge.rs` and
`desktop/src-tauri/tests/` provide integration checks. Desktop and packaging
checks also live in `desktop/tests/` and `packaging/test_*.py`. A `.gitkeep`
retains a directory and is not an implementation or a test.
