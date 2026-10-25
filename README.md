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

The GitHub Actions `main` build retains a development Linux `.deb` artifact for
14 days. Download it from the successful workflow run's **Artifacts** section;
it requires Linux x86_64 and is not an Android or browser dashboard. The
standalone UI design preview is illustrative; it does not run the engine.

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
