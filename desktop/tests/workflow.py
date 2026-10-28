#!/usr/bin/env python3
"""F182: Exercise the packaged desktop through WebDriver against a real runner.

Fixtures and evidence are local to the isolated CI account. Application effects
use visible controls only; filesystem reads independently check their results.
This automated authority exercise does not certify human review or model use.
"""

import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import time
import urllib.error
import urllib.request


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Desktop:
    def __init__(self, application):
        self.application = str(application)
        self.session = None
        self.presentation_transport_recoveries = []

    def call(self, method, path, payload=None, *, read_only=False):
        data = None if payload is None else json.dumps(payload).encode()
        request = urllib.request.Request(
            "http://127.0.0.1:4444" + path, data=data, method=method,
            headers={"Content-Type": "application/json"})
        read = read_only or method == "GET" or (method == "POST" and path.endswith("/element"))
        for attempt in range(3 if read else 1):
            try:
                with urllib.request.urlopen(request, timeout=90) as response:
                    result = json.load(response)
                # Script results may contain an application-level "error" field.
                # WebDriver protocol failures arrive as non-success HTTP responses.
                return result
            except (http.client.RemoteDisconnected, ConnectionResetError):
                if not read or attempt == 2:
                    raise
                time.sleep(0.2)
            except urllib.error.HTTPError as error:
                raise RuntimeError(error.read().decode(errors="replace")[:3000]) from error

    def start(self):
        for attempt in range(45):
            try:
                self.call("GET", "/status")
                break
            except urllib.error.URLError:
                time.sleep(1)
        else:
            raise RuntimeError("tauri-driver never became ready")
        result = self.call("POST", "/session", {"capabilities": {"alwaysMatch": {
            "tauri:options": {"application": self.application}}}})
        self.session = result.get("sessionId") or result.get("value", {}).get("sessionId")
        assert self.session, result
        self.wait(lambda s: s["screen"] in ("Runtime setup", "New wash"), "desktop startup")
        self.script("""window.__cwInteractionLog = [];
          document.addEventListener('click', event => {
            const button = event.target.closest('button');
            if (!button) return;
            window.__cwInteractionLog.push({
              action: button.dataset.action ?? button.dataset.confirm ?? button.dataset.run,
              disabled: button.disabled, x: event.clientX, y: event.clientY
            });
            window.__cwInteractionLog = window.__cwInteractionLog.slice(-40);
          }, true); return true""")

    def stop(self):
        if self.session:
            self.call("DELETE", f"/session/{self.session}")
            self.session = None

    def script(self, script, *args):
        return self.call("POST", f"/session/{self.session}/execute/sync",
                         {"script": script, "args": list(args)})["value"]

    def read(self, script, *args):
        # Only observational scripts enter this path. Input and application
        # actions stay single-attempt; click() separately bounds scroll recovery.
        return self.call("POST", f"/session/{self.session}/execute/sync",
                         {"script": script, "args": list(args)}, read_only=True)["value"]

    def state(self):
        return self.read("""return {
          screen: document.querySelector('.cw-topbar strong')?.innerText ?? null,
          theme: document.querySelector('#codewash-preview')?.dataset.theme ?? null,
          content: document.querySelector('#cw-main')?.innerText ?? '',
          error: [...document.querySelectorAll('[role=alert]')].map(e => e.innerText).join(' | '),
          rows: Object.fromEntries([...document.querySelectorAll('#cw-main .cw-summary > div')]
            .map(e => [e.querySelector('dt').innerText, e.querySelector('dd').innerText])),
          enabled: [...document.querySelectorAll('button[data-action]:not(:disabled)')]
            .map(e => e.dataset.action),
          interactions: window.__cwInteractionLog ?? [],
          viewport: {width: innerWidth, height: innerHeight, x: scrollX, y: scrollY},
          modal: document.querySelector('#cw-dialog')?.open ?? false,
          dialog: document.querySelector('#cw-dialog')?.innerText ?? ''
        }""")

    def wait(self, predicate, label, timeout=60, refresh=False, errors=True):
        deadline, next_refresh, next_log = time.monotonic() + timeout, 0, 0
        while time.monotonic() < deadline:
            state = self.state()
            if errors and state["error"]:
                raise AssertionError(f"{label}: {state['error']}")
            if predicate(state):
                return state
            if refresh and state["rows"].get("STAGE") == "TERMINAL":
                raise AssertionError(f"{label}: unexpected terminal run: {state}")
            now = time.monotonic()
            if now >= next_log:
                print(f"Waiting for {label}: {state['screen']} {state['rows'].get('STAGE', '')}", flush=True)
                next_log = now + 20
            if refresh and now >= next_refresh and not state["modal"] and "refresh" in state["enabled"]:
                try:
                    self.click('[data-action="refresh"]')
                except (http.client.RemoteDisconnected, ConnectionResetError):
                    # Refresh only reads projections. Do not replay this click:
                    # observe the UI again before the next scheduled refresh.
                    # Persistent read failures and application errors still fail.
                    print("Refresh response lost; observing current UI state", flush=True)
                next_refresh = time.monotonic() + 5
            time.sleep(0.5)
        raise AssertionError(f"Timed out waiting for {label}: {state}")

    def element(self, selector):
        result = self.call("POST", f"/session/{self.session}/element",
                           {"using": "css selector", "value": selector})
        return result["value"]["element-6066-11e4-a52e-4f735466cecf"]

    def click(self, selector):
        # Finish presentation-only scrolling before WebKit dispatches the click.
        # Only this idempotent scroll may repeat after a lost response. The
        # element click below and every authority action remain single-attempt.
        for attempt in range(3):
            try:
                self.script("""const element = document.querySelector(arguments[0]);
                  if (!element) throw Error('Control not found: ' + arguments[0]);
                  (element.tagName === 'OPTION' ? element.parentElement : element)
                    .scrollIntoView({block: 'center', inline: 'center', behavior: 'auto'});
                  return true""", selector)
                break
            except (http.client.RemoteDisconnected, ConnectionResetError):
                if attempt == 2:
                    raise
                time.sleep(0.2)
        previous = None
        for attempt in range(30):
            position = self.read("""const target = document.querySelector(arguments[0]);
              const element = target?.tagName === 'OPTION' ? target.parentElement : target;
              if (!element) return null;
              const rect = element.getBoundingClientRect();
              const x = rect.x + rect.width / 2, y = rect.y + rect.height / 2;
              const hit = document.elementFromPoint(x, y);
              return {x, y, visible: x >= 0 && x < innerWidth && y >= 0 && y < innerHeight,
                hit: hit === element || element.contains(hit)}""", selector)
            if position and position == previous and position["visible"] and position["hit"]:
                break
            previous = position
            time.sleep(0.1)
        else:
            raise AssertionError(f"Control did not reach a stable hit target: {selector}: {position}")
        element = self.element(selector)
        self.call("POST", f"/session/{self.session}/element/{element}/click", {})

    def fill(self, selector, value):
        element = self.element(selector)
        self.call("POST", f"/session/{self.session}/element/{element}/clear", {})
        # Reacquire after input events; a native refresh may rerender the form.
        element = self.element(selector)
        self.call("POST", f"/session/{self.session}/element/{element}/value", {"text": value})
        assert self.read("return document.querySelector(arguments[0]).value", selector) == value

    def choose(self, selector, value):
        self.click(f'{selector} option[value="{value}"]')
        assert self.read("return document.querySelector(arguments[0]).value", selector) == value

    def _presentation_choice(self, selector, predicate, label, *, clear_existing_error=False):
        # Only the fixed navigation/theme choices below use this recovery path.
        # Observe an uncertain response before repeating an idempotent choice;
        # acknowledged no-ops, new application errors and read failures fail.
        state = self.state()
        initial_error = state["error"] if clear_existing_error else ""

        def reached(current):
            if current["modal"]:
                raise AssertionError(f"{label}: presentation change blocked by open dialog")
            if current["error"] and current["error"] != initial_error:
                raise AssertionError(f"{label}: {current['error']}")
            return not current["error"] and predicate(current)

        if reached(state):
            return state
        for attempt in range(1, 4):
            loss = None
            try:
                self.click(selector)
            except (http.client.RemoteDisconnected, ConnectionResetError) as error:
                loss = error
            for observation in range(50):
                state = self.state()
                if reached(state):
                    if loss is not None:
                        self.presentation_transport_recoveries.append({
                            "choice": label, "attempt": attempt,
                            "error": type(loss).__name__, "outcome": "observed-without-replay"})
                    return state
                time.sleep(0.2)
            if loss is None:
                raise AssertionError(f"{label}: acknowledged click did not reach target: {state}")
            outcome = "retry" if attempt < 3 else "failed"
            self.presentation_transport_recoveries.append({
                "choice": label, "attempt": attempt, "error": type(loss).__name__, "outcome": outcome})
            print(f"Presentation response lost: {label}; attempt {attempt}/3; {outcome}", flush=True)
            if attempt == 3:
                raise loss

    def navigate(self, name, *, clear_existing_error=False):
        screens = {"wash": "New wash", "policies": "Policy Studio", "runs": "Run history",
                   "setup": "Runtime setup", "settings": "Preferences"}
        if name not in screens:
            raise ValueError(f"Not a presentation navigation choice: {name}")
        return self._presentation_choice(
            f'.cw-nav button[data-action="{name}"]', lambda s: s["screen"] == screens[name],
            "navigate " + name, clear_existing_error=clear_existing_error)

    def select_theme(self, theme):
        if theme not in ("light", "dark"):
            raise ValueError(f"Not an explicit theme choice: {theme}")

        def selected(state):
            if state["screen"] != "Preferences":
                raise AssertionError("Theme selection requires the Preferences screen")
            return state["theme"] == theme

        return self._presentation_choice(
            f'button[data-theme-choice="{theme}"]', selected, "theme " + theme)

    def action(self, name):
        self.wait(lambda s: name in s["enabled"] and not s["modal"], name)
        self.click(f'[data-action="{name}"]')

    def confirm(self, title, decisions):
        state = self.wait(lambda s: s["modal"] and title in s["dialog"], title)
        decisions.append({"title": title, "displayed_binding": state["dialog"]})
        self.click('[data-confirm="submit"]')
        self.wait(lambda s: not s["modal"], title + " completion", timeout=900)

    def gate(self, action):
        return self.wait(lambda s: action in s["enabled"] and not s["modal"],
                         action + " gate", timeout=900, refresh=True)

    def capture(self, path):
        encoded = self.call("GET", f"/session/{self.session}/screenshot")["value"]
        data = base64.b64decode(encoded, validate=True)
        assert data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) > 1000
        path.write_bytes(data)


def main():
    application = Path(sys.argv[1]).resolve(strict=True)
    root = Path(os.environ["CW_RUNNER_ROOT"])
    state_root = Path(os.environ["CODEWASH_STATE_DIR"])
    evidence = root / "desktop-evidence"
    evidence.mkdir(mode=0o700)
    work = root / "desktop-workflow"
    work.mkdir(mode=0o700)
    source, exported = work / "source", work / "export"
    (source / "src").mkdir(parents=True)
    original = {
        "Cargo.toml": b'[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2024"\nlicense = "MIT"\n',
        "Cargo.lock": b'version = 4\n\n[[package]]\nname = "fixture"\nversion = "0.1.0"\n',
        "codegen.json": b'{"generatedBy":"AI","purpose":"native workflow fixture"}\n',
        "src/lib.rs": b'// Generated by AI\n// Copyright CodeWash workflow fixture\n/// A verified value.\n/// ```\n/// assert_eq!(fixture::value(), 1);\n/// ```\npub fn value() -> u8 {\n    1\n}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn proof() {\n        assert_eq!(super::value(), 1);\n    }\n}\n',
    }
    for name, data in original.items():
        (source / name).write_bytes(data)
    inodes = {name: (source / name).stat().st_ino for name in original}

    def unchanged():
        assert sorted(str(p.relative_to(source)) for p in source.rglob("*") if p.is_file()) == sorted(original)
        for name, data in original.items():
            assert (source / name).read_bytes() == data, name
            assert (source / name).stat().st_ino == inodes[name], name

    proof = {"scope": "packaged-linux-native-deterministic-workflow", "status": "INCOMPLETE",
             "commit": os.environ["GITHUB_SHA"], "ci_run": os.environ["GITHUB_RUN_ID"],
             "application_digest": digest(application.read_bytes()),
             "sidecar_digest": digest(application.with_name("codewash").read_bytes()),
             "runner_profile": "cw-ci-rootless-v1", "decisions": [], "checks": [],
             "real_model_qualified": False, "independent_human_review_qualified": False,
             "release_qualified": False}
    ui = Desktop(application)

    def passed(name):
        proof["checks"].append(name)
        print("PASS:", name, flush=True)
        (evidence / "workflow.json").write_text(json.dumps(proof, indent=2) + "\n")

    try:
        ui.start()
        assert ui.state()["screen"] == "Runtime setup"
        ui.fill("#setupProfile", proof["runner_profile"])
        ui.fill("#setupBundle", str(root))
        ui.action("setup-import")
        ui.confirm("Import local bundle", proof["decisions"])
        ui.wait(lambda s: s["rows"].get("ACTION") == "IMPORT" and "Profile action completed" in s["content"], "runner import")
        ui.action("setup-doctor")
        doctor = ui.wait(lambda s: s["rows"].get("ACTION") == "DOCTOR" and
                         f"Provisioned profile {proof['runner_profile']}." in s["rows"].get("RESULT", ""), "runner doctor")
        # Doctor reports the full-release hardware target, which this smaller
        # CI profile need not meet. The wash must still pass its actual boundary.
        proof["host_capacity_report"] = doctor["rows"]["RESULT"]
        passed("packaged sidecar imports and inspects the real rootless runner through Setup")

        ui.navigate("policies")
        policy_id = "native-preserve-metadata"
        ui.fill("#policyName", policy_id)
        ui.choose("#metadataAction", "PRESERVE")
        ui.action("create-policy")
        ui.confirm("Create immutable policy", proof["decisions"])
        ui.wait(lambda s: policy_id in s["content"] and "create-policy" in s["enabled"], "saved policy")
        saved_bytes = (state_root / "policies" / (policy_id + ".json")).read_bytes()
        saved = json.loads(saved_bytes)
        assert saved["profile_id"] == policy_id and saved["model"]["profile"] is None
        actions = {rule["rule_id"]: rule["action"] for rule in saved["rules"]}
        assert actions["registered-markers"] == "REMOVE" and actions["registered-metadata"] == "PRESERVE"
        policy_digest = digest(saved_bytes)
        assert policy_digest in ui.state()["content"]
        ui.capture(evidence / "policy.png")
        ui.fill("#policyName", policy_id)
        ui.action("create-policy")
        ui.wait(lambda s: "already exists" in s["error"], "immutable duplicate rejection", errors=False)
        assert (state_root / "policies" / (policy_id + ".json")).read_bytes() == saved_bytes
        passed("Dashboard policy is durable, exact and immutable; nondefault metadata action is preserved")

        ui.navigate("wash", clear_existing_error=True)
        ui.fill("#source", str(source))
        assert ui.read("return document.querySelector('#policy').value") == policy_id
        assert ui.read("return ['refactor','targets','contexts'].every(id => document.getElementById(id).disabled)")
        assert "No model bound" in ui.state()["content"]
        ui.action("start")
        ui.wait(lambda s: s["modal"], "pending-wash confirmation")
        ui.click('[data-confirm="back"]')
        assert not list((state_root / "runs").iterdir())
        ui.action("start")
        ui.confirm("Start pending wash", proof["decisions"])
        pending = ui.gate("authorize")
        run_id, policy_record_hash = pending["rows"]["RUN ID"], pending["rows"]["POLICY RECORD"]
        assert not exported.exists()
        unchanged()
        ui.action("authorize")
        ui.confirm("Authorize run", proof["decisions"])
        ui.gate("plan")
        ui.action("plan")
        plan = ui.state()
        assert plan["rows"]["MODEL CALLS"] == "0" and plan["rows"]["PROPOSALS"] == "1", plan
        assert plan["rows"]["POLICY"] == policy_record_hash
        assert "registered deterministic rules" in plan["content"]
        assert "src/lib.rs" in plan["content"]
        before_after = ui.read("return [...document.querySelectorAll('.cw-live-diff pre')].map(e => e.textContent)")
        assert "// Generated by AI" in before_after[0] and "// Generated by AI" not in before_after[1]
        assert "Copyright CodeWash workflow fixture" in before_after[1]
        unchanged()
        ui.capture(evidence / "plan.png")
        passed("pending wash requires separate RUN authority and displays the exact deterministic plan")

        ui.action("approve-plan")
        ui.confirm("Approve complete plan", proof["decisions"])
        ui.gate("review")
        ui.action("review")
        candidate = ui.state()
        assert int(candidate["rows"]["VALIDATION RECORDS"]) > 0
        assert candidate["rows"]["CANDIDATE"] == plan["rows"]["EXPECTED OUTPUT"]
        unchanged()
        ui.capture(evidence / "candidate.png")
        ui.action("approve-candidate")
        ui.confirm("Approve candidate", proof["decisions"])
        ui.gate("export")
        assert not exported.exists()
        ui.action("export")
        ui.fill("#destination", str(exported))
        ui.action("export-decision")
        ui.confirm("Confirm export", proof["decisions"])
        ui.wait(lambda s: s["rows"].get("OUTCOME") == "EXPORTED", "durable export", timeout=120)
        unchanged()
        for name, data in original.items():
            actual = (exported / "source" / name).read_bytes()
            expected = data.replace(b"// Generated by AI\n", b"") if name == "src/lib.rs" else data
            assert actual == expected, name
        passed("CHANGE, REVIEW and EXPORT gates complete with real validation and unchanged original files")

        ui.navigate("runs")
        ui.action("verify")
        ui.fill("#verifyPath", str(exported))
        ui.action("verify-bundle")
        verified = ui.wait(lambda s: s["rows"].get("PATH") == str(exported), "bundle verification")
        for label in ("SOURCE VERIFIED", "RECEIPT VERIFIED", "RECORD CONSISTENCY"):
            assert verified["rows"][label] == "true", verified
        assert verified["rows"]["OUTPUT ARTIFACT"] == candidate["rows"]["CANDIDATE"]
        assert verified["rows"]["FULL HISTORY REPLAYABLE"] == "false"
        ui.capture(evidence / "verified-export.png")
        records = [json.loads(p.read_bytes()) for p in (exported / "evidence/records").glob("*.json")]
        policies = [r for r in records if r["record"]["record_type"] == "POLICY"]
        # The portable graph keeps both the selected source policy and the
        # effective run policy that inherits it.  Bind them exactly instead of
        # treating policy provenance as duplicate evidence.
        assert len(policies) == 2
        by_hash = {r["record_hash"]: r for r in policies}
        assert len(by_hash) == len(policies)
        effective = by_hash[policy_record_hash]
        assert effective["record"]["payload"]["policy_id"] == "effective"
        inherited = effective["record"]["payload"]["configuration"]["inherited_policy_refs"]
        assert len(inherited) == 1
        source_ref = inherited[0]
        source_policy = by_hash[source_ref["record_hash"]]
        assert source_policy["record"]["record_id"] == source_ref["record_id"]
        assert source_policy["record"]["payload"]["policy_id"] == policy_id
        assert source_policy["record"]["payload"]["configuration"] == saved
        assert all(r["record"]["record_type"] != "MODEL_CALL" for r in records)
        reports = [r["record"]["payload"] for r in records if r["record"]["record_type"] == "VALIDATION_REPORT"]
        assert reports and all(r["aggregate"] == "PASS" for r in reports)
        proof.update(run_id=run_id, policy_id=policy_id, configuration_digest=policy_digest,
                     policy_record_hash=policy_record_hash, verification=verified["rows"],
                     validation_report_count=len(reports), model_call_count=0)
        shutil.copytree(exported / "evidence", evidence / "export-evidence")
        passed("portable bundle verifies the selected policy, source, validation records and export receipt")

        tampered = work / "tampered-export"
        shutil.copytree(exported, tampered)
        damaged = tampered / "source/src/lib.rs"
        damaged.chmod(0o600)
        damaged.write_bytes(damaged.read_bytes() + b"// changed after export\n")
        ui.fill("#verifyPath", str(tampered))
        ui.action("verify-bundle")
        rejected = ui.wait(lambda s: bool(s["error"]), "tampered bundle rejection", errors=False)
        assert "Recorded verification" not in rejected["content"], rejected
        ui.capture(evidence / "tamper-rejected.png")
        passed("tampered bundle is rejected without displaying a stale successful verification")

        ui.stop()
        ui.start()
        ui.navigate("policies")
        assert policy_id in ui.state()["content"] and policy_digest in ui.state()["content"]
        ui.navigate("runs")
        ui.click(f'[data-run="{run_id}"]')
        ui.wait(lambda s: s["screen"] == "Run detail" and s["rows"].get("OUTCOME") == "EXPORTED", "restart history")
        ui.navigate("setup")
        assert ui.read("return document.querySelector('#setupProfile').value") == proof["runner_profile"]
        ui.action("setup-doctor")
        ui.wait(lambda s: s["rows"].get("ACTION") == "DOCTOR" and
                f"Provisioned profile {proof['runner_profile']}." in s["rows"].get("RESULT", ""), "doctor after restart")
        unchanged()
        passed("packaged app restart retains policy and verified run history with a usable setup profile")
        proof["status"] = "PASS"
        print("Native workflow passed:", run_id, flush=True)
    except Exception as error:
        proof["status"] = "FAIL"
        proof["error"] = str(error)
        # Preserve only this synthetic fixture's journal and completed control
        # responses; never copy session tokens or pending authenticated requests.
        try:
            for run_root in (state_root / "runs").iterdir():
                journal = run_root / "journal.sqlite"
                if not journal.is_file():
                    continue
                diagnostic = evidence / "failed-run" / run_root.name
                diagnostic.mkdir(parents=True)
                with sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True) as source_db:
                    with sqlite3.connect(diagnostic / "journal.sqlite") as target_db:
                        source_db.backup(target_db)
                for result in run_root.glob("control-*.result.json"):
                    shutil.copyfile(result, diagnostic / result.name)
        except Exception as diagnostic_error:
            proof["journal_diagnostic_error"] = str(diagnostic_error)
        if ui.session:
            try:
                (evidence / "failure-state.json").write_text(json.dumps(ui.state(), indent=2) + "\n")
                ui.capture(evidence / "failure.png")
            except Exception as diagnostic_error:
                proof["diagnostic_error"] = str(diagnostic_error)
        raise
    finally:
        proof["presentation_transport_recoveries"] = ui.presentation_transport_recoveries
        (evidence / "workflow.json").write_text(json.dumps(proof, indent=2) + "\n")
        ui.stop()


if __name__ == "__main__":
    main()
