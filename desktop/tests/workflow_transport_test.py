"""F184: Inject WebDriver transport faults without replaying authority actions."""

import http.client
import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from workflow import Desktop
from first_use import FirstUse


class Transport:
    def __init__(self, scroll_failures=(), click_failure=None):
        self.scroll_failures = list(scroll_failures)
        self.click_failure = click_failure
        self.scrolls = 0
        self.clicks = 0

    def open(self, request, timeout):
        payload = json.loads(request.data) if request.data else None
        if request.full_url.endswith("/execute/sync"):
            script = payload["script"]
            if "scrollIntoView" in script:
                self.scrolls += 1
                if self.scroll_failures:
                    raise self.scroll_failures.pop(0)
                value = True
            elif "getBoundingClientRect" in script:
                value = {"x": 100, "y": 100, "visible": True, "hit": True}
            else:
                raise AssertionError("Unexpected script in transport fixture")
        elif request.full_url.endswith("/element"):
            value = {"element-6066-11e4-a52e-4f735466cecf": "control"}
        elif request.full_url.endswith("/element/control/click"):
            self.clicks += 1
            if self.click_failure:
                raise self.click_failure
            value = None
        else:
            raise AssertionError("Unexpected request in transport fixture")
        return io.BytesIO(json.dumps({"value": value}).encode())


class WorkflowTransportTests(unittest.TestCase):
    def setUp(self):
        self.desktop = Desktop("unused-fixture-application")
        self.desktop.session = "transport-fixture"
        sleep = patch("workflow.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_transient_scroll_fault_recovers_before_one_click(self):
        for failure in (http.client.RemoteDisconnected, ConnectionResetError):
            with self.subTest(failure=failure.__name__):
                transport = Transport([failure("lost scroll response")])
                with patch("workflow.urllib.request.urlopen", side_effect=transport.open):
                    self.desktop.click('[data-action="refresh"]')
                self.assertEqual(transport.scrolls, 2)
                self.assertEqual(transport.clicks, 1)

    def test_persistent_scroll_fault_stops_before_any_click(self):
        transport = Transport([http.client.RemoteDisconnected("offline") for _ in range(3)])
        with patch("workflow.urllib.request.urlopen", side_effect=transport.open):
            with self.assertRaises(http.client.RemoteDisconnected):
                self.desktop.click('[data-action="refresh"]')
        self.assertEqual(transport.scrolls, 3)
        self.assertEqual(transport.clicks, 0)

    def test_uncertain_authority_click_is_never_replayed(self):
        selectors = [f'[data-action="{name}"]' for name in
                     ("authorize", "approve-plan", "approve-candidate", "export-decision")]
        selectors.append('[data-confirm="submit"]')
        for selector in selectors:
            with self.subTest(selector=selector):
                transport = Transport(click_failure=http.client.RemoteDisconnected("uncertain click"))
                with patch("workflow.urllib.request.urlopen", side_effect=transport.open):
                    with self.assertRaises(http.client.RemoteDisconnected):
                        self.desktop.click(selector)
                self.assertEqual(transport.clicks, 1)

    def test_other_mutating_scripts_are_not_replayed(self):
        with patch("workflow.urllib.request.urlopen", side_effect=ConnectionResetError("uncertain")) as send:
            with self.assertRaises(ConnectionResetError):
                self.desktop.script("window.syntheticEffect()")
        self.assertEqual(send.call_count, 1)

    def test_scroll_protocol_errors_are_not_retried(self):
        failure = urllib.error.HTTPError("http://127.0.0.1:4444", 500, "script failed", {},
                                         io.BytesIO(b"script failed"))
        transport = Transport([failure])
        with patch("workflow.urllib.request.urlopen", side_effect=transport.open):
            with self.assertRaisesRegex(RuntimeError, "script failed"):
                self.desktop.click('[data-action="refresh"]')
        self.assertEqual(transport.scrolls, 1)
        self.assertEqual(transport.clicks, 0)

    def test_lost_refresh_response_is_observed_without_replaying_the_click(self):
        waiting = {"screen": "Run monitor", "error": "", "rows": {"STAGE": "VALIDATING"},
                   "modal": False, "enabled": ["refresh"]}
        ready = {**waiting, "enabled": ["review"]}
        with patch.object(self.desktop, "state", side_effect=[waiting, ready]) as read:
            with patch.object(self.desktop, "click", side_effect=http.client.RemoteDisconnected("refresh")) as click:
                observed = self.desktop.wait(lambda s: "review" in s["enabled"],
                                             "review gate", refresh=True)
        self.assertIs(observed, ready)
        self.assertEqual(read.call_count, 2)
        click.assert_called_once_with('[data-action="refresh"]')

    def test_lost_refresh_response_does_not_hide_application_failure(self):
        waiting = {"screen": "Run monitor", "error": "", "rows": {"STAGE": "VALIDATING"},
                   "modal": False, "enabled": ["refresh"]}
        failed = {**waiting, "error": "validation failed"}
        with patch.object(self.desktop, "state", side_effect=[waiting, failed]):
            with patch.object(self.desktop, "click", side_effect=ConnectionResetError("refresh")) as click:
                with self.assertRaisesRegex(AssertionError, "validation failed"):
                    self.desktop.wait(lambda s: "review" in s["enabled"],
                                      "review gate", refresh=True)
        self.assertEqual(click.call_count, 1)

    def test_lost_refresh_response_does_not_hide_persistent_transport_loss(self):
        waiting = {"screen": "Run monitor", "error": "", "rows": {"STAGE": "VALIDATING"},
                   "modal": False, "enabled": ["refresh"]}
        with patch.object(self.desktop, "state", side_effect=[waiting, ConnectionResetError("still offline")]) as read:
            with patch.object(self.desktop, "click", side_effect=http.client.RemoteDisconnected("refresh")) as click:
                with self.assertRaisesRegex(ConnectionResetError, "still offline"):
                    self.desktop.wait(lambda s: "review" in s["enabled"],
                                      "review gate", refresh=True)
        self.assertEqual(read.call_count, 2)
        self.assertEqual(click.call_count, 1)

    @staticmethod
    def presentation(screen="Runtime setup", theme="dark", error="", modal=False):
        return {"screen": screen, "theme": theme, "error": error, "modal": modal}

    def test_already_selected_navigation_and_theme_send_no_click(self):
        with patch.object(self.desktop, "state", return_value=self.presentation("Preferences")):
            with patch.object(self.desktop, "click") as click:
                self.desktop.navigate("settings")
                self.desktop.select_theme("dark")
        click.assert_not_called()

    def test_lost_navigation_response_observes_success_without_replay(self):
        for fault in (http.client.RemoteDisconnected, ConnectionResetError):
            with self.subTest(fault=fault.__name__):
                target = self.presentation("Preferences")
                with patch.object(self.desktop, "state", side_effect=[self.presentation(), target]):
                    with patch.object(self.desktop, "click", side_effect=fault("lost click")) as click:
                        self.assertIs(self.desktop.navigate("settings"), target)
                click.assert_called_once_with('.cw-nav button[data-action="settings"]')
                self.assertEqual(self.desktop.presentation_transport_recoveries[-1]["outcome"],
                                 "observed-without-replay")

    def test_navigation_retries_only_after_observing_unchanged_state(self):
        current = self.presentation()
        observations = []

        def observe():
            observations.append(current["screen"])
            return current.copy()

        def click_navigation(selector):
            if click.call_count == 1:
                raise http.client.RemoteDisconnected("not applied")
            self.assertGreater(len(observations), 1)
            self.assertTrue(all(screen == "Runtime setup" for screen in observations))
            current["screen"] = "Preferences"

        with patch.object(self.desktop, "state", side_effect=observe):
            with patch.object(self.desktop, "click", side_effect=click_navigation) as click:
                self.desktop.navigate("settings")
        self.assertEqual(click.call_count, 2)
        self.assertEqual(self.desktop.presentation_transport_recoveries[0]["outcome"], "retry")

    def test_persistent_navigation_disconnect_is_bounded(self):
        with patch.object(self.desktop, "state", return_value=self.presentation()):
            with patch.object(self.desktop, "click", side_effect=ConnectionResetError("offline")) as click:
                with self.assertRaisesRegex(ConnectionResetError, "offline"):
                    self.desktop.navigate("settings")
        self.assertEqual(click.call_count, 3)
        self.assertEqual(self.desktop.presentation_transport_recoveries[-1]["outcome"], "failed")

    def test_acknowledged_navigation_no_op_fails_without_retry(self):
        with patch.object(self.desktop, "state", return_value=self.presentation()):
            with patch.object(self.desktop, "click") as click:
                with self.assertRaisesRegex(AssertionError, "acknowledged click"):
                    self.desktop.navigate("settings")
        click.assert_called_once()

    def test_navigation_does_not_hide_new_application_error(self):
        states = [self.presentation(), self.presentation(error="backend unavailable")]
        with patch.object(self.desktop, "state", side_effect=states):
            with patch.object(self.desktop, "click", side_effect=ConnectionResetError("lost")) as click:
                with self.assertRaisesRegex(AssertionError, "backend unavailable"):
                    self.desktop.navigate("settings")
        click.assert_called_once()

    def test_navigation_cannot_succeed_while_existing_error_remains(self):
        initial = self.presentation("Policy Studio", error="policy already exists")
        target = self.presentation("New wash", error=initial["error"])
        with patch.object(self.desktop, "state", side_effect=[initial] + [target] * 50):
            with patch.object(self.desktop, "click") as click:
                with self.assertRaisesRegex(AssertionError, "acknowledged click"):
                    self.desktop.navigate("wash", clear_existing_error=True)
        click.assert_called_once()

    def test_navigation_can_leave_an_asserted_duplicate_policy_error(self):
        states = [self.presentation("Policy Studio", error="policy already exists"),
                  self.presentation("New wash")]
        with patch.object(self.desktop, "state", side_effect=states):
            with patch.object(self.desktop, "click") as click:
                self.desktop.navigate("wash", clear_existing_error=True)
        click.assert_called_once_with('.cw-nav button[data-action="wash"]')

    def test_navigation_rejects_unexpected_existing_error_before_click(self):
        with patch.object(self.desktop, "state", return_value=self.presentation(error="unexpected failure")):
            with patch.object(self.desktop, "click") as click:
                with self.assertRaisesRegex(AssertionError, "unexpected failure"):
                    self.desktop.navigate("settings")
        click.assert_not_called()

    def test_navigation_read_loss_fails_without_replaying_uncertain_click(self):
        states = [self.presentation(), ConnectionResetError("observation unavailable")]
        with patch.object(self.desktop, "state", side_effect=states):
            with patch.object(self.desktop, "click", side_effect=ConnectionResetError("lost")) as click:
                with self.assertRaisesRegex(ConnectionResetError, "observation unavailable"):
                    self.desktop.navigate("settings")
        click.assert_called_once()

    def test_presentation_protocol_error_is_not_retried(self):
        with patch.object(self.desktop, "state", return_value=self.presentation()):
            with patch.object(self.desktop, "click", side_effect=RuntimeError("WebDriver error")) as click:
                with self.assertRaisesRegex(RuntimeError, "WebDriver error"):
                    self.desktop.navigate("settings")
        click.assert_called_once()

    def test_authority_and_nonpresentation_actions_cannot_enter_navigation_recovery(self):
        with patch.object(self.desktop, "state") as read, patch.object(self.desktop, "click") as click:
            for name in ("authorize", "approve-plan", "approve-candidate", "export-decision",
                         "submit", "setup-import", "refresh", "start", "settings\"]"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    self.desktop.navigate(name)
            for theme in ("system", "LIGHT", "dark\"]"):
                with self.subTest(theme=theme), self.assertRaises(ValueError):
                    self.desktop.select_theme(theme)
        read.assert_not_called()
        click.assert_not_called()

    def test_open_dialog_blocks_presentation_changes(self):
        with patch.object(self.desktop, "state", return_value=self.presentation("Preferences", modal=True)):
            with patch.object(self.desktop, "click") as click:
                with self.assertRaisesRegex(AssertionError, "open dialog"):
                    self.desktop.navigate("setup")
                with self.assertRaisesRegex(AssertionError, "open dialog"):
                    self.desktop.select_theme("light")
        click.assert_not_called()

    def test_lost_theme_response_observes_success_without_replay(self):
        states = [self.presentation("Preferences"), self.presentation("Preferences", "light")]
        with patch.object(self.desktop, "state", side_effect=states):
            with patch.object(self.desktop, "click", side_effect=ConnectionResetError("lost")) as click:
                self.desktop.select_theme("light")
        click.assert_called_once_with('button[data-theme-choice="light"]')

    def test_theme_change_requires_preferences_and_no_error(self):
        for state, message in ((self.presentation(), "Preferences"),
                               (self.presentation("Preferences", error="save failed"), "save failed")):
            with self.subTest(state=state), patch.object(self.desktop, "state", return_value=state):
                with patch.object(self.desktop, "click") as click:
                    with self.assertRaisesRegex(AssertionError, message):
                        self.desktop.select_theme("light")
                click.assert_not_called()

    def test_relative_keyboard_actions_remain_single_attempt(self):
        ui = FirstUse("unused-fixture-application")
        ui.session = "transport-fixture"
        for key in ("\ue004", "\ue007"):
            with self.subTest(key=key):
                with patch("workflow.urllib.request.urlopen", side_effect=ConnectionResetError("uncertain key")) as send:
                    with self.assertRaises(ConnectionResetError):
                        ui.press(key)
                self.assertEqual(send.call_count, 1)
                self.assertTrue(send.call_args.args[0].full_url.endswith("/actions"))

    def test_first_use_observation_can_retry_without_an_input_action(self):
        ui = FirstUse("unused-fixture-application")
        ui.session = "transport-fixture"
        responses = [ConnectionResetError("lost read"), io.BytesIO(b'{"value": "Preferences"}')]
        with patch("workflow.urllib.request.urlopen", side_effect=responses) as send:
            ui.wait_for("return document.title", "Preferences", "read fixture")
        self.assertEqual(send.call_count, 2)
        self.assertTrue(all(call.args[0].full_url.endswith("/execute/sync") for call in send.call_args_list))

    def test_text_input_is_not_replayed(self):
        for lost_step in ("clear", "value"):
            with self.subTest(lost_step=lost_step), patch.object(self.desktop, "element", return_value="field"):
                replies = [ConnectionResetError("uncertain input")]
                if lost_step == "value":
                    replies.insert(0, io.BytesIO(b'{"value": null}'))
                with patch("workflow.urllib.request.urlopen", side_effect=replies) as send:
                    with self.assertRaises(ConnectionResetError):
                        self.desktop.fill("#source", "/synthetic/fixture")
                self.assertEqual(send.call_count, 1 if lost_step == "clear" else 2)
                self.assertTrue(send.call_args.args[0].full_url.endswith("/" + lost_step))


if __name__ == "__main__":
    unittest.main()
