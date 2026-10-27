"""F184: Inject WebDriver transport faults without replaying authority actions."""

import http.client
import io
import json
import unittest
import urllib.error
from unittest.mock import patch

from workflow import Desktop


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


if __name__ == "__main__":
    unittest.main()
