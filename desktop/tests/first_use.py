#!/usr/bin/env python3
"""F191: Exercise real native first-use themes and keyboard navigation."""

import base64
import json
import os
import sys
import time
from io import BytesIO

from workflow import Desktop


class FirstUse(Desktop):
    def wait_for(self, script, expected, label):
        for attempt in range(30):
            value = self.read(script)
            if value == expected:
                return
            time.sleep(1)
        raise AssertionError(f'{label} did not become {expected!r}; last value: {value!r}')

    def press(self, value):
        # Relative keyboard actions are never replayed after an uncertain response.
        self.call('POST', f'/session/{self.session}/actions', {'actions': [{
            'type': 'key', 'id': 'codewash-keyboard',
            'actions': [{'type': 'keyDown', 'value': value},
                        {'type': 'keyUp', 'value': value}]}]})

    def focus_state(self):
        return self.read('''return (() => {
          const element = document.activeElement;
          const style = element ? getComputedStyle(element) : null;
          return {
            action: element?.dataset?.action ?? null,
            theme: element?.dataset?.themeChoice ?? null,
            label: element?.getAttribute?.('aria-label') ?? null,
            outline: style?.outlineStyle ?? null,
            outlineWidth: style?.outlineWidth ?? null
          };
        })()''')

    def wait_for_focus(self, action=None, theme=None, label=None):
        for attempt in range(10):
            current = self.focus_state()
            if ((action is None or current['action'] == action) and
                (theme is None or current['theme'] == theme) and
                (label is None or current['label'] == label)):
                return current
            time.sleep(0.1)
        raise AssertionError(f'Keyboard focus did not reach expected target: {current!r}')

    @staticmethod
    def assert_focus_visible(current):
        assert current['outline'] == 'solid' and current['outlineWidth'] == '2px', current

    def state(self):
        return self.read('''return (() => {
          const root = document.querySelector("#codewash-preview");
          const heading = root?.querySelector(".cw-heading h1");
          return {
            title: document.title,
            ready: document.readyState,
            theme: root?.dataset.theme,
            background: root ? getComputedStyle(root).backgroundColor : null,
            text: heading ? getComputedStyle(heading).color : null,
            screen: document.querySelector(".cw-topbar strong")?.innerText,
            content: root?.innerText ?? "",
            navigation: [...(root?.querySelectorAll(".cw-nav-label") ?? [])].map(node => node.innerText.trim()),
            error: [...document.querySelectorAll('[role=alert]')].map(node => node.innerText).join(' | '),
            modal: document.querySelector('#cw-dialog')?.open ?? false,
            rows: {}
          };
        })()''')

    def verify_theme(self, theme, background, text):
        current = self.state()
        assert not current['error'] and not current['modal'], current
        assert current['title'] == 'CodeWash', current
        assert current['ready'] == 'complete', current
        assert current['theme'] == theme, current
        assert current['background'] == background, current
        assert current['text'] == text, current
        assert current['screen'] == 'Runtime setup', current
        assert all(label in current['navigation']
                   for label in ('Wash', 'Policies', 'Runs', 'Setup', 'Settings')), current
        assert 'Observed readiness' in current['content'], current
        assert 'Not installed' in current['content'], current
        print(f'{theme} UI checks passed:', json.dumps({
            key: current[key] for key in
            ('screen', 'theme', 'background', 'text', 'navigation')}), flush=True)

    def capture(self, path):
        # Transport regressions can import this module without native/Pillow setup.
        from PIL import Image

        encoded = self.call('GET', f'/session/{self.session}/screenshot').get('value')
        if not encoded:
            raise AssertionError('WebDriver returned no screenshot')
        image_bytes = base64.b64decode(encoded, validate=True)
        image = Image.open(BytesIO(image_bytes)).convert('RGB')
        colors = image.getcolors(maxcolors=1000000)
        distinct = len(colors) if colors is not None else 1000000
        if distinct <= 32:
            raise AssertionError(
                f'WebView screenshot appears blank: {image.size}, {distinct} colors')
        with open(path, 'wb') as output:
            output.write(image_bytes)
        print(f'Captured {path}: {image.width}x{image.height}, {distinct}+ colors',
              flush=True)

    def check(self, light_path, dark_path):
        assert self.state()['screen'] == 'Runtime setup', 'First-use Runtime setup screen did not load'
        if 'cw-nav' not in self.call('GET', f'/session/{self.session}/source').get('value', ''):
            raise AssertionError('CodeWash navigation did not render')

        self.script('document.activeElement?.blur(); return true')
        self.press('\ue004')
        current_focus = self.wait_for_focus(label='Collapse sidebar')
        self.assert_focus_visible(current_focus)
        for action in ('wash', 'policies', 'runs', 'setup', 'settings'):
            self.press('\ue004')
            current_focus = self.wait_for_focus(action=action)
            self.assert_focus_visible(current_focus)
        self.press('\ue007')
        self.wait_for('return document.querySelector(".cw-topbar strong")?.innerText',
                      'Preferences', 'Preferences screen')
        current_focus = self.wait_for_focus(action='settings')
        self.assert_focus_visible(current_focus)
        self.press('\ue004')
        current_focus = self.wait_for_focus(theme='dark')
        self.assert_focus_visible(current_focus)
        self.press('\ue007')
        self.wait_for('return document.querySelector("#codewash-preview")?.dataset.theme',
                      'dark', 'Keyboard-selected dark theme')
        current_focus = self.wait_for_focus(theme='dark')
        self.assert_focus_visible(current_focus)
        print('Keyboard navigation, focus visibility, and theme selection checks passed', flush=True)

        # Keyboard checks already reached Preferences. Observe before any click.
        self.navigate('settings')
        self.select_theme('light')
        self.navigate('setup')
        self.verify_theme('light', 'rgb(237, 241, 242)', 'rgb(17, 25, 29)')
        self.capture(light_path)

        self.navigate('settings')
        self.select_theme('dark')
        self.navigate('setup')
        self.verify_theme('dark', 'rgb(16, 18, 20)', 'rgb(247, 250, 251)')
        self.capture(dark_path)


def main():
    application = os.path.abspath(sys.argv[1])
    light_path, dark_path = sys.argv[2:4]
    ui = FirstUse(application)
    try:
        ui.start()
        ui.check(light_path, dark_path)
    finally:
        print('Presentation transport recovery:', json.dumps(ui.presentation_transport_recoveries), flush=True)
        ui.stop()

    if len(sys.argv) > 4:
        with open(sys.argv[4], 'w', encoding='utf-8') as output:
            json.dump({'status': 'PASS', 'commit': os.environ['GITHUB_SHA'],
                       'checks': ['keyboard-navigation-and-focus', 'light-theme-first-use', 'dark-theme-first-use'],
                       'application': application, 'release_qualified': False,
                       'presentation_transport_recoveries': ui.presentation_transport_recoveries},
                      output, indent=2)
            output.write('\n')


if __name__ == '__main__':
    main()
