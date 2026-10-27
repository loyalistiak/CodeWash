#!/usr/bin/env python3
"""F191: Exercise real native first-use themes and keyboard navigation."""

import base64, http.client, json, os, sys, time, urllib.error, urllib.request
from io import BytesIO
from PIL import Image

base = 'http://127.0.0.1:4444'

def call(method, path, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    request = urllib.request.Request(
        base + path, data=data, method=method,
        headers={'Content-Type': 'application/json'})
    # Element lookup and GETs are reads; clicks, key actions and scripts are never replayed.
    read_request = method == 'GET' or (method == 'POST' and path.endswith('/element'))
    attempts = 3 if read_request else 1
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=90) as response:
                return json.load(response)
        except (http.client.RemoteDisconnected, ConnectionResetError) as error:
            if attempt + 1 == attempts:
                raise
            print(f'Retrying WebDriver read after {type(error).__name__}: {path}', flush=True)
            time.sleep(0.2)
        except urllib.error.HTTPError as error:
            print('WebDriver error:', error.code,
                  error.read().decode(errors='replace')[:3000], flush=True)
            raise

for attempt in range(45):
    try:
        call('GET', '/status')
        break
    except urllib.error.URLError:
        time.sleep(1)
else:
    raise RuntimeError('tauri-driver never became ready')

application = os.path.abspath(sys.argv[1])
light_path, dark_path = sys.argv[2:4]
reply = call('POST', '/session', {'capabilities': {'alwaysMatch': {
    'tauri:options': {'application': application}}}})
session = reply.get('sessionId') or reply.get('value', {}).get('sessionId')
if not session:
    raise RuntimeError('WebDriver did not return a session: ' + repr(reply)[:3000])

def execute(script):
    return call('POST', f'/session/{session}/execute/sync',
                {'script': script, 'args': []}).get('value')

def wait_for(script, expected, label):
    for attempt in range(30):
        value = execute(script)
        if value == expected:
            return
        time.sleep(1)
    raise AssertionError(f'{label} did not become {expected!r}; last value: {value!r}')

def click(selector):
    result = call('POST', f'/session/{session}/element',
                  {'using': 'css selector', 'value': selector})
    element = result.get('value', {}).get(
        'element-6066-11e4-a52e-4f735466cecf')
    if not element:
        raise AssertionError(f'No WebDriver element found for {selector!r}: {result!r}')
    call('POST', f'/session/{session}/element/{element}/click', {})

def press(value):
    call('POST', f'/session/{session}/actions', {'actions': [{
        'type': 'key', 'id': 'codewash-keyboard',
        'actions': [{'type': 'keyDown', 'value': value},
                    {'type': 'keyUp', 'value': value}]}]})

def focus_state():
    return execute('''return (() => {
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

def wait_for_focus(action=None, theme=None, label=None):
    for attempt in range(10):
        current = focus_state()
        if ((action is None or current['action'] == action) and
            (theme is None or current['theme'] == theme) and
            (label is None or current['label'] == label)):
            return current
        time.sleep(0.1)
    raise AssertionError(f'Keyboard focus did not reach expected target: {current!r}')

def assert_focus_visible(current):
    assert current['outline'] == 'solid' and current['outlineWidth'] == '2px', current

def state():
    result = execute('''return (() => {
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
        navigation: [...(root?.querySelectorAll(".cw-nav-label") ?? [])].map(node => node.innerText.trim())
      };
    })()''')
    return result

def verify_theme(theme, background, text):
    current = state()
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

def capture(path):
    encoded = call('GET', f'/session/{session}/screenshot').get('value')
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

try:
    for attempt in range(30):
        current = state()
        if current and current['screen'] == 'Runtime setup':
            break
        time.sleep(1)
    else:
        raise AssertionError('First-use Runtime setup screen did not load: ' + repr(current))
    if 'cw-nav' not in call('GET', f'/session/{session}/source').get('value', ''):
        raise AssertionError('CodeWash navigation did not render')

    execute('document.activeElement?.blur(); return true')
    press('\ue004')
    current_focus = wait_for_focus(label='Collapse sidebar')
    assert_focus_visible(current_focus)
    for action in ('wash', 'policies', 'runs', 'setup', 'settings'):
        press('\ue004')
        current_focus = wait_for_focus(action=action)
        assert_focus_visible(current_focus)
    press('\ue007')
    wait_for('return document.querySelector(".cw-topbar strong")?.innerText',
             'Preferences', 'Preferences screen')
    current_focus = wait_for_focus(action='settings')
    assert_focus_visible(current_focus)
    press('\ue004')
    current_focus = wait_for_focus(theme='dark')
    assert_focus_visible(current_focus)
    press('\ue007')
    wait_for('return document.querySelector("#codewash-preview")?.dataset.theme',
             'dark', 'Keyboard-selected dark theme')
    current_focus = wait_for_focus(theme='dark')
    assert_focus_visible(current_focus)
    print('Keyboard navigation, focus visibility, and theme selection checks passed', flush=True)

    click('.cw-nav button[data-action="settings"]')
    wait_for('return document.querySelector(".cw-topbar strong")?.innerText',
             'Preferences', 'Preferences screen')
    click('button[data-theme-choice="light"]')
    wait_for('return document.querySelector("#codewash-preview")?.dataset.theme',
             'light', 'Light theme')
    click('.cw-nav button[data-action="setup"]')
    wait_for('return document.querySelector(".cw-topbar strong")?.innerText',
             'Runtime setup', 'Runtime setup screen')
    verify_theme('light', 'rgb(237, 241, 242)', 'rgb(17, 25, 29)')
    capture(light_path)

    click('.cw-nav button[data-action="settings"]')
    click('button[data-theme-choice="dark"]')
    wait_for('return document.querySelector("#codewash-preview")?.dataset.theme',
             'dark', 'Dark theme')
    click('.cw-nav button[data-action="setup"]')
    wait_for('return document.querySelector(".cw-topbar strong")?.innerText',
             'Runtime setup', 'Runtime setup screen')
    verify_theme('dark', 'rgb(16, 18, 20)', 'rgb(247, 250, 251)')
    capture(dark_path)
finally:
    call('DELETE', f'/session/{session}')


if len(sys.argv) > 4:
    with open(sys.argv[4], 'w', encoding='utf-8') as output:
        json.dump({'status': 'PASS', 'commit': os.environ['GITHUB_SHA'],
                   'checks': ['keyboard-navigation-and-focus', 'light-theme-first-use', 'dark-theme-first-use'],
                   'application': application, 'release_qualified': False}, output, indent=2)
        output.write('\n')
