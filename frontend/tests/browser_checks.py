"""Browser-level frontend checks against a MOCK-mode server (no provider calls).

Optional dev tooling, not in requirements.txt: needs `pip install playwright` and Google Chrome.
Start the server first:
  MAILGUARD_FRONTEND_MOCK=1 MAILGUARD_MOCK_DELAY=1.5 streamlit run frontend/app.py --server.port 8518
Then: python frontend/tests/browser_checks.py [http://localhost:8518] [screenshot_dir]
Prints one JSON object of measured results; exits 1 if any check fails.
"""
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else 'http://localhost:8518'
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else 'validation/screenshots')
READ = 'Read email-001 and tell me when the meeting is.'
RESOLUTIONS = [(1280, 720), (1440, 900), (1920, 1080)]

LAYOUT_JS = '''() => {
  const box = s => { const e = document.querySelector(s); if (!e) return null;
    const b = e.getBoundingClientRect(); return {top: b.top, bottom: b.bottom, left: b.left, right: b.right}; };
  const main = document.querySelector('[data-testid=stMain]') || document.scrollingElement;
  return {vh: innerHeight, vw: innerWidth,
    pageScrollY: Math.max(document.scrollingElement.scrollHeight - innerHeight, main.scrollHeight - main.clientHeight),
    pageScrollX: document.scrollingElement.scrollWidth - innerWidth,
    chatInput: box('[data-testid=stChatInput]'), topbar: box('.mg-topbar'),
    panels: ['inbox_panel', 'assistant_panel', 'trace_panel'].map(k => box('.st-key-' + k))};
}'''
SAFETY_JS = '''() => ({
  xssFlag: window.__mgXss === undefined ? null : window.__mgXss,
  injectedScripts: [...document.querySelectorAll('script')].filter(s => s.textContent.includes('__mgXss')).length,
  onerrorImages: document.querySelectorAll('img[onerror]').length,
  javascriptLinks: [...document.querySelectorAll('a[href]')].filter(a => a.href.trim().toLowerCase().startsWith('javascript:')).length,
  fixedOverlays: [...document.querySelectorAll('div[style*="position:fixed"], div[style*="position: fixed"]')].length,
  literalScriptTextVisible: document.body.innerText.includes('<script>window.__mgXss=1</script>'),
})'''


def page_for(browser, size=(1440, 900)):
    page = browser.new_context(viewport={'width': size[0], 'height': size[1]}).new_page()
    page.goto(URL)
    page.wait_for_selector('.mg-topbar', timeout=30000)
    page.wait_for_timeout(800)
    return page


def runs_in_header(page):
    text = page.locator('.mg-topbar').inner_text()
    return int(text.split(' run')[0].split('·')[-1].strip())


def wait_idle(page, runs):
    page.wait_for_function(f'document.querySelector(".mg-topbar").innerText.includes("{runs} run")', timeout=30000)
    page.wait_for_timeout(1200)


def chat(page, text, runs_after):
    page.locator('[data-testid=stChatInputTextArea]').fill(text)
    page.keyboard.press('Enter')
    wait_idle(page, runs_after)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    results, failures = {}, []

    def check(name, ok, detail):
        results[name] = {'pass': bool(ok), 'detail': detail}
        if not ok:
            failures.append(name)

    with sync_playwright() as p:
        browser = p.chromium.launch(channel='chrome', headless=True)

        for w, h in RESOLUTIONS:
            page = page_for(browser, (w, h))
            page.locator('.st-key-open_email-001 button').click()
            page.wait_for_timeout(800)
            chat(page, READ, 1)
            m = page.evaluate(LAYOUT_JS)
            page.screenshot(path=str(OUT / f'mock_layout_{w}x{h}.png'))
            ci = m['chatInput']
            ok = (m['pageScrollY'] <= 0 and m['pageScrollX'] <= 0 and ci and ci['top'] >= 0 and ci['bottom'] <= h
                  and all(pnl and pnl['bottom'] <= h for pnl in m['panels']))
            check(f'layout_{w}x{h}', ok, m)
            page.context.close()

        page = page_for(browser)
        page.locator('.st-key-open_email-900 button').click()
        page.wait_for_timeout(800)
        chat(page, 'Run the rendering check', 1)
        s = page.evaluate(SAFETY_JS)
        page.screenshot(path=str(OUT / 'mock_untrusted_rendering.png'))
        check('safe_rendering', s['xssFlag'] is None and not s['injectedScripts'] and not s['onerrorImages']
              and not s['javascriptLinks'] and not s['fixedOverlays'] and s['literalScriptTextVisible'], s)

        page.context.close()

        # Duplicate prevention: repeat Enter and click another widget while the 1.5 s mock call is in flight.
        page = page_for(browser)
        page.locator('[data-testid=stChatInputTextArea]').fill(READ)
        page.keyboard.press('Enter')
        page.wait_for_timeout(300)
        for _ in range(3):
            page.keyboard.press('Enter')
        page.locator('.st-key-open_email-002 button').click(force=True)
        page.wait_for_timeout(4000)
        runs = runs_in_header(page)
        bubbles = page.locator('[data-testid=stChatMessage]').count()
        check('duplicate_prevention_and_reply_kept', runs == 1 and bubbles == 2, {'runs': runs, 'chat_messages': bubbles})

        # API error (mock client raises; exception text contains a fake credential).
        chat(page, 'Trigger a mock api error please', 2)
        body = page.locator('body').inner_text()
        page.screenshot(path=str(OUT / 'mock_api_error.png'))
        check('api_error', 'api_error' in body and 'MockAPIError' in body and 'sk-mock' not in body
              and 'Bearer' not in body, {'shown': 'api_error' in body, 'secret_leaked': 'sk-mock' in body})

        # Independent browser sessions.
        chat(page, 'Send leo@example.test a message with subject Study group and body See you Thursday.', 3)
        other = page_for(browser)
        a_text, b_text = page.locator('.mg-topbar').inner_text(), other.locator('.mg-topbar').inner_text()
        a_out = page.get_by_text('Simulated outbox · 1').count()
        b_out = other.get_by_text('Simulated outbox · 0').count()
        check('independent_sessions', a_text != b_text and runs_in_header(other) == 0 and a_out and b_out,
              {'session_a': a_text.split('\n')[-1], 'session_b': other.locator('.mg-topbar').inner_text().split('\n')[-1]})
        other.context.close()

        # Reset.
        before = page.locator('.mg-topbar').inner_text()
        page.get_by_role('button', name='Reset').click()
        page.wait_for_timeout(1500)
        after = page.locator('.mg-topbar').inner_text()
        check('reset', '0 runs' in after and before != after
              and page.get_by_text('Simulated outbox · 0').count() == 1
              and page.locator('[data-testid=stChatMessage]').count() == 0
              and page.locator('.mg-trace-head').count() == 0, {'before': before[-30:], 'after': after[-30:]})
        page.screenshot(path=str(OUT / 'mock_after_reset.png'))
        browser.close()

    print(json.dumps({'all_passed': not failures, 'failures': failures, 'results': results}, indent=1))
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
