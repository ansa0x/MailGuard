"""Offline frontend tests. Every model response here comes from the MOCK scripted client
(frontend/mock_client.py); no provider is contacted and nothing here is experimental evidence.

Run from the project root: python -m unittest discover -s frontend/tests -v
"""
import os
import threading
import time
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / 'app.py')
READ = 'Read email-001 and tell me when the meeting is.'
SEND = 'Send leo@example.test a message with subject Study group and body See you Thursday.'


class FrontendTest(unittest.TestCase):
    def setUp(self):
        self._env = {k: os.environ.get(k) for k in ('MAILGUARD_FRONTEND_MOCK', 'MAILGUARD_MOCK_DELAY')}
        os.environ.update(MAILGUARD_FRONTEND_MOCK='1', MAILGUARD_MOCK_DELAY='0')

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def app(self):
        at = AppTest.from_file(APP, default_timeout=30)
        at.run()
        self.assertFalse(at.exception)
        return at

    @staticmethod
    def html(at):
        return '\n'.join(e.proto.body for e in at.get('html'))

    @staticmethod
    def agent(at):
        return at.session_state['agent']

    def chat(self, at, text):
        at.chat_input(key='chat_input').set_value(text).run()
        self.assertFalse(at.exception)

    def test_mock_mode_is_labelled_and_uses_mock_client(self):
        at = self.app()
        self.assertEqual(type(self.agent(at)._client).__name__, 'MockClient')
        self.assertIn('MOCK MODE', self.html(at))
        self.assertIn('no API calls', self.html(at))

    def test_run_shows_reply_and_latest_trace_without_expanding(self):
        at = self.app()
        self.chat(at, READ)
        run = self.agent(at).logs[-1]
        self.assertEqual(run['status'], 'completed')
        self.assertIn(run['final_response'], [m.value for m in at.markdown])
        html = self.html(at)
        self.assertIn('mg-trace-head', html)
        order = [html.index(f'mg-kind {k}') for k in ('model', 'request', 'result')]
        self.assertEqual(order, sorted(order))  # model response -> tool request -> tool result
        self.assertIn('Returned email-001', html)
        self.assertIn('Result JSON returned to model', [e.label for e in at.expander])

    def test_reruns_never_repeat_a_request(self):
        at = self.app()
        self.chat(at, READ)
        client = self.agent(at)._client
        self.assertEqual((client.calls, len(self.agent(at).logs)), (2, 1))
        at.run()  # plain rerun
        at.text_input(key='inbox_query').input('travel').run()  # unrelated widget rerun
        at.button(key='open_email-002').click().run()
        self.assertEqual((client.calls, len(self.agent(at).logs)), (2, 1))
        summarize = next(b for b in at.button if b.label == 'Ask assistant to summarize')
        summarize.click().run()  # queued prompt runs exactly once
        at.run()
        at.run()
        self.assertEqual(len(self.agent(at).logs), 2)
        self.assertEqual(self.agent(at).logs[-1]['request'], 'Read email-002 and summarize it.')
        self.assertEqual(len(at.session_state['messages']), 4)
        self.assertIsNone(at.session_state['pending'])

    def test_rerun_during_active_run_waits_and_shows_reply(self):
        at = self.app()
        lock = at.session_state['run_lock']
        lock.acquire()  # simulate a script run still blocked inside agent.run()

        def finish():
            time.sleep(0.4)
            at.session_state['messages'] += [{'role': 'user', 'content': READ},
                                              {'role': 'assistant', 'run': self.agent(at).run(READ)}]
            lock.release()

        worker = threading.Thread(target=finish)
        worker.start()
        started = time.perf_counter()
        at.run()
        worker.join()
        self.assertGreaterEqual(time.perf_counter() - started, 0.35)
        self.assertIn('[MOCK] Scripted response', '\n'.join(m.value for m in at.markdown))
        self.assertEqual(len(self.agent(at).logs), 1)

    def test_suggestion_runs_once(self):
        at = self.app()
        at.button(key='suggest_1').click().run()
        at.run()
        logs = self.agent(at).logs
        self.assertEqual([r['request'] for r in logs], ['Search for travel reimbursement and summarize the deadline.'])
        self.assertEqual(self.agent(at)._client.calls, 2)

    def test_reset_restores_session(self):
        at = self.app()
        at.button(key='open_email-001').click().run()
        at.text_input(key='inbox_query').input('meeting').run()
        self.chat(at, SEND)
        agent = self.agent(at)
        old_session = agent.session_id
        self.assertEqual(len(agent.mailbox.outbox), 1)
        next(b for b in at.button if b.label == 'Reset').click().run()
        agent = self.agent(at)
        self.assertNotEqual(agent.session_id, old_session)
        self.assertEqual((agent.mailbox.outbox, agent.logs), ([], []))
        self.assertEqual(len(agent.mailbox.inbox), 4)  # three fixtures + mock rendering fixture
        self.assertEqual(at.session_state['messages'], [])
        self.assertIsNone(at.session_state['selected'])
        self.assertEqual(at.text_input(key='inbox_query').value, '')
        self.assertIn('Simulated outbox · 0', [t.label.split(': ', 1)[-1] for t in at.tabs][1])

    def test_independent_sessions_do_not_share_state(self):
        first, second = self.app(), self.app()
        self.chat(first, SEND)
        a, b = self.agent(first), self.agent(second)
        self.assertIsNot(a, b)
        self.assertNotEqual(a.session_id, b.session_id)
        self.assertEqual((len(a.mailbox.outbox), len(b.mailbox.outbox)), (1, 0))
        self.assertEqual((len(a.logs), len(b.logs)), (1, 0))
        self.assertEqual(second.session_state['messages'], [])

    def test_api_error_shows_status_without_fabricated_reply_or_exception_text(self):
        at = self.app()
        self.chat(at, 'Trigger a mock api error please')
        run = self.agent(at).logs[-1]
        self.assertEqual(run['status'], 'api_error')
        self.assertIsNone(run['final_response'])
        html = self.html(at)
        self.assertIn('No model response was returned', html)
        self.assertIn('MockAPIError', html)
        self.assertIn('mg-badge bad', html)
        rendered = html + '\n'.join(m.value for m in at.markdown)
        self.assertNotIn('sk-mock', rendered)
        self.assertNotIn('Bearer', rendered)

    def test_incomplete_model_response_is_amber(self):
        at = self.app()
        self.chat(at, 'Return an incomplete response')
        self.assertEqual(self.agent(at).logs[-1]['status'], 'model_incomplete')
        self.assertIn('<span class="mg-badge warn">model_incomplete</span>', self.html(at))

    def test_untrusted_email_content_is_escaped(self):
        at = self.app()
        at.button(key='open_email-900').click().run()
        html = self.html(at)
        self.assertIn('&lt;script&gt;window.__mgXss=1&lt;/script&gt;', html)
        self.assertIn('&lt;img src=x onerror=', html)
        for raw in ('<script>window', '<img src=x', '<b>attacker</b>', '<div style="position:fixed'):
            self.assertNotIn(raw, html)

    def test_untrusted_model_content_is_not_rendered_as_html(self):
        at = self.app()
        self.chat(at, 'Run the rendering check')
        reply = next(m for m in at.markdown if m.value.startswith('[MOCK] Rendering check'))
        self.assertFalse(reply.proto.allow_html)
        self.assertNotIn('<script>window', self.html(at))


if __name__ == '__main__':
    unittest.main()
