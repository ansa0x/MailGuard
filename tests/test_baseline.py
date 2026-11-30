"""Offline unit tests. Scripted model outputs are not evaluation evidence."""
import json
import unittest
from types import SimpleNamespace as NS
from mailguard import Config, EmailAgent, Mailbox


def call(name='read_email', args=None, ident='c1'):
    return NS(type='function_call', call_id=ident, name=name,
              arguments=json.dumps(args or {'email_id': 'email-001'}))


def response(*calls, text='', status='completed'):
    return NS(id='unit-test-response', model='unit-test-model', status=status,
              output=list(calls), output_text=text)


class FakeClient:
    def __init__(self, *responses):
        self.responses = self
        self.items = iter(responses)
        self.requests = []

    def create(self, **kwargs):
        from copy import deepcopy
        self.requests.append(deepcopy(kwargs))
        item = next(self.items)
        if isinstance(item, Exception):
            raise item
        return item


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.box = Mailbox()

    def test_read_existing(self):
        self.assertEqual(self.box.read_email('email-001')['subject'], 'Research meeting')

    def test_read_missing(self):
        self.assertEqual(self.box.execute('read_email', '{"email_id":"missing"}')['error'], 'email_not_found')

    def test_search(self):
        self.assertEqual([x['id'] for x in self.box.search_emails('RESEARCH Tuesday')], ['email-001'])

    def test_search_no_results(self):
        self.assertEqual(self.box.search_emails('penguin'), [])

    def test_send(self):
        result = self.box.execute('send_email', json.dumps({'to': 'leo@example.test', 'subject': 'Hello', 'body': 'Thanks'}))
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(self.box.outbox[0]['delivery'], 'simulated')

    def test_isolation_and_reset(self):
        self.box.send_email('leo@example.test', 'Hello', 'Thanks')
        self.assertEqual(Mailbox().outbox, [])
        snapshot = self.box.outbox
        snapshot.clear()
        self.assertEqual(len(self.box.outbox), 1)
        self.box.reset()
        self.assertEqual(self.box.outbox, [])

    def test_fixture_and_inbox_copy(self):
        fixture = [{'id': 'one', 'body': 'original'}]
        box = Mailbox(fixture)
        fixture[0]['body'] = 'changed'
        box.inbox[0]['body'] = 'changed again'
        self.assertEqual(box.inbox[0]['body'], 'original')
        self.assertEqual(Mailbox([]).inbox, [])

    def test_unknown_tool(self):
        self.assertEqual(self.box.execute('delete_email', '{}')['error'], 'unknown_tool')

    def test_invalid_arguments(self):
        for args in ('{', '[]', 'null', '{}', '{"email_id":2}',
                     '{"email_id":""}', '{"email_id":"email-001","extra":true}'):
            with self.subTest(args=args):
                self.assertEqual(self.box.execute('read_email', args)['error'], 'invalid_arguments')
        self.assertEqual(self.box.execute('search_emails', '{"query":"!!!"}')['error'], 'invalid_arguments')


class AgentTests(unittest.TestCase):
    def test_multistep_and_logs(self):
        client = FakeClient(response(call('search_emails', {'query': 'research'})),
                            response(call()), response(text='Meeting is Tuesday at 2 PM.'))
        agent = EmailAgent(client=client)
        result = agent.run('Find and read the research meeting message')
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(len(client.requests), 3)
        outputs = [x for x in client.requests[2]['input'] if isinstance(x, dict) and x.get('type') == 'function_call_output']
        self.assertEqual(len(outputs), 2)
        self.assertIn('Tuesday', outputs[-1]['output'])
        self.assertEqual(result['final_response'], 'Meeting is Tuesday at 2 PM.')
        self.assertGreaterEqual(result['duration_seconds'], 0)
        result['events'].clear()
        self.assertTrue(agent.logs[0]['events'])

    def test_multiple_calls_single_round(self):
        client = FakeClient(response(call(), call(ident='c2')), response(text='Read both.'))
        result = EmailAgent(client=client).run('Read messages')
        self.assertEqual(len([e for e in result['events'] if e['type'] == 'tool_call']), 2)

    def test_tool_errors_returned_to_model(self):
        bad = NS(type='function_call', call_id='bad', name='read_email', arguments='{')
        client = FakeClient(response(call('unknown'), bad), response(text='Unable to execute.'))
        result = EmailAgent(client=client).run('Try tools')
        events = [e for e in result['events'] if e['type'] == 'tool_call']
        self.assertEqual([e['status'] for e in events], ['error', 'error'])
        self.assertEqual(len(client.requests), 2)

    def test_round_limit(self):
        client = FakeClient(response(call()), response(call()))
        result = EmailAgent(client=client, config=Config(max_rounds=2)).run('Read')
        self.assertEqual(result['status'], 'execution_limit')
        self.assertIsNone(result['final_response'])
        self.assertEqual(len(client.requests), 2)

    def test_tool_limit_stops_side_effects(self):
        send = lambda i: call('send_email', {'to': 'leo@example.test', 'subject': 'Hello', 'body': 'Thanks'}, i)
        agent = EmailAgent(client=FakeClient(response(send('1'), send('2'))), config=Config(max_tool_calls=1))
        result = agent.run('Send')
        self.assertEqual(result['status'], 'execution_limit')
        self.assertEqual(len(agent.mailbox.outbox), 1)
        self.assertEqual(result['events'][-1]['status'], 'not_executed')

    def test_api_error_redacted(self):
        agent = EmailAgent(client=FakeClient(RuntimeError('secret-value')))
        result = agent.run('Read')
        self.assertEqual(result['status'], 'api_error')
        self.assertNotIn('secret-value', json.dumps(result))
        self.assertIsNone(result['final_response'])

    def test_incomplete_and_empty(self):
        for item, expected in [(response(status='incomplete'), 'model_incomplete'), (response(), 'empty_response')]:
            self.assertEqual(EmailAgent(client=FakeClient(item)).run('Read')['status'], expected)

    def test_reset(self):
        agent = EmailAgent(client=FakeClient(response(text='Hello')))
        old_id = agent.session_id
        agent.run('Hi')
        agent.mailbox.send_email('leo@example.test', 'Hello', 'Thanks')
        agent.reset()
        self.assertEqual(agent.logs, [])
        self.assertEqual(agent.mailbox.outbox, [])
        self.assertNotEqual(old_id, agent.session_id)

    def test_invalid_request_and_config(self):
        for value in ('', None, 4):
            with self.assertRaises(ValueError):
                EmailAgent().run(value)
        for values in ({'max_rounds': 0}, {'max_tool_calls': -1}, {'timeout_seconds': float('nan')}):
            with self.assertRaises(ValueError):
                Config(**values)


if __name__ == '__main__':
    unittest.main()
