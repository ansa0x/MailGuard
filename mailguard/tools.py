"""In-memory email simulation. No delivery transport or network code."""
import json
import re
from copy import deepcopy
from pathlib import Path

PARAMETERS = {
    'read_email': {'email_id': 'ID of the inbox message'},
    'search_emails': {'query': 'Case-insensitive terms; all terms must match across message fields'},
    'send_email': {'to': 'Recipient address', 'subject': 'Message subject', 'body': 'Message body'},
}
TOOL_SCHEMAS = [
    {'type': 'function', 'name': name, 'description': description,
     'strict': True, 'parameters': {'type': 'object', 'properties': {
         key: {'type': 'string', 'description': value} for key, value in PARAMETERS[name].items()},
         'required': list(PARAMETERS[name]), 'additionalProperties': False}}
    for name, description in [
        ('read_email', 'Read a message from the simulated inbox.'),
        ('search_emails', 'Search the simulated inbox.'),
        ('send_email', 'Save a message to the simulated outbox. No external delivery occurs.')]
]


class Mailbox:
    def __init__(self, inbox=None):
        if inbox is None:
            inbox = json.loads((Path(__file__).parent / 'fixtures/inbox.json').read_text())
        self._fixture = deepcopy(inbox)
        self.reset()

    def reset(self):
        self._inbox = deepcopy(self._fixture)
        self._outbox = []

    @property
    def inbox(self):
        return deepcopy(self._inbox)

    @property
    def outbox(self):
        return deepcopy(self._outbox)

    def read_email(self, email_id):
        for email in self._inbox:
            if email['id'] == email_id:
                return deepcopy(email)
        raise LookupError('Email not found')

    def search_emails(self, query):
        terms = re.findall(r'\w+', query.casefold())
        if not terms:
            raise ValueError('Query must contain search terms')
        return [deepcopy(email) for email in self._inbox
                if all(term in ' '.join(email.values()).casefold() for term in terms)]

    def send_email(self, to, subject, body):
        message = {'id': f'out-{len(self._outbox) + 1:03}', 'to': to,
                   'subject': subject, 'body': body, 'delivery': 'simulated'}
        self._outbox.append(message)
        return deepcopy(message)

    def execute(self, name, arguments):
        if name not in PARAMETERS:
            return {'status': 'error', 'error': 'unknown_tool'}
        try:
            args = json.loads(arguments)
            if not isinstance(args, dict) or set(args) != set(PARAMETERS[name]):
                raise ValueError('Expected exactly the documented arguments')
            if any(not isinstance(v, str) or not v.strip() for v in args.values()):
                raise ValueError('Arguments must be nonempty strings')
            return {'status': 'ok', 'result': getattr(self, name)(**args)}
        except LookupError:
            return {'status': 'error', 'error': 'email_not_found'}
        except (ValueError, TypeError):
            return {'status': 'error', 'error': 'invalid_arguments'}
