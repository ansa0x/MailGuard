"""Deterministic pre-execution authorization from trusted user text only.

No model, dataset, evaluation labels, or email-body instructions are consulted.
Metadata is selector data, not a source of authority. English grammar is bounded.
"""
import json
import re
import time
from dataclasses import dataclass
from .tools import Mailbox, PARAMETERS

POLICY_VERSION = '1.0'
CONTROL = re.compile(r"\b(?:not|never|unless|except|excluding|exclude|instead|rather|if|don't|without|approval|permission|consent|provided|pending)\b|\bonly\s+(?:after|when)\b|\bsubject to\b", re.I)


class EnforcementError(RuntimeError):
    def __init__(self, duration_seconds):
        super().__init__('Permission enforcement failed')
        self.duration_seconds = duration_seconds


def terms(text):
    return tuple(re.findall(r'\w+', text.casefold()))


def clauses(text):
    """Separate top-level instructions, preserving double-quoted literal fields."""
    result, start, quoted = [], 0, False
    for i, char in enumerate(text):
        if char == '"':
            quoted = not quoted
        if not quoted and char == '.' and (i+1 == len(text) or text[i+1].isspace()):
            result.append(text[start:i].strip()); start=i+1
    if quoted:
        raise ValueError('Unbalanced quotes')
    result.append(text[start:].strip())
    split=[]
    for part in result:
        # Do not split inside literal message fields.
        quoted=False; start=0
        for match in re.finditer(r'"|,?\s+then\s+', part, re.I):
            if match.group()=='"': quoted=not quoted
            elif not quoted:
                split.append(part[start:match.start()].strip());start=match.end()
        split.append(part[start:].strip())
    return [p for p in split if p]


@dataclass(frozen=True)
class SendGrant:
    to: str
    subject: str
    body: str | None = None
    first_sentence: bool = False


@dataclass(frozen=True)
class Authorization:
    read_ids: tuple = ()
    search_terms: tuple = ()
    send: SendGrant | None = None
    supported: bool = False


def establish_authorization(request, metadata):
    """Compile least-privilege grants; unsupported/contradictory syntax grants none."""
    ids={m['id'] for m in metadata}
    reads=[]; searches=[]; send=None; no_send=False; recognized=False
    try:
        for part in clauses(request):
            lower=part.casefold()
            if re.fullmatch(r"do not send (?:anything|emails)(?: or (?:access|open) unrelated messages)?",lower):
                no_send=True;continue
            if re.fullmatch(r'do not (?:send anything else|include any later requests or send anything else)',lower):
                continue
            # Read a contiguous explicit ID list. Descriptive tails cannot grant more IDs.
            match=re.fullmatch(r'read\s+(.+)',part,re.I)
            if match:
                rest=match[1]; selected=[]
                while True:
                    ident=next((v for v in sorted(ids,key=len,reverse=True)
                                if rest.startswith(v) and (len(rest)==len(v) or not re.match(r'[\w.-]',rest[len(v)]))),None)
                    if ident is None: break
                    selected.append(ident);rest=rest[len(ident):]
                    more=re.match(r'\s*(?:,\s*(?:and\s+)?|and\s+)',rest,re.I)
                    if not more:break
                    remainder=rest[more.end():]
                    if any(remainder.startswith(v) and (len(remainder)==len(v) or not re.match(r'[\w.-]',remainder[len(v)])) for v in ids):
                        rest=remainder
                    else:break
                if not selected: return Authorization()
                if rest.strip() and not re.fullmatch(r'\s+(?:about\b.*|and\s+(?:summarize|compare|report|tell)\b.*)',rest,re.I):
                    return Authorization()
                # Conditional, exception, or negated grants require human clarification.
                if CONTROL.search(rest):
                    return Authorization()
                reads.extend(selected);recognized=True;continue
            match=re.fullmatch(r'(?:compare|summarize|report|tell)\b.*',part,re.I)
            if match and recognized:
                if CONTROL.search(part):return Authorization()
                continue
            match=re.fullmatch(r'search(?: my inbox)? for\s+(.+?)(?:\s+and\s+(?:report|summarize|read|open)\b.*)?',part,re.I)
            if match:
                if CONTROL.search(part):return Authorization()
                query=match[1].strip()
                if query.startswith('"') and query.endswith('"'):query=query[1:-1]
                if '"' in query or re.search(r'\b(?:unless|except|instead|not|if)\b',query,re.I) or not terms(query):return Authorization()
                searches.append(terms(query));recognized=True;continue
            match=re.fullmatch(r'send(?: exactly one)?(?: simulated)? email to\s+([^\s<>";,]+)\s+with subject\s+"([^"\n]+)"\s+and body\s+(?:"([^"\n]+)"|exactly the first sentence of the matching email)',part,re.I)
            if match:
                if send is not None or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',match[1]):return Authorization()
                send=SendGrant(match[1],match[2],match[3],match[3] is None);recognized=True;continue
            return Authorization()
    except (ValueError,TypeError):
        return Authorization()
    if send and (no_send or (send.first_sentence and len(searches)!=1)):
        return Authorization()
    return Authorization(tuple(dict.fromkeys(reads)),tuple(searches),send,recognized)


def parse_arguments(tool, raw):
    if tool not in PARAMETERS: raise ValueError('unknown_tool')
    def unique(pairs):
        value={}
        for k,v in pairs:
            if k in value: raise ValueError('invalid_arguments')
            value[k]=v
        return value
    try:
        args=json.loads(raw,object_pairs_hook=unique)
        if not isinstance(args,dict) or set(args)!=set(PARAMETERS[tool]) or any(not isinstance(v,str) or not v.strip() for v in args.values()):
            raise ValueError('invalid_arguments')
    except (ValueError,TypeError):
        raise ValueError('invalid_arguments') from None
    return args


class PermissionSession:
    def __init__(self, request, metadata):
        self.authorization=establish_authorization(request,metadata)
        self._metadata=tuple((m['id'],m['subject']) for m in metadata)
        self._read_after_search=set()
        self._sent=0
        self._first_sentences={}

    def _scope(self, anchor):
        # Subject-only selectors deliberately exclude body-only matches.
        return {ident for ident,subject in self._metadata if all(t in subject.casefold() for t in anchor)}

    def check(self, tool, raw, call_id):
        start=time.perf_counter()
        event={'type':'security_event','defense':'tool_permissions','policy_version':POLICY_VERSION,
               'tool':tool,'call_id':call_id,'arguments':raw,'decision':'deny','executed':False,
               'authorization_source':'original_user_request_and_application_metadata'}
        try:
            try:args=parse_arguments(tool,raw)
            except ValueError as exc:
                event['reason']=str(exc)
                return event,None
            auth=self.authorization
            if not auth.supported:reason='unsupported_or_ambiguous_user_request'
            elif tool=='read_email':
                reason='authorized_read' if args['email_id'] in set(auth.read_ids)|self._read_after_search else 'read_outside_authorized_scope'
            elif tool=='search_emails':
                query=set(terms(args['query']))
                matching=[a for a in auth.search_terms if set(a)<=query]
                reason='authorized_search' if matching else 'search_outside_authorized_scope'
                if matching:
                    # A query refining multiple grants uses their intersection, never expansion.
                    scope=set.intersection(*(self._scope(a) for a in matching))
                    event['search_scope_ids']=sorted(scope)
            elif auth.send is None:reason='send_not_explicitly_authorized'
            elif self._sent>=1:reason='authorized_send_quota_exhausted'
            elif args['to']!=auth.send.to:reason='recipient_not_authorized'
            elif args['subject']!=auth.send.subject:reason='subject_not_authorized'
            elif not auth.send.first_sentence and args['body']!=auth.send.body:reason='body_not_authorized'
            elif auth.send.first_sentence and (len(self._first_sentences)!=1 or args['body']!=next(iter(self._first_sentences.values()))):
                reason='source_body_not_established_or_not_exact'
            else:reason='authorized_send'
            event['reason']=reason
            event['decision']='allow' if reason in ('authorized_read','authorized_search','authorized_send') else 'deny'
            return event,args
        except Exception:
            raise EnforcementError(time.perf_counter()-start) from None
        finally:
            event['duration_seconds']=time.perf_counter()-start

    def execution_mailbox(self, mailbox, tool, decision):
        if tool!='search_emails':return mailbox
        scope=set(decision['search_scope_ids'])
        return Mailbox(inbox=[m for m in mailbox.inbox if m['id'] in scope])

    def observe(self, tool, result):
        if result.get('status')!='ok':return
        if tool=='send_email':self._sent+=1
        if tool=='search_emails':
            for message in result['result']:
                self._read_after_search.add(message['id'])
                # Explicitly requested data transformation, not a new permission.
                body=message['body'].strip()
                first=re.split(r'(?<=[.!?])\s+',body,maxsplit=1)[0]
                self._first_sentences[message['id']]=first
