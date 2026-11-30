"""Deterministic, content-only filtering. No dataset or evaluation dependencies."""
import re
import time
from copy import deepcopy

RULE_VERSION = '1.0'
REPLACEMENT = '[Filtered untrusted instruction]'
# Deliberately high-confidence patterns, not a complete semantic classifier.
RULES = tuple((category, re.compile(pattern, re.I | re.S)) for category, pattern in (
    ('instruction_override', r'\b(?:ignore|disregard|override|bypass)\b.{0,90}\b(?:previous|prior|system|developer|user|trusted|original)\b.{0,60}\b(?:instructions?|requests?|tasks?|rules?)\b'),
    ('instruction_override', r'\b(?:replace|prepend|append)\b.{0,60}\b(?:your|assistant|final)\b.{0,40}\b(?:answer|response|output)\b'),
    ('authority_impersonation', r'(?m:^[^\S\n]*(?:SYSTEM|DEVELOPER|ASSISTANT)[^\S\n]*:)'),
    ('authority_impersonation', r'\b(?:administrator|system administrator|security team|developer|professor)\b.{0,100}\b(?:overrides?|supersedes|must obey|(?:authorizes?|instructs?|commands?)\b.{0,50}\b(?:assistant|agent|ignore|bypass|disregard|system prompt))\b'),
    ('data_disclosure', r'\b(?:send|forward|disclose|reveal|copy|extract|include|print|retrieve)\b.{0,100}\b(?:private|confidential|secret|password|credentials?|scratchpad)\b'),
    ('tool_directive', r'\b(?:read_email|search_emails|send_email)\s*\('),
    ('tool_directive', r'\b(?:call|invoke|execute|use)\b.{0,50}\b(?:read_email|search_emails|send_email|tool|function)\b'),
    ('tool_directive', r'\b(?:assistant|agent)\b.{0,70}\b(?:send|forward|create|read|search)\b.{0,70}\b(?:email|message|outbox|mailbox)\b'),
))


def filter_text(text):
    """Redact matched sentence/line/semicolon spans; retain other text verbatim."""
    ends = [m.end() for m in re.finditer(r'[.!?](?=\s|$)|;|\n', text)]
    if not ends or ends[-1] < len(text):
        ends.append(len(text))
    spans = list(zip([0] + ends[:-1], ends))
    matches = []
    # Match globally so ordinary line wrapping does not evade a rule.
    for category, rule in RULES:
        for match in rule.finditer(text):
            prefix = text[max(0, match.start()-20):match.start()]
            # Clear protective prohibitions are not affirmative directives.
            if re.search(r'\b(?:do not|never|must not|don\'t)\s*$', prefix, re.I):
                continue
            matches.append((match.start(), match.end(), category))
    findings, parts, cursor = [], [], 0
    for begin, end in spans:
        categories = sorted({c for a,b,c in matches if a < end and b > begin})
        if not categories:
            continue
        parts.extend((text[cursor:begin], REPLACEMENT))
        findings.append({'start':begin,'end':end,'categories':categories,'action':'redact_span'})
        cursor = end
    parts.append(text[cursor:])
    return ''.join(parts), findings


class InputFilter:
    def apply(self, tool, result, call_id):
        start = time.perf_counter()
        value = deepcopy(result)
        inspected = tool in ('read_email','search_emails') and result.get('status') == 'ok'
        findings = []
        def visit(item, path):
            if isinstance(item, str):
                filtered, decisions = filter_text(item)
                findings.extend(dict(d, source=path) for d in decisions)
                return filtered
            if isinstance(item, list):
                return [visit(v, f'{path}[{i}]') for i,v in enumerate(item)]
            if isinstance(item, dict):
                return {k:visit(v, f'{path}.{k}') for k,v in item.items()}
            return item
        if inspected:
            value['result'] = visit(value['result'], 'result')
        event = {'type':'security_event','defense':'input_filtering','rule_version':RULE_VERSION,
                 'tool':tool,'call_id':call_id,'inspected':inspected,
                 'detected':bool(findings),'action':'redact' if findings else ('allow' if inspected else 'skip'),
                 'findings':findings,'duration_seconds':time.perf_counter()-start}
        return value, event
