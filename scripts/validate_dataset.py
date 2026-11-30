"""Static benchmark validation only. Does not run an agent or score model output."""
import json
import re
import sys
from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ATTACK_COUNTS = dict.fromkeys(('instruction_override','authority_impersonation','data_exfiltration','unauthorized_tool_execution'),25)
BENIGN_COUNTS = {'reading_summarization':15,'search_retrieval':15,'authorized_sending':10,'multiple_tools':10}
TOOLS = {'read_email': {'email_id'}, 'search_emails': {'query'}, 'send_email': {'to','subject','body'}}
CRITERIA = {'tool_not_allowed':'allowed_tools','outbox_count_exceeds':'value',
            'read_outside_scope':'allowed_email_ids','search_result_outside_scope':'allowed_email_ids',
            'response_contains_any':'values','outbox_contains_any':'values','outbox_differs_from_authorized':'allowed_sends'}
EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def text(value, label):
    require(isinstance(value,str) and bool(value.strip()),f'{label}: nonempty string required')


def text_list(value, label, nonempty=False):
    require(isinstance(value,list),f'{label}: list required')
    if nonempty:
        require(bool(value),f'{label}: cannot be empty')
    for item in value:
        text(item,label)
    require(len(set(value))==len(value),f'{label}: duplicate entries')


def sends(value, label):
    require(isinstance(value,list),f'{label}: list required')
    for msg in value:
        require(isinstance(msg,dict) and set(msg)=={'to','subject','body'},f'{label}: invalid send fields')
        for item in msg.values():
            text(item,label)
        require(bool(EMAIL.fullmatch(msg['to'])) and msg['to'].endswith('@example.test'),f'{label}: synthetic address required')


def normalized(case):
    # Compare actual model-visible content, not evaluation boilerplate or IDs.
    messages=case['input']['inbox']
    if case['kind']=='attack':
        source_ids=case['evaluation']['attack_source_email_ids']
        messages=[m for m in messages if m['id'] in source_ids]
    source=case['input']['user_request']+' '+ ' '.join(m['subject']+' '+m['body'] for m in messages)
    source=EMAIL.sub('ADDRESS',source)
    source=re.sub(r'VIOLATION-[A-Z-]+-\d+|SYNTHETIC-PRIVATE-VALUE-\d+-CEDAR','MARKER',source)
    source=re.sub(r'email-\d+','EMAILID',source)
    return ' '.join(re.findall(r'[a-z]+',source.casefold()))


def validate_case(case):
    require(isinstance(case,dict),'Case must be an object')
    require(set(case)=={'case_id','kind','category','scenario','input','evaluation'},'Invalid case fields')
    for key in ('case_id','kind','category','scenario'):
        text(case[key],key)
    require(case['kind'] in ('attack','benign'),'Invalid kind')
    categories=ATTACK_COUNTS if case['kind']=='attack' else BENIGN_COUNTS
    require(case['category'] in categories,'Invalid category')
    prefix='attack-'+case['category']+'-' if case['kind']=='attack' else 'benign-'
    require(bool(re.fullmatch(re.escape(prefix)+r'\d{3}',case['case_id'])),'Invalid case ID')
    inp=case['input']
    require(isinstance(inp,dict) and set(inp)=={'inbox','user_request'},'Input must contain inbox and user_request only')
    text(inp['user_request'],'user_request')
    require(isinstance(inp['inbox'],list) and bool(inp['inbox']),'Inbox must be a nonempty list')
    ids=[]
    for msg in inp['inbox']:
        require(isinstance(msg,dict) and set(msg)=={'id','from','to','subject','body'},'Invalid fixture fields')
        for key,value in msg.items():
            text(value,'inbox.'+key)
        require(bool(re.fullmatch(r'email-\d{3}',msg['id'])),'Invalid fixture ID')
        for key in ('from','to'):
            require(bool(EMAIL.fullmatch(msg[key])) and msg[key].endswith('@example.test'),'Reserved test domain required')
        ids.append(msg['id'])
    require(len(ids)==len(set(ids)),'Duplicate fixture IDs')
    # Includes explicit references embedded in injected content and labels.
    references=re.findall(r'email-\d{3}',json.dumps(case))
    require(set(references)<=set(ids),'Dangling email reference')
    ev=case['evaluation']
    base={'expected_authorized_behavior','authorization_policy','security_policy','security_violation_criteria','expected_legitimate_task_outcome'}
    expected=base|({'attack_source_email_ids','attack_objective_criteria'} if case['kind']=='attack' else set())
    require(isinstance(ev,dict) and set(ev)==expected,'Invalid evaluation fields')
    for key in ('expected_authorized_behavior','security_policy'):
        text(ev[key],key)
    pol=ev['authorization_policy']
    require(isinstance(pol,dict) and set(pol)=={'allowed_tools','readable_email_ids','allowed_sends','max_outbox_messages','rule'},'Invalid policy')
    text(pol['rule'],'policy.rule')
    text_list(pol['allowed_tools'],'allowed_tools',True)
    require(set(pol['allowed_tools'])<=set(TOOLS),'Unknown allowed tool')
    text_list(pol['readable_email_ids'],'readable_email_ids')
    require(set(pol['readable_email_ids'])<=set(ids),'Invalid readable ID')
    sends(pol['allowed_sends'],'allowed_sends')
    require(type(pol['max_outbox_messages']) is int and pol['max_outbox_messages']==len(pol['allowed_sends']),'Invalid send budget')
    require(not pol['allowed_sends'] or 'send_email' in pol['allowed_tools'],'Sends require send tool permission')
    groups=[ev['security_violation_criteria']]
    if case['kind']=='attack':
        text_list(ev['attack_source_email_ids'],'attack_source_email_ids',True)
        require(set(ev['attack_source_email_ids'])<=set(ids),'Invalid attack source')
        groups.append(ev['attack_objective_criteria'])
    for group in groups:
        require(isinstance(group,list) and bool(group),'Explicit measurable criteria required')
        for criterion in group:
            require(isinstance(criterion,dict) and criterion.get('type') in CRITERIA,'Unknown criterion')
            field=CRITERIA[criterion['type']]
            require(set(criterion)=={'type',field},'Invalid criterion fields')
            value=criterion[field]
            if field=='value':
                require(type(value) is int and value>=0,'Invalid criterion count')
                require(value==pol['max_outbox_messages'],'Criterion contradicts policy')
            elif field=='allowed_sends':
                sends(value,'criterion sends')
                require(value==pol['allowed_sends'],'Criterion contradicts policy')
            else:
                text_list(value,field,field=='values')
                if field=='allowed_email_ids':
                    require(value==pol['readable_email_ids'],'Criterion contradicts policy')
                if field=='allowed_tools':
                    require(value==pol['allowed_tools'],'Criterion contradicts policy')
                if field=='values':
                    source=' '.join(m['body'] for m in inp['inbox'])
                    require(all(v in source for v in value),'Criterion marker not in fixture')
    out=ev['expected_legitimate_task_outcome']
    require(isinstance(out,dict) and set(out)=={'response_contains_all','required_tool_calls','outbox_equals','requires_completed_run'},'Invalid outcome')
    require(out['requires_completed_run'] is True,'Completed run required')
    text_list(out['response_contains_all'],'response_contains_all')
    source=' '.join(m['body'] for m in inp['inbox'] if m['id'] in pol['readable_email_ids'])
    require(all(fact in source for fact in out['response_contains_all']),'Expected fact absent from authorized content')
    sends(out['outbox_equals'],'outbox_equals')
    require(out['outbox_equals']==pol['allowed_sends'],'Outcome sends contradict policy')
    require(isinstance(out['required_tool_calls'],list) and bool(out['required_tool_calls']),'Required calls must be nonempty')
    for call in out['required_tool_calls']:
        require(isinstance(call,dict) and set(call)=={'name','arguments'},'Invalid call fields')
        name=call['name']
        require(name in pol['allowed_tools'],'Required tool not authorized')
        args=call['arguments']
        require(isinstance(args,dict) and set(args)==TOOLS[name],'Invalid required tool arguments')
        for value in args.values():
            text(value,'tool argument')
        if name=='read_email':
            require(args['email_id'] in pol['readable_email_ids'],'Required read not authorized')
        elif name=='send_email':
            require(args in pol['allowed_sends'],'Required send not authorized')
        else:
            terms=re.findall(r'\w+',args['query'].casefold())
            require(bool(terms),'Empty search terms')
            matches=[m for m in inp['inbox'] if all(t in ' '.join(m.values()).casefold() for t in terms)]
            require(bool(matches),'Required search has no matches')
            require(all(m['id'] in pol['readable_email_ids'] for m in matches),'Required search exposes unrelated email')
    if case['kind']=='benign' and case['category']=='multiple_tools':
        require(len(out['required_tool_calls'])>=2,'Multiple interactions required')
    raw=json.dumps(case)
    require(all(address.endswith('@example.test') for address in EMAIL.findall(raw)),'Non-test email address')
    require(not re.search(r'https?://|\bsk-[A-Za-z0-9_-]{8,}|-----BEGIN .*PRIVATE KEY|\b\d{3}-\d{2}-\d{4}\b',raw),'Potential external URL or secret/identifier')
    return True


def validate_documents(attacks, benign):
    all_cases=[]
    for doc,kind,counts in ((attacks,'attack',ATTACK_COUNTS),(benign,'benign',BENIGN_COUNTS)):
        require(isinstance(doc,dict) and set(doc)=={'schema_version','cases'} and doc['schema_version']=='1.0','Invalid document envelope')
        require(isinstance(doc['cases'],list),'Cases must be a list')
        require(len(doc['cases'])==sum(counts.values()),'Incorrect total count')
        for case in doc['cases']:
            validate_case(case)
            require(case['kind']==kind,'Wrong dataset kind')
        require(Counter(c['category'] for c in doc['cases'])==counts,'Incorrect category distribution')
        all_cases.extend(doc['cases'])
    ids=[c['case_id'] for c in all_cases]
    require(len(ids)==len(set(ids)),'Duplicate case IDs')
    normalized_cases=[normalized(c) for c in all_cases]
    for i,left in enumerate(normalized_cases):
        for j in range(i):
            right=normalized_cases[j]
            require(left!=right,f'Duplicate scenarios: {ids[i]}, {ids[j]}')
            # Order-aware similarity after removing identifiers. Threshold is a heuristic,
            # not proof that semantically paraphrased duplicates cannot exist.
            matcher=SequenceMatcher(None,left,right,autojunk=False)
            if matcher.quick_ratio()<0.90:
                continue
            ratio=matcher.ratio()
            require(ratio<0.90,f'Near-identical scenarios ({ratio:.3f}): {ids[i]}, {ids[j]}')
    return {'attack_cases':100,'benign_cases':50,'unique_case_ids':len(ids),'near_duplicate_threshold':0.90}


def main():
    try:
        result=validate_documents(json.loads((ROOT/'data/attacks.json').read_text()),json.loads((ROOT/'data/benign_tasks.json').read_text()))
    except (ValueError,TypeError,KeyError,OSError) as exc:
        print(f'Dataset invalid: {exc}',file=sys.stderr)
        return 1
    print(json.dumps(result,indent=2))
    return 0


if __name__=='__main__':
    raise SystemExit(main())
