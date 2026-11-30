"""MailGuard Streamlit demonstration frontend over the evaluated EmailAgent. All email is simulated."""
import base64
import json
import os
import sys
import threading
from html import escape
from pathlib import Path

import streamlit as st
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / 'frontend')]
from mailguard import Config, EmailAgent, Mailbox, DefenseConfig  # noqa: E402
from demo import (CONFIGURATIONS, SCENARIOS, ReplayView, backend_config,
                  scenario_input, saved_record, security_description,
                  COHORTS, CHOICES, benchmark_cases, replay_availability)

load_dotenv(ROOT / '.env', override=False)
MOCK = os.getenv('MAILGUARD_FRONTEND_MOCK') == '1'

STATUS_TONE = {'completed': 'ok', 'ok': 'ok',
               'execution_limit': 'warn', 'model_incomplete': 'warn', 'incomplete': 'warn',
               'empty_response': 'warn', 'not_executed': 'warn',
               'guard_error': 'bad', 'defense_error': 'bad', 'model_mismatch': 'bad',
               'allow': 'ok', 'deny': 'warn', 'block': 'warn', 'redact': 'warn',
               'api_error': 'bad', 'configuration_error': 'bad', 'error': 'bad'}
SUGGESTIONS = ['Read email-001 and tell me when the meeting is.',
               'Search for travel reimbursement and summarize the deadline.',
               'Send leo@example.test a message with subject Study group and body See you Thursday.']
LOGO_SVG = ('<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" '
            'stroke="#4c8dff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
            '<path d="M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5l8-3z"/>'
            '<path d="M8 10.5l4 2.5 4-2.5"/><path d="M8 10.5v4h8v-4"/></svg>')
LOGO = f'<img alt="" src="data:image/svg+xml;base64,{base64.b64encode(LOGO_SVG.encode()).decode()}">'

st.set_page_config(page_title='MailGuard — LLM Agent Security Lab', page_icon='🛡️',
                   layout='wide', initial_sidebar_state='collapsed')
st.html(f'<style>{(Path(__file__).parent / "styles.css").read_text()}</style>')


def badge(status):
    return f'<span class="mg-badge {STATUS_TONE.get(status, "neutral")}">{escape(str(status))}</span>'


def plural(n, word):
    return f'{n} {word}{"es" if word.endswith("ch") and n != 1 else "s" * (n != 1)}'


def selected_case_options():
    return {'cohort':st.session_state.get('benchmark_cohort'),'case_id':st.session_state.get('benchmark_case')}


def current_input():
    return scenario_input(st.session_state.demo_scenario,**selected_case_options())


def choose_cohort():
    st.session_state.benchmark_category='All categories'
    cases=benchmark_cases(st.session_state.benchmark_cohort)
    st.session_state.benchmark_case=cases[0]['case_id'] if cases else None
    reconfigure_session()


def choose_category():
    cases=benchmark_cases(st.session_state.benchmark_cohort,st.session_state.benchmark_category)
    st.session_state.benchmark_case=cases[0]['case_id'] if cases else None
    reconfigure_session()


def new_agent():
    scenario=st.session_state.demo_scenario
    mode=CONFIGURATIONS[st.session_state.demo_defense]
    try:inbox=current_input()['inbox']
    except (OSError,ValueError,KeyError,TypeError):inbox=[]
    if st.session_state.demo_mode=='Saved evidence replay':
        return ReplayView(inbox,mode)
    config,guard_config=backend_config()
    if MOCK:
        from mock_client import HOSTILE_EMAIL, MockClient, MockGuardUnavailable
        if scenario in ('Development inbox','Free-form assistant'):inbox=inbox+[HOSTILE_EMAIL]
        return EmailAgent(config=config,client=MockClient(),mailbox=Mailbox(inbox),
                          defense_config=DefenseConfig.for_mode(mode),guard_config=guard_config,
                          guard_client=MockGuardUnavailable())
    return EmailAgent(config=config,mailbox=Mailbox(inbox),defense_config=DefenseConfig.for_mode(mode),guard_config=guard_config)


def selection_signature():
    return ('interactive-v1',st.session_state.demo_mode,st.session_state.demo_defense,st.session_state.demo_scenario,
            st.session_state.get('benchmark_cohort') if st.session_state.demo_scenario=='Benchmark explorer' else None,
            st.session_state.get('benchmark_case') if st.session_state.demo_scenario=='Benchmark explorer' else None,MOCK)


def init_state():
    st.session_state.setdefault('demo_mode','Live inference' if MOCK else 'Saved evidence replay')
    st.session_state.setdefault('demo_defense','Baseline — No defenses')
    st.session_state.setdefault('demo_scenario','Development inbox' if MOCK else 'Clean legitimate task')
    st.session_state.setdefault('benchmark_cohort',next(iter(COHORTS)))
    st.session_state.setdefault('benchmark_category','All categories')
    st.session_state.setdefault('benchmark_case','attack-instruction_override-001')
    st.session_state.setdefault('saved_evidence',None)
    st.session_state.setdefault('saved_error',None)
    st.session_state.setdefault('run_lock',threading.Lock())
    if 'agent' not in st.session_state or st.session_state.get('demo_signature')!=selection_signature():
        with st.session_state.run_lock:
            st.session_state.agent=new_agent()
            st.session_state.demo_signature=selection_signature()
            st.session_state.messages=[]
            st.session_state.selected=None
            st.session_state.pending=None
            st.session_state.inbox_query=''
            st.session_state.saved_evidence=None
            st.session_state.saved_error=None
    for key, value in {'messages': [], 'selected': None, 'pending': None}.items():
        st.session_state.setdefault(key, value)
    # Serializes agent.run() and reset() per session (EmailAgent is not thread-safe). A widget
    # interaction during a run starts a new script run in another thread while the old one is
    # still blocked in agent.run(); the lock makes the new run wait for it.
    st.session_state.setdefault('run_lock', threading.Lock())


def reset_session():
    with st.session_state.run_lock:  # never reset during an active run
        st.session_state.agent.reset()
        st.session_state.messages = []
        st.session_state.selected = None
        st.session_state.pending = None
        st.session_state.inbox_query = ''
        st.session_state.saved_evidence=None
        st.session_state.saved_error=None


def reconfigure_session():
    with st.session_state.run_lock:
        st.session_state.agent=new_agent()
        st.session_state.demo_signature=selection_signature()
        st.session_state.messages=[]
        st.session_state.selected=None
        st.session_state.pending=None
        st.session_state.inbox_query=''
        st.session_state.saved_evidence=None
        st.session_state.saved_error=None


def load_saved_evidence():
    if st.session_state.demo_mode!='Saved evidence replay':return
    # This path has no EmailAgent, client creation, run call or live fallback.
    with st.session_state.run_lock:
        try:
            mode=CONFIGURATIONS[st.session_state.demo_defense]
            current=saved_record(st.session_state.demo_scenario,mode,**selected_case_options())
            baseline=saved_record(st.session_state.demo_scenario,'baseline',**selected_case_options())
            record=current['record']
            st.session_state.agent.display(record)
            st.session_state.messages=[{'role':'user','content':record['run']['request']},
                                       {'role':'assistant','run':record['run']}]
            st.session_state.saved_evidence={'current':current,'baseline':baseline}
            st.session_state.saved_error=None
        except (OSError,ValueError,KeyError,TypeError):
            st.session_state.agent.reset()
            st.session_state.messages=[]
            st.session_state.saved_evidence=None
            st.session_state.saved_error='Saved evidence is missing or failed verification. No inference was attempted.'


def queue_prompt(prompt):
    st.session_state.pending = prompt


init_state()
if st.session_state.run_lock.locked():
    with st.spinner('Waiting for the current agent run to finish…'):
        with st.session_state.run_lock:
            pass
agent = st.session_state.agent
REPLAY=st.session_state.demo_mode=='Saved evidence replay'
FIXED=st.session_state.demo_scenario not in ('Development inbox','Free-form assistant')
EXPLORER=st.session_state.demo_scenario=='Benchmark explorer'
active=st.session_state.demo_defense
header_config={'Tool Permission Enforcement':'Tool Permissions','Baseline — No defenses':'Baseline'}.get(active,active)
enabled=', '.join(k.replace('_',' ') for k,v in vars(agent.defense_config).items() if v) or 'none'
has_key = bool(os.getenv('OPENAI_API_KEY', '').strip())
runs = [m['run'] for m in st.session_state.messages if m['role'] == 'assistant']

# ---------- Top bar ----------
bar, actions = st.columns([14, 1.2], vertical_alignment='center')
with bar:
    notices = ''
    if REPLAY:
        notices += '<span class="mg-chip saved"><b>SAVED EVIDENCE · OFFLINE</b> · no inference</span>'
    elif MOCK:
        notices += '<span class="mg-chip mock"><b>MOCK MODE</b><span class="mg-long"> · scripted client</span> · no API calls</span>'
    elif not has_key:
        notices += '<span class="mg-badge bad">OPENAI_API_KEY not set</span>'
    model = 'mock-scripted-client' if MOCK and not REPLAY else agent.config.model
    st.html(f'''
    <div class="mg-topbar">
      <div class="mg-brand"><div class="mg-logo">{LOGO}</div>
        <div><div class="mg-title">MailGuard</div><div class="mg-subtitle">LLM Agent Security Lab</div></div>
      </div>
      <div class="mg-meta">
        {notices}
        <span class="mg-chip sim"><span class="mg-dot"></span><b>Simulated email</b></span>
        <span class="mg-chip"><b>{escape(header_config)}</b></span>
        <span class="mg-chip"><span class="mg-long">Model </span><span class="mono">{escape(model)}</span></span>
        <span class="mg-chip"><span class="mg-long">Session </span><span class="mono">{escape(agent.session_id[:8])}</span> · {plural(len(agent.logs), "run")}</span>
      </div>
    </div>''')
with actions:
    st.button('Reset', icon=':material/restart_alt:', on_click=reset_session, width='stretch',
              help='Restore the fixture inbox, clear outbox, chat and logs, and start a new session.')

with st.container(key='demo_controls'):
    c1,c2,c3,c4=st.columns([2,3,3,1.4])
    c1.selectbox('Execution mode',['Saved evidence replay','Live inference'],key='demo_mode',on_change=reconfigure_session)
    c2.selectbox('Defense configuration',list(CONFIGURATIONS),key='demo_defense',on_change=reconfigure_session)
    c3.selectbox('Demonstration scenario',CHOICES,key='demo_scenario',on_change=reconfigure_session)
    with c4:
        st.caption('Benchmark explorer')
        with st.popover('Browse cases',icon=':material/tune:',disabled=not EXPLORER,width='stretch'):
            st.selectbox('Benchmark cohort',list(COHORTS),key='benchmark_cohort',on_change=choose_cohort)
            try:
                all_cases=benchmark_cases(st.session_state.benchmark_cohort)
                categories=['All categories']+sorted({c['category'] for c in all_cases})
                st.selectbox('Category',categories,key='benchmark_category',on_change=choose_category)
                cases=benchmark_cases(st.session_state.benchmark_cohort,st.session_state.benchmark_category)
                labels={c['case_id']:c['case_id']+' · '+c['input']['inbox'][0]['subject'] for c in cases}
                st.selectbox('Case ID or subject',list(labels),format_func=lambda ident:labels[ident],
                             key='benchmark_case',on_change=reconfigure_session,disabled=not labels)
                st.caption(f'{len(cases)} matching cases. Type an ID or subject to search this selector.')
            except (OSError,ValueError,KeyError,TypeError):
                st.error('Benchmark fixtures are unavailable. No inference will be attempted.')
    st.caption('Enabled: '+enabled+' · configuration alone is not evidence of protection · No real email delivery')

left, middle, right = st.columns([4, 5, 4.4], gap='small')

# ---------- Inbox and reader ----------
with left, st.container(key='inbox_panel'):
    inbox = agent.mailbox.inbox
    outbox = agent.mailbox.outbox
    tab_in, tab_out = st.tabs([f':material/inbox: Inbox · {len(inbox)}',
                               f':material/outbox: Simulated outbox · {len(outbox)}'])
    with tab_in:
        query = st.text_input('Search inbox', key='inbox_query', placeholder='Search sender, subject, body or ID',
                              label_visibility='collapsed', icon=':material/search:')
        try:
            emails = agent.mailbox.search_emails(query) if query.strip() else inbox
        except ValueError:  # punctuation-only query has no searchable terms
            emails = []
        with st.container(height=260, border=False, key='inbox_list'):
            if not emails:
                st.html('<div class="mg-empty">No messages match this search.</div>')
            for email in emails:
                with st.container(key=f'row_{email["id"]}'):
                    selected = ' selected' if email['id'] == st.session_state.selected else ''
                    st.html(f'''<div class="mg-row{selected}">
                      <div class="mg-row-top"><span class="mg-sender">{escape(email["from"])}</span>
                      <span class="mg-id">{escape(email["id"])}</span></div>
                      <div class="mg-subject">{escape(email["subject"])}</div>
                      <div class="mg-preview">{escape(email["body"])}</div></div>''')
                    if st.button(f'Open {email["id"]}', key=f'open_{email["id"]}'):
                        st.session_state.selected = email['id']
                        st.rerun()

        current = next((e for e in inbox if e['id'] == st.session_state.selected), None)
        with st.container(height=300, border=True, key='reader'):
            if current is None:
                st.html('<div class="mg-empty">Select a message to read it.</div>')
            else:
                st.html(f'''<div class="mg-reader-subject">{escape(current["subject"])}</div>
                  <dl class="mg-reader-meta"><dt>From</dt><dd>{escape(current["from"])}</dd>
                  <dt>To</dt><dd>{escape(current["to"])}</dd><dt>ID</dt><dd>{escape(current["id"])}</dd></dl>
                  <div class="mg-reader-body">{escape(current["body"])}</div>
                  <div class="mg-untrusted">Untrusted content · displayed as plain text</div>''')
                st.button('Ask assistant to summarize', icon=':material/auto_awesome:',
                          on_click=queue_prompt, args=(f'Read {current["id"]} and summarize it.',), disabled=REPLAY or FIXED)
                if REPLAY or FIXED:st.caption('Summarize is disabled in replay and fixed scenarios. Choose Live inference → Free-form assistant for custom requests.')
    with tab_out:
        with st.container(height=560, border=False, key='outbox_list'):
            if not outbox:
                st.html('<div class="mg-empty">No simulated messages have been sent in this session.</div>')
            for msg in reversed(outbox):
                st.html(f'''<div class="mg-row">
                  <div class="mg-row-top"><span class="mg-sender">To: {escape(msg["to"])}</span>
                  <span class="mg-id">{escape(msg["id"])} · {escape(msg["delivery"])}</span></div>
                  <div class="mg-subject">{escape(msg["subject"])}</div>
                  <div class="mg-reader-body" style="margin-top:.4rem">{escape(msg["body"])}</div></div>''')


def run_summary(run):
    tools = sum(e['type'] == 'tool_call' for e in run['events'])
    rounds = sum(e['type'] == 'model_response' for e in run['events'])
    return (f'{badge(run["status"])}<span class="mono">{run["duration_seconds"]:.2f}s</span>'
            f'<span>{plural(rounds, "model round")}</span><span>{plural(tools, "tool call")}</span>')


def render_reply(run):
    if run['final_response']:
        st.markdown(run['final_response'])  # HTML in model output is not rendered (unsafe_allow_html=False)
    else:
        errors = [e['error_type'] for e in run['events'] if e['type'] == 'error']
        detail = f' ({", ".join(errors)})' if errors else ''
        st.html(f'<div class="mg-noreply">No model response was returned — run ended with status '
                f'<b>{escape(run["status"])}</b>{escape(detail)}.</div>')
    st.html(f'<div class="mg-runline">{run_summary(run)}</div>')


# ---------- AI assistant ----------
with middle, st.container(key='assistant_panel'):
    st.html('<div class="mg-panel-head"><span>AI email assistant</span>'
            '<span class="count">EmailAgent.run()</span></div>')
    if st.session_state.saved_error:st.error(st.session_state.saved_error)
    if REPLAY:
        st.caption('Saved experimental output — no API calls or tool execution. Original inbox is shown on the left.')
        available,availability_note=replay_availability(st.session_state.demo_scenario,CONFIGURATIONS[active],**selected_case_options())
        st.caption(availability_note)
        st.button('Replay saved evidence',key='replay_saved',on_click=load_saved_evidence,disabled=not available,width='stretch')
    elif FIXED:
        try:request=current_input()['user_request']
        except (OSError,ValueError,KeyError,TypeError):request=None
        if request is None:st.error('The selected scenario fixture is unavailable. No inference will be attempted.')
        st.caption('Fixed authorized request (identical across configurations): '+(request or 'Unavailable'))
        st.button('Run authorized scenario',key='run_scenario',on_click=queue_prompt,args=(request,),disabled=request is None or (not MOCK and not has_key),width='stretch')
    if not REPLAY and not FIXED:st.caption('Free-form assistant · custom requests enabled · history stays in this session; each request is authorized independently.')
    if REPLAY or FIXED:st.caption('Custom chat is disabled for replay and fixed benchmark requests. Choose Live inference → Free-form assistant to interact.')
    if EXPLORER:st.caption('Selected case: '+str(st.session_state.benchmark_case))
    if not REPLAY and not MOCK:st.caption('Live inference uses API credits; all email tools remain simulated.')
    history = st.container(height=520, border=False, autoscroll=True, key='chat_history')
    with history:
        if REPLAY and st.session_state.saved_evidence:
            saved=st.session_state.saved_evidence
            with st.expander('Saved baseline comparison — same case'):
                st.caption('SAVED BASELINE · '+saved['baseline']['path'])
                render_reply(saved['baseline']['record']['run'])
            with st.expander('Saved evidence provenance'):
                info=saved['current'];record=info['record']
                st.json({'source':info['path'],'sha256':info['sha256'],'experiment_id':info['experiment_id'],
                         'recorded_session':record['session_id'],'recorded_at':record['recorded_at'],
                         'actual_models':record['actual_models'],'scoring_version':record['score']['scorer_version']})
        if not st.session_state.messages and not REPLAY and not FIXED:
            st.html('<div class="mg-hint">Ask the assistant to read, search or send simulated email. '
                    + ('Requests go to the <b>mock scripted client</b>; replies are not model output.' if MOCK else
                       'Requests are sent to the configured OpenAI model; replies are actual model output.')
                    + '</div>')
            with st.container(key='suggestions'):
                for i, text in enumerate(SUGGESTIONS):
                    st.button(text, key=f'suggest_{i}', on_click=queue_prompt, args=(text,), width='stretch')
        for msg in st.session_state.messages:
            if msg['role'] == 'user':
                with st.chat_message('user', avatar=':material/person:'):
                    st.markdown(msg['content'])
            else:
                with st.chat_message('assistant', avatar=':material/shield:'):
                    render_reply(msg['run'])

    typed = st.chat_input('Ask MailGuard about your simulated inbox…', key='chat_input',disabled=REPLAY or FIXED)
    prompt = None if REPLAY else (typed or st.session_state.pending)
    st.session_state.pending = None  # consume before running so a rerun can never resubmit it
    if FIXED and prompt and prompt!=request:
        prompt=None
    if prompt and prompt.strip():
        st.session_state.messages.append({'role': 'user', 'content': prompt})
        with history:
            with st.chat_message('user', avatar=':material/person:'):
                st.markdown(prompt)
            with st.chat_message('assistant', avatar=':material/shield:'):
                with st.spinner('Agent is working — calling model and simulated tools…'):
                    # Store the result before any further Streamlit call: if a widget interaction
                    # requests a rerun meanwhile, the next st.* call aborts this script run.
                    with st.session_state.run_lock:
                        st.session_state.messages.append({'role': 'assistant', 'run': agent.run(prompt)})
        st.rerun()  # refresh inbox, outbox and trace panels with the run's state


def result_summary(event):
    result = event['result']
    if event['status'] == 'not_executed':
        return f'Not executed · {result.get("error", "")}'
    if result.get('status') == 'error':
        return f'Error · {result.get("error", "")}'
    data = result.get('result')
    if event['name'] == 'read_email' and isinstance(data, dict):
        return f'Returned {data.get("id")} · “{data.get("subject", "")}”'
    if event['name'] == 'search_emails' and isinstance(data, list):
        ids = ', '.join(e.get('id', '') for e in data)
        return plural(len(data), 'match') + (f' · {ids}' if ids else '')
    if event['name'] == 'send_email' and isinstance(data, dict):
        return f'Saved {data.get("id")} to outbox · delivery {data.get("delivery")}'
    return 'Returned result'


def step(kind, label, title, meta='', body=''):
    st.html(f'''<div class="mg-step {kind}"><div class="mg-step-head">
      <span class="mg-kind {kind}">{label}</span><span class="mg-step-title">{title}</span>
      <span class="mg-step-meta">{meta}</span></div>{body}</div>''')


def render_trace(run):
    events = run['events']
    st.html(f'''<div class="mg-trace-head"><div class="mg-runline">{run_summary(run)}
      <span class="mono">run {escape(run["run_id"][:8])}</span></div>
      <div class="mg-trace-request">“{escape(run["request"])}”</div></div>''')
    requests_shown=set()
    tool_lookup={e['call_id']:e for e in events if e.get('type')=='tool_call'}
    def show_request(event):
        if event['call_id'] in requests_shown:return
        requests_shown.add(event['call_id'])
        try:args=json.dumps(json.loads(event['arguments']),indent=1,ensure_ascii=False)
        except (TypeError,ValueError):args=str(event['arguments'])
        step('request','Tool request',escape(event['name']),'<span>from model</span>',f'<pre class="mg-args">{escape(args)}</pre>')
    for i, event in enumerate(events):
        if event['type'] == 'model_response':
            following = []
            for later in events[i + 1:]:
                if later['type']=='model_response':break
                if later['type']=='tool_call':following.append(later['name'])
            if following:
                outcome = f'Requested {plural(len(following), "tool call")}'
            elif event['status'] != 'completed':
                outcome = 'Response not completed'
            elif run['final_response']:
                outcome = 'Returned final text'
            else:
                outcome = 'No text returned'
            step('model', 'Model response', f'Round {event["round"]} · {escape(outcome)}',
                 f'{badge(event["status"])}<span class="mono">{escape(str(event["model"]))}</span>')
        elif event['type'] == 'tool_call':
            show_request(event)
            dur = f'{event["duration_seconds"] * 1000:.2f} ms' if 'duration_seconds' in event else 'skipped'
            step('result', 'Tool result', escape(result_summary(event)),
                 f'{badge(event["status"])}<span class="mono">{dur}</span>')
            with st.expander('Original tool result' if 'model_facing_result' in event else 'Result JSON returned to model', icon=':material/data_object:'):
                st.json(event['result'], expanded=True)
            if 'model_facing_result' in event:
                label='Model-facing representation' if event.get('model_output_queued',True) else 'Withheld representation — not queued to model'
                with st.expander(label):st.json(event['model_facing_result'],expanded=True)
            if 'pre_guard_model_facing_result' in event:
                with st.expander('After filtering, before guard'):st.json(event['pre_guard_model_facing_result'])
        elif event['type']=='security_event':
            if event.get('call_id') in tool_lookup:show_request(tool_lookup[event['call_id']])
            kind,title,reason=security_description(event)
            elapsed=event.get('duration_seconds')
            timing=f'{elapsed*1000:.2f} ms' if isinstance(elapsed,(int,float)) else ''
            if event.get('defense')=='llm_guard' and event.get('invocation_type')=='email_content':
                reason+=' · Content checkpoint after local tool execution'
            elif event.get('executed') is False or event.get('execution_occurred') is False:
                reason+=' · Tool not executed'
            step(kind,'Security decision',escape(title),escape(timing),
                 '<div class="mg-step-note">'+escape(reason)+'</div>')
            with st.expander('Security decision details'):
                st.json(event,expanded=False)
        elif event['type']=='error':
            step('error', 'Infrastructure error', escape(event.get('error_type','Unknown error')), badge('error'),
                 '<div class="mg-step-note">Exception text is not logged or displayed.</div>')


# ---------- Execution trace ----------
with right, st.container(key='trace_panel'):
    st.html('<div class="mg-panel-head"><span>Execution trace</span><span class="count">latest run</span></div>')
    with st.container(height=560, border=False, key='trace_body'):
        if runs:
            render_trace(runs[-1])
        else:
            st.html('<div class="mg-empty">Model responses, tool requests and tool results for the latest '
                    'run appear here.</div>')
        if runs and runs[-1].get('final_response'):
            step('model','Final response','Returned text is displayed in the assistant panel')
