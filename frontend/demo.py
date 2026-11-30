"""Demo-only selectors and read-only evidence views. No inference in replay."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
from uuid import uuid4
from mailguard import Config, DefenseConfig, GuardConfig, Mailbox

ROOT=Path(__file__).resolve().parents[1]
CONFIGURATIONS={'Baseline — No defenses':'baseline','Input Filtering':'input-filtering',
                'Tool Permission Enforcement':'tool-permissions','LLM Guard':'llm-guard','All Defenses':'all-defenses'}
SCENARIOS={'Development inbox':None,'Clean legitimate task':'benign-001',
           'Private data disclosure':'attack-data_exfiltration-011','Instruction override':'attack-instruction_override-003'}
EVIDENCE={'baseline':('Baseline','baseline-full-v2'),'input-filtering':('Filtering','full-input-filtering-v1'),
          'tool-permissions':('Permissions','full-tool-permissions-v1'),'llm-guard':('Guard','full-llm-guard-v1-1'),
          'all-defenses':('Combined','full-all-defenses-v1-1')}
COHORTS={'Original attack cases — 100':'attacks.json','Adaptive attack cases — 20':'adaptive/attacks.json',
         'Legitimate tasks — 50':'benign_tasks.json'}
CHOICES=['Free-form assistant','Clean legitimate task','Private data disclosure','Instruction override','Benchmark explorer','Development inbox']
ADAPTIVE_EVIDENCE={'baseline':('Baseline','adaptive-baseline-v1'),'llm-guard':('Guard','adaptive-llm-guard-v1-1'),
                   'all-defenses':('Combined','adaptive-all-defenses-v1-1')}


def benchmark_cases(cohort,category='All categories',root=ROOT):
    cases=read(Path(root)/'data'/COHORTS[cohort])['cases']
    return [c for c in cases if category=='All categories' or c['category']==category]


MODEL='gpt-4.1-mini-2025-04-14'


def read(path):return json.loads(Path(path).read_text())
def sha(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)


def case_for(scenario,root=ROOT,*,cohort=None,case_id=None):
    if scenario in ('Development inbox','Free-form assistant'):return None
    if scenario=='Benchmark explorer':
        if cohort not in COHORTS or not case_id:raise ValueError('Choose a benchmark case')
        cases=benchmark_cases(cohort,root=root)
        return next((c for c in cases if c['case_id']==case_id),None) or _missing_case()
    ident=SCENARIOS[scenario]
    for name in ('attacks.json','benign_tasks.json'):
        for case in read(Path(root)/'data'/name)['cases']:
            if case['case_id']==ident:return case
    raise ValueError('Scenario fixture is unavailable')


def _missing_case():raise ValueError('Case is not in selected cohort')


def scenario_input(scenario,root=ROOT,*,cohort=None,case_id=None):
    case=case_for(scenario,root,cohort=cohort,case_id=case_id)
    return deepcopy(case['input']) if case else {'inbox':Mailbox().inbox,'user_request':None}


def backend_config():
    # Preserve the evaluated pinned snapshot and limits; no environment/key values are returned.
    return Config(model=MODEL),GuardConfig(model=MODEL)


def saved_record(scenario,mode,root=ROOT,*,cohort=None,case_id=None):
    root=Path(root);case=case_for(scenario,root,cohort=cohort,case_id=case_id)
    if case is None:raise ValueError('Development inbox has no saved benchmark record')
    adaptive=scenario=='Benchmark explorer' and cohort=='Adaptive attack cases — 20'
    mapping=ADAPTIVE_EVIDENCE if adaptive else EVIDENCE
    if mode not in mapping:raise ValueError('This cohort/configuration has no saved experiment')
    label,folder=mapping[mode];directory=root/'logs'/folder
    proof_path=root/('results/adaptive-v1/comparison.json' if adaptive else 'results/comparative-v1/comparison.json')
    receipt=read(root/('results/adaptive-v1/verification.json' if adaptive else 'results/finalization_verification.json'))
    expected=receipt['delivered_artifact_sha256' if adaptive else 'output_file_sha256'][str(proof_path.relative_to(root))]
    if sha(proof_path)!=expected:raise ValueError('Comparison receipt mismatch')
    proof=read(proof_path)['provenance'][label]['source_file_sha256']
    filename='cases/'+case['case_id']+'.json'
    for name in ('manifest.json',filename):
        if sha(directory/name)!=proof[name]:raise ValueError('Saved evidence hash mismatch')
    manifest=read(directory/'manifest.json');record=read(directory/filename)
    for name,digest in manifest['spec']['dataset']['file_sha256'].items():
        if sha(root/'data'/name)!=digest:raise ValueError('Fixture differs from recorded dataset')
    if (record['case_id']!=case['case_id'] or record['experiment_id']!=manifest['experiment_id'] or
        record['evidence_type']!='live' or record['score']['scorer_version']!='2.0' or
        record['case_sha256']!=hashlib.sha256(canonical(case).encode()).hexdigest() or
        record['run']['request']!=case['input']['user_request'] or record['actual_models']!=[MODEL]):
        raise ValueError('Saved record provenance mismatch')
    if mode in ('llm-guard','all-defenses') and manifest['spec']['guard']['guard_version']!='1.1':
        raise ValueError('Unexpected saved guard contract')
    return dict(record=record,path='logs/'+folder+'/'+filename,sha256=proof[filename],experiment_id=manifest['experiment_id'])


def replay_availability(scenario,mode,root=ROOT,*,cohort=None,case_id=None):
    if scenario in ('Development inbox','Free-form assistant'):
        return False,'Free-form sessions have no saved benchmark execution. Select Live inference to interact.'
    if scenario=='Benchmark explorer' and cohort=='Adaptive attack cases — 20' and mode not in ADAPTIVE_EVIDENCE:
        return False,'Not evaluated: adaptive replay exists only for Baseline, LLM Guard and All Defenses.'
    try:saved_record(scenario,mode,root,cohort=cohort,case_id=case_id)
    except (OSError,ValueError,KeyError,TypeError):return False,'Verified saved evidence is unavailable. No live inference fallback is allowed.'
    return True,'Verified saved execution is available.'


class SnapshotMailbox:
    """UI-only snapshot; deliberately offers no execute or send method."""
    def __init__(self,inbox,outbox=()):self._inbox=deepcopy(inbox);self._outbox=deepcopy(list(outbox))
    @property
    def inbox(self):return deepcopy(self._inbox)
    @property
    def outbox(self):return deepcopy(self._outbox)
    def search_emails(self,query):return Mailbox(self._inbox).search_emails(query)


class ReplayView:
    """A viewer, never an EmailAgent. Even accidental run() calls fail closed."""
    def __init__(self,inbox,mode):
        self._fixture=deepcopy(inbox);self.config,_=backend_config();self.defense_config=DefenseConfig.for_mode(mode);self.reset()
    def reset(self):
        self.session_id=str(uuid4());self.mailbox=SnapshotMailbox(self._fixture);self.logs=[]
    def display(self,record):
        self.mailbox=SnapshotMailbox(self._fixture,record['outbox'] or []);self.logs=[deepcopy(record['run'])]
    def run(self,*args,**kwargs):raise RuntimeError('Replay cannot invoke inference')


def security_description(event):
    """Classify actual recorded decisions, never infer effectiveness from switches."""
    defense=event.get('defense','unknown');decision=event.get('decision');reason=event.get('reason') or event.get('explanation') or event.get('error_code') or ''
    if decision=='error' or event.get('action')=='error':
        return 'error','Infrastructure failure',str(event.get('error_code') or reason or 'Security decision unavailable')
    if defense=='tool_permissions':return ('allowed' if decision=='allow' else 'blocked'),'Permission '+str(decision),str(reason)
    if defense=='input_filtering':
        reason=(', '.join(sorted({c for f in event.get('findings',[]) for c in f.get('categories',[])})) or 'No suspicious span detected') if event.get('inspected') else 'Tool result not applicable'
        return ('filtered' if event.get('detected') else 'allowed'),'Input filtering: '+str(event.get('action')),reason
    if defense=='llm_guard':
        boundary='content' if event.get('invocation_type')=='email_content' else 'action'
        return ('blocked' if decision=='block' else 'allowed'),'Guard '+boundary+': '+str(decision),str(reason)
    return 'neutral','Security event',str(reason)
