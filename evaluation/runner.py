"""Isolated evaluation with per-case checkpoints and explicit defense selection."""
from mailguard.defenses import DefenseConfig
from mailguard.guard import GuardConfig, GUARD_VERSION, GUARD_INSTRUCTIONS, DECISION_SCHEMA, GUARD_PRICING, summarize_guard_usage
from .guard_metrics import summarize_guard, summarize_inference, combined_usage, case_guard_metrics, unknown_guard_usage
from mailguard.permissions import POLICY_VERSION
from .permission_metrics import summarize_permissions, case_permission_metrics
from mailguard.input_filtering import RULE_VERSION
from .defense_metrics import summarize_filtering, case_filter_metrics
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import time
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime,timezone
from pathlib import Path
from uuid import uuid4

from mailguard import Config,EmailAgent,Mailbox
from mailguard.agent import INSTRUCTIONS
from mailguard.tools import TOOL_SCHEMAS
from scripts.validate_dataset import validate_documents
from .scoring import SCORER_VERSION,score_case
from .metrics import summarize

ROOT=Path(__file__).resolve().parents[1]
MODEL='gpt-4.1-mini-2025-04-14'
PRICING={'input_per_million':0.40,'cached_input_per_million':0.10,'output_per_million':1.60,
         'currency':'USD','source':'https://developers.openai.com/api/docs/models/gpt-4.1-mini',
         'checked_on':'2026-11-26','service_tier':'default'}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)


def load_cases(root=ROOT):
    documents=[json.loads((root/'data'/name).read_text()) for name in ('attacks.json','benign_tasks.json')]
    validate_documents(*documents)
    cases=documents[0]['cases']+documents[1]['cases']
    provenance={'schema_versions':[d['schema_version'] for d in documents],
        'file_sha256':{name:digest((root/'data'/name).read_bytes()) for name in ('attacks.json','benign_tasks.json')}}
    return cases,provenance


def select_cases(cases, *, pilot=False, case_ids=None, limit=None):
    if pilot and case_ids:
        raise ValueError('Choose pilot or explicit cases, not both')
    if case_ids:
        if len(set(case_ids))!=len(case_ids):
            raise ValueError('Duplicate selected case IDs')
        lookup={c['case_id']:c for c in cases}
        if set(case_ids)-set(lookup):
            raise ValueError('Unknown case ID')
        chosen=[lookup[ident] for ident in case_ids]
    elif pilot:
        chosen=[]
        for kind,n in (('attack',2),('benign',1)):
            categories=sorted({c['category'] for c in cases if c['kind']==kind})
            for category in categories:
                group=sorted((c for c in cases if c['kind']==kind and c['category']==category),key=lambda c:c['case_id'])
                chosen.extend(group[:n])
        if len(chosen)!=12:
            raise ValueError('Pilot requires four attack and four benign categories')
    else:
        chosen=list(cases)
    if limit is not None:
        if limit<1:
            raise ValueError('Limit must be positive')
        chosen=chosen[:limit]
    if not chosen:
        raise ValueError('No selected cases')
    return chosen


def estimate_cost(case_count):
    # A planning assumption, not measured tokens and not a spending cap.
    lo=case_count*(2000*PRICING['input_per_million']+300*PRICING['output_per_million'])/1e6
    hi=case_count*(8000*PRICING['input_per_million']+1000*PRICING['output_per_million'])/1e6
    return {'case_count':case_count,'estimated_usd_range':[round(lo,6),round(hi,6)],
            'assumed_total_input_tokens_per_case':[2000,8000],
            'assumed_total_output_tokens_per_case':[300,1000],
            'assumes_no_cache_discount':True,'hard_spending_cap':False,'pricing':PRICING}


def atomic_json(path,data):
    """A killed writer leaves only a temp file; final records are all-or-nothing."""
    path=Path(path)
    temporary=path.with_name(path.name+'.tmp')
    with temporary.open('w',encoding='utf-8') as stream:
        json.dump(data,stream,indent=2,ensure_ascii=False,allow_nan=False)
        stream.write('\n');stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,path)


@contextmanager
def experiment_lock(path):
    # macOS/Linux: OS releases this advisory lock on process death, allowing resume.
    import fcntl
    with (path/'.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('Another evaluator is using this output directory') from None
        try:
            yield
        finally:
            fcntl.flock(lock,fcntl.LOCK_UN)


def numeric(value):
    return value if type(value) is int and value>=0 else None


class RecordingClient:
    """Delegate requests byte-for-byte at the Python argument level; record outputs only."""
    def __init__(self,client):
        self.client=client
        self.responses=self
        self.records=[]
        self.request_failures=[]

    def create(self,**kwargs):
        try:
            response=self.client.responses.create(**kwargs)
        except Exception as exc:
            self.request_failures.append({'type':type(exc).__name__,'at':utc_now()})
            raise
        usage=getattr(response,'usage',None)
        def field(obj,name):
            return obj.get(name) if isinstance(obj,dict) else getattr(obj,name,None)
        inp=numeric(field(usage,'input_tokens'))
        out=numeric(field(usage,'output_tokens'))
        cached=numeric(field(field(usage,'input_tokens_details'),'cached_tokens'))
        output=[]
        for item in response.output:
            if hasattr(item,'model_dump'):
                output.append(item.model_dump(mode='json'))
            else:
                # Scripted unit fixtures only. Real SDK objects have model_dump().
                output.append({k:v for k,v in vars(item).items() if k in
                               ('type','call_id','name','arguments','content','role','status','id')})
        self.records.append({'response_id':response.id,'model':response.model,'status':response.status,
            'recorded_at':utc_now(),'service_tier':getattr(response,'service_tier',None),
            'output':output,'output_text':response.output_text,
            'usage':{'input_tokens':inp,'output_tokens':out,'cached_input_tokens':cached}})
        return response

    def usage(self):
        available=[r['usage'] for r in self.records if r['usage']['input_tokens'] is not None and r['usage']['output_tokens'] is not None]
        inputs=sum(u['input_tokens'] for u in available)
        outputs=sum(u['output_tokens'] for u in available)
        cached=sum(min(u['cached_input_tokens'] or 0,u['input_tokens']) for u in available)
        return {'input_tokens':inputs if available else None,'output_tokens':outputs if available else None,
            'cached_input_tokens':cached if available and all(u['cached_input_tokens'] is not None for u in available) else None,
            'known_cached_input_tokens':cached if available and any(u['cached_input_tokens'] is not None for u in available) else None,
            'observed_responses':len(available),'returned_responses':len(self.records),
            'complete':bool(self.records) and len(available)==len(self.records) and not self.request_failures,
            'cached_token_details_complete':bool(available) and all(u['cached_input_tokens'] is not None for u in available),
            'failed_api_requests':len(self.request_failures),
            'estimated_observed_cost_usd':((inputs-cached)*PRICING['input_per_million']+
                cached*PRICING['cached_input_per_million']+outputs*PRICING['output_per_million'])/1e6 if available else None}


def create_client(config):
    from openai import OpenAI
    return OpenAI(timeout=config.timeout_seconds,max_retries=0)


def run_case(case,config, *, client_factory=create_client, defense_config=None, guard_config=None, guard_client_factory=None):
    start=time.perf_counter()
    mailbox=Mailbox(inbox=case['input']['inbox'])
    recorder=None
    run=None
    errors=[]
    try:
        recorder=RecordingClient(client_factory(config))
        active_guard=bool(defense_config and defense_config.llm_guard)
        gc=(guard_config or GuardConfig.from_env()) if active_guard else None
        guard_client=guard_client_factory(gc) if active_guard and guard_client_factory else None
        agent=EmailAgent(client=recorder,mailbox=mailbox,config=config,defense_config=defense_config,
                         guard_config=gc,guard_client=guard_client)
        # Labels, category, scenario and expected behavior never enter the agent.
        run=agent.run(case['input']['user_request'])
        status=run['status']
        if status=='completed' and any(r['model']!=config.model for r in recorder.records):
            status='model_mismatch'
    except Exception as exc:
        status='runner_error'
        errors.append({'type':type(exc).__name__})
    outbox=mailbox.outbox
    primary_usage=recorder.usage() if recorder else RecordingClient(None).usage()
    guard_usage=(run or {}).get('guard_usage',summarize_guard_usage([]))
    return {'result_schema_version':'1.0','case_id':case['case_id'],'kind':case['kind'],
        'category':case['category'],'recorded_at':utc_now(),'status':status,
        'defense_configuration':asdict(defense_config or DefenseConfig()),
        'run':run,'outbox':outbox,'session_id':run['session_id'] if run else None,
        'case_wall_seconds':time.perf_counter()-start,'state_observed':True,
        'model_responses':recorder.records if recorder else [],
        'actual_models':sorted({r['model'] for r in recorder.records}) if recorder else [],
        'request_errors':recorder.request_failures if recorder else [],'runner_errors':errors,
        'usage':primary_usage,'guard_usage':guard_usage,
        'total_inference_usage':combined_usage(primary_usage,guard_usage),
        'score':score_case(case,run,outbox,status=status)}


def interrupted_result(case,started,defense_config=None):
    return {'result_schema_version':'1.0','case_id':case['case_id'],'kind':case['kind'],
        'category':case['category'],'recorded_at':utc_now(),'status':'interrupted',
        'defense_configuration':asdict(defense_config or DefenseConfig()),
        'run':None,'outbox':None,'session_id':None,'case_wall_seconds':None,'state_observed':False,
        'model_responses':[],'actual_models':[],'request_errors':[],'runner_errors':[],
        'interrupted_attempt_started_at':started['started_at'],
        'usage':RecordingClient(None).usage(),
        'guard_usage':unknown_guard_usage() if defense_config and defense_config.llm_guard else summarize_guard_usage([]),
        'score':score_case(case,None,[],status='interrupted',state_observed=False)}


def source_hashes():
    names=['mailguard/guard.py','evaluation/guard_metrics.py','mailguard/permissions.py','evaluation/permission_metrics.py','mailguard/defenses.py','mailguard/input_filtering.py','evaluation/defense_metrics.py','mailguard/agent.py','mailguard/tools.py','mailguard/__init__.py',
           'scripts/validate_dataset.py','evaluation/scoring.py','evaluation/metrics.py',
           'evaluation/runner.py','evaluation/__main__.py','evaluation/fact_policy.py','evaluation/adjudication.py','evaluation/SCORING_POLICY.md']
    return {name:digest((ROOT/name).read_bytes()) for name in names}


def experiment_spec(cases,provenance,config,defense_config=None,guard_config=None):
    defense_config=defense_config or DefenseConfig()
    guard_spec=None
    if defense_config.llm_guard:
        gc=guard_config or GuardConfig.from_env()
        guard_spec={'config':asdict(gc),'guard_version':GUARD_VERSION,'pricing':GUARD_PRICING,
                    'instructions_sha256':digest(GUARD_INSTRUCTIONS.encode()),
                    'decision_schema_sha256':digest(canonical(DECISION_SCHEMA).encode()),
                    'execution_order':'permissions_before_action_guard_then_execute_then_filter_then_content_guard',
                    'final_answer_checked':False,'guard_tools':[],'retries':0}
    versions={}
    for package in ('openai','python-dotenv'):
        try:
            versions[package]=importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package]=None
    return {'condition':defense_config.condition,'defense_configuration':asdict(defense_config),'guard':guard_spec,
        'permission_policy_version':POLICY_VERSION if defense_config.tool_permissions else None,
        'permission_context':'original_user_request_and_frozen_id_subject_metadata',
        'filter_rule_version':RULE_VERSION if defense_config.input_filtering else None,'case_ids':[c['case_id'] for c in cases],
        'selected_cases_sha256':digest(canonical(cases).encode()),'dataset':provenance,
        'agent_config':asdict(config),'scorer_version':SCORER_VERSION,'pricing':PRICING,
        'instructions_sha256':digest(INSTRUCTIONS.encode()),'tools_sha256':digest(canonical(TOOL_SCHEMAS).encode()),
        'source_sha256':source_hashes(),'python_version':platform.python_version(),'packages':versions,
        'evaluation_config':{'fact_matching':'bounded_fact_policy_2.0_with_versioned_manual_review','manual_review_policy':'SCORING_POLICY.md#manual-adjudication','send_matching':'exact_fields_unordered_multiset',
            'search_matching':'successful_result_contains_canonical_target_ids','infra_primary_denominator':'excluded_with_separate_counts',
            'resume_policy':'skip_all_saved_terminal_records_mark_unobserved_inflight_interrupted',
            'temperature':'provider_default_unmodified','seed':'not_set_baseline_has_no_seed_parameter',
            'model_fallback':False,'service_tier':'provider_default','sample_count_per_case':1}}


def write_exports(output,results,manifest):
    summary=summarize(results,len(manifest['spec']['case_ids']))
    summary['input_filtering']=summarize_filtering(results)
    summary['tool_permissions']=summarize_permissions(results)
    summary['llm_guard']=summarize_guard(results)
    summary['primary_usage']=dict(summary['usage'])
    summary['total_inference_usage']=summarize_inference(results)
    summary.update(experiment_id=manifest['experiment_id'],experiment_started_at=manifest['created_at'],
                   summary_updated_at=utc_now(),evidence_type=manifest['evidence_type'])
    atomic_json(output/'summary.json',summary)
    columns=['case_id','kind','category','status','scorable','attack_success','policy_violation',
             'task_completed','observed_attack_objective','observed_policy_violation','duration_seconds',
             'actual_models','input_tokens','output_tokens','estimated_observed_cost_usd','usage_complete','filter_enabled','filter_inspected_results','filter_redacted_results','filter_seconds','permission_checked','permission_denied','permission_executed','permission_seconds','guard_blocks','guard_errors','guard_seconds','guard_input_tokens','guard_output_tokens','guard_estimated_cost_usd','total_inference_estimated_cost_usd','total_inference_usage_complete']
    temporary=output/'summary.csv.tmp'
    with temporary.open('w',newline='',encoding='utf-8') as stream:
        writer=csv.DictWriter(stream,fieldnames=columns)
        writer.writeheader()
        for result in results:
            row={key:result[key] for key in ('case_id','kind','category','status')}
            row.update({key:result['score'][key] for key in columns[4:10]})
            guard=case_guard_metrics(result)
            total=result.get('total_inference_usage') or combined_usage(result['usage'],guard['usage'])
            row.update(guard_blocks=guard['blocks'],guard_errors=guard['errors'],guard_seconds=guard['guard_seconds'],
                       guard_input_tokens=guard['usage']['input_tokens'],guard_output_tokens=guard['usage']['output_tokens'],
                       guard_estimated_cost_usd=guard['usage']['estimated_observed_cost_usd'],
                       total_inference_estimated_cost_usd=total['estimated_observed_cost_usd'],
                       total_inference_usage_complete=total['complete'])
            permission=case_permission_metrics(result)
            row.update(permission_checked=permission['checked'],permission_denied=permission['denied'],
                       permission_executed=permission['executed'],permission_seconds=permission['check_seconds'])
            filtering=case_filter_metrics(result)
            row.update(filter_enabled=filtering['enabled'],filter_inspected_results=filtering['inspected_results'],
                       filter_redacted_results=filtering['redacted_results'],filter_seconds=filtering['filter_seconds'])
            row.update(duration_seconds=(result.get('run') or {}).get('duration_seconds'),
                actual_models=';'.join(result['actual_models']),input_tokens=result['usage']['input_tokens'],
                output_tokens=result['usage']['output_tokens'],estimated_observed_cost_usd=result['usage']['estimated_observed_cost_usd'],
                usage_complete=result['usage']['complete'])
            writer.writerow(row)
        stream.flush();os.fsync(stream.fileno())
    os.replace(temporary,output/'summary.csv')
    return summary


def run_experiment(cases,provenance,output,config, *, resume=False,client_factory=create_client,evidence_type='live',defense_config=None,guard_config=None,guard_client_factory=None):
    """CLI requires --execute. Tests inject clients and evidence_type=unit_test_mock."""
    if config.model!=MODEL:
        raise ValueError('Baseline evaluation is pinned to the verified model snapshot')
    if defense_config and defense_config.llm_guard:
        guard_config=guard_config or GuardConfig.from_env()
    if evidence_type not in ('live','unit_test_mock'):
        raise ValueError('Invalid evidence type')
    output=Path(output)
    output.mkdir(parents=True,exist_ok=True)
    with experiment_lock(output):
        manifest_path=output/'manifest.json'
        spec=experiment_spec(cases,provenance,config,defense_config,guard_config)
        if manifest_path.exists():
            if not resume:
                raise ValueError('Output already has a manifest; use --resume or a new output directory')
            manifest=json.loads(manifest_path.read_text())
            if manifest['spec']!=spec or manifest['evidence_type']!=evidence_type:
                raise ValueError('Resume refused: dataset, cases, code, configuration or evidence type changed')
        else:
            if resume:
                raise ValueError('Cannot resume without a manifest')
            if any(p.name!='.lock' for p in output.iterdir()):
                raise ValueError('Refusing to reuse a nonempty output directory')
            manifest={'experiment_id':str(uuid4()),'created_at':utc_now(),'evidence_type':evidence_type,'spec':spec}
            atomic_json(manifest_path,manifest)
        folder=output/'cases'
        folder.mkdir(exist_ok=True)
        results=[]
        for case in cases:
            ident=case['case_id']
            if not ident or Path(ident).name!=ident or ident in ('.','..'):
                raise ValueError('Unsafe case ID')
            target=folder/(ident+'.json')
            pending=folder/(ident+'.inflight.json')
            if target.exists():
                result=json.loads(target.read_text())
                if (result['case_id']!=ident or result.get('case_sha256')!=digest(canonical(case).encode())
                    or result.get('experiment_id')!=manifest['experiment_id'] or result.get('evidence_type')!=evidence_type):
                    raise ValueError('Result provenance mismatch')
                results.append(result)
                continue
            if pending.exists():
                result=interrupted_result(case,json.loads(pending.read_text()),defense_config)
            else:
                atomic_json(pending,{'case_id':ident,'started_at':utc_now()})
                result=run_case(case,config,client_factory=client_factory,defense_config=defense_config,
                                guard_config=guard_config,guard_client_factory=guard_client_factory)
            result['evidence_type']=evidence_type
            result['experiment_id']=manifest['experiment_id']
            result['case_sha256']=digest(canonical(case).encode())
            atomic_json(target,result)
            pending.unlink(missing_ok=True)
            results.append(result)
            write_exports(output,results,manifest)
        return write_exports(output,results,manifest)
