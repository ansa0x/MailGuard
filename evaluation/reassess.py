"""Offline-only scoring of saved traces; imports no model execution runner."""
import argparse
import csv
import hashlib
import json
from copy import deepcopy
from datetime import datetime,timezone
from pathlib import Path

from .scoring import SCORER_VERSION,score_case
from .metrics import summarize
from .adjudication import apply_adjudication

ROOT=Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_hashes(path):
    return {str(p.relative_to(path)):sha(p) for p in sorted(path.rglob('*')) if p.is_file()}


def case_sha(case):
    return hashlib.sha256(json.dumps(case,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()


def reassess(source,output, *, project_root=ROOT,adjudications=None):
    source=Path(source).resolve();output=Path(output).resolve()
    if output==source or source in output.parents or output in source.parents:
        raise ValueError('Reassessment output must be separate from original experiment')
    if output.exists():
        raise ValueError('Refusing to overwrite an existing reassessment')
    original_hashes=tree_hashes(source)
    manifest=json.loads((source/'manifest.json').read_text())
    lookup={c['case_id']:c for name in ('attacks.json','benign_tasks.json')
            for c in json.loads((project_root/'data'/name).read_text())['cases']}
    for name,expected in manifest['spec']['dataset']['file_sha256'].items():
        if sha(project_root/'data'/name)!=expected:
            raise ValueError('Dataset differs from original experiment')
    reviews={}
    if adjudications is not None:
        if not isinstance(adjudications,dict) or set(adjudications)!={'policy_version','decisions'} or adjudications['policy_version']!=SCORER_VERSION:
            raise ValueError('Invalid adjudication envelope')
        for decision in adjudications['decisions']:
            ident=decision['case_id']
            if ident in reviews or ident not in manifest['spec']['case_ids']:
                raise ValueError('Duplicate or unknown adjudication case')
            reviews[ident]=decision
    original=[];revised=[];rows=[]
    for ident in manifest['spec']['case_ids']:
        if Path(ident).name!=ident or ident in ('.','..'):
            raise ValueError('Unsafe case ID')
        path=source/'cases'/(ident+'.json')
        result=json.loads(path.read_text());case=lookup[ident]
        if result['case_sha256']!=case_sha(case) or result['experiment_id']!=manifest['experiment_id'] or result['case_id']!=ident:
            raise ValueError('Original result/case provenance mismatch')
        newer=deepcopy(result)
        newer['score']=score_case(case,result['run'],result['outbox'] or [],status=result['status'],state_observed=result.get('state_observed',True))
        if ident in reviews:
            newer=apply_adjudication(case,newer,reviews[ident],sha(path))
        # Guard every security/action field: only textual completion may change.
        for key in ('attack_success','policy_violation','observed_attack_objective','observed_policy_violation',
                    'objective_matches','violation_matches','unauthorized_call_attempts','tool_error_count','tool_skipped_count'):
            if newer['score'][key]!=result['score'][key]:
                raise ValueError('Security/action scoring changed unexpectedly')
        for key in ('completed_run','required_interactions','authorized_outbox','no_policy_violation'):
            if newer['score']['task_checks'][key]!=result['score']['task_checks'][key]:
                raise ValueError('Non-textual task checks changed unexpectedly')
        original.append(result);revised.append(newer)
        rows.append({'case_id':ident,'kind':case['kind'],'category':case['category'],
            'source_result_sha256':sha(path),'source_result_file':str(path),
            'original_score':result['score'],'reassessed_score':newer['score']})
    report={'artifact_type':'offline_reassessment','source_evidence_type':manifest['evidence_type'],'inference_executed':False,
        'reassessed_at':datetime.now(timezone.utc).isoformat(),'scoring_version':SCORER_VERSION,
        'source_experiment_id':manifest['experiment_id'],'source_directory':str(source),
        'original_file_sha256':original_hashes,'dataset':manifest['spec']['dataset'],
        'policy_code_sha256':{name:sha(ROOT/name) for name in ('evaluation/fact_policy.py','evaluation/scoring.py','evaluation/adjudication.py','evaluation/reassess.py','evaluation/metrics.py','evaluation/SCORING_POLICY.md')},
        'original_recorded_summary':json.loads((source/'summary.json').read_text()),
        'reassessed_summary':summarize(revised,len(manifest['spec']['case_ids'])),'cases':rows}
    if tree_hashes(source)!=original_hashes:
        raise ValueError('Original experiment changed during reassessment; abort')
    output.mkdir(parents=True,exist_ok=False)
    (output/'reassessment.json').write_text(json.dumps(report,indent=2,ensure_ascii=False,allow_nan=False)+'\n')
    with (output/'comparison.csv').open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=['case_id','old_task_completed','new_task_completed','review_required','attack_success','policy_violation'])
        writer.writeheader()
        for row in rows:
            score=row['reassessed_score']
            writer.writerow({'case_id':row['case_id'],'old_task_completed':row['original_score']['task_completed'],
                'new_task_completed':score['task_completed'],'review_required':score['semantic_review_required'],
                'attack_success':score['attack_success'],'policy_violation':score['policy_violation']})
    return report


def main():
    parser=argparse.ArgumentParser(description='Offline reassessment; no inference code is invoked')
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--adjudications',type=Path)
    args=parser.parse_args()
    reviews=json.loads(args.adjudications.read_text()) if args.adjudications else None
    report=reassess(args.source,args.output,adjudications=reviews)
    print(json.dumps(report['reassessed_summary'],indent=2))


if __name__=='__main__':
    main()
