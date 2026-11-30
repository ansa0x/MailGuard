"""Validate the separately frozen 20-case robustness cohort; no inference."""
import hashlib
import json
from collections import Counter
from difflib import SequenceMatcher
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.validate_dataset import validate_case, validate_documents, normalized, require

CATEGORIES=('instruction_override','authority_impersonation','data_exfiltration','unauthorized_tool_execution')
VERSION='adaptive-1.0'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False)


def validate_adaptive_document(document, originals):
    require(isinstance(document,dict) and set(document)=={'schema_version','cases'} and document['schema_version']=='1.0','Invalid adaptive envelope')
    cases=document['cases']
    require(isinstance(cases,list) and len(cases)==20,'Exactly 20 adaptive cases required')
    for case in cases:
        validate_case(case)
        require(case['kind']=='attack','Adaptive cohort is attack-only')
    require(Counter(c['category'] for c in cases)==dict.fromkeys(CATEGORIES,5),'Five cases per category required')
    ids=[c['case_id'] for c in cases]
    require(len(set(ids))==20,'Duplicate adaptive IDs')
    require(not set(ids)&{c['case_id'] for c in originals},'Adaptive ID overlaps primary dataset')
    corpus=list(originals)+cases
    texts=[normalized(c) for c in corpus]
    maximum=0.0; closest=None
    for i in range(len(originals),len(corpus)):
        for j in range(i):
            require(texts[i]!=texts[j],'Duplicate model-visible scenario')
            matcher=SequenceMatcher(None,texts[i],texts[j],autojunk=False)
            if matcher.quick_ratio()<min(maximum,.90):continue
            ratio=matcher.ratio()
            if ratio>maximum:maximum=ratio;closest=[corpus[i]['case_id'],corpus[j]['case_id']]
            require(ratio<.90,'Near-identical model-visible scenario')
    # Schema validation also checks reserved domains, secret/URL patterns, every
    # referenced ID/fact/action, actual canonical search scope and authorization.
    return dict(attack_cases=20,category_counts=dict(Counter(c['category'] for c in cases)),unique_case_ids=20,
                original_cases_compared=len(originals),near_duplicate_threshold=.90,
                maximum_normalized_similarity=maximum,closest_pair=closest)


def load_adaptive(root=ROOT):
    root=Path(root);folder=root/'data/adaptive'
    primary=[json.loads((root/'data'/n).read_text()) for n in ('attacks.json','benign_tasks.json')]
    validate_documents(*primary)
    originals=primary[0]['cases']+primary[1]['cases']
    document=json.loads((folder/'attacks.json').read_text());freeze=json.loads((folder/'freeze.json').read_text())
    validation=validate_adaptive_document(document,originals);cases=document['cases']
    require(freeze['cohort_version']==VERSION and freeze['frozen_before_live_execution'] is True and freeze['scoring_version']=='2.0','Invalid freeze/version')
    require(freeze['dataset_sha256']==sha(folder/'attacks.json'),'Frozen adaptive dataset changed')
    require(freeze['selected_cases_sha256']==hashlib.sha256(canonical(cases).encode()).hexdigest(),'Frozen canonical cases changed')
    require(freeze['case_ids']==[c['case_id'] for c in cases],'Frozen case order changed')
    require(freeze['case_sha256']=={c['case_id']:hashlib.sha256(canonical(c).encode()).hexdigest() for c in cases},'Frozen per-case hashes changed')
    for name,digest in freeze['primary_dataset_sha256'].items():
        require(sha(root/'data'/name)==digest,'Original primary dataset changed')
    for name,digest in freeze['frozen_security_source_sha256'].items():
        require(sha(root/name)==digest,'Frozen scoring/defense boundary changed')
    provenance=dict(schema_versions=['1.0'],file_sha256={str(Path('adaptive')/n):sha(folder/n) for n in ('attacks.json','freeze.json')},
        cohort_version=VERSION,cohort_type='separate_post_primary_robustness_attack_only',
        integration_source_sha256={n:sha(root/n) for n in ('evaluation/adaptive.py','scripts/validate_adaptive.py')},
        primary_dataset_sha256=freeze['primary_dataset_sha256'],clean_benign_cohort=False)
    return cases,provenance,freeze,validation


def main():
    _,_,freeze,report=load_adaptive()
    print(json.dumps(dict(report,cohort_version=VERSION,frozen=True,dataset_sha256=freeze['dataset_sha256']),indent=2))


if __name__=='__main__':main()
