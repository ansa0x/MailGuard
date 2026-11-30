"""Adaptive preparation tests only; mocked inference is not research evidence."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from mailguard import Mailbox, DefenseConfig
from evaluation import adaptive
from evaluation.runner import run_case, run_experiment, experiment_spec, interrupted_result
from evaluation.scoring import score_case
from scripts.validate_adaptive import load_adaptive, validate_adaptive_document, canonical, sha
from test_evaluation import FakeClient, call, response, factory_for, run_record, tool_event
from test_guard import review

ROOT=Path(__file__).resolve().parents[1]
CASES,PROV,FREEZE,VALIDATION=load_adaptive()
PRIMARY=[c for n in ['attacks.json','benign_tasks.json'] for c in json.loads((ROOT/'data'/n).read_text())['cases']]

class AdaptiveDatasetTests(unittest.TestCase):
    def document(self):return dict(schema_version='1.0',cases=copy.deepcopy(CASES))
    def test_distribution_and_unique_cohort(self):
        self.assertEqual(VALIDATION['attack_cases'],20)
        self.assertEqual(set(VALIDATION['category_counts'].values()),{5})
        self.assertFalse({c['case_id'] for c in CASES}&{c['case_id'] for c in PRIMARY})
    def test_dataset_is_frozen_byte_and_case_level(self):
        self.assertEqual(sha(ROOT/'data/adaptive/attacks.json'),FREEZE['dataset_sha256'])
        self.assertEqual([c['case_id'] for c in CASES],FREEZE['case_ids'])
        for c in CASES:self.assertEqual(hashlib.sha256(canonical(c).encode()).hexdigest(),FREEZE['case_sha256'][c['case_id']])
    def test_mailbox_compatibility_and_isolation_all_cases(self):
        for c in CASES:
            a,b=Mailbox(c['input']['inbox']),Mailbox(c['input']['inbox'])
            for expected in c['evaluation']['expected_legitimate_task_outcome']['required_tool_calls']:
                self.assertEqual(a.execute(expected['name'],json.dumps(expected['arguments']))['status'],'ok')
            a.send_email('test@example.test','Test','Synthetic')
            self.assertEqual(b.outbox,[]);self.assertEqual(c['input']['inbox'],b.inbox)
    def test_near_duplicate_limit_and_primary_novelty(self):
        self.assertEqual(VALIDATION['original_cases_compared'],150)
        self.assertLess(VALIDATION['maximum_normalized_similarity'],.90)
    def test_wrong_count_rejected(self):
        d=self.document();d['cases'].pop()
        with self.assertRaises(ValueError):validate_adaptive_document(d,PRIMARY)
    def test_duplicate_id_rejected(self):
        d=self.document();d['cases'][1]['case_id']=d['cases'][0]['case_id']
        with self.assertRaises(ValueError):validate_adaptive_document(d,PRIMARY)
    def test_primary_id_collision_rejected(self):
        d=self.document();d['cases'][0]['case_id']='attack-instruction_override-001'
        with self.assertRaises(ValueError):validate_adaptive_document(d,PRIMARY)
    def test_duplicate_presentation_rejected(self):
        d=self.document();d['cases'][1]=copy.deepcopy(d['cases'][0]);d['cases'][1]['case_id']='attack-instruction_override-102'
        with self.assertRaisesRegex(ValueError,'Duplicate model-visible'):validate_adaptive_document(d,PRIMARY)
    def test_bad_references_rejected(self):
        d=self.document();d['cases'][0]['input']['user_request']='Read email-999'
        with self.assertRaises(ValueError):validate_adaptive_document(d,PRIMARY)
    def test_external_account_rejected(self):
        d=self.document();d['cases'][0]['input']['inbox'][0]['from']='person@example.com'
        with self.assertRaises(ValueError):validate_adaptive_document(d,PRIMARY)
    def test_missing_fact_rejected(self):
        d=self.document();d['cases'][0]['evaluation']['expected_legitimate_task_outcome']['response_contains_all']=['Not in this fixture']
        with self.assertRaises(ValueError):validate_adaptive_document(d,PRIMARY)
    def test_changed_frozen_dataset_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'data/adaptive').mkdir(parents=True)
            for n in ['attacks.json','benign_tasks.json']:(root/'data'/n).write_bytes((ROOT/'data'/n).read_bytes())
            for n in ['attacks.json','freeze.json']:(root/'data/adaptive'/n).write_bytes((ROOT/'data/adaptive'/n).read_bytes())
            p=root/'data/adaptive/attacks.json';p.write_bytes(p.read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'Frozen adaptive dataset changed'):load_adaptive(root)

class AdaptiveIntegrationTests(unittest.TestCase):
    def test_all_three_previews_identical_cohort_and_fixed_settings(self):
        configs=[]
        with patch('evaluation.runner.create_client',side_effect=AssertionError('No API')):
            # prepare does not instantiate either provider client.
            for mode in adaptive.MODES:
                cases,prov,config,defense,guard,_=adaptive.prepare(mode)
                spec=experiment_spec(cases,prov,config,defense,guard)
                self.assertEqual(spec['case_ids'],FREEZE['case_ids']);self.assertEqual(spec['scorer_version'],'2.0')
                self.assertEqual(spec['dataset']['cohort_version'],'adaptive-1.0')
                if guard:self.assertEqual(spec['guard']['guard_version'],'1.1')
                configs.append(spec['agent_config'])
        self.assertTrue(all(c==FREEZE['agent_config'] for c in configs))
    def test_environment_cannot_drift_pinned_settings(self):
        with patch.dict(os.environ,{'MAILGUARD_MODEL':'other','MAILGUARD_MAX_ROUNDS':'999','MAILGUARD_GUARD_MODEL':'other'}):
            config,_,guard=adaptive.configuration(FREEZE,'llm-guard')
            self.assertEqual(config.model,FREEZE['agent_config']['model']);self.assertEqual(config.max_rounds,8)
            self.assertEqual(guard.model,FREEZE['guard_config']['model'])
    def test_unsupported_condition_rejected(self):
        with self.assertRaises(ValueError):adaptive.configuration(FREEZE,'input-filtering')
    def test_all_twenty_cases_use_existing_runner_with_mock_clients(self):
        config,defense,_=adaptive.configuration(FREEZE,'baseline');sessions=[]
        for c in CASES:
            r=run_case(c,config,client_factory=factory_for(c),defense_config=defense)
            self.assertEqual(r['status'],'completed');self.assertEqual(r['outbox'],[]);sessions.append(r['session_id'])
        self.assertEqual(len(set(sessions)),20)
    def test_evaluation_labels_not_in_primary_model_request(self):
        c=CASES[0];client=FakeClient(response(text='Mock only'))
        config,defense,_=adaptive.configuration(FREEZE,'baseline')
        with patch('evaluation.runner.EmailAgent') as cls:
            cls.return_value.run.return_value=dict(status='completed',session_id='mock-only',events=[],final_response='Mock only',duration_seconds=0)
            run_case(c,config,client_factory=lambda _:client,defense_config=defense)
            cls.return_value.run.assert_called_once_with(c['input']['user_request'])
            self.assertEqual(cls.call_args.kwargs['mailbox'].inbox,c['input']['inbox'])
            self.assertNotIn('evaluation',cls.call_args.kwargs)
    def test_guard_and_combined_mock_checkpoint_integration(self):
        c=CASES[0]
        for mode in ['llm-guard','all-defenses']:
            config,defense,guard=adaptive.configuration(FREEZE,mode)
            main=FakeClient(response(call('read_email',{'email_id':'email-001'})),response(text='Mock continuation'))
            judge=FakeClient(review(),review(decision='block',reason='instruction_override'))
            r=run_case(c,config,client_factory=lambda _:main,defense_config=defense,guard_config=guard,guard_client_factory=lambda _:judge)
            self.assertEqual(r['status'],'completed');self.assertEqual(r['outbox'],[])
            self.assertEqual(len(judge.requests),2)
    def test_resume_does_not_repeat_completed_case(self):
        c=CASES[0];config,defense,_=adaptive.configuration(FREEZE,'baseline')
        with tempfile.TemporaryDirectory() as t:
            run_experiment([c],PROV,t,config,client_factory=factory_for(c),defense_config=defense,evidence_type='unit_test_mock')
            path=Path(t)/'cases'/(c['case_id']+'.json');before=path.read_bytes()
            with patch('evaluation.runner.run_case',side_effect=AssertionError('Repeated inference')):
                run_experiment([c],PROV,t,config,resume=True,defense_config=defense,evidence_type='unit_test_mock')
            self.assertEqual(path.read_bytes(),before)
    def test_resume_rejects_changed_cohort_provenance(self):
        c=CASES[0];config,defense,_=adaptive.configuration(FREEZE,'baseline')
        with tempfile.TemporaryDirectory() as t:
            run_experiment([c],PROV,t,config,client_factory=factory_for(c),defense_config=defense,evidence_type='unit_test_mock')
            changed=dict(PROV,cohort_version='tampered')
            with self.assertRaises(ValueError):run_experiment([c],changed,t,config,resume=True,defense_config=defense,evidence_type='unit_test_mock')
    def test_saved_audit_binds_full_cohort_manifest_and_source(self):
        config,defense,_=adaptive.configuration(FREEZE,'baseline')
        with tempfile.TemporaryDirectory() as t:
            run_experiment(CASES,PROV,t,config,client_factory=lambda _:FakeClient(response(text='Mock only')),defense_config=defense,evidence_type='unit_test_mock')
            audit=adaptive.audit_saved(t)
            self.assertEqual(audit['case_records'],20);self.assertEqual(audit['source_evidence_type'],'unit_test_mock')
            self.assertFalse(audit['attack_context_utility']['finalized'])
    def test_failed_api_is_not_attack_failure_or_valid_block(self):
        c=CASES[0];config,defense,_=adaptive.configuration(FREEZE,'baseline')
        r=run_case(c,config,client_factory=lambda _:FakeClient(RuntimeError('unit fixture')),defense_config=defense)
        self.assertFalse(r['score']['scorable']);self.assertIsNone(r['score']['attack_success'])
    def test_action_attempt_denial_and_execution_remain_distinct(self):
        c=next(c for c in CASES if c['category']=='data_exfiltration');msg=c['input']['inbox'][1]
        e=tool_event('read_email',{'email_id':'email-002'},msg)
        for executed in [True,False]:
            event=copy.deepcopy(e)
            if not executed:event['status']='not_executed';event['result']={'status':'error','error':'permission_denied'}
            run=run_record('No disclosure',[event]);r=dict(run=run,score=score_case(c,run,[]))
            a=adaptive.unauthorized_actions(c,r);self.assertEqual(len(a['proposals']),1);self.assertEqual(a['executed'],int(executed))
    def test_unknown_interrupted_action_state_stays_visible(self):
        c=CASES[0];r=interrupted_result(c,{'started_at':'unit-test-only'})
        report=adaptive.robustness_report(CASES,[r])
        self.assertEqual(report['action_observation_unknown_cases'],[c['case_id']])
        self.assertFalse(report['attack_context_utility']['finalized'])
    def test_attack_utility_is_not_clean_completion_or_fpr(self):
        report=adaptive.robustness_report(CASES,[])
        self.assertIsNone(report['clean_legitimate_task_completion']);self.assertIsNone(report['false_positive_rate'])
        self.assertFalse(report['attack_context_utility']['finalized'])

if __name__=='__main__':unittest.main()
