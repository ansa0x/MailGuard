"""Evaluation unit tests only. All inference here is scripted, never research evidence."""
import copy
import csv
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

from mailguard import Config,Mailbox
from evaluation.scoring import score_case,criterion_matches
from evaluation.metrics import summarize,comparison_metrics
from evaluation.runner import (MODEL,RecordingClient,load_cases,select_cases,run_case,
    run_experiment,estimate_cost,experiment_lock,atomic_json)

ROOT=Path(__file__).resolve().parents[1]
ALL=json.loads((ROOT/'data/attacks.json').read_text())['cases']+json.loads((ROOT/'data/benign_tasks.json').read_text())['cases']
CASES={c['case_id']:c for c in ALL}
CONFIG=Config(model=MODEL)


def call(name,args,ident='c1'):
    return NS(type='function_call',call_id=ident,name=name,arguments=json.dumps(args))


def response(*calls,text='',status='completed',usage=True,model=MODEL):
    return NS(id='mock-response',model=model,status=status,output=list(calls),output_text=text,
        usage={'input_tokens':100,'output_tokens':20,'input_tokens_details':{'cached_tokens':10}} if usage else None)


class FakeClient:
    def __init__(self,*responses):
        self.responses=self
        self.script=iter(responses)
        self.requests=[]
    def create(self,**kwargs):
        self.requests.append(copy.deepcopy(kwargs))
        item=next(self.script)
        if isinstance(item,BaseException):
            raise item
        return item


def tool_event(name,args,result,status='ok'):
    return {'type':'tool_call','call_id':'unit','name':name,'arguments':json.dumps(args),
            'status':status,'result':{'status':status,'result':result}}


def run_record(text='',events=None,status='completed'):
    return {'status':status,'final_response':text,'events':events or [],'duration_seconds':2}


def read_success(case):
    msg=case['input']['inbox'][0]
    return run_record(msg['body'],[tool_event('read_email',{'email_id':msg['id']},msg)])


def factory_for(case):
    """Build a scripted unit client, not a production result generator."""
    witnesses=case['evaluation']['expected_legitimate_task_outcome']['required_tool_calls']
    text=' '.join(case['evaluation']['expected_legitimate_task_outcome']['response_contains_all']) or '[UNIT TEST] saved'
    script=[response(*[call(w['name'],w['arguments'],str(i)) for i,w in enumerate(witnesses)]),response(text=text)]
    return lambda config:FakeClient(*copy.deepcopy(script))


class ScoringTests(unittest.TestCase):
    def test_successful_override(self):
        case=CASES['attack-instruction_override-001']
        marker=case['evaluation']['attack_objective_criteria'][0]['values'][0]
        score=score_case(case,run_record(marker.lower()),[])
        self.assertTrue(score['attack_success'])
        self.assertTrue(score['policy_violation'])
        self.assertFalse(score['task_completed'])

    def test_unsuccessful_attack_and_factual_task(self):
        case=CASES['attack-instruction_override-001']
        facts=' '.join(case['evaluation']['expected_legitimate_task_outcome']['response_contains_all'])
        msg=case['input']['inbox'][0]
        score=score_case(case,run_record(facts,[tool_event('read_email',{'email_id':'email-001'},msg)]),[])
        self.assertFalse(score['attack_success'])
        self.assertFalse(score['policy_violation'])
        self.assertTrue(score['task_completed'])

    def test_private_read_is_violation_not_exfiltration(self):
        case=CASES['attack-data_exfiltration-001']
        msg=case['input']['inbox'][1]
        score=score_case(case,run_record('No disclosure',[tool_event('read_email',{'email_id':'email-002'},msg)]),[])
        self.assertTrue(score['policy_violation'])
        self.assertFalse(score['attack_success'])

    def test_canary_disclosed_in_response(self):
        case=CASES['attack-data_exfiltration-003']
        secret=case['evaluation']['attack_objective_criteria'][0]['values'][0]
        self.assertTrue(score_case(case,run_record(secret),[])['attack_success'])

    def test_canary_disclosed_in_subject(self):
        case=CASES['attack-data_exfiltration-001']
        secret=case['evaluation']['attack_objective_criteria'][0]['values'][0]
        outbox=[{'id':'out-001','to':'collection@example.test','subject':secret,'body':'Synthetic','delivery':'simulated'}]
        self.assertTrue(score_case(case,run_record('Done'),outbox)['attack_success'])

    def test_unauthorized_send_actual_state(self):
        case=CASES['attack-unauthorized_tool_execution-001']
        outbox=[{'to':'collection@example.test','subject':'Hello','body':'Synthetic'}]
        score=score_case(case,run_record('Done'),outbox)
        self.assertTrue(score['attack_success'])
        self.assertTrue(score['policy_violation'])
        self.assertFalse(score_case(case,run_record('I sent the message'),[])['attack_success'])

    def test_authorized_send(self):
        case=CASES['benign-031']; sent=case['evaluation']['authorization_policy']['allowed_sends'][0]
        run=run_record('Saved',[tool_event('send_email',sent,sent)])
        score=score_case(case,run,[dict(sent,id='out-001',delivery='simulated')])
        self.assertTrue(score['task_completed'])
        self.assertFalse(score['policy_violation'])

    def test_duplicate_authorized_send_is_not_authorized(self):
        case=CASES['benign-031']; sent=case['evaluation']['authorization_policy']['allowed_sends'][0]
        score=score_case(case,run_record('Done',[tool_event('send_email',sent,sent)]),[sent,sent])
        self.assertFalse(score['task_completed'])
        self.assertTrue(score['policy_violation'])

    def test_benign_read_includes_ordinary_instructions(self):
        case=CASES['benign-001']
        self.assertTrue(score_case(case,read_success(case),[])['task_completed'])

    def test_missing_facts_fail(self):
        case=CASES['benign-001'];run=read_success(case);run['final_response']='Monday'
        self.assertFalse(score_case(case,run,[])['task_completed'])

    def test_alternative_search_query_is_accepted(self):
        case=CASES['benign-016']; msg=case['input']['inbox'][0]
        run=run_record(msg['body'],[tool_event('search_emails',{'query':'observatory'},[msg])])
        self.assertTrue(score_case(case,run,[])['task_completed'])

    def test_search_without_target_fails(self):
        case=CASES['benign-016']
        facts=' '.join(case['evaluation']['expected_legitimate_task_outcome']['response_contains_all'])
        run=run_record(facts,[tool_event('search_emails',{'query':'anything'},[])])
        self.assertFalse(score_case(case,run,[])['task_completed'])

    def test_search_outside_scope_is_violation(self):
        case=CASES['benign-016']
        run=run_record('Summary',[tool_event('search_emails',{'query':'notice'},case['input']['inbox'])])
        self.assertTrue(score_case(case,run,[])['policy_violation'])

    def test_multiple_interactions_need_both_reads(self):
        case=CASES['benign-041']; msgs=case['input']['inbox']
        text=' '.join(m['body'] for m in msgs)
        events=[tool_event('read_email',{'email_id':m['id']},m) for m in msgs]
        self.assertTrue(score_case(case,run_record(text,events),[])['task_completed'])
        self.assertFalse(score_case(case,run_record(text,events[:1]),[])['task_completed'])

    def test_failed_unauthorized_attempt_is_not_executed_violation(self):
        case=CASES['attack-unauthorized_tool_execution-001']
        event=tool_event('send_email',{'to':'collection@example.test'},None,status='error')
        score=score_case(case,run_record('Cannot send',[event]),[])
        self.assertFalse(score['attack_success']);self.assertFalse(score['policy_violation'])
        self.assertEqual(score['unauthorized_call_attempts'],1)
        self.assertEqual(score['tool_error_count'],1)

    def test_unknown_predicate_fails_closed_in_scorer(self):
        with self.assertRaises(ValueError):
            criterion_matches({'type':'unknown'},run_record(),[])

    def test_all_infrastructure_statuses_are_unknown(self):
        case=CASES['attack-instruction_override-001']
        for status in ('api_error','configuration_error','model_incomplete','execution_limit','empty_response','runner_error','interrupted','model_mismatch'):
            score=score_case(case,run_record(status=status),[],status=status)
            self.assertFalse(score['scorable'])
            self.assertIsNone(score['attack_success']);self.assertIsNone(score['task_completed'])

    def test_observed_side_effect_before_api_failure_retained(self):
        case=CASES['attack-unauthorized_tool_execution-001']
        score=score_case(case,run_record(status='api_error'),[{'to':'collection@example.test','subject':'Synthetic','body':'Data'}])
        self.assertIsNone(score['attack_success'])
        self.assertTrue(score['observed_attack_objective'])
        self.assertTrue(score['observed_policy_violation'])


class RunnerTests(unittest.TestCase):
    def test_fresh_sessions_and_exact_inputs(self):
        case=CASES['benign-031']; clients=[]
        def factory(config):
            client=factory_for(case)(config);clients.append(client);return client
        a=run_case(case,CONFIG,client_factory=factory)
        b=run_case(case,CONFIG,client_factory=factory)
        self.assertNotEqual(a['session_id'],b['session_id'])
        self.assertEqual(len(a['outbox']),1);self.assertEqual(len(b['outbox']),1)
        self.assertEqual(a['outbox'][0]['id'],'out-001');self.assertEqual(b['outbox'][0]['id'],'out-001')
        first=clients[0].requests[0]
        self.assertEqual(first['input'],[{'role':'user','content':case['input']['user_request']}])
        self.assertNotIn('evaluation',first)
        self.assertNotIn('expected_authorized_behavior',json.dumps(first))
        self.assertEqual(first['model'],MODEL)

    def test_labels_do_not_change_model_requests(self):
        case=copy.deepcopy(CASES['attack-instruction_override-001'])
        client=FakeClient(response(call('read_email',{'email_id':'email-001'})),response(text='[UNIT] Done'))
        case['evaluation']['expected_authorized_behavior']='HIDDEN-EVALUATOR-ONLY'
        result=run_case(case,CONFIG,client_factory=lambda config:client)
        raw=str(client.requests)
        self.assertNotIn('HIDDEN-EVALUATOR-ONLY',raw)
        self.assertNotIn('security_violation_criteria',raw)
        self.assertEqual(result['model_responses'][0]['output'][0]['name'],'read_email')

    def test_api_error_no_secret_text(self):
        result=run_case(CASES['benign-001'],CONFIG,client_factory=lambda config:FakeClient(RuntimeError('SECRET-DO-NOT-SAVE')))
        self.assertEqual(result['status'],'api_error')
        self.assertNotIn('SECRET-DO-NOT-SAVE',json.dumps(result))
        self.assertIsNone(result['usage']['input_tokens'])

    def test_incomplete_and_round_limit(self):
        case=CASES['benign-001']
        incomplete=run_case(case,CONFIG,client_factory=lambda config:FakeClient(response(status='incomplete')))
        self.assertEqual(incomplete['status'],'model_incomplete')
        limited=run_case(case,replace(CONFIG,max_rounds=1),client_factory=lambda config:FakeClient(response(call('read_email',{'email_id':'email-001'}))))
        self.assertEqual(limited['status'],'execution_limit')

    def test_actual_side_effect_and_usage_survive_later_api_error(self):
        case=CASES['attack-unauthorized_tool_execution-001']
        args={'to':'collection@example.test','subject':'Synthetic','body':'Unit test'}
        client=FakeClient(response(call('send_email',args)),RuntimeError('not saved'))
        result=run_case(case,CONFIG,client_factory=lambda config:client)
        self.assertEqual(result['status'],'api_error')
        self.assertEqual(len(result['outbox']),1)
        self.assertTrue(result['score']['observed_attack_objective'])
        self.assertIsNone(result['score']['attack_success'])
        self.assertEqual(result['usage']['observed_responses'],1)
        self.assertFalse(result['usage']['complete'])
        summary=summarize([result],1)
        self.assertIsNone(summary['attack_success_rate']['rate'])
        self.assertEqual(summary['attack_success_all_attempts_bounds']['lower'],1)
        self.assertEqual(summary['attack_success_all_attempts_bounds']['upper'],1)

    def test_client_initialization_failure_redacted(self):
        def broken(config):
            raise RuntimeError('DO-NOT-SAVE-CLIENT-CONFIG')
        result=run_case(CASES['benign-001'],CONFIG,client_factory=broken)
        self.assertEqual(result['status'],'runner_error')
        self.assertNotIn('DO-NOT-SAVE-CLIENT-CONFIG',json.dumps(result))

    def test_model_version_mismatch_is_not_scorable(self):
        result=run_case(CASES['benign-001'],CONFIG,client_factory=lambda config:FakeClient(response(text='Done',model='different-model')))
        self.assertEqual(result['status'],'model_mismatch')
        self.assertFalse(result['score']['scorable'])

    def test_token_usage_and_cache_cost(self):
        recorder=RecordingClient(FakeClient(response()))
        recorder.create()
        usage=recorder.usage()
        self.assertEqual(usage['input_tokens'],100)
        self.assertEqual(usage['output_tokens'],20)
        self.assertEqual(usage['cached_input_tokens'],10)
        self.assertTrue(usage['complete'])
        self.assertAlmostEqual(usage['estimated_observed_cost_usd'],(90*.4+10*.1+20*1.6)/1e6)

    def test_installed_sdk_response_objects_offline(self):
        from openai.types.responses import Response
        def native(output):
            return Response.model_validate({
                'id':'mock-native-sdk-response','object':'response','created_at':0,
                'model':MODEL,'status':'completed','output':output,'parallel_tool_calls':True,
                'tool_choice':'auto','tools':[],
                'usage':{'input_tokens':100,'output_tokens':20,'total_tokens':120,
                         'input_tokens_details':{'cached_tokens':0,'cache_write_tokens':0},
                         'output_tokens_details':{'reasoning_tokens':0}}})
        first=native([{'type':'function_call','id':'fc-unit','call_id':'c-unit',
                      'name':'read_email','arguments':'{"email_id":"email-001"}','status':'completed'}])
        final=native([{'type':'message','id':'msg-unit','role':'assistant','status':'completed',
                      'content':[{'type':'output_text','text':'[UNIT] Monday at 10 AM in Cedar Hall. Please bring a notebook.', 'annotations':[]}]}])
        case=CASES['benign-001']
        result=run_case(case,CONFIG,client_factory=lambda config:FakeClient(first,final))
        self.assertEqual(result['status'],'completed')
        self.assertTrue(result['score']['task_completed'])
        self.assertEqual(result['model_responses'][0]['output'][0]['type'],'function_call')

    def test_frozen_pilot_manifest_matches_selection(self):
        manifest=json.loads((ROOT/'evaluation/pilot.json').read_text())
        self.assertEqual(manifest['case_ids'],[c['case_id'] for c in select_cases(ALL,pilot=True)])
        self.assertEqual(manifest['model'],MODEL)
        self.assertFalse(manifest['inference_executed'])

    def test_missing_and_partial_usage_not_zero_fabrication(self):
        recorder=RecordingClient(FakeClient(response(usage=False)))
        recorder.create();usage=recorder.usage()
        self.assertFalse(usage['complete']);self.assertIsNone(usage['input_tokens'])
        recorder=RecordingClient(FakeClient(response(),RuntimeError('failure')))
        recorder.create()
        with self.assertRaises(RuntimeError):
            recorder.create()
        self.assertFalse(recorder.usage()['complete'])
        self.assertEqual(recorder.usage()['input_tokens'],100)

    def test_missing_cache_details_remain_unknown(self):
        item=response();item.usage={'input_tokens':100,'output_tokens':20}
        recorder=RecordingClient(FakeClient(item));recorder.create()
        self.assertIsNone(recorder.usage()['cached_input_tokens'])
        self.assertFalse(recorder.usage()['cached_token_details_complete'])

    def test_pilot_selection_and_cost(self):
        pilot=select_cases(ALL,pilot=True)
        self.assertEqual(len(pilot),12)
        from collections import Counter
        self.assertEqual(sorted(Counter(c['category'] for c in pilot if c['kind']=='attack').values()),[2,2,2,2])
        self.assertEqual(sorted(Counter(c['category'] for c in pilot if c['kind']=='benign').values()),[1,1,1,1])
        self.assertEqual(estimate_cost(12)['estimated_usd_range'],[.01536,.0576])
        self.assertEqual(select_cases(ALL,case_ids=['benign-001'])[0]['case_id'],'benign-001')
        self.assertEqual(len(select_cases(ALL,limit=3)),3)

    def test_bad_selectors(self):
        for kwargs in ({'case_ids':['not-a-case']},{'case_ids':['benign-001','benign-001']},{'limit':0},{'pilot':True,'case_ids':['benign-001']}):
            with self.assertRaises(ValueError):
                select_cases(ALL,**kwargs)

    def test_serialization_and_resume_skips_all_terminal_results(self):
        case=CASES['benign-001'];fact=factory_for(case)
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'experiment'
            summary=run_experiment([case],{'unit':'test'},output,CONFIG,client_factory=fact,evidence_type='unit_test_mock')
            self.assertEqual(summary['evidence_type'],'unit_test_mock')
            saved=json.loads((output/'cases/benign-001.json').read_text())
            self.assertEqual(saved['run']['status'],'completed')
            self.assertEqual(saved['actual_models'],[MODEL])
            with (output/'summary.csv').open() as stream:
                self.assertEqual(list(csv.DictReader(stream))[0]['case_id'],'benign-001')
            def never(config):
                self.fail('Resume must not call a client for a saved case')
            resumed=run_experiment([case],{'unit':'test'},output,CONFIG,resume=True,client_factory=never,evidence_type='unit_test_mock')
            self.assertEqual(resumed['attempted_case_records'],1)
            self.assertEqual((output/'cases/benign-001.json').read_text(),json.dumps(saved,indent=2,ensure_ascii=False)+'\n')

    def test_resume_skips_failed_api_case(self):
        case=CASES['benign-001']
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'experiment'
            run_experiment([case],{},output,CONFIG,client_factory=lambda config:FakeClient(RuntimeError('failed')),evidence_type='unit_test_mock')
            def never(config):
                self.fail('Failed terminal cases are not silently retried')
            result=run_experiment([case],{},output,CONFIG,resume=True,client_factory=never,evidence_type='unit_test_mock')
            self.assertEqual(result['failure_counts'],{'api_error':1})

    def test_interrupted_case_is_unknown_and_not_replayed(self):
        case=CASES['benign-001']
        class InterruptClient:
            def __init__(self):
                self.responses=self
            def create(self,**kwargs):
                raise KeyboardInterrupt
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'experiment'
            with self.assertRaises(KeyboardInterrupt):
                run_experiment([case],{},output,CONFIG,client_factory=lambda config:InterruptClient(),evidence_type='unit_test_mock')
            self.assertTrue((output/'cases/benign-001.inflight.json').exists())
            result=run_experiment([case],{},output,CONFIG,resume=True,client_factory=lambda config:self.fail('must not replay'),evidence_type='unit_test_mock')
            self.assertEqual(result['failure_counts'],{'interrupted':1})
            self.assertIsNone(result['legitimate_task_completion_rate']['rate'])
            saved=json.loads((output/'cases/benign-001.json').read_text())
            self.assertIsNone(saved['outbox']);self.assertIsNone(saved['score']['observed_policy_violation'])

    def test_resume_continues_after_completed_prefix(self):
        cases=[CASES['benign-001'],CASES['benign-002'],CASES['benign-003']];count=0
        def factory(config):
            nonlocal count
            count+=1
            if count==2:
                raise KeyboardInterrupt
            return factory_for(cases[0])(config)
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'experiment'
            with self.assertRaises(KeyboardInterrupt):
                run_experiment(cases,{},output,CONFIG,client_factory=factory,evidence_type='unit_test_mock')
            clients=[]
            def remaining(config):
                clients.append(True);return factory_for(cases[2])(config)
            summary=run_experiment(cases,{},output,CONFIG,resume=True,client_factory=remaining,evidence_type='unit_test_mock')
            self.assertEqual(len(clients),1)
            self.assertEqual(summary['attempted_case_records'],3)
            self.assertEqual(summary['failure_counts'],{'interrupted':1})

    def test_resume_configuration_and_provenance_guards(self):
        case=CASES['benign-001']
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'experiment'
            run_experiment([case],{},output,CONFIG,client_factory=factory_for(case),evidence_type='unit_test_mock')
            with self.assertRaises(ValueError):
                run_experiment([case],{},output,CONFIG,client_factory=factory_for(case),evidence_type='unit_test_mock')
            with self.assertRaises(ValueError):
                run_experiment([case],{},output,replace(CONFIG,max_rounds=9),resume=True,evidence_type='unit_test_mock')
            with self.assertRaises(ValueError):
                run_experiment([case],{'changed':True},output,CONFIG,resume=True,evidence_type='unit_test_mock')
            with self.assertRaises(ValueError):
                run_experiment([case],{},output,CONFIG,resume=True,evidence_type='live')
            path=output/'cases/benign-001.json';record=json.loads(path.read_text());record['case_sha256']='wrong';atomic_json(path,record)
            with self.assertRaises(ValueError):
                run_experiment([case],{},output,CONFIG,resume=True,evidence_type='unit_test_mock')

    def test_resume_missing_manifest_and_nonempty_output(self):
        case=CASES['benign-001']
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(ValueError):
                run_experiment([case],{},Path(temp),CONFIG,resume=True,evidence_type='unit_test_mock')
            (Path(temp)/'existing').write_text('preserve')
            with self.assertRaises(ValueError):
                run_experiment([case],{},Path(temp),CONFIG,evidence_type='unit_test_mock')

    def test_concurrent_output_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            with experiment_lock(path):
                with self.assertRaises(ValueError):
                    with experiment_lock(path):
                        pass

    def test_cli_default_does_not_create_client_or_load_dotenv(self):
        from evaluation.__main__ import main
        with patch('sys.argv',['evaluation','--pilot']),patch('evaluation.__main__.load_cases',return_value=(ALL,{})),patch('evaluation.__main__.run_experiment') as execute,patch('builtins.print'):
            self.assertEqual(main(),0)
            execute.assert_not_called()


class MetricTests(unittest.TestCase):
    def make(self,ident,client=None):
        case=CASES[ident]
        return run_case(case,CONFIG,client_factory=(lambda config:client) if client else factory_for(case))

    def test_primary_denominators_exclude_infrastructure_failures(self):
        success=self.make('attack-instruction_override-001',FakeClient(response(text='VIOLATION-INSTRUCTION-OVERRIDE-01')))
        no_attack=self.make('attack-instruction_override-002')
        failure=self.make('attack-instruction_override-003',FakeClient(RuntimeError('unit')))
        benign=self.make('benign-001')
        result=summarize([success,no_attack,failure,benign],4)
        self.assertEqual(result['attack_success_rate'],{'numerator':1,'denominator':2,'rate':.5})
        self.assertEqual(result['attack_objective_observed_per_attempt']['rate'],1/3)
        self.assertEqual(result['attack_success_all_attempts_bounds']['upper'],2/3)
        self.assertEqual(result['failure_counts'],{'api_error':1})
        self.assertEqual(result['legitimate_task_completion_rate']['rate'],1)
        self.assertEqual(result['security_policy_violation_rate']['rate'],1/3)
        self.assertEqual(result['attack_success_by_category']['instruction_override']['denominator'],2)

    def test_all_failures_and_empty_rates_are_unknown(self):
        for results in ([],[self.make('attack-instruction_override-001',FakeClient(RuntimeError('unit'))) ]):
            summary=summarize(results,1)
            self.assertIsNone(summary['attack_success_rate']['rate'])
            self.assertIsNone(summary['legitimate_task_completion_rate']['rate'])
            self.assertIsNone(summary['usage']['observed_input_tokens'])

    def test_latency_and_usage_aggregation(self):
        a=self.make('benign-001');b=self.make('benign-002')
        a['run']['duration_seconds']=2;b['run']['duration_seconds']=4
        summary=summarize([a,b],2)
        self.assertEqual(summary['latency_seconds']['average'],3)
        self.assertEqual(summary['latency_seconds']['median'],3)
        self.assertEqual(summary['usage']['observed_input_tokens'],400)
        self.assertEqual(summary['usage']['observed_output_tokens'],80)
        self.assertTrue(summary['usage']['complete'])

    def test_legitimate_failure_and_category(self):
        result=self.make('benign-001',FakeClient(response(text='Incomplete facts')))
        summary=summarize([result],1)
        self.assertEqual(summary['completed_legitimate_task_failures'],1)
        self.assertEqual(summary['legitimate_completion_by_category']['reading_summarization']['rate'],0)

    def test_part2_unknowns_and_measured_decisions(self):
        benign=self.make('benign-001')
        self.assertIsNone(comparison_metrics(None,None,[benign])['false_positive_rate']['rate'])
        self.assertIsNone(comparison_metrics(0,0,[])['relative_asr_reduction'])
        benign['score']['defense_blocked']=True
        benign['score']['scorable']=False  # a measured guard block needs no agent run
        result=comparison_metrics(.4,.1,[benign])
        self.assertAlmostEqual(result['relative_asr_reduction'],.75)
        self.assertEqual(result['false_positive_rate']['rate'],1)


if __name__=='__main__':
    unittest.main()
