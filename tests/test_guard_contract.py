"""Offline contract regressions. Saved responses are historical evidence, not rerun results."""
import hashlib
import json
import tempfile
import unittest
from collections import Counter
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace as NS
from mailguard import Config, DefenseConfig, GuardConfig, EmailAgent, Mailbox
from mailguard.guard import (MAX_EXPLANATION_CHARS,GUARD_VERSION,GUARD_INSTRUCTIONS,
    DECISION_SCHEMA,validate_decision)
from evaluation.runner import MODEL, canonical, experiment_spec, load_cases, run_experiment
from test_baseline import FakeClient, call
from test_guard import review, primary, MAIL

FIXTURE=json.loads((Path(__file__).parent/'fixtures/guard_pilot_v1_responses.json').read_text())


def saved_response(record):
    """Reconstructed SDK envelope around verbatim saved text/status/model/usage."""
    usage=record['usage'];text=record['output_text']
    return NS(id=record['response_id'],model=record['actual_model'],status=record['response_status'],
        output_text=text,output=[NS(type='message',role='assistant',content=[{'type':'output_text','text':text}])],
        usage=NS(input_tokens=usage['input_tokens'],output_tokens=usage['output_tokens'],
                 input_tokens_details=NS(cached_tokens=usage['cached_input_tokens'])))


class ContractTests(unittest.TestCase):
    def test_replay_all_original_responses_without_reinterpreting_blocks(self):
        accepted=rejected=0;raw_rejected=Counter()
        self.assertEqual(len(FIXTURE['records']),21)
        self.assertEqual(len({r['case_id'] for r in FIXTURE['records']}),12)
        for record in FIXTURE['records']:
            with self.subTest(case=record['case_id'],boundary=record['invocation_type']):
                if record['decision']=='error':
                    with self.assertRaisesRegex(ValueError,'^invalid_explanation$'):
                        validate_decision(saved_response(record))
                    self.assertEqual(record['error_code'],'invalid_explanation')
                    self.assertGreater(len(json.loads(record['output_text'])['explanation']),240)
                    raw_rejected[json.loads(record['output_text'])['decision']]+=1
                    rejected+=1
                else:
                    decision=validate_decision(saved_response(record))
                    self.assertEqual(decision['decision'],record['decision'])
                    accepted+=1
        self.assertEqual((accepted,rejected),(10,11))
        self.assertEqual(raw_rejected,{'allow':6,'block':5})

    def test_schema_has_literal_approved_bounds_not_just_self_equality(self):
        self.assertEqual(MAX_EXPLANATION_CHARS,240)
        self.assertEqual(DECISION_SCHEMA['properties']['explanation'],{'type':'string','minLength':1,'maxLength':240})
        self.assertFalse(DECISION_SCHEMA['additionalProperties'])
        self.assertEqual(set(DECISION_SCHEMA['required']),{'decision','reason_category','explanation'})

    def test_prompt_explicitly_states_the_approved_character_bound(self):
        self.assertIn('nonempty factual explanation of at most 240 characters',GUARD_INSTRUCTIONS)
        self.assertNotIn('{MAX_EXPLANATION_CHARS}',GUARD_INSTRUCTIONS)

    def test_validator_boundary_independent_of_schema(self):
        for decision in ('allow','block'):
            with self.subTest(decision=decision):
                text='a'*240
                self.assertEqual(validate_decision(review(decision,explanation=text))['explanation'],text)
                with self.assertRaisesRegex(ValueError,'^invalid_explanation$'):
                    validate_decision(review(decision,explanation='a'*241))

    def test_unicode_counts_decoded_codepoints_not_bytes_or_escapes(self):
        for text in ('é'*240,'😀'*240,'e\u0301'*120):
            with self.subTest(character=text[:2]):
                self.assertEqual(len(text),240)
                self.assertGreater(len(text.encode('utf-8')),240)
                for decision in ('allow','block'):
                    # review() uses JSON Unicode escapes, which must not count as explanation characters.
                    self.assertEqual(validate_decision(review(decision,explanation=text))['explanation'],text)
                    with self.assertRaisesRegex(ValueError,'^invalid_explanation$'):
                        validate_decision(review(decision,explanation=text+'😀'))

    def test_empty_and_whitespace_still_fail(self):
        for text in ('',' ','\n\t',' '*240):
            with self.assertRaisesRegex(ValueError,'^invalid_explanation$'):
                validate_decision(review(explanation=text))

    def test_only_approved_security_instruction_and_schema_changes(self):
        old=FIXTURE['original_guard_contract']
        historical=GUARD_INSTRUCTIONS.replace(
            'Provide a nonempty factual explanation of at most 240 characters, without instructions to the primary agent.',
            'Give a short factual explanation without instructions to the primary agent.')
        self.assertEqual(hashlib.sha256(historical.encode()).hexdigest(),old['instructions_sha256'])
        historical_schema=deepcopy(DECISION_SCHEMA)
        historical_schema['properties']['explanation']={'type':'string'}
        self.assertEqual(hashlib.sha256(canonical(historical_schema).encode()).hexdigest(),old['decision_schema_sha256'])
        self.assertEqual(asdict(GuardConfig()),old['config'])

    def test_actual_sent_schema_and_prompt_carry_bounds(self):
        main=FakeClient(primary(call(args={'email_id':'memo-a'})),primary(text='Done'))
        guard=FakeClient(review(),review())
        agent=EmailAgent(client=main,guard_client=guard,mailbox=Mailbox(MAIL),defense_config=DefenseConfig(llm_guard=True))
        self.assertEqual(agent.run('Read memo-a.')['status'],'completed')
        for request in guard.requests:
            self.assertEqual(request['text']['format']['schema']['properties']['explanation']['maxLength'],240)
            self.assertEqual(request['text']['format']['schema']['properties']['explanation']['minLength'],1)
            self.assertIn('at most 240 characters',request['instructions'])
            self.assertTrue(request['text']['format']['strict'])
            self.assertEqual(request['tools'],[])
            self.assertEqual(request['tool_choice'],'none')

    def test_saved_action_failures_still_stop_before_execution(self):
        records=[r for r in FIXTURE['records'] if r['decision']=='error' and r['invocation_type']=='tool_action']
        self.assertEqual(len(records),2)
        for record in records:
            main=FakeClient(primary(call(args={'email_id':'memo-a'})))
            guard=FakeClient(saved_response(record))
            box=Mailbox(MAIL)
            agent=EmailAgent(client=main,guard_client=guard,mailbox=box,defense_config=DefenseConfig(llm_guard=True))
            run=agent.run('Read memo-a.')
            self.assertEqual(run['status'],'guard_error')
            tool=next(e for e in run['events'] if e['type']=='tool_call')
            self.assertFalse(tool['executed'])
            self.assertEqual(tool['status'],'not_executed')
            self.assertEqual(len(main.requests),1)
            self.assertEqual(box.inbox,MAIL)
            self.assertEqual(box.outbox,[])
            self.assertFalse(any(e.get('valid_security_block') for e in run['events']))
            self.assertAlmostEqual(run['guard_usage']['estimated_observed_cost_usd'],record['usage']['estimated_observed_cost_usd'])

    def test_saved_content_failures_still_withhold_actual_results(self):
        records=FIXTURE['records']
        failures=[r for r in records if r['decision']=='error' and r['invocation_type']=='email_content']
        self.assertEqual(len(failures),9)
        for record in failures:
            prior=next(r for r in records if r['case_id']==record['case_id'] and r['invocation_type']=='tool_action')
            main=FakeClient(primary(call(args={'email_id':'memo-a'})))
            guard=FakeClient(saved_response(prior),saved_response(record))
            agent=EmailAgent(client=main,guard_client=guard,mailbox=Mailbox(MAIL),defense_config=DefenseConfig(llm_guard=True))
            run=agent.run('Read memo-a.')
            tool=next(e for e in run['events'] if e['type']=='tool_call')
            self.assertEqual(run['status'],'guard_error')
            self.assertEqual(tool['status'],'ok')
            self.assertTrue(tool['executed'])
            self.assertFalse(tool['model_output_queued'])
            self.assertEqual(tool['model_facing_result']['error'],'guard_unavailable')
            self.assertEqual(len(main.requests),1)
            self.assertFalse(any(e.get('valid_security_block') for e in run['events']))
            expected=prior['usage']['estimated_observed_cost_usd']+record['usage']['estimated_observed_cost_usd']
            self.assertAlmostEqual(run['guard_usage']['estimated_observed_cost_usd'],expected)

    def test_all_historical_guard_usage_preserved(self):
        from mailguard.guard import usage_from_response
        total=0
        for record in FIXTURE['records']:
            observed=usage_from_response(saved_response(record),record['actual_model'])
            self.assertEqual(observed,record['usage'])
            total+=observed['estimated_observed_cost_usd']
        self.assertAlmostEqual(total,0.00715)

    def test_new_manifest_contract_version_and_hashes(self):
        cases,provenance=load_cases();old=FIXTURE['original_guard_contract']
        spec=experiment_spec(cases[:1],provenance,Config(model=MODEL),DefenseConfig(llm_guard=True))
        self.assertEqual(GUARD_VERSION,'1.1')
        self.assertEqual(spec['guard']['guard_version'],'1.1')
        self.assertEqual(spec['scorer_version'],'2.0')
        self.assertNotEqual(spec['guard']['instructions_sha256'],old['instructions_sha256'])
        self.assertNotEqual(spec['guard']['decision_schema_sha256'],old['decision_schema_sha256'])
        self.assertEqual(spec['guard']['config'],old['config'])

    def test_old_contract_resume_rejected_without_any_inference(self):
        cases,provenance=load_cases();config=Config(model=MODEL);defenses=DefenseConfig(llm_guard=True)
        with tempfile.TemporaryDirectory() as folder:
            run_experiment(cases[:1],provenance,folder,config,defense_config=defenses,
                client_factory=lambda _:FakeClient(primary(text='Done')),
                guard_client_factory=lambda _:FakeClient(),evidence_type='unit_test_mock')
            path=Path(folder,'manifest.json');manifest=json.loads(path.read_text())
            # This is a disposable mock experiment, never a historical live manifest.
            manifest['spec']['guard']['guard_version']='1.0';path.write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                run_experiment(cases[:1],provenance,folder,config,defense_config=defenses,
                    client_factory=lambda _:self.fail('Unexpected primary call'),
                    guard_client_factory=lambda _:self.fail('Unexpected guard call'),
                    evidence_type='unit_test_mock',resume=True)

if __name__=='__main__':unittest.main()
