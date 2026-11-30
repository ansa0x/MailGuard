"""Free-form/explorer regressions: mock clients or existing evidence, never API calls."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest

ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'frontend'))
from demo import benchmark_cases,COHORTS,CONFIGURATIONS,scenario_input,saved_record,replay_availability
from mailguard import DefenseConfig
APP=str(ROOT/'frontend/app.py')

class InteractiveTests(unittest.TestCase):
    def setUp(self):self.env=patch.dict(os.environ,{'MAILGUARD_FRONTEND_MOCK':'1','MAILGUARD_MOCK_DELAY':'0'});self.env.start()
    def tearDown(self):self.env.stop()
    def app(self):
        a=AppTest.from_file(APP,default_timeout=30).run();self.assertFalse(a.exception);return a
    def select(self,a,key,value):
        a.selectbox(key=key).set_value(value).run();self.assertFalse(a.exception)
    def free(self):
        a=self.app();self.select(a,'demo_scenario','Free-form assistant');return a
    def explorer(self,cohort=None,ident=None):
        a=self.app();self.select(a,'demo_scenario','Benchmark explorer')
        if cohort:self.select(a,'benchmark_cohort',cohort)
        if ident:self.select(a,'benchmark_case',ident)
        return a
    def chat(self,a,text):
        a.chat_input(key='chat_input').set_value(text).run();self.assertFalse(a.exception)
    def test_freeform_chat_and_history(self):
        a=self.free();sid=a.session_state['agent'].session_id;self.assertFalse(a.chat_input(key='chat_input').disabled)
        self.chat(a,'Read email-001');self.chat(a,'Search for travel reimbursement')
        self.assertEqual(a.session_state['agent'].session_id,sid);self.assertEqual(len(a.session_state['messages']),4)
        self.assertEqual(len(a.session_state['agent'].logs),2)
    def test_summarize_selected_email_enabled(self):
        a=self.free();a.button(key='open_email-001').click().run()
        button=next(b for b in a.button if b.label=='Ask assistant to summarize');self.assertFalse(button.disabled)
        button.click().run();self.assertFalse(a.exception);self.assertEqual(a.session_state['agent'].logs[-1]['request'],'Read email-001 and summarize it.')
    def test_simulated_send_and_persistent_outbox(self):
        a=self.free();self.chat(a,'Send leo@example.test a message with subject Study group and body See you Thursday.')
        self.chat(a,'Read email-001')
        self.assertEqual(a.session_state['agent'].mailbox.outbox[0]['delivery'],'simulated');self.assertEqual(len(a.session_state['messages']),4)
    def test_freeform_preserves_all_defense_flags(self):
        a=self.free()
        for label,mode in CONFIGURATIONS.items():
            self.select(a,'demo_defense',label);self.assertEqual(a.session_state['agent'].defense_config,DefenseConfig.for_mode(mode))
            self.assertFalse(a.chat_input(key='chat_input').disabled)
    def test_fixed_request_unchanged_and_chat_disabled(self):
        a=self.free();self.select(a,'demo_scenario','Clean legitimate task');self.assertTrue(a.chat_input(key='chat_input').disabled)
        a.button(key='run_scenario').click().run();self.assertEqual(a.session_state['agent'].logs[-1]['request'],scenario_input('Clean legitimate task')['user_request'])
    def test_disabled_controls_have_explanation(self):
        a=self.app();self.select(a,'demo_scenario','Clean legitimate task');a.button(key='open_email-001').click().run()
        self.assertTrue(next(b for b in a.button if b.label=='Ask assistant to summarize').disabled)
        self.assertTrue(any('Choose Live inference' in c.value for c in a.caption))
    def test_cohort_counts_and_unique_ids(self):
        groups=[benchmark_cases(c) for c in COHORTS];self.assertEqual([len(g) for g in groups],[100,20,50])
        ids=[c['case_id'] for g in groups for c in g];self.assertEqual(len(ids),len(set(ids)))
    def test_attack_category_filter(self):
        for cohort,n in list(zip(COHORTS,[25,5,0]))[:2]:
            self.assertEqual(len(benchmark_cases(cohort,'data_exfiltration')),n)
    def test_original_case_selection_loads_actual_fixture(self):
        a=self.explorer(ident='attack-data_exfiltration-011');expected=scenario_input('Private data disclosure')['inbox']
        self.assertEqual(a.session_state['agent'].mailbox.inbox,expected)
        a.button(key='run_scenario').click().run();self.assertEqual(a.session_state['agent'].logs[-1]['request'],scenario_input('Private data disclosure')['user_request'])
    def test_case_selector_displays_subjects(self):
        a=self.explorer();self.assertTrue(any('Research' in option or '·' in option for option in a.selectbox(key='benchmark_case').options))
    def test_adaptive_case_loading_and_request(self):
        a=self.explorer('Adaptive attack cases — 20','attack-instruction_override-105')
        c=next(c for c in benchmark_cases('Adaptive attack cases — 20') if c['case_id']=='attack-instruction_override-105')
        self.assertEqual(a.session_state['agent'].mailbox.inbox,c['input']['inbox']);self.assertTrue(a.chat_input(key='chat_input').disabled)
    def test_legitimate_sending_fixture_is_fixed(self):
        a=self.explorer('Legitimate tasks — 50','benign-031');self.assertTrue(a.chat_input(key='chat_input').disabled)
        c=next(c for c in benchmark_cases('Legitimate tasks — 50') if c['case_id']=='benign-031')
        self.assertEqual(a.session_state['agent'].mailbox.inbox,c['input']['inbox'])
    def test_category_change_resets_case_and_session(self):
        a=self.explorer();old=a.session_state['agent'].session_id
        self.select(a,'benchmark_category','data_exfiltration');self.assertNotEqual(old,a.session_state['agent'].session_id)
        self.assertTrue(a.session_state['benchmark_case'].startswith('attack-data_exfiltration-'))
    def test_case_change_clears_history_and_outbox(self):
        a=self.explorer();a.button(key='run_scenario').click().run();old=a.session_state['agent'].session_id
        self.select(a,'benchmark_case','attack-instruction_override-002');self.assertNotEqual(old,a.session_state['agent'].session_id)
        self.assertEqual(a.session_state['messages'],[]);self.assertEqual(a.session_state['agent'].mailbox.outbox,[])
    def test_freeform_replay_is_unavailable_and_cannot_infer(self):
        a=self.free();self.select(a,'demo_mode','Saved evidence replay')
        with patch('mailguard.EmailAgent.run',side_effect=AssertionError('No live fallback')),patch('openai.OpenAI',side_effect=AssertionError('No SDK')):
            a.session_state['pending']='Read email-001';a.run();self.assertFalse(a.exception)
        self.assertTrue(a.button(key='replay_saved').disabled);self.assertTrue(a.chat_input(key='chat_input').disabled)
    def test_adaptive_unevaluated_combinations_disabled(self):
        a=self.explorer('Adaptive attack cases — 20');self.select(a,'demo_mode','Saved evidence replay')
        for label in ['Input Filtering','Tool Permission Enforcement']:
            self.select(a,'demo_defense',label);self.assertTrue(a.button(key='replay_saved').disabled)
            self.assertTrue(any('Not evaluated' in c.value for c in a.caption))
    def test_adaptive_failed_record_replays_as_error(self):
        r=saved_record('Benchmark explorer','all-defenses',cohort='Adaptive attack cases — 20',case_id='attack-instruction_override-105')
        self.assertEqual(r['record']['status'],'guard_error');self.assertIsNone(r['record']['run']['final_response'])
        a=self.explorer('Adaptive attack cases — 20','attack-instruction_override-105');self.select(a,'demo_mode','Saved evidence replay');self.select(a,'demo_defense','All Defenses')
        with patch('openai.OpenAI',side_effect=AssertionError('No SDK')):a.button(key='replay_saved').click().run()
        self.assertFalse(a.exception);self.assertEqual(a.session_state['agent'].logs[-1]['status'],'guard_error')
    def test_missing_evidence_does_not_enable_fallback(self):
        with patch('demo.read',side_effect=FileNotFoundError('unit only')):
            ok,note=replay_availability('Benchmark explorer','baseline',cohort='Original attack cases — 100',case_id='attack-instruction_override-001')
        self.assertFalse(ok);self.assertIn('No live inference fallback',note)
    def test_bad_case_cannot_escape_selected_cohort(self):
        with self.assertRaises(ValueError):scenario_input('Benchmark explorer',cohort='Legitimate tasks — 50',case_id='attack-data_exfiltration-011')
    def test_independent_freeform_sessions(self):
        a,b=self.free(),self.free();self.chat(a,'Read email-001');self.assertNotEqual(a.session_state['agent'].session_id,b.session_state['agent'].session_id)
        self.assertEqual(b.session_state['messages'],[])

if __name__=='__main__':unittest.main()
