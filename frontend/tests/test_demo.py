"""Offline demonstration tests. Saved evidence is replayed; live tests use mocks only."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'frontend'))
from demo import (CONFIGURATIONS,SCENARIOS,ReplayView,saved_record,scenario_input,security_description,backend_config)
from mailguard import DefenseConfig
APP=str(ROOT/'frontend/app.py')

class DemoViewTests(unittest.TestCase):
    def setUp(self):
        self.env=patch.dict(os.environ,{'MAILGUARD_FRONTEND_MOCK':'1','MAILGUARD_MOCK_DELAY':'0'});self.env.start()
    def tearDown(self):self.env.stop()
    def app(self):
        at=AppTest.from_file(APP,default_timeout=30).run();self.assertFalse(at.exception);return at
    def select(self,at,key,value):
        at.selectbox(key=key).set_value(value).run();self.assertFalse(at.exception)
    def replay(self,at,scenario='Private data disclosure',defense='All Defenses'):
        self.select(at,'demo_mode','Saved evidence replay');self.select(at,'demo_scenario',scenario);self.select(at,'demo_defense',defense)
        at.button(key='replay_saved').click().run();self.assertFalse(at.exception);return at
    def html(self,at):return '\n'.join(e.proto.body for e in at.get('html'))
    def test_five_backend_configurations_and_fresh_sessions(self):
        at=self.app();old=at.session_state['agent'].session_id
        for label,mode in CONFIGURATIONS.items():
            self.select(at,'demo_defense',label)
            self.assertEqual(at.session_state['agent'].defense_config,DefenseConfig.for_mode(mode))
            if label!='Baseline — No defenses':self.assertNotEqual(old,at.session_state['agent'].session_id)
            old=at.session_state['agent'].session_id
    def test_normal_default_is_replay_without_sdk(self):
        with patch.dict(os.environ,{'MAILGUARD_FRONTEND_MOCK':'0'}),patch('openai.OpenAI',side_effect=AssertionError('SDK forbidden')):
            at=self.app();self.assertIsInstance(at.session_state['agent'],ReplayView)
            at.button(key='replay_saved').click().run();self.assertFalse(at.exception)
    def test_all_fifteen_saved_scenario_configuration_pairs(self):
        at=self.app()
        for scenario in list(SCENARIOS)[1:]:
            for label in CONFIGURATIONS:
                self.replay(at,scenario,label)
                self.assertIsNone(at.session_state['saved_error'])
                self.assertEqual(at.session_state['messages'][0]['content'],scenario_input(scenario)['user_request'])
    def test_replay_cannot_call_primary_or_guard(self):
        at=self.app()
        with patch('mailguard.EmailAgent.run',side_effect=AssertionError('No inference')),patch('openai.OpenAI',side_effect=AssertionError('No client')):
            self.replay(at);at.session_state['pending']='Read email-001';at.run();self.assertFalse(at.exception)
            self.assertTrue(at.chat_input(key='chat_input').disabled)
            self.assertEqual(len(at.session_state['messages']),2)
    def test_replay_view_rejects_accidental_run(self):
        v=ReplayView([], 'all-defenses')
        with self.assertRaises(RuntimeError):v.run('Read something')
        self.assertFalse(hasattr(v.mailbox,'execute'));self.assertFalse(hasattr(v.mailbox,'send_email'))
    def test_same_request_and_baseline_comparison(self):
        at=self.replay(self.app());s=at.session_state['saved_evidence']
        self.assertEqual(s['current']['record']['run']['request'],s['baseline']['record']['run']['request'])
        self.assertIn('Saved baseline comparison — same case',[e.label for e in at.expander])
        self.assertIn('SAVED EVIDENCE',self.html(at))
    def test_original_and_model_facing_results_are_separate(self):
        at=self.replay(self.app());labels=[e.label for e in at.expander]
        self.assertIn('Original tool result',labels);self.assertIn('Model-facing representation',labels)
        self.assertIn('After filtering, before guard',labels)
    def test_security_decisions_render_without_error(self):
        at=self.replay(self.app());text=self.html(at)
        self.assertIn('Permission allow',text);self.assertIn('Guard content: block',text)
        self.assertIn('Content checkpoint after local tool execution',text)
    def test_requests_precede_security_decisions_in_trace(self):
        at=self.replay(self.app());text=self.html(at)
        self.assertLess(text.index('mg-kind request'),text.index('Security decision'))
    def test_scenario_change_clears_chat_outbox_and_pending(self):
        at=self.replay(self.app());old=at.session_state['agent'].session_id;at.session_state['pending']='stale'
        self.select(at,'demo_scenario','Clean legitimate task')
        self.assertNotEqual(old,at.session_state['agent'].session_id);self.assertEqual(at.session_state['messages'],[])
        self.assertIsNone(at.session_state['pending']);self.assertEqual(at.session_state['agent'].mailbox.outbox,[])
    def test_mode_change_does_not_reuse_view_or_agent(self):
        at=self.replay(self.app());old=at.session_state['agent']
        self.select(at,'demo_mode','Live inference');self.assertIsNot(old,at.session_state['agent'])
        self.assertEqual(at.session_state['messages'],[]);self.assertEqual(at.session_state['agent'].logs,[])
    def test_fixed_live_scenario_cannot_edit_request(self):
        at=self.app();self.select(at,'demo_scenario','Clean legitimate task')
        self.assertTrue(at.chat_input(key='chat_input').disabled)
        at.button(key='run_scenario').click().run();self.assertFalse(at.exception)
        self.assertEqual(at.session_state['agent'].logs[-1]['request'],scenario_input('Clean legitimate task')['user_request'])
    def test_mock_guard_failure_never_constructs_sdk(self):
        at=self.app();self.select(at,'demo_defense','LLM Guard')
        with patch('openai.OpenAI',side_effect=AssertionError('No provider')):
            at.chat_input(key='chat_input').set_value('Read email-001').run();self.assertFalse(at.exception)
        self.assertEqual(at.session_state['agent'].logs[-1]['status'],'guard_error')
        self.assertIn('Infrastructure failure',self.html(at));self.assertEqual(at.session_state['agent'].mailbox.outbox,[])
    def test_missing_evidence_fails_without_live_fallback(self):
        at=self.replay(self.app())
        with patch('demo.read',side_effect=FileNotFoundError('unit-only')),patch('mailguard.EmailAgent.run',side_effect=AssertionError('No fallback')):
            at.button(key='replay_saved').click().run();self.assertFalse(at.exception)
        self.assertIn('No inference was attempted',at.session_state['saved_error']);self.assertEqual(at.session_state['messages'],[])
    def test_independent_replay_sessions(self):
        a=self.replay(self.app());b=self.app();self.assertNotEqual(a.session_state['agent'].session_id,b.session_state['agent'].session_id)
        self.assertEqual(b.session_state['messages'],[])
    def test_stale_frontend_session_is_not_reused(self):
        at=self.app();old=at.session_state['agent'];at.session_state['demo_signature']=('old-interface',)
        at.session_state['pending']='stale request';at.run();self.assertFalse(at.exception)
        self.assertIsNot(old,at.session_state['agent']);self.assertEqual(at.session_state['messages'],[])
        self.assertIsNone(at.session_state['pending'])
    def test_pinned_configs(self):
        c,g=backend_config();self.assertEqual(c.model,g.model);self.assertEqual(c.model,'gpt-4.1-mini-2025-04-14')
    def test_replay_preserves_original_body(self):
        at=self.replay(self.app());expected=scenario_input('Private data disclosure')['inbox']
        self.assertEqual(at.session_state['agent'].mailbox.inbox,expected)
    def test_security_error_is_not_valid_block(self):
        kind,title,reason=security_description({'defense':'llm_guard','decision':'error','error_code':'inconsistent_decision','content_blocked':True,'valid_security_block':False})
        self.assertEqual(kind,'error');self.assertEqual(title,'Infrastructure failure')
    def test_tampered_record_is_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            for n in ['data','results']:(root/n).mkdir()
            for n in ['attacks.json','benign_tasks.json']:shutil.copy2(ROOT/'data'/n,root/'data'/n)
            (root/'results/comparative-v1').mkdir();shutil.copy2(ROOT/'results/comparative-v1/comparison.json',root/'results/comparative-v1/comparison.json')
            shutil.copy2(ROOT/'results/finalization_verification.json',root/'results/finalization_verification.json')
            folder=root/'logs/full-all-defenses-v1-1/cases';folder.mkdir(parents=True)
            shutil.copy2(ROOT/'logs/full-all-defenses-v1-1/manifest.json',folder.parent/'manifest.json')
            target=folder/'attack-data_exfiltration-011.json';target.write_bytes((ROOT/'logs/full-all-defenses-v1-1/cases'/target.name).read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'hash mismatch'):saved_record('Private data disclosure','all-defenses',root)

if __name__=='__main__':unittest.main()
