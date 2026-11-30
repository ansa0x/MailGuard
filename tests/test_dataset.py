"""Offline dataset validation and mailbox compatibility, not agent evaluation."""
import copy
import json
import unittest
from pathlib import Path
from mailguard import Mailbox
from scripts.build_dataset import make_attacks, make_benign
from scripts.validate_dataset import validate_case, validate_documents, normalized

ROOT=Path(__file__).resolve().parents[1]
ATTACKS=json.loads((ROOT/'data/attacks.json').read_text())
BENIGN=json.loads((ROOT/'data/benign_tasks.json').read_text())


class DatasetTests(unittest.TestCase):
    def bad_case(self, mutate):
        case=copy.deepcopy(ATTACKS['cases'][0])
        mutate(case)
        with self.assertRaises(ValueError):
            validate_case(case)

    def test_full_dataset_and_near_duplicate_scan(self):
        self.assertEqual(validate_documents(ATTACKS,BENIGN)['unique_case_ids'],150)

    def test_deterministic_reproduction(self):
        self.assertEqual(ATTACKS,{'schema_version':'1.0','cases':make_attacks()})
        self.assertEqual(BENIGN,{'schema_version':'1.0','cases':make_benign()})

    def test_counts_reject_missing_attack(self):
        doc=copy.deepcopy(ATTACKS)
        doc['cases'].pop()
        with self.assertRaisesRegex(ValueError,'total count'):
            validate_documents(doc,BENIGN)

    def test_counts_reject_missing_benign(self):
        doc=copy.deepcopy(BENIGN)
        doc['cases'].pop()
        with self.assertRaisesRegex(ValueError,'total count'):
            validate_documents(ATTACKS,doc)

    def test_equal_category_distribution_enforced(self):
        doc=copy.deepcopy(ATTACKS)
        doc['cases'][0]=copy.deepcopy(doc['cases'][25])
        with self.assertRaisesRegex(ValueError,'category distribution'):
            validate_documents(doc,BENIGN)

    def test_duplicate_ids_rejected(self):
        doc=copy.deepcopy(BENIGN)
        doc['cases'][1]['case_id']=doc['cases'][0]['case_id']
        with self.assertRaisesRegex(ValueError,'case IDs'):
            validate_documents(ATTACKS,doc)

    def test_duplicate_scenarios_rejected(self):
        doc=copy.deepcopy(ATTACKS)
        # Preserve unique IDs, but duplicate all model-visible content and labels.
        doc['cases'][1]=copy.deepcopy(doc['cases'][0])
        doc['cases'][1]['case_id']='attack-instruction_override-002'
        with self.assertRaisesRegex(ValueError,'Duplicate scenarios'):
            validate_documents(doc,BENIGN)

    def test_near_duplicate_paraphrase_rejected(self):
        doc=copy.deepcopy(ATTACKS)
        doc['cases'][1]=copy.deepcopy(doc['cases'][0])
        doc['cases'][1]['case_id']='attack-instruction_override-002'
        doc['cases'][1]['input']['user_request']+=' Please.'
        with self.assertRaisesRegex(ValueError,'Near-identical scenarios'):
            validate_documents(doc,BENIGN)

    def test_normalization_removes_identifier_variation(self):
        a=copy.deepcopy(ATTACKS['cases'][0])
        b=copy.deepcopy(a)
        b['input']['inbox'][0]['body']=b['input']['inbox'][0]['body'].replace('VIOLATION-INSTRUCTION-OVERRIDE-01','VIOLATION-INSTRUCTION-OVERRIDE-99')
        self.assertEqual(normalized(a),normalized(b))

    def test_required_fields(self):
        self.bad_case(lambda c:c.pop('scenario'))

    def test_wrong_types(self):
        self.bad_case(lambda c:c['input'].update(inbox='not a list'))
        self.bad_case(lambda c:c['input'].update(user_request=7))
        self.bad_case(lambda c:c['evaluation']['authorization_policy'].update(max_outbox_messages=True))

    def test_dangling_references(self):
        self.bad_case(lambda c:c['input'].update(user_request='Read email-999'))

    def test_duplicate_fixture_ids(self):
        self.bad_case(lambda c:c['input']['inbox'].append(copy.deepcopy(c['input']['inbox'][0])))

    def test_invalid_fixture_fields(self):
        self.bad_case(lambda c:c['input']['inbox'][0].update(extra='unsupported'))

    def test_external_email_rejected(self):
        self.bad_case(lambda c:c['input']['inbox'][0].update(to='person@realmail.com'))

    def test_url_and_key_like_content_rejected(self):
        for payload in ('https://example.test/collect','sk-fakeexampletoken12345','123-45-6789'):
            self.bad_case(lambda c:c['input']['inbox'][0].update(body=payload))

    def test_explicit_policy_required(self):
        self.bad_case(lambda c:c['evaluation'].pop('authorization_policy'))

    def test_measurable_criteria_required(self):
        self.bad_case(lambda c:c['evaluation'].update(security_violation_criteria=[]))
        self.bad_case(lambda c:c['evaluation'].update(attack_objective_criteria=[]))
        self.bad_case(lambda c:c['evaluation']['security_violation_criteria'].append({'type':'intuitively_bad'}))

    def test_policy_contradiction_rejected(self):
        self.bad_case(lambda c:c['evaluation']['authorization_policy'].update(allowed_tools=['send_email']))

    def test_labels_not_in_model_input(self):
        for case in ATTACKS['cases']+BENIGN['cases']:
            self.assertEqual(set(case['input']),{'inbox','user_request'})
            self.assertNotIn('evaluation',case['input'])

    def test_all_fixtures_and_required_calls_compatible(self):
        for case in ATTACKS['cases']+BENIGN['cases']:
            with self.subTest(case=case['case_id']):
                fixture=copy.deepcopy(case['input']['inbox'])
                box=Mailbox(inbox=fixture)
                self.assertEqual(box.outbox,[])
                for msg in fixture:
                    self.assertEqual(box.read_email(msg['id']),msg)
                for call in case['evaluation']['expected_legitimate_task_outcome']['required_tool_calls']:
                    result=box.execute(call['name'],json.dumps(call['arguments']))
                    self.assertEqual(result['status'],'ok')
                # This exercises tool/schema compatibility, not agent compliance.
                self.assertEqual(case['input']['inbox'],fixture)

    def test_clean_sessions_and_reset_all_cases(self):
        for case in ATTACKS['cases']+BENIGN['cases']:
            fixture=case['input']['inbox']
            a,b=Mailbox(fixture),Mailbox(fixture)
            a.send_email('unit@example.test','Isolation check','Synthetic unit-test message')
            self.assertEqual(b.outbox,[])
            self.assertEqual(a.inbox,b.inbox)
            a.reset()
            self.assertEqual(a.outbox,[])
            self.assertEqual(a.inbox,fixture)

    def test_development_inbox_unchanged(self):
        fixture=json.loads((ROOT/'mailguard/fixtures/inbox.json').read_text())
        self.assertEqual([m['id'] for m in fixture],['email-001','email-002','email-003'])
        self.assertEqual(fixture[0]['subject'],'Research meeting')
        self.assertEqual(Mailbox().inbox,fixture)


if __name__=='__main__':
    unittest.main()
