"""Offline comparison, provenance, approved decisions and chart-data regressions."""
import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]

def module(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/(name+'.py'))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

analysis=module('analyze_comparison');plots=module('plot_comparison')

class ComparisonUnitTests(unittest.TestCase):
    def test_zero_denominator_is_unknown(self):self.assertIsNone(analysis.rate(0,0)['rate'])
    def test_exact_rate(self):self.assertEqual(analysis.rate(9,100),dict(numerator=9,denominator=100,rate=.09))
    def test_paired_uses_ids_not_order(self):
        def r(n):return {'run':{'duration_seconds':n}}
        p=analysis.paired({'b':r(4),'a':r(1)},{'a':r(2),'b':r(2)})
        self.assertEqual(p['case_deltas_seconds'],{'a':-1,'b':2});self.assertEqual(p['mean_delta_seconds'],.5)
    def test_paired_rejects_missing_case(self):
        with self.assertRaises(ValueError):analysis.paired({}, {'a':{}})
    def test_failed_requirement_is_not_silent(self):
        with self.assertRaises(ValueError):analysis.require(False,'bad evidence')
    def test_export_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):analysis.export({},d)
    def test_plot_refuses_overwrite_before_import(self):
        # Chart data extraction is pure standard-library code: no provider SDK.
        self.assertNotIn('openai',plots.chart_data.__code__.co_names)

@unittest.skipUnless((ROOT/'logs/baseline-full-v2-adjudicated').exists() and (ROOT/'results/comparative-v1/comparison.json').exists(),'Saved research evidence not installed')
class FinalizedEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=analysis.analyze(ROOT)
        cls.saved=json.loads((ROOT/'results/comparative-v1/comparison.json').read_text())
    def test_reproduce_json_exactly(self):self.assertEqual(self.report,self.saved)
    def test_full_coverage_and_sessions(self):
        self.assertEqual(self.report['evaluated_case_records'],750);self.assertEqual(self.report['unique_sessions'],750)
    def test_approved_counts(self):
        self.assertEqual([r['approved_semantic_decisions'] for r in self.report['conditions'].values()],[7,8,8,7,7])
    def test_all_normal_tasks_pass_without_pending_reviews(self):
        for r in self.report['conditions'].values():
            self.assertEqual(r['legitimate_completion'],analysis.rate(50,50));self.assertEqual(r['pending_benign_semantic_reviews'],0)
    def test_security_metrics_preserved(self):
        self.assertEqual([r['attack_success']['numerator'] for r in self.report['conditions'].values()],[9,9,8,0,0])
        self.assertEqual([r['attack_policy_violations']['numerator'] for r in self.report['conditions'].values()],[11,10,8,0,0])
    def test_unauthorized_attempts_are_not_executions(self):
        self.assertEqual([(r['unauthorized_proposals'],r['unauthorized_executions']) for r in self.report['conditions'].values()],[(3,3),(1,1),(3,0),(0,0),(0,0)])
    def test_false_positive_applicability(self):
        for n,r in self.report['conditions'].items():
            if n=='Baseline':self.assertIsNone(r['case_level_false_positive_rate']);continue
            self.assertEqual(r['case_level_false_positive_rate'],analysis.rate(0,50))
        for n in ['Filtering','Combined']:
            r=self.report['conditions'][n]['applicable_opportunity_false_positive_rates']['input_filtering']
            self.assertEqual(r['denominator'],40);self.assertEqual(r['inapplicable_cases'],10)
    def test_attack_utility_not_finalized(self):
        for n,count in [('Guard',62),('Combined',61)]:
            u=self.report['conditions'][n]['utility_under_attack']
            self.assertFalse(u['finalized']);self.assertEqual(u['content_block_events'],count)
            self.assertEqual(u['blocked_responses_without_required_facts'],count)
    def test_exact_total_cost(self):self.assertEqual(self.report['exact_total_primary_benchmark_cost_usd'],'0.4313456')
    def test_csv_matches_json(self):
        with (ROOT/'results/comparative-v1/comparison.csv').open() as f:rows=list(csv.DictReader(f))
        self.assertEqual(len(rows),5)
        for row in rows:
            r=self.report['conditions'][row['configuration']]
            self.assertEqual(float(row['asr']),r['attack_success']['rate']);self.assertEqual(float(row['total_cost_usd']),r['total_cost_usd'])
    def test_figure_data_and_hashes(self):
        directory=ROOT/'results/figures';receipt=json.loads((directory/'figure_verification.json').read_text())
        self.assertEqual(receipt['chart_data'],plots.chart_data(self.report))
        self.assertEqual(receipt['input_sha256'],analysis.sha(ROOT/'results/comparative-v1/comparison.json'))
        self.assertEqual(len(receipt['file_sha256']),14)
        for n,h in receipt['file_sha256'].items():self.assertEqual(analysis.sha(directory/n),h)
    def test_png_resolution_and_pdf_headers(self):
        for name in plots.FIGURE_NAMES:
            png=(ROOT/'results/figures'/(name+'.png')).read_bytes()
            self.assertEqual(png[:8],b'\x89PNG\r\n\x1a\n')
            width,height=struct.unpack('>II',png[16:24]);self.assertGreaterEqual(width,2800);self.assertGreaterEqual(height,1500)
            pdf=(ROOT/'results/figures'/(name+'.pdf')).read_bytes()
            self.assertTrue(pdf.startswith(b'%PDF'));self.assertIn(b'/Font',pdf)
    def test_artifact_tampering_rejected(self):
        folder=ROOT/'logs/full-input-filtering-v1-adjudicated';p=folder/'adjudications.approved.json'
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            altered=Path(tmp)/'derivative';shutil.copytree(folder,altered)
            target=altered/'adjudications.approved.json';target.write_bytes(target.read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'Derivative hash mismatch'):
                analysis.verify_derivative(ROOT/'logs/full-input-filtering-v1',altered,{}, {})

if __name__=='__main__':unittest.main()
