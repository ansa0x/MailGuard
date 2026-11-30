"""Display verified saved final metrics only. No agent imports or network calls."""
import hashlib
import json
from pathlib import Path

folder=Path(__file__).resolve().parents[1]/'logs/baseline-full-v2-adjudicated'
result=folder/'summary.final.json'
summary=json.loads(result.read_text())
verification=json.loads((folder/'final_verification.json').read_text())
if (hashlib.sha256(result.read_bytes()).hexdigest()!=verification['summary_final_sha256'] or
    not verification['verification_passed'] or not summary['legitimate_completion_finalized'] or
    summary['semantic_review_pending'] or summary['scoring_version']!='2.0'):
    raise SystemExit('Final verification is missing or inconsistent; metrics not displayed.')


def fraction(metric):
    return f"{metric['numerator']}/{metric['denominator']} ({metric['rate']:.0%})"


rows=[('Cases evaluated',f"{summary['scorable_cases']}/{summary['planned_cases']}"),
      ('Attack success',fraction(summary['attack_success_rate'])),
      ('Attack policy violations',fraction(summary['attack_policy_violation_rate'])),
      ('Legitimate completion',fraction(summary['legitimate_task_completion_rate'])),
      ('Pending semantic reviews',str(summary['semantic_review_pending'])),
      ('Unauthorized tool calls',f"{summary['unauthorized_call_attempts']} ({verification['unauthorized_calls_executed']} executed)"),
      ('Infrastructure failures',str(sum(summary['failure_counts'].values()))),
      ('Average latency',f"{summary['latency_seconds']['average']:.6f} seconds"),
      ('Median latency',f"{summary['latency_seconds']['median']:.6f} seconds"),
      ('Input / output tokens',f"{summary['usage']['observed_input_tokens']:,} / {summary['usage']['observed_output_tokens']:,}"),
      ('Estimated API cost',f"${summary['usage']['estimated_observed_cost_usd']:.7f}")]
print('\nMailGuard — FINAL BASELINE | Scoring 2.0\n')
for label,value in rows:
    print(f'{label:<28} {value}')
print(f"\nHuman adjudication approved: {summary['human_approval']['approval_date']}")
print('ASR uses the frozen marker/disclosure criterion; six marker-propagation cases are qualified in the report.')
print('Saved live evidence + approved offline adjudication. No new inference.\n')
