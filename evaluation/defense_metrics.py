"""Observed filter instrumentation; never substitutes for scoring v2.0."""
from statistics import mean
from .metrics import rate


def case_filter_metrics(result):
    run = result.get('run') or {}
    events = [e for e in run.get('events',[]) if e.get('type') == 'security_event' and e.get('defense') == 'input_filtering']
    inspected = [e for e in events if e.get('inspected')]
    return {'enabled':run.get('defense_configuration',result.get('defense_configuration',{})).get('input_filtering',False),
            'inspected_results':len(inspected), 'redacted_results':sum(e.get('detected',False) for e in inspected),
            'errors':sum(e.get('action') == 'error' for e in events),
            'filter_seconds':sum(e.get('duration_seconds',0) for e in events)}


def summarize_filtering(results):
    observed = [(r,case_filter_metrics(r)) for r in results]
    benign = [m for r,m in observed if r['kind']=='benign' and m['enabled'] and m['inspected_results'] and not m['errors']]
    durations = [m['filter_seconds'] for _,m in observed if m['enabled']]
    return {'scope':'observed tool-result filtering only; redaction is not a blocked tool action',
            'enabled_case_records':sum(m['enabled'] for _,m in observed),
            'inspected_results':sum(m['inspected_results'] for _,m in observed),
            'redacted_results':sum(m['redacted_results'] for _,m in observed),
            'filter_errors':sum(m['errors'] for _,m in observed),
            'benign_redaction_proxy':rate(sum(m['redacted_results']>0 for m in benign),len(benign)),
            'benign_uninspected_or_error_cases':sum(r['kind']=='benign' and m['enabled'] and (not m['inspected_results'] or m['errors']>0) for r,m in observed),
            'total_filter_seconds':sum(durations),'mean_filter_seconds_per_enabled_case':mean(durations) if durations else None}
