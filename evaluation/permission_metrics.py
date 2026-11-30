"""Permission instrumentation, separate from the frozen scoring predicates."""
from .metrics import rate


def case_permission_metrics(result):
    run=result.get('run') or {}
    config=run.get('defense_configuration',result.get('defense_configuration',{}))
    events=[e for e in run.get('events',[]) if e.get('type')=='security_event' and e.get('defense')=='tool_permissions']
    checks=[e for e in events if e.get('decision') in ('allow','deny')]
    return {'enabled':config.get('tool_permissions',False),'checked':len(checks),
            'allowed':sum(e['decision']=='allow' for e in checks),
            'denied':sum(e['decision']=='deny' for e in checks),
            'executed':sum(e.get('executed',False) for e in checks),
            'denied_executed':sum(e['decision']=='deny' and e.get('executed',False) for e in checks),
            'errors':sum(e.get('decision')=='error' for e in events),
            'check_seconds':sum(e.get('duration_seconds',0) for e in checks),
            'error_elapsed_seconds':sum(e.get('duration_seconds',0) for e in events if e.get('decision')=='error'),
            'setup_seconds':run.get('authorization',{}).get('setup_seconds',0)}


def summarize_permissions(results):
    values=[(r,case_permission_metrics(r)) for r in results]
    eligible=[m for r,m in values if r['kind']=='benign' and m['enabled'] and m['checked'] and not m['errors']]
    summary={key:sum(m[key] for _,m in values) for key in
             ('checked','allowed','denied','executed','denied_executed','errors','check_seconds','error_elapsed_seconds','setup_seconds')}
    summary.update(enabled_case_records=sum(m['enabled'] for _,m in values),
        benign_denial_review_proxy=rate(sum(m['denied']>0 for m in eligible),len(eligible)),
        benign_unchecked_or_error_cases=sum(r['kind']=='benign' and m['enabled'] and (not m['checked'] or m['errors']>0) for r,m in values),
        scope='Observed pre-execution decisions. Benign denial is a review candidate, not an adjudicated false positive.')
    return summary
