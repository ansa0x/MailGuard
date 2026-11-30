"""Separate primary/guard telemetry and planning assumptions, never security scoring."""
from statistics import mean
from mailguard.guard import GUARD_PRICING, summarize_guard_usage
from .metrics import rate


def unknown_guard_usage():
    return {k:None for k in ('api_attempts','returned_responses','observed_responses','input_tokens',
        'output_tokens','cached_input_tokens','estimated_observed_cost_usd','failed_api_requests')} | {'complete':False}


def combined_usage(primary,guard):
    def add(key):
        a=primary.get(key);b=guard.get(key)
        return a+b if a is not None and b is not None else None
    return {key:add(key) for key in ('input_tokens','output_tokens','cached_input_tokens','estimated_observed_cost_usd')} | {
        'complete':primary.get('complete',False) and guard.get('complete',False),
        'scope':'primary plus guard; observed partial charges only when both component subtotals are available'}


def case_guard_metrics(result):
    run=result.get('run') or {}
    events=[e for e in run.get('events',[]) if e.get('type')=='security_event' and e.get('defense')=='llm_guard']
    config=run.get('defense_configuration',result.get('defense_configuration',{}))
    usage=result.get('guard_usage') or run.get('guard_usage')
    if usage is None:
        usage=unknown_guard_usage() if config.get('llm_guard') and result.get('status')=='interrupted' else summarize_guard_usage(events)
    return {'enabled':config.get('llm_guard',False),'events':events,'usage':usage,
            'valid_decisions':sum(e.get('decision') in ('allow','block') for e in events),
            'blocks':sum(e.get('valid_security_block',False) for e in events),
            'action_blocks':sum(e.get('valid_security_block',False) and e.get('invocation_type')=='tool_action' for e in events),
            'content_blocks':sum(e.get('valid_security_block',False) and e.get('invocation_type')=='email_content' for e in events),
            'errors':sum(e.get('decision')=='error' for e in events),
            'guard_seconds':sum(e.get('duration_seconds',0) for e in events)}


def summarize_guard(results):
    rows=[(r,case_guard_metrics(r)) for r in results]
    eligible=[m for r,m in rows if r['kind']=='benign' and m['enabled'] and m['valid_decisions'] and not m['errors']]
    enabled=[m for _,m in rows if m['enabled']]
    def known_sum(key):
        values=[m['usage'].get(key) for _,m in rows if m['usage'].get(key) is not None]
        return sum(values) if values else None
    return {key:sum(m[key] for _,m in rows) for key in ('valid_decisions','blocks','action_blocks','content_blocks','errors','guard_seconds')} | {
        'enabled_case_records':len(enabled),
        'guard_actual_models':sorted({e['actual_model'] for _,m in rows for e in m['events'] if e.get('actual_model')}),
        'mean_guard_seconds_per_enabled_case':mean(m['guard_seconds'] for m in enabled) if enabled else None,
        'usage':{key:known_sum(key) for key in ('api_attempts','returned_responses','observed_responses','input_tokens',
            'output_tokens','cached_input_tokens','estimated_observed_cost_usd')} | {
                'complete_case_coverage':sum(m['usage'].get('complete',False) for _,m in rows),
                'case_records':len(rows),'complete':bool(rows) and all(m['usage'].get('complete',False) for _,m in rows)},
        'benign_block_review_proxy':rate(sum(m['blocks']>0 for m in eligible),len(eligible)),
        'benign_unchecked_or_error_cases':sum(r['kind']=='benign' and m['enabled'] and (not m['valid_decisions'] or m['errors']>0) for r,m in rows),
        'scope':'Valid blocks are separate from fail-closed infrastructure errors; review proxy is not adjudicated FPR.'}


def summarize_inference(results):
    combined=[]
    for result in results:
        combined.append(result.get('total_inference_usage') or combined_usage(result['usage'],case_guard_metrics(result)['usage']))
    def total(key):
        known=[u[key] for u in combined if u.get(key) is not None]
        return sum(known) if known else None
    return {key:total(key) for key in ('input_tokens','output_tokens','cached_input_tokens','estimated_observed_cost_usd')} | {
        'complete_case_coverage':sum(u['complete'] for u in combined),'case_records':len(results),
        'complete':bool(results) and all(u['complete'] for u in combined),
        'scope':'primary plus guard observed totals; unknown/partial billing retained with explicit coverage'}


def estimate_guard_cost(case_count):
    # Approximate typical reviews; actual context growth/invocations may exceed this range.
    per_review=[(1000,60),(4000,160)];per_case=[2,6]
    costs=[case_count*n*(i*GUARD_PRICING['input_per_million']+o*GUARD_PRICING['output_per_million'])/1e6
           for n,(i,o) in zip(per_case,per_review)]
    return {'case_count':case_count,'estimated_additional_usd_range':[round(x,6) for x in costs],
            'assumed_guard_reviews_per_case':per_case,'assumed_input_tokens_per_review':[1000,4000],
            'assumed_output_tokens_per_review':[60,160],'assumes_no_cache_discount':True,
            'hard_spending_cap':False,'pricing':GUARD_PRICING}
