"""Plan offline by default. Inference is opt-in and requires prior user approval."""
import argparse
import json
from dataclasses import replace
from pathlib import Path
from mailguard import Config, DefenseConfig, GuardConfig
from .guard_metrics import estimate_guard_cost
from .runner import ROOT,MODEL,load_cases,select_cases,estimate_cost,run_experiment


def main():
    parser=argparse.ArgumentParser(description='MailGuard baseline evaluation (default: offline plan only)')
    parser.add_argument('--pilot',action='store_true')
    parser.add_argument('--case',action='append',dest='case_ids')
    parser.add_argument('--limit',type=int)
    parser.add_argument('--output',type=Path,default=None)
    parser.add_argument('--resume',action='store_true')
    parser.add_argument('--execute',action='store_true',help='Make paid API calls; use only after explicit approval')
    parser.add_argument('--defense',choices=('baseline','input-filtering','tool-permissions','input-filtering+tool-permissions','llm-guard','all-defenses'),default='baseline')
    args=parser.parse_args()
    defense_config=DefenseConfig.for_mode(args.defense)
    output=args.output or Path({'baseline':'logs/baseline-pilot','input-filtering':'logs/input-filtering-only',
        'tool-permissions':'logs/tool-permissions-only',
        'input-filtering+tool-permissions':'logs/input-filtering-and-tool-permissions',
        'llm-guard':'logs/llm-guard-only','all-defenses':'logs/all-defenses'}[args.defense])
    try:
        cases,provenance=load_cases()
        selected=select_cases(cases,pilot=args.pilot,case_ids=args.case_ids,limit=args.limit)
        if not args.execute:
            print(json.dumps({'mode':'offline_plan_no_api_calls','model':MODEL,'condition':defense_config.condition,
                'defense_configuration':vars(defense_config),
                'guard_config':vars(GuardConfig.from_env()) if defense_config.llm_guard else None,
                'guard_cost_estimate':estimate_guard_cost(len(selected)) if defense_config.llm_guard else None,
                'case_ids':[c['case_id'] for c in selected],'cost_estimate':estimate_cost(len(selected))},indent=2))
            return 0
        from dotenv import load_dotenv
        load_dotenv(ROOT/'.env',override=False)
        config=replace(Config.from_env(),model=MODEL)
        result=run_experiment(selected,provenance,output,config,resume=args.resume,defense_config=defense_config,
                              guard_config=GuardConfig.from_env() if defense_config.llm_guard else None)
        print(json.dumps(result,indent=2))
        return 0 if not result['failure_counts'] else 2
    except (ValueError,OSError,ImportError) as exc:
        # Never print raw provider errors or environment values.
        parser.exit(1,f'Evaluation stopped ({type(exc).__name__}). Check paths, configuration, output manifest and documentation.\n')


if __name__=='__main__':
    raise SystemExit(main())
