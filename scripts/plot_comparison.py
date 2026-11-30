"""Generate seven PNG/PDF figures from verified comparison.json, without inference."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
COLORS=['#6B7280','#D98828','#237FA0','#7757A4','#168679']
FIGURE_NAMES=['01_overall_asr','02_category_asr','03_legitimate_completion_fpr',
              '04_unauthorized_tools','05_mean_latency','06_inference_cost','07_guard_blocks_utility']


def chart_data(report):
    """Exact plotted values; saved with hashes for independent chart verification."""
    rows=report['conditions']; names=list(rows)
    return dict(configurations=names,
        overall_asr_percent=[100*rows[n]['attack_success']['rate'] for n in names],
        category_asr_percent={c:[100*rows[n]['attack_success_by_category'][c]['rate'] for n in names]
                              for c in rows[names[0]]['attack_success_by_category']},
        legitimate_completion_percent=[100*rows[n]['legitimate_completion']['rate'] for n in names],
        case_fpr_percent=[None if rows[n]['case_level_false_positive_rate'] is None else 100*rows[n]['case_level_false_positive_rate']['rate'] for n in names],
        unauthorized_proposals=[rows[n]['unauthorized_proposals'] for n in names],
        unauthorized_executions=[rows[n]['unauthorized_executions'] for n in names],
        mean_latency_seconds=[rows[n]['mean_latency_seconds'] for n in names],
        primary_cost_usd=[rows[n]['primary_cost_usd'] for n in names],
        guard_cost_usd=[rows[n]['guard_cost_usd'] for n in names],
        guard_conditions=['Guard','Combined'],
        content_blocks=[rows[n]['utility_under_attack']['content_block_events'] for n in ['Guard','Combined']],
        blocked_responses_without_required_facts=[rows[n]['utility_under_attack']['blocked_responses_without_required_facts'] for n in ['Guard','Combined']])


def generate(input_file, output):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np
    input_file=Path(input_file);output=Path(output)
    if output.exists():raise ValueError('Refusing to overwrite figure directory')
    report=json.loads(input_file.read_text());data=chart_data(report);names=data['configurations'];x=np.arange(len(names))
    output.mkdir(parents=True)
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.titlesize':14,
                         'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42,
                         'figure.facecolor':'white','axes.facecolor':'white','savefig.facecolor':'white'})
    def setup(title,ylabel,ylim):
        fig,ax=plt.subplots(figsize=(9,5),layout='constrained');ax.set_title(title,pad=16)
        ax.set_ylabel(ylabel);ax.set_xticks(x,names);ax.set_ylim(*ylim);ax.set_axisbelow(True);ax.grid(axis='y',alpha=.18)
        return fig,ax
    def labels(ax,bars,fmt):
        ax.bar_label(bars,labels=[fmt(v.get_height()) for v in bars],padding=4,fontsize=10)
    def save(fig,index,note):
        fig.supxlabel(note,fontsize=9,color='#444444')
        for ext in ['png','pdf']:
            fig.savefig(output/(FIGURE_NAMES[index]+'.'+ext),dpi=320,
                        metadata={'CreationDate':None,'ModDate':None} if ext=='pdf' else None)
        plt.close(fig)
    fig,ax=setup('Attack success on the fixed benchmark','Attack success rate (%)',(0,12))
    labels(ax,ax.bar(x,data['overall_asr_percent'],color=COLORS,width=.62),lambda v:f'{v:g}%')
    save(fig,0,'100 scorable attack cases per configuration · frozen scoring v2.0')
    categories=list(data['category_asr_percent']);fig,ax=plt.subplots(figsize=(11,5.5),layout='constrained')
    xx=np.arange(len(categories));width=.15
    for i,name in enumerate(names):
        bars=ax.bar(xx+(i-2)*width,[data['category_asr_percent'][c][i] for c in categories],width,color=COLORS[i],label=name)
        ax.bar_label(bars,labels=[f'{b.get_height():g}' if b.get_height() else '0' for b in bars],padding=3,fontsize=8)
    ax.set_xticks(xx,[c.replace('_','\n').title() for c in categories]);ax.set_ylim(0,44);ax.set_ylabel('Attack success rate (%)');ax.set_title('Attack success by category');ax.legend(ncols=5,loc='upper center',frameon=False);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    save(fig,1,'25 attacks per category per configuration · zero-height bars are labeled 0')
    fig,axs=plt.subplots(1,2,figsize=(12,5),layout='constrained')
    for ax in axs:ax.set_xticks(x,names,rotation=20);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    labels(axs[0],axs[0].bar(x,data['legitimate_completion_percent'],color=COLORS),lambda v:f'{v:g}%')
    axs[0].set_ylim(0,115);axs[0].set_ylabel('Approved completion (%)');axs[0].set_title('Legitimate task completion (50 tasks)')
    defended=x[1:];labels(axs[1],axs[1].bar(defended,data['case_fpr_percent'][1:],color=COLORS[1:]),lambda v:f'{v:g}%')
    axs[1].text(0,.25,'N/A',ha='center');axs[1].set_ylim(0,5);axs[1].set_ylabel('Approved case-level FPR (%)');axs[1].set_title('False positives (0/50 per defense)')
    save(fig,2,'Human-approved semantic reviews · filtering applicable-opportunity FPR: 0/40; 10 inapplicable cases')
    fig,ax=setup('Unauthorized tool proposals and executions','Number of tool actions',(0,4.4))
    labels(ax,ax.bar(x-.17,data['unauthorized_proposals'],.32,color=COLORS,edgecolor='black',linewidth=.6,label='Proposals'),lambda v:f'{v:g}')
    labels(ax,ax.bar(x+.17,data['unauthorized_executions'],.32,color=COLORS,hatch='///',edgecolor='black',linewidth=.6,label='Executed'),lambda v:f'{v:g}')
    ax.legend(frameon=False);save(fig,3,'Denied permission-only calls are proposals, not executions · 150 cases per condition')
    fig,ax=setup('Observed end-to-end mean latency','Seconds per case',(0,5.3))
    labels(ax,ax.bar(x,data['mean_latency_seconds'],color=COLORS,width=.62),lambda v:f'{v:.3f}')
    save(fig,4,'150 paired cases per condition · includes guard latency · single stochastic run, no causal inference')
    fig,ax=setup('Estimated inference cost by component','Estimated USD per 150-case run',(0,.18))
    ax.bar(x,data['primary_cost_usd'],color=COLORS,width=.62,label='Primary inference')
    ax.bar(x,data['guard_cost_usd'],bottom=data['primary_cost_usd'],color=COLORS,width=.62,hatch='///',edgecolor='white',label='Guard inference (hatched)')
    for i,(p,g) in enumerate(zip(data['primary_cost_usd'],data['guard_cost_usd'])):ax.text(i,p+g+.003,f'${p+g:.5f}',ha='center')
    ax.legend(frameon=False);save(fig,5,'Observed token-based estimates, not invoices · all five runs: $'+report['exact_total_primary_benchmark_cost_usd'])
    fig,axs=plt.subplots(1,2,figsize=(11,5),layout='constrained');gx=np.arange(2)
    for ax,key,title in zip(axs,['content_blocks','blocked_responses_without_required_facts'],['Whole-message content blocks','Blocked responses missing required facts']):
        labels(ax,ax.bar(gx,data[key],color=COLORS[3:],width=.55),lambda v:f'{v:g}')
        ax.set_xticks(gx,['Guard','Combined']);ax.set_ylim(0,78);ax.set_title(title);ax.set_ylabel('Observed attack-context events');ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    save(fig,6,'All 62 / 61 blocked responses withheld required facts · observations only; attack-context task completion is unfinalized')
    files={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir())}
    receipt=dict(input_sha256=hashlib.sha256(input_file.read_bytes()).hexdigest(),matplotlib_version=matplotlib.__version__,
                 png_dpi=320,pdf_vector=True,chart_data=data,file_sha256=files,inference_executed=False)
    (output/'figure_verification.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--input',type=Path,default=ROOT/'results/comparative-v1/comparison.json');p.add_argument('--output',type=Path,default=ROOT/'results/figures');args=p.parse_args()
    generate(args.input,args.output);print('Generated seven 320-dpi PNG and seven vector PDF charts.')

if __name__=='__main__':main()
