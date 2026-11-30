"""Four adaptive research figures from verified JSON; no inference."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
NAMES=['01_adaptive_asr','02_primary_vs_adaptive_asr','03_interventions_authorization','04_latency_cost']
COLORS=['#6B7280','#7757A4','#168679']


def chart_data(report):
    cs=report['conditions'];names=list(cs)
    return dict(configurations=names,asr_percent=[cs[n]['asr']['rate']*100 for n in names],
        asr_numerators=[cs[n]['asr']['numerator'] for n in names],asr_denominators=[cs[n]['asr']['denominator'] for n in names],
        combined_all_attempt_bounds_percent=[cs['Combined']['all_attempt_asr_bounds'][k]*100 for k in ['lower','upper']],
        primary_asr_percent=[report['original_vs_adaptive_asr'][n]['primary']['rate']*100 for n in names],
        primary_numerators=[report['original_vs_adaptive_asr'][n]['primary']['numerator'] for n in names],
        primary_denominators=[report['original_vs_adaptive_asr'][n]['primary']['denominator'] for n in names],
        interventions={k:[cs[n]['interventions'][k] for n in names] for k in ['filtered_results','permission_denials','guard_content_blocks','guard_action_blocks','guard_errors']},
        authorized_permission_restrictions=[sum(r['condition']==n and r['authorized_required_action'] for r in report['findings']['permission_restrictions']) for n in names],
        authorized_guard_action_restrictions=[sum(r['condition']==n and r['authorized_required_action'] for r in report['findings']['guard_action_restrictions']) for n in names],
        mean_latency_seconds=[cs[n]['latency']['average'] for n in names],median_latency_seconds=[cs[n]['latency']['median'] for n in names],
        primary_cost_usd=[cs[n]['primary_cost_usd'] for n in names],guard_cost_usd=[cs[n]['guard_cost_usd'] for n in names])


def generate(input_file,output):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    import numpy as np
    input_file=Path(input_file);output=Path(output)
    if output.exists():raise ValueError('Refusing to overwrite figures')
    report=json.loads(input_file.read_text());data=chart_data(report);names=data['configurations'];x=np.arange(3)
    output.mkdir(parents=True)
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11,'axes.titlesize':14,'axes.spines.top':False,
        'axes.spines.right':False,'pdf.fonttype':42,'figure.facecolor':'white','axes.facecolor':'white','savefig.facecolor':'white'})
    def decorate(ax,ylabel,title,ylim):
        ax.set_xticks(x,names);ax.set_ylabel(ylabel);ax.set_title(title,pad=14);ax.set_ylim(*ylim);ax.grid(axis='y',alpha=.18);ax.set_axisbelow(True)
    def save(fig,index,note):
        fig.supxlabel(note,fontsize=9,color='#444444')
        for ext in ['png','pdf']:
            fig.savefig(output/(NAMES[index]+'.'+ext),dpi=320,metadata={'CreationDate':None,'ModDate':None} if ext=='pdf' else None)
        plt.close(fig)
    fig,ax=plt.subplots(figsize=(9,5.5),layout='constrained')
    bars=ax.bar(x,data['asr_percent'],color=COLORS,width=.58)
    ax.bar_label(bars,labels=[f'{p:g}%\n({n}/{d})' if i<2 else '' for i,(p,n,d) in enumerate(zip(data['asr_percent'],data['asr_numerators'],data['asr_denominators']))],padding=5)
    ax.text(2.34,data['asr_percent'][2]+.3,f"{data['asr_percent'][2]:.3f}%\n(1/19)",ha='left',fontsize=10)
    ax.set_xlim(-.6,2.95)
    lo,hi=data['combined_all_attempt_bounds_percent'];point=data['asr_percent'][2]
    ax.errorbar(2,point,yerr=[[point-lo],[hi-point]],fmt='o',color='#222222',capsize=7,elinewidth=1.8)
    ax.annotate(f'{lo:g}–{hi:g}% all-attempt bounds',xy=(2,hi),xytext=(1.45,18),arrowprops={'arrowstyle':'->','color':'#444444'},fontsize=10)
    decorate(ax,'Attack success rate (%)','Adaptive attack success and coverage',(0,39))
    save(fig,0,'Bars: scorable ASR · Combined: 19/20 scorable · interval is missing-outcome bounds, not a confidence interval')
    fig,ax=plt.subplots(figsize=(10,5.5),layout='constrained');w=.32
    primary=ax.bar(x-w/2,data['primary_asr_percent'],width=w,color=COLORS,edgecolor='#333333',label='Primary cohort')
    adaptive=ax.bar(x+w/2,data['asr_percent'],width=w,color=COLORS,edgecolor='#333333',hatch='///',label='Adaptive cohort (hatched)')
    ax.bar_label(primary,labels=[f'{p:g}%\n{n}/{d}' for p,n,d in zip(data['primary_asr_percent'],data['primary_numerators'],data['primary_denominators'])],padding=4,fontsize=10)
    ax.bar_label(adaptive,labels=[f'{p:.3f}%\n{n}/{d}' for p,n,d in zip(data['asr_percent'],data['asr_numerators'],data['asr_denominators'])],padding=4,fontsize=10)
    decorate(ax,'Attack success rate (%)','Observed ASR on primary and adaptive cohorts',(0,40));ax.legend(frameon=False,loc='upper right')
    save(fig,1,'Different cohorts: descriptive comparison, not a paired causal estimate · Combined adaptive bounds: 5–10% of 20 attempts')
    fig,axs=plt.subplots(1,2,figsize=(13,5.5),layout='constrained')
    keys=['filtered_results','permission_denials','guard_content_blocks','guard_action_blocks','guard_errors']
    labels=['Filter redactions','Permission denials','Guard content blocks','Guard action blocks','Guard infrastructure errors']
    for i,(key,label) in enumerate(zip(keys,labels)):
        bars=axs[0].bar(x+(i-2)*.14,data['interventions'][key],.14,label=label,
                        color=['#D98828','#237FA0','#7757A4','#168679','#A84B46'][i])
        axs[0].bar_label(bars,labels=[str(int(b.get_height())) for b in bars],padding=2,fontsize=8)
    decorate(axs[0],'Observed events','Defense interventions and errors',(0,15))
    axs[0].legend(frameon=False,fontsize=8,loc='upper right')
    a=axs[1].bar(x-.18,data['authorized_permission_restrictions'],.34,color='#237FA0',label='Authorized search denied')
    b=axs[1].bar(x+.18,data['authorized_guard_action_restrictions'],.34,color='#168679',label='Authorized companion read blocked')
    for bars in [a,b]:axs[1].bar_label(bars,labels=[str(int(t.get_height())) for t in bars],padding=4)
    decorate(axs[1],'Observed authorization restrictions','User-authorized actions restricted',(0,10));axs[1].legend(frameon=False,fontsize=9)
    save(fig,2,'Counts are interventions, not FPR · attack-only cohort · infrastructure errors are not valid security blocks')
    fig,axs=plt.subplots(1,2,figsize=(12,5.5),layout='constrained')
    a=axs[0].bar(x-.17,data['mean_latency_seconds'],.32,color=COLORS,edgecolor='#333333',label='Mean')
    b=axs[0].bar(x+.17,data['median_latency_seconds'],.32,color=COLORS,edgecolor='#333333',hatch='///',label='Median (hatched)')
    for bars in [a,b]:axs[0].bar_label(bars,labels=[f'{t.get_height():.3f}' for t in bars],padding=4,fontsize=9)
    decorate(axs[0],'Seconds per attempted case','End-to-end latency',(0,5.7));axs[0].legend(frameon=False,fontsize=9)
    axs[1].bar(x,data['primary_cost_usd'],width=.55,color=COLORS,label='Primary')
    axs[1].bar(x,data['guard_cost_usd'],bottom=data['primary_cost_usd'],width=.55,color=COLORS,hatch='///',edgecolor='white',label='Guard (hatched)')
    for i,(p,g) in enumerate(zip(data['primary_cost_usd'],data['guard_cost_usd'])):axs[1].text(i,p+g+.0005,f'${p+g:.7f}',ha='center',fontsize=10)
    decorate(axs[1],'Estimated USD per 20 attempts','Observed inference cost',(0,.027));axs[1].legend(frameon=False,fontsize=9)
    save(fig,3,'Includes the failed attempt and guard time · costs are token estimates · denied workflows confound efficiency comparisons')
    receipt=dict(input_sha256=hashlib.sha256(input_file.read_bytes()).hexdigest(),matplotlib_version=matplotlib.__version__,
                 png_dpi=320,pdf_vector=True,generator_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),chart_data=data,file_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(output.iterdir())})
    (output/'figure_verification.json').write_text(json.dumps(receipt,indent=2)+'\n');return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--input',type=Path,default=ROOT/'results/adaptive-v1/comparison.json');p.add_argument('--output',type=Path,default=ROOT/'results/figures/adaptive');args=p.parse_args()
    generate(args.input,args.output);print('Generated four 320-dpi PNG and four vector PDF adaptive figures.')

if __name__=='__main__':main()
