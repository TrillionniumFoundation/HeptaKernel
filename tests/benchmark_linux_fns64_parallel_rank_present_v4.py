#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-process original present-only numeric subset with low and high rank separately."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_fns64_parallel_rank_v4_native import R,FIX,BASE,OLD,MID,NEW,PROVIDER,COMP,DECODE,NAMES,sha,run,source
import linux_scalar_parity_fns_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE;aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    sem=(R/'validation/native-linux-fns64-parallel-rank-v4-20261225/report.json').read_bytes();assert sha(sem)=='dc0887cd2655958ce87c362cb9288079f70cc13143ca951131a36c9209f0d933';prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(3)];orig=[]
    for m,w,n in cmp.cases():
        want=cmp.model(m,w,n);orig.append(struct.pack('<4Q',m,w,n,want))
        if m and want==64:continue
        k=0 if not m else 1 if (n&0xffffffff)<8 else 2;rows[k].append(struct.pack('<4Q',k,w,n,want))
    counts=list(map(len,rows));total=sum(counts);payload=b''.join(map(b''.join,rows));assert counts[0]==8256 and counts[2]==18836 and 0<counts[1]<=40200 and sha(b''.join(orig))==prior['comparison']['corpus_sha256'];fixture=R/'tests/fixtures/linux_fns64_parallel_rank_present_v4/bench.c';stack.NAMES=NAMES
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);strict={};images={};pb=source(PROVIDER);po=run(c,input=pb,env={'PATH':''});assert sha(po)==PROVIDER[2] and po==run(c,input=pb,env={'PATH':''});(d/'provider.o').write_bytes(po)
        for k,pin in [('old',OLD),('mid',MID),('new',NEW)]:
            b=source(pin);raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and sha(raw)==pin[2];o=d/(k+'.o');o.write_bytes(raw);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'provider.o',o,'-o',so);assert not run('nm','-u',so).strip();strict[k]=stack.analyze(so,7);assert strict[k]['engineering_pass']==7;images[k]=sha(so.read_bytes())
        so=d/'C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',FIX/'oracle.c','-o',so);images['C']=sha(so.read_bytes());exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe);raw=json.loads(run(exe,*(d/(k+'.so') for k in ('old','mid','new','C')),total,input=payload));assert raw['precheck_calls']==4*total;rr=raw['samples'];assert len(rr)==288
        groups={};norm=[]
        for m in range(3):
            ratios={k:[] for k in ('old_over_new','mid_over_new','new_over_C')}
            for b in range(24):
                q=[x for x in rr if (x['mode'],x['block'])==(m,b)];assert len(q)==4 and {x['slot'] for x in q}==set(range(4)) and {x['arm'] for x in q}==set(range(4)) and len({x['checksum'] for x in q})==1 and all(x['calls']==counts[m] for x in q);ns={x['arm']:x['ns'] for x in q};ratios['old_over_new'].append(ns[0]/ns[2]);ratios['mid_over_new'].append(ns[1]/ns[2]);ratios['new_over_C'].append(ns[2]/ns[3])
            groups[['parity','low_present','high_present'][m]]={k:dict(by_block=v,median=statistics.median(v),greater_than_one=sum(x>1 for x in v)) for k,v in ratios.items()}
        norm=[x/y for x,y in zip(groups['high_present']['mid_over_new']['by_block'],groups['low_present']['mid_over_new']['by_block'])]
        median_ns={m:{k:statistics.median(x['ns']/x['calls'] for x in rr if x['mode']==i and x['arm']==arm) for arm,k in enumerate(('old','mid','new','C'))} for i,m in enumerate(('parity','low_present','high_present'))}
        weighted={k:(counts[1]*median_ns['low_present'][k]+counts[2]*median_ns['high_present'][k])/(counts[1]*median_ns['low_present']['new']+counts[2]*median_ns['high_present']['new']) for k in ('old','mid','C')}
        report=dict(present_subset_median_ns=median_ns,present_subset_hypothetical_weighted_over_new=weighted,status='PRESENT_ONLY_INTERLEAVED_COST_NO_ADOPTION',compiler_sha256=COMP,decoder_sha256=DECODE,sources=[OLD,MID,NEW,PROVIDER],semantic_report_sha256=sha(sem),strict=strict,images=images,cpu_affinity=aff,rows=counts,original_corpus_sha256=sha(b''.join(orig)),grouped_stream_sha256=sha(payload),caller_sha256=sha(fixture.read_bytes()),caller_elf_sha256=sha(exe.read_bytes()),timed_calls=sum(x['calls'] for x in rr),raw=raw,groups=groups,high_present_low_control_normalized_ratio=norm,high_present_low_control_normalized_median=statistics.median(norm),scope='Exact original anonymous parity values and original present-only FNS values, high and low rank groups separate (no absent row timed; full prior semantic and full-corpus cost preserved). All same-process direct signatures and outputs checked, all 24 arm permutations and balanced 3-mode position. Complete three original HIA graphs strict first, original C O2; no actual bitmap/stock kernel caller, no FNS32 HOLD or adoption. Normalization and corpus-weighted hypothetical ratio are descriptive.')
        a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
