#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same original anonymous numeric rank corpus, cost grouping by original rank and absence."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_fns64_parallel_rank_v4_native import R,FIX,BASE,OLD,MID,NEW,PROVIDER,COMP,DECODE,NAMES,sha,run,source
import linux_scalar_parity_fns_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
    semantic=(R/'validation/native-linux-fns64-parallel-rank-v4-20261225/report.json').read_bytes();assert sha(semantic)=='dc0887cd2655958ce87c362cb9288079f70cc13143ca951131a36c9209f0d933'
    prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(4)];orig=[]
    for m,w,n in compare.cases():
        want=compare.model(m,w,n);orig.append(struct.pack('<4Q',m,w,n,want))
        kind=0 if not m else 1 if (n&0xffffffff)<8 else 2 if want==64 else 3
        rows[kind].append(struct.pack('<4Q',kind,w,n,want))
    counts=list(map(len,rows));total=sum(counts);original=b''.join(orig)
    assert counts==[8256,40200,59364,18836] and sha(original)==prior['comparison']['corpus_sha256']
    payload=b''.join(b''.join(q) for q in rows)
    fixture=R/'tests/fixtures/linux_fns64_byte_prefix_cost_v2/bench.c'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);profiles={};strict={}
        pb=source(PROVIDER);po=run(c,input=pb,env={'PATH':''});assert sha(po)==PROVIDER[2] and po==run(c,input=pb,env={'PATH':''})
        (d/'provider.o').write_bytes(po)
        for tag,r in [('old',OLD),('mid',MID),('new',NEW)]:
            b=source(r);raw=run(c,input=b,env={'PATH':''});assert sha(raw)==r[2] and raw==run(c,input=b,env={'PATH':''})
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'provider.o',obj,'-o',so)
            stack.NAMES=NAMES;st=stack.analyze(so,7);assert st['engineering_pass']==7
            profiles[tag]=(sha(so.read_bytes()),'native');strict[tag]=st
        for tag,opt in [('C0','-O0'),('C2','-O2')]:
            so=d/(tag+'.so');run('gcc','-shared','-fPIC',opt,'-Wall','-Wextra','-Werror',FIX/'oracle.c','-o',so);profiles[tag]=(sha(so.read_bytes()),'C')
        exe=d/'bench';run('cc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n):
            r=json.loads(run(exe,d/(tag+'.so'),str(total),str(n),profiles[tag][1],input=payload))
            assert r['rows']==counts and r['checked_calls']==(n+1)*total
            return dict(label=tag,**r)
        correct=[measure(tag,1) for tag in profiles];assert len({tuple(r['checksums']) for r in correct})==1
        times=[]
        for left,right in [('C2','new'),('old','new'),('mid','new')]:
            rr=[measure(tag,5) for tag in [left,right,right,left,right,left,left,right]]
            assert len({tuple(r['checksums']) for r in rr})==1
            stats={tag:{metric:[statistics.median([r[metric][j]/(counts[j]*(5 if metric=='hot_ns' else 1)) for r in rr if r['label']==tag]) for j in range(4)] for metric in ('first_ns','hot_ns')} for tag in (left,right)}
            times.append(dict(pair=[left,right],runs=rr,ns_per_checked_call_by_stratum=stats))
        out=dict(status='ORDINARY_COST_NO_ADOPTION',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,mid=MID,new=NEW,provider=PROVIDER,semantic_report_sha256=sha(semantic),cpu_affinity=affinity,original_receipt_sha256=sha(BASE.read_bytes()),original_c_fixture_sha256=sha((FIX/'oracle.c').read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),defined_rows=total,strata=['unchanged parity control','low rank 0..7','rank>=8 absent','rank>=8 present'],rows_by_stratum=counts,original_stream_sha256=sha(original),grouped_stream_sha256=sha(payload),profiles=profiles,strict=strict,correctness=correct,timings=times,scope='All exact original anonymous supplied numeric rows, grouped by exact original rank and expected absence. All three complete original two-object graphs strict before cost; prior byte-prefix candidate is the mid comparator. C O0/O2 exact source; prior original sanitizer and guard campaign pinned. No actual bitmap/resource/system/kernel.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
