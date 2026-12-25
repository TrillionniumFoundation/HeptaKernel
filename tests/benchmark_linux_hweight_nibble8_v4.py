#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same original anonymous bit-value corpus and direct common caller, original C profiles."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_hweight_nibble8_v4_native import R,FIX,BASE,MID,NEW,COMP,DECODE,sha,run
OLD=MID
import linux_hweight_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
    semantic=(R/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes();assert sha(semantic)=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813'
    prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(4)]
    original_rows=[]
    for m,x in compare.cases():
        b=struct.pack('<3Q',m,x,compare.model(m,x));rows[m].append(b);original_rows.append(b)
    original=b''.join(original_rows);counts=list(map(len,rows));total=sum(counts)
    assert counts==prior['comparison']['native_by_mode'] and sha(original)==prior['comparison']['corpus_sha256']
    payload=b''.join(b''.join(r) for r in rows)
    fixture=R/'tests/fixtures/linux_hweight_sum_product_cost_v2/bench.c'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);profiles={};strict={}
        for tag,r in [('old',OLD),('new',NEW)]:
            n,s,o=r;b=(R/'src'/(n+'.hepta')).read_bytes();assert sha(b)==s
            raw=run(c,input=b,env={'PATH':''});assert sha(raw)==o and raw==run(c,input=b,env={'PATH':''})
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
            stack.NAMES=set(compare.NAMES);st=stack.analyze(so,4);assert st['engineering_pass']==4
            profiles[tag]=(sha(so.read_bytes()),'native');strict[tag]=st
        for tag,prefix,opts in [('C32slow','software',['-DBITS_PER_LONG=32']),('C32fast','software',['-DBITS_PER_LONG=32','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER']),('C64slow','software',['-DBITS_PER_LONG=64']),('C64fast','software',['-DBITS_PER_LONG=64','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER'])]:
            so=d/(tag+'.so');run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',*opts,FIX/'oracle.c','-o',so);profiles[tag]=(sha(so.read_bytes()),prefix)
        exe=d/'bench';run('cc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n):
            r=json.loads(run(exe,d/(tag+'.so'),str(total),str(n),profiles[tag][1],input=payload))
            assert r['rows']==counts and r['checked_calls']==(n+1)*total
            return dict(label=tag,**r)
        correct=[measure(tag,1) for tag in profiles];assert len({tuple(r['checksums']) for r in correct})==1
        times=[]
        for left,right in [('C64slow','new'),('C64fast','new'),('old','new')]:
            rr=[measure(tag,5) for tag in [left,right,right,left,right,left,left,right]]
            assert len({tuple(r['checksums']) for r in rr})==1
            stats={tag:{metric:[statistics.median([r[metric][j]/(counts[j]*(5 if metric=='hot_ns' else 1)) for r in rr if r['label']==tag]) for j in range(4)] for metric in ('first_ns','hot_ns')} for tag in (left,right)}
            times.append(dict(pair=[left,right],runs=rr,ns_per_checked_call_by_mode=stats))
        out=dict(status='ORDINARY_COST_NO_ADOPTION',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,semantic_report_sha256=sha(semantic),cpu_affinity=affinity,original_receipt_sha256=sha(BASE.read_bytes()),original_c_fixture_sha256=sha((FIX/'oracle.c').read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),defined_rows=total,rows_by_mode=counts,original_stream_sha256=sha(original),grouped_stream_sha256=sha(payload),profiles=profiles,strict= strict,correctness=correct,timings=times,scope='Exact original ordinary numeric hamming weight rows only, grouped by original mode with order within mode preserved. Original O2 C software slow/fast host BITS_PER_LONG configurations. Both actual C flag variants benchmarked at LP64; 32-bit host macro profiles prechecked, not actual i386. Prior full sanitizer/strict/cross-control report pinned. Both HIA objects strict before execution. The preceding 32/64 sum-product image is the old timing comparator; original 8/16 bodies there are unchanged. New changes only 8; 16/32/64 act as same-body controls. Shared direct caller checks every result. No kernel or production path.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
