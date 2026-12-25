#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full fixed anonymous original forward/inverse search corpus; exact matched caller."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA,corpus,oracle,original_c,MASK
from linux_memchr_sequential4_native_v1 import OLD,NEW
import linux_priority_arrays_stack_v1 as stack
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
    report=(ROOT/'validation/native-linux-memchr-sequential4-v1-20261225/report.json').read_bytes();assert sha(report)=='16b1695f81ff1630e90820420a70f5c1b51d8be60b1e044a4203c7a061eedc27'
    base=(ROOT/'validation/native-linux-string-v1-20261224/report.json').read_bytes()
    known=json.loads(base);rows=[[] for _ in range(6)]
    for name,x,y,c,n,end,pad in corpus():
        if name not in ('memchr','memchr_inv'):continue
        wanted=oracle(name,x,y,c,n)
        kind=(0 if name=='memchr' else 3)+(0 if wanted==MASK else 1 if wanted<4 else 2)
        ao=(-len(x)-pad)%8 if end else pad%8
        rows[kind].append(struct.pack('<6Q',len(x),n,c,wanted,ao,kind)+x)
    counts=list(map(len,rows));total=sum(counts);assert total==17406 and sum(counts[:3])==known['valid_rows_by_export']['memchr']==8703 and sum(counts[3:])==known['valid_rows_by_export']['memchr_inv']==8703 and all(counts)
    payload=b''.join(b''.join(q) for q in rows)
    exact=original_c().encode();assert sha(exact)==known['original_function_extraction_sha256']
    adapter=b'''
uint64_t native_linux_memchr_v1(const void*a,uint64_t al,uint64_t c,uint64_t n){const unsigned char*p=linux_original_memchr(a,(int32_t)(uint32_t)c,n);return p?(uint64_t)(p-(const unsigned char*)a):UINT64_MAX;}
uint64_t native_linux_memchr_inv_v1(const void*a,uint64_t al,uint64_t c,uint64_t n){const unsigned char*p=linux_original_memchr_inv(a,(int32_t)(uint32_t)c,n);return p?(uint64_t)(p-(const unsigned char*)a):UINT64_MAX;}
'''
    fixture=ROOT/'tests/fixtures/linux_memchr_sequential4_cost_v1/bench.c'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);profiles={};strict={}
        (d/'original.c').write_bytes(exact+adapter)
        for tag,opts in [('C0',['-O0']),('C2',['-O2']),('CF',['-O2','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER','-DCONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS'])]:
            p=d/(tag+'.so');run('cc','-shared','-fPIC','-fno-builtin','-fno-strict-aliasing',*opts,d/'original.c','-o',p);profiles[tag]=sha(p.read_bytes())
        for tag,r in [('old',OLD),('new',NEW)]:
            n,s,o=r;b=(ROOT/'src'/(n+'.hepta')).read_bytes();assert sha(b)==s
            raw=run(comp,input=b,env={'PATH':''});assert sha(raw)==o and raw==run(comp,input=b,env={'PATH':''})
            obj=d/(tag+'.o');obj.write_bytes(raw);p=d/(tag+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',obj,'-o',p)
            stack.NAMES={'native_linux_strnlen_v1','native_linux_memchr_v1','native_linux_memchr_inv_v1','native_linux_memcmp_v1'}
            st=stack.analyze(p,5);assert st['engineering_pass']==4;strict[tag]=st;profiles[tag]=sha(p.read_bytes())
        exe=d/'bench';run('cc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n):
            r=json.loads(run(exe,d/(tag+'.so'),str(total),str(n),input=payload))
            assert r['rows']==counts and r['checked_calls']==(n+1)*total
            return dict(label=tag,**r)
        correct=[measure(tag,1) for tag in profiles];assert len({tuple(r['checksums']) for r in correct})==1
        times=[]
        for left,right in [('C2','old'),('C2','new'),('CF','new'),('old','new')]:
            seq=[left,right,right,left,right,left,left,right]
            rr=[measure(tag,5) for tag in seq];assert len({tuple(r['checksums']) for r in rr})==1
            stats={tag:{metric:[statistics.median([r[metric][j]/(counts[j]*(5 if metric=='hot_ns' else 1)) for r in rr if r['label']==tag]) for j in range(6)] for metric in ('first_ns','hot_ns')} for tag in (left,right)}
            times.append(dict(pair=[left,right],runs=rr,ns_per_checked_call_by_stratum=stats))
        out=dict(status='ORDINARY_COST_NO_ADOPTION',compiler_sha256=COMPILER_SHA,semantic_report_sha256=sha(report),prior_original_receipt_sha256=sha(base),old=OLD,new=NEW,cpu_affinity=affinity,original_c_sha256=sha(exact),adapter_sha256=sha(adapter),fixture_sha256=sha(fixture.read_bytes()),caller_sha256=sha(exe.read_bytes()),profiles=profiles,strict=strict,defined_rows=total,corpus_sha256=sha(payload),strata=['forward missing','forward hit <4','forward hit >=4','inverse missing','inverse hit <4','inverse hit >=4'],rows_by_stratum=counts,correctness=correct,timings=times,scope='Anonymous defined copied-byte values only. All original corpus rows in fixed within-stratum order, same low 3 alignment bits, original input and canaries checked each round outside timed stage. Original C adapters only normalize result pointers and input character as reference. Actual guard placement unchanged in separately pinned semantic campaign. No actual kernel/system use.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
