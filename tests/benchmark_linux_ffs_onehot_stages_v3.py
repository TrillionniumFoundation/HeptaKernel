#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same original anonymous bit-scan numeric cases and shared scalar caller."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_ffs_onehot_stages_v3_native import R,BASE,OLD,NEW,COMP,DECODE,sha,run,source,cases,ref
import linux_priority_arrays_stack_v1 as stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
    semantic=(R/'validation/native-linux-ffs-onehot-stages-v3-20261225/report.json').read_bytes();assert sha(semantic)=='5428b1567fac499d404b6a6f46fd3f6d2cca339dd0af2f2b6906c671b1757ef4'
    prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(5)]
    for case in cases.selected_cases():
        m=ref.EXPORTS.index(case['entry']);w=case['args'][0];want=ref.evaluate(case['entry'],w);rows[m].append(struct.pack('<3Q',m,w,want))
    counts=list(map(len,rows));total=sum(counts);assert counts==[2059]*5
    payload=b''.join(b''.join(q) for q in rows)
    fixture=R/'tests/fixtures/linux_fls_fixed_stages_cost_v2/bench.c';oracle=R/'tests/linux_bit_scan_v1_linux_oracle.c';shim=R/'tests/fixtures/linux_bit_scan_v1_oracle/asm/types.h'
    assert sha(oracle.read_bytes())==prior['original_differential']['original_oracle_source']['sha256'] and sha(shim.read_bytes())==prior['original_differential']['original_type_shim']['sha256']
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);profiles={};strict={}
        for tag,r in [('old',OLD),('new',NEW)]:
            b=source(r);raw=run(c,input=b,env={'PATH':''});assert sha(raw)==r[2] and raw==run(c,input=b,env={'PATH':''})
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so)
            stack.NAMES=set(ref.EXPORTS);st=stack.analyze(so,5);assert st['engineering_pass']==5
            profiles[tag]=sha(so.read_bytes());strict[tag]=st
        for tag,opt in [('C0','-O0'),('C2','-O2')]:
            so=d/(tag+'.so');run('gcc','-std=gnu11',opt,'-fPIC','-shared','-Wall','-Wextra','-Werror','-I',R,'-I',shim.parents[1],oracle,'-o',so);profiles[tag]=sha(so.read_bytes())
        exe=d/'bench';run('cc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n):
            r=json.loads(run(exe,d/(tag+'.so'),str(total),str(n),'native',input=payload))
            assert r['rows']==counts and r['checked_calls']==(n+1)*total
            return dict(label=tag,**r)
        correct=[measure(tag,1) for tag in profiles];assert len({tuple(x['checksums']) for x in correct})==1
        times=[]
        for left,right in [('C2','old'),('C2','new'),('old','new')]:
            rr=[measure(tag,12) for tag in [left,right,right,left,right,left,left,right]]
            assert len({tuple(x['checksums']) for x in rr})==1
            stats={tag:{metric:[statistics.median([x[metric][j]/(counts[j]*(12 if metric=='hot_ns' else 1)) for x in rr if x['label']==tag]) for j in range(5)] for metric in ('first_ns','hot_ns')} for tag in (left,right)}
            times.append(dict(pair=[left,right],runs=rr,ns_per_checked_call_by_mode=stats))
        out=dict(status='ORDINARY_COST_NO_ADOPTION',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,semantic_report_sha256=sha(semantic),cpu_affinity=affinity,original_summary_sha256=sha(BASE.read_bytes()),original_c_fixture_sha256=sha(oracle.read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),defined_rows=total,rows_by_mode=counts,case_order=list(ref.EXPORTS),grouped_stream_sha256=sha(payload),profiles=profiles,strict=strict,correctness=correct,timings=times,scope='Only exact original anonymous scalar numerical bit-scan input vectors, complete unchanged original oracle C and same direct ordinary caller. Both exact old/new strict objects before any calls. Unchanged three fixed-stage FLS modes as cost controls. No actual system or kernel.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
