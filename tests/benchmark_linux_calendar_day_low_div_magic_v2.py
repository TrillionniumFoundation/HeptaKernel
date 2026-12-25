#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact anonymous ordinal numeric corpus, defined original C versus native-only validity/refusals."""
import argparse,json,os,statistics,struct,tempfile,re
from pathlib import Path
from linux_calendar_day_low_div_magic_v2_native import R,FIX,BASE,OLD,NEW,PROVIDER,COMP,DECODE,NAMES,sha,run,source
import linux_calendar_day_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
    semantic=(R/'validation/native-linux-calendar-day-low-div-magic-v2-20261225/report.json').read_bytes();assert sha(semantic)=='6ec7aa7d1e4aaf0ec3b2abdd6294b609f20efeb990c74e365bb245723d163e77'
    prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(6)];orig=[]
    for raw,mode in compare.cases():
        result=compare.model(raw,mode);orig.append(struct.pack('<3Q',raw,mode,result))
        d=compare.signed(raw)
        kind=5 if abs(d)>compare.LIMIT or mode>4 else 4 if mode==0 else mode-1
        rows[kind].append(struct.pack('<4Q',kind,raw,mode,result))
    counts=list(map(len,rows));original=b''.join(orig)
    assert sum(counts)==21410 and sum(counts[:4])==17100 and counts[4:]==[4275,35] and sha(original)==prior['comparison']['corpus_sha256']
    payload={k:b''.join(b''.join(q) for q in rows[:k]) for k in (4,6)}
    fixture=R/'tests/fixtures/linux_calendar_day_low_div_magic_cost_v2/bench.c'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);profiles={};strict={}
        pb=source(PROVIDER);po=run(c,input=pb,env={'PATH':''});assert sha(po)==PROVIDER[2] and po==run(c,input=pb,env={'PATH':''})
        (d/'provider.o').write_bytes(po)
        for tag,r in [('old',OLD),('new',NEW)]:
            b=source(r);raw=run(c,input=b,env={'PATH':''});assert sha(raw)==r[2] and raw==run(c,input=b,env={'PATH':''})
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'provider.o',obj,'-o',so)
            stack.NAMES=NAMES;st=stack.analyze(so,7);assert st['engineering_pass']==7
            profiles[tag]=(sha(so.read_bytes()),'native');strict[tag]=st
        for tag,opt in [('C0',['-O0']),('C2',['-O2']),('CUB',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
            so=d/(tag+'.so');run('gcc','-shared','-fPIC','-Wall','-Wextra','-Werror',*opt,FIX/'oracle.c','-o',so);profiles[tag]=(sha(so.read_bytes()),'C')
        exe=d/'bench';run('cc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n,k):
            assert profiles[tag][1]=='native' or k==4
            r=json.loads(run(exe,d/(tag+'.so'),str(sum(counts[:k])),str(n),profiles[tag][1],str(k),input=payload[k]))
            assert r['rows']==counts[:k] and r['checked_calls']==(n+1)*sum(counts[:k])
            return dict(label=tag,**r)
        correct4=[measure(tag,1,4) for tag in profiles];assert len({tuple(r['checksums']) for r in correct4})==1
        correct6=[measure(tag,1,6) for tag in ('old','new')];assert len({tuple(r['checksums']) for r in correct6})==1
        times=[]
        for left,right,k in [('C2','old',4),('C2','new',4),('old','new',6)]:
            rr=[measure(tag,5,k) for tag in [left,right,right,left,right,left,left,right]]
            assert len({tuple(r['checksums']) for r in rr})==1
            stats={tag:{metric:[statistics.median([r[metric][j]/(counts[j]*(5 if metric=='hot_ns' else 1)) for r in rr if r['label']==tag]) for j in range(k)] for metric in ('first_ns','hot_ns')} for tag in (left,right)}
            times.append(dict(pair=[left,right],groups=k,runs=rr,ns_per_checked_call_by_stratum=stats))
        out=dict(status='ORDINARY_COST_NO_ADOPTION',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,provider=PROVIDER,semantic_report_sha256=sha(semantic),cpu_affinity=affinity,original_receipt_sha256=sha(BASE.read_bytes()),original_c_fixture_sha256=sha((FIX/'oracle.c').read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),original_rows=sum(counts),strata=['year','month','day','day-of-year','validity-only','refusal'],rows_by_stratum=counts,original_stream_sha256=sha(original),grouped_defined_sha256=sha(payload[4]),grouped_all_sha256=sha(payload[6]),profiles=profiles,strict=strict,correctness_defined=correct4,correctness_native_all=correct6,timings=times,scope='All exact original anonymous ordinal numeric rows, grouped by field and original validity rules. C cost only original defined four fields, no C called on native-only validity/refusal. Both original two-object graphs pass fixed strict before actual timing. Shared direct caller no actual clock/calendar/system/kernel.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
