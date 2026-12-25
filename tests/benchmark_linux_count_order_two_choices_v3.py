#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched original anonymous integer order corpus, exact original LP64 C cost."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_count_order_fixed_stages_v2_native import R,FIX,BASE,OLD,NEW,PROVIDER,COMP,DECODE,NAMES,sha,run,source
import linux_count_order_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
    affinity=sorted(os.sched_getaffinity(0));assert len(affinity)==1
    semantic=(R/'validation/native-linux-count-order-fixed-stages-v2-20261225/report.json').read_bytes();assert sha(semantic)=='d709a2322bc52ae36de295301e700297eb7c579a9a5e9e17b585528059c335b1'
    linked_semantic=(R/'validation/native-linux-count-order-original-caller-fls-fixed-v2-20261225/portable-semantic.json').read_bytes();assert sha(linked_semantic)=='637ee582e9b22b05248e14712cdb656979f588b8b65bab0f09f1982505f43139'
    prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(2)];orig=[]
    for m,w in compare.cases():
        b=struct.pack('<3Q',m,w,compare.model(m,w));rows[m].append(b);orig.append(b)
    counts=list(map(len,rows));total=sum(counts);original=b''.join(orig)
    assert counts==prior['comparison']['native_by_mode'] and sha(original)==prior['comparison']['corpus_sha256']
    payload=b''.join(b''.join(q) for q in rows)
    fixture=R/'tests/fixtures/linux_count_order_fixed_stages_cost_v2/bench.c'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);profiles={};strict={}
        pb=source(PROVIDER);po=run(c,input=pb,env={'PATH':''});assert sha(po)==PROVIDER[2] and po==run(c,input=pb,env={'PATH':''})
        (d/'provider.o').write_bytes(po)
        fixed=(R/'src/linux_fls_fixed_stages_v2.hepta').read_bytes();assert sha(fixed)=='a5e6d46c72aa1e5b1ffd88afd40f93acb812c29175a4d19ce7e320989244a956'
        fp=run(c,input=fixed,env={'PATH':''});assert sha(fp)=='241f67b089242ee0d25b04c83b43e5c28604f3acb0da51b4e382b6940474e514' and fp==run(c,input=fixed,env={'PATH':''});(d/'fixed-provider.o').write_bytes(fp)
        for tag,r,provider_file in [('old',OLD,'provider.o'),('inline',NEW,'provider.o'),('linked',OLD,'fixed-provider.o')]:
            b=source(r);raw=run(c,input=b,env={'PATH':''});assert sha(raw)==r[2] and raw==run(c,input=b,env={'PATH':''})
            obj=d/(tag+'.o');obj.write_bytes(raw);so=d/(tag+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/provider_file,obj,'-o',so)
            stack.NAMES=NAMES;st=stack.analyze(so,7);assert st['engineering_pass']==7
            profiles[tag]=(sha(so.read_bytes()),'native');strict[tag]=st
        for tag,opts in [('C0',['-O0']),('C2',['-O2']),('CUB',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
            so=d/(tag+'.so');run('gcc','-shared','-fPIC','-Wall','-Wextra','-Werror',*opts,'-I',FIX,'-I',R,FIX/'oracle.c','-o',so);profiles[tag]=(sha(so.read_bytes()),'C')
        exe=d/'bench';run('cc','-O2','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n):
            r=json.loads(run(exe,d/(tag+'.so'),str(total),str(n),profiles[tag][1],input=payload))
            assert r['rows']==counts and r['checked_calls']==(n+1)*total
            return dict(label=tag,**r)
        correct=[measure(tag,1) for tag in profiles];assert len({tuple(r['checksums']) for r in correct})==1
        times=[]
        for left,right in [('old','inline'),('old','linked'),('linked','inline'),('C2','inline'),('C2','linked')]:
            rr=[measure(tag,10) for tag in [left,right,right,left,right,left,left,right]]
            assert len({tuple(r['checksums']) for r in rr})==1
            stats={tag:{metric:[statistics.median([r[metric][j]/(counts[j]*(10 if metric=='hot_ns' else 1)) for r in rr if r['label']==tag]) for j in range(2)] for metric in ('first_ns','hot_ns')} for tag in (left,right)}
            times.append(dict(pair=[left,right],runs=rr,ns_per_checked_call_by_mode=stats))
        out=dict(status='ORDINARY_THREE_CANDIDATE_COST_NO_ADOPTION',linked_semantic_report_sha256=sha(linked_semantic),fixed_provider_source_sha256='a5e6d46c72aa1e5b1ffd88afd40f93acb812c29175a4d19ce7e320989244a956',fixed_provider_object_sha256='241f67b089242ee0d25b04c83b43e5c28604f3acb0da51b4e382b6940474e514',compiler_sha256=COMP,decoder_sha256=DECODE,old=OLD,new=NEW,provider=PROVIDER,semantic_report_sha256=sha(semantic),cpu_affinity=affinity,original_receipt_sha256=sha(BASE.read_bytes()),original_c_fixture_sha256=sha((FIX/'oracle.c').read_bytes()),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),defined_rows=total,rows_by_mode=counts,original_stream_sha256=sha(original),grouped_stream_sha256=sha(payload),profiles=profiles,strict=strict,correctness=correct,timings=times,scope='Anonymous integer counts only, exact original 32/64 rows in original within-mode order. O0/O2/UBSan C precheck and O2 cost; prior actual C-only i386 semantic campaign pinned, no HIA i386 performance inference. Three independently already validated complete two-object graphs strict before timing. Direct inline and actual old caller with new fixed FLS provider are compared as separate arms with the exact original baseline. No actual system/kernel/resource use.')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
