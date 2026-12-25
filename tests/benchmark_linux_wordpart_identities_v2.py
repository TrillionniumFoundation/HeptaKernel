#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same exact ordinary original standalone inputs, six numeric exports checked."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_wordpart_identities_v2_native import R,FIX,BASE,C,DEC,PINS,sha,run
import linux_wordpart_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    sem=(R/'validation/native-linux-wordpart-identities-v2-20261225/report.json').read_bytes();assert sha(sem)=='8f7f695cbf3753016cdaa1de04f6d7965c934509996ea854ef9a4dcfbeaa1a32';aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    base=json.loads(BASE.read_bytes());rows=[[] for _ in range(6)];original=[]
    for m,v in cmp.cases():
        for x in (v,v&0xffffffff):
            b=struct.pack('<3Q',m,x,cmp.model(m,x));rows[m].append(b);original.append(b)
    counts=list(map(len,rows));total=sum(counts);payload=b''.join(map(b''.join,rows));assert counts==base['comparison']['native_by_mode'] and sha(b''.join(original))==base['comparison']['corpus_sha256']
    fixture=R/'tests/fixtures/linux_wordpart_identities_cost_v2/bench.c';stack.NAMES=set(cmp.NAMES)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);strict={};profiles={}
        for k in ('old','new'):
            pin=PINS[k];s=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(s)==pin[1];raw=run(c,input=s,env={'PATH':''});assert raw==run(c,input=s,env={'PATH':''}) and sha(raw)==pin[2]
            o=d/(k+'.o');o.write_bytes(raw);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();strict[k]=stack.analyze(so,6);assert strict[k]['engineering_pass']==6;profiles[k]=sha(so.read_bytes())
        so=d/'C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',FIX/'oracle.c','-o',so);profiles['C']=sha(so.read_bytes());exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,n):
            o=json.loads(run(exe,d/(tag+'.so'),total,n,'wide' if tag=='C' else 'native',input=payload));assert o['rows']==counts and o['checked_calls']==total*(n+1);return dict(label=tag,**o)
        pre=[measure(k,1) for k in profiles];assert len({tuple(x['checksums']) for x in pre})==1;timings=[]
        for left,right in [('old','new'),('C','new')]:
            seq=[left,right,right,left,right,left,left,right];reps=5;rr=[measure(k,reps) for k in seq];assert len({tuple(x['checksums']) for x in rr})==1
            med={k:[statistics.median(x['hot_ns'][m]/(counts[m]*reps) for x in rr if x['label']==k) for m in range(6)] for k in (left,right)};timings.append(dict(pair=[left,right],runs=rr,median_ns_per_checked_call=med,left_over_right=[a/b for a,b in zip(med[left],med[right])]))
        out=dict(status='SCOPED_COST_NO_ADOPTION',compiler_sha256=C,decoder_sha256=DEC,semantic_report_sha256=sha(sem),cpu_affinity=aff,source_and_object_pins=PINS,strict=strict,profiles=profiles,original_stream_sha256=sha(b''.join(original)),counts=counts,grouped_stream_sha256=sha(payload),caller_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),precheck=pre,timings=timings,scope='All six native standalone original numeric value rows, including already narrowed values; common original wide C entry given same numeric input as HIA, exact order within mode. Original narrow C source profile and true i386 caller remain in full independent semantic report, not timed here. All outputs checked. No adoption, actual kernel or system.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
