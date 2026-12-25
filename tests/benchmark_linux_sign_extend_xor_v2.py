#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same defined original numeric rows, checked direct call cost only."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_sign_extend_xor_v2_native import R,FIX,BASE,C,DEC,PINS,sha,run
import linux_sign_extend_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
    sem=(R/'validation/native-linux-sign-extend-xor-v2-20261225/report.json').read_bytes();assert sha(sem)=='a2dd3a0da0705d0726b6c7ad7b4d45b24d6ca742de7e669b3c1fa12cbfd4ad25'
    aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    base=json.loads(BASE.read_bytes());rows=[[],[]];original=[]
    for m,x,i in cmp.cases():
        valid,want=cmp.model(m,x,i);original.append(struct.pack('<5Q',m,x,i,int(valid),want))
        if valid:rows[m].append(struct.pack('<3Q',x,i,want))
    counts=list(map(len,rows));payload=list(map(b''.join,rows));assert counts==base['comparison']['valid_rows_by_mode'] and sha(b''.join(original))==base['comparison']['corpus_sha256']
    fixture=R/'tests/fixtures/linux_sign_extend_xor_cost_v2/bench.c';stack.NAMES=set(cmp.NAMES)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);strict={};profiles={}
        for k,pin in PINS.items():
            s=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(s)==pin[1];raw=run(c,input=s,env={'PATH':''});assert raw==run(c,input=s,env={'PATH':''}) and sha(raw)==pin[2]
            o=d/(k+'.o');o.write_bytes(raw);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();strict[k]=stack.analyze(so,2);assert strict[k]['engineering_pass']==2;profiles[k]=sha(so.read_bytes())
        so=d/'C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',FIX/'oracle.c','-o',so);profiles['C']=sha(so.read_bytes());exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        def measure(tag,m,n):
            o=json.loads(run(exe,d/(tag+'.so'),counts[m],n,[32,64][m],int(tag!='C'),input=payload[m]));assert o['rows']==counts[m] and o['checked_calls']==counts[m]*(n+1);return dict(label=tag,**o)
        pre=[];timings=[]
        for m in (0,1):
            checks=[measure(k,m,1) for k in profiles];assert len({x['checksum'] for x in checks})==1;pre.append(checks)
            for left,right in [('old','new'),('C','new')]:
                seq=[left,right,right,left,right,left,left,right];reps=12;rr=[measure(k,m,reps) for k in seq];assert len({x['checksum'] for x in rr})==1
                med={k:statistics.median(x['hot_ns']/(counts[m]*reps) for x in rr if x['label']==k) for k in (left,right)};timings.append(dict(width=[32,64][m],pair=[left,right],runs=rr,median_ns_per_checked_call=med,left_over_right=med[left]/med[right]))
        out=dict(status='SCOPED_COST_NO_ADOPTION',compiler_sha256=C,decoder_sha256=DEC,semantic_report_sha256=sha(sem),cpu_affinity=aff,source_and_object_pins=PINS,strict=strict,profiles=profiles,full_original_stream_sha256=sha(b''.join(original)),defined_counts=counts,defined_stream_sha256=[sha(x) for x in payload],caller_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),precheck=pre,timings=timings,scope='Defined original numeric index rows only; unchanged order within width. Native mode 1 only; refusal and status remain in independently pinned full semantic evidence. C exact O2 original fixture without sanitizer for timing. All outputs checked. No deployment, real system, or adoption claim.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
