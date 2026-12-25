#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-process counterbalanced exact original eight-bit and unchanged sixteen-bit control."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_hweight_nibble8_v4_native import R,FIX,BASE,MID,NEW,COMP,DECODE,sha,run
import linux_hweight_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE;aff=sorted(os.sched_getaffinity(0));assert len(aff)==1
    sem=(R/'validation/native-linux-hweight-nibble8-v4-20261225/report.json').read_bytes();assert sha(sem)=='189254b087fc7d8d8ba967b6193974f1caca773eecdad4d34f49f5207480b813';prior=json.loads(BASE.read_bytes());rows=[[] for _ in range(4)];original=[]
    for m,x in cmp.cases():
        b=struct.pack('<3Q',m,x,cmp.model(m,x));rows[m].append(b);original.append(b)
    allcounts=list(map(len,rows));assert allcounts==prior['comparison']['native_by_mode'] and sha(b''.join(original))==prior['comparison']['corpus_sha256'];counts=allcounts[:2];payload=b''.join(map(b''.join,rows[:2]));fixture=R/'tests/fixtures/linux_hweight_nibble8_interleaved_v4/bench.c';stack.NAMES=set(cmp.NAMES)
    with tempfile.TemporaryDirectory() as t:
        d=Path(t);strict={};images={}
        for k,pin in [('old',MID),('new',NEW)]:
            src=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(src)==pin[1];ob=run(c,input=src,env={'PATH':''});assert ob==run(c,input=src,env={'PATH':''}) and sha(ob)==pin[2];o=d/(k+'.o');o.write_bytes(ob);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();strict[k]=stack.analyze(so,4);assert strict[k]['engineering_pass']==4;images[k]=sha(so.read_bytes())
        so=d/'C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-DBITS_PER_LONG=64','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER',FIX/'oracle.c','-o',so);images['C']=sha(so.read_bytes());exe=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-ldl','-o',exe)
        raw=json.loads(run(exe,d/'old.so',d/'new.so',d/'C.so',*counts,input=payload));assert raw['precheck_calls']==3*sum(counts);rr=raw['samples'];assert len(rr)==144
        groups={};ratios=[[],[]];vc=[[],[]]
        for m in (0,1):
            for b in range(24):
                q=[x for x in rr if (x['block'],x['mode'])==(b,m)];assert len(q)==3 and {x['arm'] for x in q}=={0,1,2} and {x['slot'] for x in q}=={0,1,2} and len({x['checksum'] for x in q})==1 and len({x['calls'] for x in q})==1 and q[0]['calls']==counts[m]*(20 if m==0 else 1)
                x={z['arm']:z['ns'] for z in q};ratios[m].append(x[0]/x[1]);vc[m].append(x[1]/x[2])
            groups[str(m)]=dict(old_over_new=ratios[m],new_over_C=vc[m],old_over_new_median=statistics.median(ratios[m]),old_over_new_favorable=sum(x>1 for x in ratios[m]),new_over_C_median=statistics.median(vc[m]))
        normalized=[x/y for x,y in zip(*ratios)];out=dict(status='INTERLEAVED_COST_NO_ADOPTION',images=images,compiler_sha256=COMP,decoder_sha256=DECODE,semantic_report_sha256=sha(sem),cpu_affinity=aff,strict=strict,original_corpus_sha256=sha(b''.join(original)),timed_modes=[8,16],rows=counts,subset_sha256=sha(payload),caller_fixture_sha256=sha(fixture.read_bytes()),caller_exe_sha256=sha(exe.read_bytes()),total_timed_calls=sum(x['calls'] for x in rr),raw=raw,groups=groups,paired_control_normalized_ratio=normalized,paired_control_normalized_median=statistics.median(normalized),scope='Same process loads exact two full strictly qualified ordinary HIA images and original fast LP64 C numeric reference. All original 8-bit and 16-bit rows, six permutations balanced, width order alternates; every result checked. The 16-bit body is unchanged. Normalized ratio is descriptive, not a statistical confidence estimate or deployment claim. No real system, actual kernel, or production adoption.')
        a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
