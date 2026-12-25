#!/usr/bin/env python3
"""Matched full original anonymous integer LP64 corpus costs, actual native vs original C."""
import argparse,hashlib,statistics,json,os,struct,tempfile,sys
from pathlib import Path
import linux_ffs_projection_elided_v4_native as q
R=Path(__file__).resolve().parents[1]
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--lp-report',type=Path,required=True);p.add_argument('--il-report',type=Path,required=True);a=p.parse_args()
 c=a.compiler.resolve();assert q.sha(c.read_bytes())==q.COMP and q.sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==q.DECODE
 assert q.sha(a.lp_report.read_bytes())=='44cd3157c8d9a5f639762f480c294b56bf027b528c68cb38a2aa1b08974e32c3' and q.sha(a.il_report.read_bytes())=='1c9849365f7ff5030a31f20f052245a6b38f9109d79d5b87f373d53913227cd7'
 prior=json.loads(a.lp_report.read_text());rows=[];raw=[]
 for case in q.cases.selected_cases():
  n=case['entry'];x=case['args'][0];want=q.ref.evaluate(n,x);rows.append((q.ref.EXPORTS.index(n),x,want));raw.append(struct.pack('<3Q',*rows[-1]))
 assert len(rows)==10295
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);q.stack.NAMES=set(q.ref.EXPORTS);libs=[];checks={}
  for pin in (q.OLD,q.NEW,q.V4):
   obj=d/(pin[0]+'.o');ob=q.run(c,input=q.source(pin),env={'PATH':''});assert q.sha(ob)==pin[2] and q.run(c,input=q.source(pin),env={'PATH':''})==ob;obj.write_bytes(ob);so=d/(pin[0]+'.so');q.run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',obj,'-o',so);assert b'There are no relocations' in q.run('readelf','-Wr',so) and not q.run('nm','-u',so).strip();st=q.stack.analyze(so,5);assert st['engineering_pass']==5 and st['engineering_hold']==0;checks[pin[0]]=st;libs.append(so)
  original=d/'original.so';oracle=R/'tests/linux_bit_scan_v1_linux_oracle.c';shim=R/'tests/fixtures/linux_bit_scan_v1_oracle/asm/types.h';q.run('gcc','-std=gnu11','-O2','-fPIC','-shared','-Wall','-Wextra','-Werror','-I',R,'-I',shim.parents[1],oracle,'-o',original);libs.append(original)
  bench=d/'bench';fixture=R/'tests/fixtures/linux_ffs_projection_elided_v4/bench.c';q.run('gcc','-O2','-Wall','-Wextra','-Werror',fixture,'-o',bench,'-ldl')
  corpus=d/'corpus.bin';corpus.write_bytes(b''.join(raw));samples=[];strata=[];arms=('old_v2','v3','v4','C');cpu=min(os.sched_getaffinity(0))
  for m,n in enumerate(q.ref.EXPORTS):
   for rev in (0,1):
    lines=q.run('taskset','-c',cpu,bench,*libs,corpus,m,rev).decode().splitlines();ss=[]
    for line in lines:
     rr,slot,k,nn,rep,elapsed,checksum=map(int,line.split());assert nn==prior['comparison']['old']['counts'][n] and nn*rep>=65536
     ss.append(dict(entry=n,process=rev,round=rr,slot=slot,arm=arms[k],rows=nn,reps=rep,calls=nn*rep,elapsed_ns=elapsed,checksum=checksum))
    assert len(ss)==16 and len({x['checksum'] for x in ss})==1
    for k in arms:assert sorted(x['slot'] for x in ss if x['arm']==k)==list(range(4))
    med={k:statistics.median(x['elapsed_ns'] for x in ss if x['arm']==k) for k in arms}
    strata.append(dict(entry=n,process=rev,median_ns=med,v4_over_v2=med['v4']/med['old_v2'],v4_over_v3=med['v4']/med['v3'],v4_over_C=med['v4']/med['C']))
    samples.extend(ss)
  print(json.dumps(dict(scope='LP64 actual original full scalar occurrence corpus, same supplied integer values and five exports, all strict before any call; no physical bitmap/system or native32 claim. ILP32 C correctness independent prior full report; not timed through QEMU.',strict=checks,lp_report_sha256=q.sha(a.lp_report.read_bytes()),il_report_sha256=q.sha(a.il_report.read_bytes()),corpus_sha256=q.sha(corpus.read_bytes()),actual_samples=samples,strata=strata,timed_calls=sum(x['calls'] for x in samples),cpu=cpu,timing_nondeterministic=True),indent=2,sort_keys=True))
if __name__=='__main__':main()
