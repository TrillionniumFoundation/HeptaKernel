#!/usr/bin/env python3
"""Matched cost of the exact already-qualified anonymous scalar caller graphs."""
import argparse, hashlib, importlib.util, json, os, statistics, struct, subprocess as S, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(a,**kw):return S.run([str(x) for x in a],check=True,capture_output=True,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for k in ('prior-root','compiler','analyzer','upstream','candidate','joint-verifier','build'):p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();prior=a.prior_root.resolve();d=a.build.resolve();d.mkdir()
 assert sha(a.joint_verifier)=='a6d1050ebbfc75dc155896c8cb0bd99365006c5c351598db6aad894e9e4201ac'
 # Run exact original full three-arm scope; all six full eight-export strict gates precede target calls.
 joint=d/'joint.json'
 out=run([sys.executable,'-B',a.joint_verifier,'--prior-root',prior,'--compiler',a.compiler,'--analyzer',a.analyzer,'--upstream',a.upstream,'--variant',prior/'src/linux_scalar_byte_swap_half_mask_v2.hepta','--variant-receipt',prior/'validation/native-linux-scalar-byte-swap-half-mask-v2-20261225/report.json','--candidate',a.candidate,'--build',d/'qualified'])
 joint.write_bytes(out);ob=json.loads(out);assert ob['status']=='PASS_ORDINARY_ANONYMOUS_SCALAR_BYTEORDER_FULL_TWO_OBJECT_JOINT'
 assert len(ob['comparisons'])==len(ob['guards'])==6 and len(ob['original_seven_compiled_mutants_all_three'])==21 and len(ob['ld_refusals'])==6
 assert set(ob['objects'])=={'old','half','projection'}
 for vv in ob['objects'].values():
  assert len(vv)==2 and all(v['strict']['engineering_pass']==8 and not v['strict']['engineering_hold'] for v in vv)
 spec=importlib.util.spec_from_file_location('compare',prior/'tests/linux_scalar_byteorder_values_v1_compare.py');cmp=importlib.util.module_from_spec(spec);spec.loader.exec_module(cmp)
 corpus=d/'original-corpus.bin';rows=[]
 with corpus.open('wb') as f:
  for mode,v,p,t in cmp.cases():
   valid,want=cmp.model(16<<mode,v,p,t);f.write(struct.pack('<6Q',mode,v,p,t,int(valid),want));rows.append((mode,p,t,valid))
 assert sha(corpus)=='348d72db3f2ad4f7795381b39676ce1509afdce86f71b1598f5fdc513010409c'
 bench=d/'bench';fixture=HERE/'fixtures/linux_scalar_byteorder_projection_cost_v3/bench.c'
 run(['gcc','-O2','-Wall','-Wextra','-Werror',fixture,'-o',bench,'-ldl'])
 q=d/'qualified';arms=['old','half','projection','C'];samples=[];strata=[]
 # Each link order gets two independent balanced Williams designs, reversed in the second process.
 allowed=os.sched_getaffinity(0);cpu=min(allowed)
 for mode in range(3):
  for same in (0,1):
   expected=sum(m==mode and (p==t)==bool(same) and valid for m,p,t,valid in rows)
   for order in (0,1):
    for flip in (0,1):
     raw=run(['taskset','-c',cpu,bench,*[q/(k+str(order)+'.so') for k in arms[:3]],q/'le.so',q/'be.so',corpus,mode,same,flip]).decode().splitlines()
     zz=[]
     for line in raw:
      rr,slot,k,n,rep,ns,check=map(int,line.split());assert n==expected and rep%4==0 and n*rep>=65536
      zz.append(dict(width=16<<mode,same_profile=bool(same),link_order=order,process_flip=flip,round=rr,slot=slot,arm=arms[k],rows=n,repeats=rep,calls=n*rep,elapsed_ns=ns,checksum=check))
     assert len(zz)==16 and len({z['checksum'] for z in zz})==1
     for k in arms:assert sorted(z['slot'] for z in zz if z['arm']==k)==list(range(4))
     for rr in range(4):assert {z['arm'] for z in zz if z['round']==rr}==set(arms)
     samples.extend(zz)
     ns={k:statistics.median(z['elapsed_ns'] for z in zz if z['arm']==k) for k in arms}
     strata.append(dict(width=16<<mode,same_profile=bool(same),link_order=order,process_flip=flip,median_ns=ns,projection_over_old=ns['projection']/ns['old'],projection_over_half=ns['projection']/ns['half'],projection_over_C=ns['projection']/ns['C']))
 print(json.dumps(dict(scope='matched anonymous supplied integer VALUE-only costs; valid rows of full exact original corpus in separate width/same-profile strata; C path rotates 0..3 over repetitions, all prior invalid/status cases validated not timed because original C has no matching refusal contract; original HIA caller unchanged; no actual packet/state/kernel; no swahb32 caller reach',joint_replay_sha256=sha(joint),all_six_full_strict_before_calls=True,corpus_sha256=sha(corpus),whole_corpus_rows=len(rows),timed_calls=sum(z['calls'] for z in samples),actual_samples=samples,strata=strata,bench_source_sha256=sha(fixture),affinity_cpu=cpu,timing_not_deterministic=True),indent=2,sort_keys=True))
if __name__=='__main__':main()
