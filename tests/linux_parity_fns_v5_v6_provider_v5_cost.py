#!/usr/bin/env python3
"""Complete original anonymous scalar rank graphs, matched stratified 2x2 provider/caller cost."""
import argparse,hashlib,json,os,statistics,struct,subprocess,tempfile,sys
from pathlib import Path
import linux_parity_fns_v5_v6_provider_v5_joint as j
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--joint-report',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve()
 assert j.sha(c.read_bytes())==j.COMP and j.sha((j.R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==j.DECODE
 assert j.sha(a.joint_report.read_bytes())=='7a287f32218f0904d0d24419e042f7b8c1f85975fa7ba91a78778a6e3622aba1'
 history=json.loads(a.joint_report.read_bytes())
 old=j.BASE.read_bytes();assert j.sha(old)=='c1e01e5e49af706333d5f166970da7c351a9e17bc2af0162d43789b88d740ab8';hist=json.loads(old)
 j.stack.NAMES=j.NAMES
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);obs={}
  for k,pin in [('canonical',j.PROVIDER),('v4',j.V4),('provider_v5',j.V5),('v5',j.COMBINED),('v6',j.PRIOR_SHIFT)]:
   src=j.source(pin);raw=j.run(c,input=src,env={'PATH':''});assert j.sha(raw)==pin[2] and raw==j.run(c,input=src,env={'PATH':''});o=d/(k+'.o');o.write_bytes(raw);obs[k]=o
  for p in ('canonical','v4','provider_v5'):assert b'There are no relocations' in j.run('readelf','-Wr',obs[p])
  for v in ('v5','v6'):
   z=j.run('readelf','-Wr',obs[v]);assert z.count(b'R_X86_64_PLT32')==1 and z.count(b'native_linux_ffs64_nonzero_v1')==1
  links={};strict={}
  allarms=['v5_canonical','v5_v4','v6_canonical','v6_v4','v5_provider_v5','v6_provider_v5'];arms=['v5_v4','v5_provider_v5','v6_v4','v6_provider_v5','C_O2']
  for arm in allarms:
   v,p=arm.split('_',1)
   for order,objs in [('forward',[obs[p],obs[v]]),('reverse',[obs[v],obs[p]])]:
    name=arm+'_'+order;stored_name=name.replace('_provider_v5_','_v5_');so=d/(name+'.so');j.run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*objs,'-o',so);assert not j.run('nm','-u',so).strip() and b'There are no relocations' in j.run('readelf','-Wr',so)
    assert j.sha(so.read_bytes())==history['replay'][stored_name]['linked_sha256']
    st=j.stack.analyze(so,7);assert st['engineering_pass']==7 and st['engineering_hold']==0 and st==history['replay'][stored_name]['static_stack'];links[name]=so;strict[name]=st
  # All twelve exact whole linked seven-export graphs have passed prior to any actual calls.
  refs={}
  for name,opt in [('o0','-O0'),('o2','-O2')]:
   path=j.FIX/'oracle.c';assert j.sha(path.read_bytes())==hist['harnesses']['tests/fixtures/linux_scalar_parity_fns_values_v1/oracle.c']['sha256']
   p=d/(name+'.so');j.run('gcc','-shared','-fPIC',opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',path,'-o',p);refs[name]=p
  corpus=d/'corpus.bin';comp={}
  for name,so in links.items():
   out=d/(name+'.json');tmp=d/(name+'.bin')
   j.run(sys.executable,'-I','-S','-B',j.compare.__file__,'--native',so,'--original-o0',refs['o0'],'--original-o2',refs['o2'],'--output',out,'--corpus',tmp)
   z=json.loads(out.read_bytes());assert z==hist['comparison'] and j.sha(tmp.read_bytes())==hist['comparison']['corpus_sha256'];comp[name]=z
   if not corpus.exists():corpus.write_bytes(tmp.read_bytes())
   tmp.unlink()
  bench=d/'bench';fixture=j.R/'tests/fixtures/linux_parity_fns_v5_v6_provider_v4_cost/bench.c';j.run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror',fixture,'-o',bench,'-ldl')
  cpu=min(os.sched_getaffinity(0));samples=[];strata=[];names=['parity','rank_under_8','rank_high_present','rank_high_absent'];sizes=[8256,40200,18836,59364]
  for order in ('forward','reverse'):
   for flip in (0,1):
    lines=j.run('taskset','-c',cpu,bench,*[links[a+'_'+order] for a in arms[:-1]],refs['o2'],corpus,flip).decode().splitlines()
    ss=[]
    for line in lines:
     m,rr,slot,k,n,rep,elapsed,checksum=map(int,line.split());assert n==sizes[m] and n*rep>=65536
     ss.append(dict(stratum=names[m],order=order,process_flip=flip,round=rr,slot=slot,arm=arms[k],rows=n,repeats=rep,calls=n*rep,elapsed_ns=elapsed,checksum=checksum))
    assert len(ss)==100
    for group in names:
     z=[x for x in ss if x['stratum']==group];assert len(z)==25 and len({x['checksum'] for x in z})==1
     for k in arms:assert sorted(x['slot'] for x in z if x['arm']==k)==list(range(5))
     for rr in range(5):assert {x['arm'] for x in z if x['round']==rr}==set(arms)
     med={k:statistics.median(x['elapsed_ns'] for x in z if x['arm']==k) for k in arms}
     strata.append(dict(stratum=group,order=order,process_flip=flip,median_ns=med,v5_provider5_over_v4=med['v5_provider_v5']/med['v5_v4'],v6_provider5_over_v4=med['v6_provider_v5']/med['v6_v4'],caller_v6_over_v5_provider4=med['v6_v4']/med['v5_v4'],caller_v6_over_v5_provider5=med['v6_provider_v5']/med['v5_provider_v5'],v6_provider5_over_C=med['v6_provider_v5']/med['C_O2']))
    samples.extend(ss)
  print(json.dumps(dict(scope='Previously qualified complete anonymous supplied scalar parity/rank caller: all 126656 original occurrence rows, 4 strata, provider v4/v5 only reachable FFS64nonzero; canonical included complete graphs semantic preflight, not timed again, parity and high absent paths not attributed to provider. No actual state/system; original C O0/O2 full semantic comparison, O2 timed. Two link orders with five-slot balanced and reverse paired processes. No universal performance/production claim.',joint_report_sha256=j.sha(a.joint_report.read_bytes()),corpus_sha256=j.sha(corpus.read_bytes()),strict= strict,comparison=comp,actual_samples=samples,strata=strata,timed_calls=sum(x['calls'] for x in samples),cpu=cpu,timing_nondeterministic=True),indent=2,sort_keys=True))
if __name__=='__main__':main()
