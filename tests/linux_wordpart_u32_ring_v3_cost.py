#!/usr/bin/env python3
"""Matched scalar standalone LP64 and actual narrow/wide ILP32-profile caller costs."""
import argparse,json,os,statistics,struct,tempfile
from pathlib import Path
from linux_wordpart_u32_ring_v3_native import R,FIX,BASE,IBASE,C,DEC,PINS,sha,run,cmp,ilp,stack
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--semantic',type=Path,required=True);a=p.parse_args();c=a.compiler.resolve();assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 assert sha(a.semantic.read_bytes())=='a0ffdd7452cb2c9ef9ce153271c2baf8407d6ad5bda689ecbcac95f34eaa4517';hist=json.loads(a.semantic.read_bytes());lp=json.loads(BASE.read_bytes());ip=json.loads(IBASE.read_bytes())
 rows=[(m,x,cmp.model(m,x)) for m,v in cmp.cases() for x in (v,v&0xffffffff)]
 irows=[(m,p,v,ilp.model(m,p,v)) for m,p,v in ilp.cases()]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objs={};links={};strict={}
  for k,pin in PINS.items():
   source=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(source)==pin[1];raw=run(c,input=source,env={'PATH':''});assert raw==run(c,input=source,env={'PATH':''}) and sha(raw)==pin[2];o=d/(k+'.o');o.write_bytes(raw);objs[k]=o
  z=run('readelf','-Wr',objs['caller']);assert z.count(b'R_X86_64_PLT32')==1 and z.count(b'native_linux_repeat_byte_u32_value_v1')==1
  for k in ('old','new','opt'):
   for suffix,oo in [('',[objs[k]]),('F',[objs[k],objs['caller']]),('R',[objs['caller'],objs[k]])]:
    name=k+suffix;so=d/(name+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',*oo,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so);stack.NAMES=set(cmp.NAMES)|({ilp.NAME} if suffix else set());st=stack.analyze(so,len(stack.NAMES));assert st['engineering_pass']==len(stack.NAMES) and st['engineering_hold']==0 and st==hist['results'][name]['static_stack'];links[name]=so;strict[name]=st
  # All nine full original six/seven-export objects and graphs strict before any target call.
  original=d/'C.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',FIX/'oracle.c','-o',original)
  corpus=d/'lp.bin';corpus.write_bytes(b''.join(struct.pack('<3Q',*x) for x in rows));assert sha(corpus.read_bytes())==lp['comparison']['corpus_sha256']
  icorpus=d/'il.bin';icorpus.write_bytes(b''.join(struct.pack('<4Q',*x) for x in irows));assert sha(icorpus.read_bytes())==ip['comparison']['corpus_sha256']
  fixture=R/'tests/fixtures/linux_wordpart_u32_ring_v3/bench.c';bench=d/'bench';run('gcc','-O2','-Wall','-Wextra','-Werror','-std=gnu11',fixture,'-o',bench,'-ldl')
  cpu=min(os.sched_getaffinity(0));allrows=[];strata=[]
  for suffix in ('','F','R'):
   linked=bool(suffix);names=['old','new','opt']+([] if linked else ['C'])
   for mode in range(3 if linked else 6):
    count=sum(m==4 and (p if p<2 else 2)==mode for m,p,v,w in irows) if linked else sum(m==mode for m,v,w in rows)
    for flip in (0,1):
     lines=run('taskset','-c',cpu,bench,*[links[k+suffix] for k in names[:3]],original,icorpus if linked else corpus,int(linked),mode,flip).decode().splitlines();ss=[]
     for line in lines:
      rr,slot,k,n,rep,elapsed,checksum=map(int,line.split());assert n==count and n*rep>=65536
      ss.append(dict(profile='linked_'+suffix if linked else 'standalone',mode=mode,process_flip=flip,round=rr,slot=slot,arm=names[k],rows=n,repetitions=rep,calls=n*rep,elapsed_ns=elapsed,checksum=checksum))
     assert len(ss)==len(names)**2 and len({x['checksum'] for x in ss})==1
     for k in names:assert sorted(x['slot'] for x in ss if x['arm']==k)==list(range(len(names)))
     med={k:statistics.median(x['elapsed_ns'] for x in ss if x['arm']==k) for k in names}
     strata.append(dict(profile='linked_'+suffix if linked else 'standalone',mode=mode,process_flip=flip,median_ns=med,opt_over_v2=med['opt']/med['new'],opt_over_old=med['opt']/med['old'],**({'opt_over_C':med['opt']/med['C']} if not linked else {})))
     allrows.extend(ss)
  print(json.dumps(dict(scope='Original full anonymous scalar standalone occurrence values; original LP64 wide C given same numeric value (prior independent narrow C correctness preserved), actual ILP32-profile copied value caller mode4 narrow/wide/refusal routes only timed, all other ILP32 rows covered by full semantic report. No emulator timing comparison, no physical system or memory. Only narrow route reaches changed provider.',semantic_report=sha(a.semantic.read_bytes()),strict=strict,actual_samples=allrows,strata=strata,timed_calls=sum(x['calls'] for x in allrows),standalone_corpus_sha256=sha(corpus.read_bytes()),linked_corpus_sha256=sha(icorpus.read_bytes()),cpu=cpu,timing_nondeterministic=True),sort_keys=True,indent=2))
if __name__=='__main__':main()
