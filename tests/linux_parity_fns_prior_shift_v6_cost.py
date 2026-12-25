#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete original supplied scalar parity/rank corpus, four disjoint original strata."""
import argparse,hashlib,json,re,struct,tempfile
from pathlib import Path
import linux_scalar_parity_fns_values_v1_compare as compare
import linux_priority_arrays_stack_v1 as stack
from linux_parity_fns_prior_shift_v6_native import R,FIX,BASE,COMP,DECODE,OLD,NEW,COMBINED,PRIOR_SHIFT,PROVIDER,NAMES,sha,run,source
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--flip',type=int,choices=(0,1,2,3),required=True);a=p.parse_args();c=a.compiler.resolve()
 assert sha(c.read_bytes())==COMP and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DECODE
 hist=json.loads(BASE.read_bytes());pb=source(PROVIDER);stack.NAMES=NAMES
 expected=[('old',OLD,OLD[2]),('v5',COMBINED,COMBINED[2]),('v6',PRIOR_SHIFT,'c30d8f68143855a62c995762048ac0fb65ccfb5d0a60b5f6fa04d4a021fb9051')]
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);sos=[];st={}
  for k,pin,objsha in expected:
   b=source(pin);fn=sum(len(re.findall(rb'^fn ',x,re.M)) for x in (b,pb));oo=[]
   for i,(z,oid) in enumerate(((pb,PROVIDER[2]),(b,objsha))):
    raw=run(c,input=z,env={'PATH':''});assert sha(raw)==oid and raw==run(c,input=z,env={'PATH':''});o=d/(k+str(i)+'.o');o.write_bytes(raw);oo.append(o)
   rel=run('readelf','-Wr',oo[1]);assert rel.count(b'R_X86_64_PLT32')==1 and rel.count(b'native_linux_ffs64_nonzero_v1')==1 and b'There are no relocations' in run('readelf','-Wr',oo[0])
   so=d/(k+'.so');run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*oo);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
   z=stack.analyze(so,fn);assert z['engineering_pass']==7 and z['engineering_hold']==0;st[k]=z;sos.append(so)
  # Complete old/rank/combined seven-export graphs strict before any target.
  path=FIX/'oracle.c';assert sha(path.read_bytes())==hist['harnesses']['tests/fixtures/linux_scalar_parity_fns_values_v1/oracle.c']['sha256']
  oracle=d/'c.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=undefined',path,'-o',oracle)
  raw=b''.join(struct.pack('<4Q',m,w,n,compare.model(m,w,n)) for m,w,n in compare.cases());assert sha(raw)==hist['comparison']['corpus_sha256'];corpus=d/'corpus.bin';corpus.write_bytes(raw)
  exe=d/'bench';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror',FIX/'prior_shift_original_cost_v6.c','-o',exe,'-ldl')
  lines=run(exe,*sos,oracle,corpus,a.flip).decode().splitlines();out={}
  for line in lines:
   m,k,c,n,s=line.split();out.setdefault(m,{})[k]=dict(calls=int(c),ns=int(n),sum=int(s))
  assert len(out)==4 and all(len(v)==4 for v in out.values())
  a.output.write_text(json.dumps(dict(status='PASS_ORIGINAL_CORPUS_STRATIFIED_COST',flip=a.flip,corpus_sha256=hist['comparison']['corpus_sha256'],preflight_calls=126656*4,strict=st,measurements=out,strata=['parity','rank_under_8','rank_high_present','rank_high_absent'],scope='Only original anonymous supplied scalar parity/rank values. Only previous cumulative byte selection changed between v5/v6; original canonical provider exact. No actual kernel, network, memory or state.'),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
