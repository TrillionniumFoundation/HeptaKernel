#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same original defined signed extension values, balanced four timing positions."""
import argparse,json,struct,tempfile
from pathlib import Path
import linux_sign_extend_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
from linux_sign_extend_low_minus_sign_v3_native import R,FIX,BASE,C,DEC,PINS,sha,run
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--flip',type=int,choices=(0,1,2,3),required=True);a=p.parse_args();c=a.compiler.resolve()
 assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 hist=json.loads(BASE.read_bytes());stack.NAMES=set(cmp.NAMES)
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);sos=[];st={}
  for k,pin in PINS.items():
   b=(R/'src'/(pin[0]+'.hepta')).read_bytes();assert sha(b)==pin[1];expected=pin[2] if k!='new' else 'c5af095143be47bdeb0263743c742b830ab248bdc4719f1e35239956117124d9'
   raw=run(c,input=b,env={'PATH':''});assert sha(raw)==expected and raw==run(c,input=b,env={'PATH':''});o=d/(k+'.o');o.write_bytes(raw);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   assert b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip();z=stack.analyze(so,2);assert z['engineering_pass']==2 and z['engineering_hold']==0;st[k]=z;sos.append(so)
  # Complete original two-export graphs strict prior to any invocation.
  path=FIX/'oracle.c';assert sha(path.read_bytes())==hist['harnesses']['tests/fixtures/linux_sign_extend_values_v1/oracle.c']['sha256']
  oracle=d/'c.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',path,'-o',oracle)
  rows=[]
  for m,x,i in cmp.cases():
   v,w=cmp.model(m,x,i);rows.append(struct.pack('<5Q',m,x,i,int(v),w))
  raw=b''.join(rows);assert sha(raw)==hist['comparison']['corpus_sha256'];corpus=d/'corpus.bin';corpus.write_bytes(raw)
  exe=d/'bench';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror',FIX/'low_minus_sign_cost_v3.c','-o',exe,'-ldl')
  lines=run(exe,*sos,oracle,corpus,a.flip).decode().splitlines();out={}
  for line in lines:
   m,k,n,t,s=line.split();out.setdefault(m,{})[k]=dict(calls=int(n),ns=int(t),sum=int(s))
  assert len(out)==2 and all(len(v)==4 for v in out.values())
  a.output.write_text(json.dumps(dict(status='PASS_DEFINED_ORIGINAL_CORPUS_COST',flip=a.flip,corpus_sha256=hist['comparison']['corpus_sha256'],preflight_HIA_calls=len(rows)*2*3,preflight_original_C_calls=sum(hist['comparison']['valid_rows_by_mode']),strict=st,measurements=out,scope='Original anonymous sign extension values, original defined rows timed only, full original row stream prechecked including HIA refusal/status. All timing positions balanced, no kernel or system claim.'),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
