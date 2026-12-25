#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Matched same-process cost on full original copied scalar corpus."""
import argparse,hashlib,json,struct,subprocess,tempfile
from pathlib import Path
import linux_bit_reverse_values_v1_compare as cmp
import linux_priority_arrays_stack_v1 as stack
from linux_bit_reverse_first_mask_free_v4_verify import PINS,C,DEC,R,sha,run
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--flip',type=int,choices=(0,1,2,3),required=True);a=p.parse_args();c=a.compiler.resolve()
 assert sha(c.read_bytes())==C and sha((R/'tests/linux_priority_arrays_stack_v1.py').read_bytes())==DEC
 reference=json.loads((R/'docs/evidence/native-linux-bit-reverse-values-v1.json').read_bytes())
 expected={'old':'deca0aa369db34b323c3b2c838109e946f8c4324875c807e0c4c7956da93acb6','v2':'f655d1c7a1add47a2806d87f7a955e2fa6c1fffd44f4cce4def976092937f9ce','v3':'ac5d68a89b152b9789608ffd3f6951fc5594e6c9da193b91d973ad44d13961b3','v4':'4623eea58a7b04d6198542d96b304bd925660050ad5b67e295fdcd5beb8a3a50'}
 with tempfile.TemporaryDirectory() as t:
  d=Path(t);stack.NAMES=set(cmp.NAMES);st={};sos=[]
  for k in ('old','v3','v4'):
   name,source,_=PINS[k]
   b=(R/'src'/(name+'.hepta')).read_bytes();assert sha(b)==source
   raw=run(c,input=b,env={'PATH':''});assert sha(raw)==expected[k] and raw==run(c,input=b,env={'PATH':''})
   o=d/(k+'.o');o.write_bytes(raw);so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so)
   assert b'There are no relocations' in run('readelf','-Wr',o) and b'There are no relocations' in run('readelf','-Wr',so) and not run('nm','-u',so).strip()
   z=stack.analyze(so,4);assert z['engineering_pass']==4 and z['engineering_hold']==0;st[k]=z;sos.append(so)
  # All full 4-export graphs passed before benchmark calls.
  fix=R/'tests/fixtures/linux_bit_reverse_values_v1';assert sha((fix/'oracle.c').read_bytes())==reference['harnesses']['tests/fixtures/linux_bit_reverse_values_v1/oracle.c']['sha256']
  oracle=d/'c.so';run('gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror',fix/'oracle.c','-o',oracle)
  raw=b''.join(struct.pack('<3Q',m,x,cmp.model(m,x)) for m,x in cmp.cases());assert sha(raw)==reference['comparison']['corpus_sha256'];corpus=d/'corpus.bin';corpus.write_bytes(raw)
  exe=d/'bench';run('gcc','-O2','-std=gnu11','-Wall','-Wextra','-Werror',R/'tests/linux_bit_reverse_first_mask_free_v4_latin_bench.c','-o',exe,'-ldl')
  raw=run(exe,*sos,oracle,corpus,a.flip).decode();out={}
  for line in raw.splitlines():
   m,arm,calls,ns,total=line.split();out.setdefault(m,{})[arm]=dict(calls=int(calls),ns=int(ns),sum=int(total))
  assert len(out)==4 and all(len(v)==4 for v in out.values())
  a.output.write_text(json.dumps(dict(status='PASS_COST_MEASURED',flip=a.flip,original_corpus_sha256=reference['comparison']['corpus_sha256'],preflight_calls=104340*4,strict=st,measurements=out,scope='Original copied scalar value corpus, same process and original O2 C constant profile; no whole kernel or deployment claim.'),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':main()
