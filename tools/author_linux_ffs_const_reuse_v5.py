#!/usr/bin/env python3
"""Reuse five exact same-block scalar constants, no other source edits."""
import argparse,hashlib,re,json
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PIN='f7c00583fc387ce13d1900d3a77567de21c32a1ced9c1dc57ad0ad31a0d0a0e6'
CHANGES={
'native_linux_fls32_v1':('delta_const4',1),
'native_linux_ffs32_v1':('delta_const4',1),
'native_linux_fls64_v1':('delta_const5',1),
'native_linux_fls64_nonzero_v1':('z0',0),
'native_linux_ffs64_nonzero_v1':('z0',0)}
def derive(raw):
 assert hashlib.sha256(raw).hexdigest()==PIN
 notes=[]
 def edit(m):
  name=m[1];body=m[0];dup,value=CHANGES[name]
  b=body.index('block init(');end=body.index('\nend\n',b)+1;init=body[b:end];before=body[:b];after=body[end:]
  decl=f'  {dup}:u64 = const() {{"value":{value}}}\n';prior=f'  initial_index:u64 = const() {{"value":{value}}}\n'
  assert init.count(decl)==init.count(prior)==1 and init.index(prior)<init.index(decl)
  assert not re.search(r'\b'+dup+r'\b',before+after)
  tokens=list(re.finditer(r'\b'+dup+r'\b',init));assert len(tokens)>=2 and tokens[0].start()==init.index(decl)+2
  out=re.sub(r'\b'+dup+r'\b','initial_index',init.replace(decl,''))
  assert not re.search(r'\b'+dup+r'\b',out)
  notes.append(dict(function=name,block='init',type='u64',value=value,removed=dup,reused='initial_index',uses_replaced=len(tokens)-1,prior_definition_dominates=True))
  return before+out+after
 out=re.sub(r'^fn (\w+)\([^\n]+\n[\s\S]*?^end\n',edit,raw.decode(),flags=re.M).encode()
 assert len(notes)==5
 return out,notes
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');p.add_argument('--proof',type=Path);a=p.parse_args()
 src=R/'src/linux_ffs_projection_elided_v4.hepta';dst=R/'src/linux_ffs_const_reuse_v5.hepta';out,notes=derive(src.read_bytes())
 if a.check:assert out==dst.read_bytes()
 else:dst.write_bytes(out)
 if a.proof:a.proof.write_text(json.dumps(notes,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
