#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize exact prior copied-time field profiles to raw BE byte positions."""
from author_linux_time_abi_values_v1 import PROFILES
PICKS=('get64_lp64_compat','get_old32_lp64','put_old32_lp64','get_pair64_lp64_compat','get_pair_old32_lp64','put_pair_old32_lp64')
SELECTED=[(i,p) for n in PICKS for i,p in enumerate(PROFILES) if p[0]==n]
def symbol(p):return 'native_linux_time_abi_sparc64_be_'+p[0]+'_v1'
def author():
 assert len(SELECTED)==6
 s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(symbol(p) for i,p in SELECTED)+')']
 for _,p in SELECTED:
  name=symbol(p);_,aw,bw,trans,count,bits,compat,old=p
  assert bits==64 and old==0
  s += [f'fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)', 'block start(input:readbuf,output:mutbuf)','  il:usize = buffer.len(input)','  ol:usize = buffer.len(output)',f'  si:usize = const() {{"value":{sum(aw)*count}}}',f'  so:usize = const() {{"value":{sum(bw)*count}}}','  iok:bool = compare.eq(il,si)','  ook:bool = compare.eq(ol,so)','  valid:bool = bool.and(iok,ook)','  branch valid project(input,output) invalid()','block project(pi:readbuf,po:mutbuf)','  z:u8 = const() {"value":0}']
  for r in range(count):
   for j,(a,b,t) in enumerate(zip(aw,bw,trans)):
    field=r*2+j;inp=r*sum(aw)+sum(aw[:j]);out=r*sum(bw)+sum(bw[:j])
    assert (a,b,t) in ((8,8,'id'),(8,8,'low32'),(4,8,'sign32'),(8,4,'id'))
    if t=='sign32':
     s += [f'  signpos{field}:usize = const() {{"value":{inp}}}',f'  signbyte{field}:u8 = buffer.load(pi,signpos{field})',f'  signwide{field}:u64 = int.cast(signbyte{field}) {{"mode":"wrap"}}',f'  signshift{field}:u64 = const() {{"value":7}}',f'  signbit{field}:u64 = int.shr.checked(signwide{field},signshift{field})',f'  fullbyte{field}:u64 = const() {{"value":255}}',f'  signfill{field}:u64 = int.mul.wrap(signbit{field},fullbyte{field})',f'  fill{field}:u8 = int.cast(signfill{field}) {{"mode":"wrap"}}']
    copied=4 if t in ('low32','sign32') else min(a,b)
    for jbyte in range(b):
     k=out+jbyte;prefix=b-copied
     if jbyte<prefix:v='z' if t=='low32' else f'fill{field}'
     else:
      off=inp+a-copied+(jbyte-prefix)
      s += [f'  ip{k}:usize = const() {{"value":{off}}}',f'  byte{k}:u8 = buffer.load(pi,ip{k})'];v=f'byte{k}'
     s += [f'  op{k}:usize = const() {{"value":{k}}}',f'  _ = buffer.store(po,op{k},{v})']
  s += ['  status:u64 = const() {"value":0}','  ret(status)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
 return '\n'.join(s)+'\n'
if __name__=='__main__':print(author(),end='')
