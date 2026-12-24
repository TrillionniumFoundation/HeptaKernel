#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Shared endian copied-time transform generator; new padded LE ILP32 profile keeps canonical zero padding."""
from author_linux_time_abi_values_v1 import PROFILES
SELECTED=[(i,p) for i,p in enumerate(PROFILES) if p[-3]==32]
def symbol(p):return 'native_linux_time_abi_padded32_le_'+p[0]+'_v1'
def strides(p):
 _,aw,bw,t,n,_,_,_=p
 return (sum(aw) if p[0].startswith("get") else 16,16 if p[0].startswith("get") else sum(bw))
def author_for(symbol,strides,endian="big"):
 assert endian in ("big","little")
 assert len(SELECTED)==8
 s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(symbol(p) for _,p in SELECTED)+')']
 for _,p in SELECTED:
  name=symbol(p);_,aw,bw,trans,count,*_=p;ai,bo=strides(p)
  s += [f'fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)', 'block start(input:readbuf,output:mutbuf)','  il:usize = buffer.len(input)','  ol:usize = buffer.len(output)',f'  si:usize = const() {{"value":{ai*count}}}',f'  so:usize = const() {{"value":{bo*count}}}','  iok:bool = compare.eq(il,si)','  ook:bool = compare.eq(ol,so)','  valid:bool = bool.and(iok,ook)','  branch valid project(input,output) invalid()','block project(pi:readbuf,po:mutbuf)','  z:u8 = const() {"value":0}']
  for r in range(count):
   for j,(a,b,t) in enumerate(zip(aw,bw,trans)):
    field=r*2+j;inp=r*ai+sum(aw[:j]);out=r*bo+sum(bw[:j]);assert t in ('id','sign32')
    if t=='sign32':
     assert a==4 and b==8
     s += [f'  signpos{field}:usize = const() {{"value":{inp if endian=="big" else inp+a-1}}}',f'  signbyte{field}:u8 = buffer.load(pi,signpos{field})',f'  signwide{field}:u64 = int.cast(signbyte{field}) {{"mode":"wrap"}}',f'  signshift{field}:u64 = const() {{"value":7}}',f'  signbit{field}:u64 = int.shr.checked(signwide{field},signshift{field})',f'  fullbyte{field}:u64 = const() {{"value":255}}',f'  signfill{field}:u64 = int.mul.wrap(signbit{field},fullbyte{field})',f'  fill{field}:u8 = int.cast(signfill{field}) {{"mode":"wrap"}}']
    copied=min(a,b)
    for jbyte in range(b):
     k=out+jbyte;prefix=b-copied
     if (jbyte<prefix if endian=='big' else jbyte>=copied):assert t=='sign32';v=f'fill{field}'
     else:
      off=inp+a-copied+jbyte-prefix if endian=="big" else inp+jbyte
      s += [f'  ip{k}:usize = const() {{"value":{off}}}',f'  byte{k}:u8 = buffer.load(pi,ip{k})'];v=f'byte{k}'
     s += [f'  op{k}:usize = const() {{"value":{k}}}',f'  _ = buffer.store(po,op{k},{v})']
   if p[0].startswith('get'):
    for k in range(r*bo+sum(bw),(r+1)*bo):
     s += [f'  op{k}:usize = const() {{"value":{k}}}',f'  _ = buffer.store(po,op{k},z)']
  s += ['  status:u64 = const() {"value":0}','  ret(status)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
 return '\n'.join(s)+'\n'
def author():return author_for(symbol,strides,"little")
if __name__=='__main__':print(author(),end='')
