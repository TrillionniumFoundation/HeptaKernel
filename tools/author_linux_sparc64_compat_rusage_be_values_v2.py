#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact target legacy timeval: sec64, usec32 at offset8, four ignored padding bytes."""
NAME='native_linux_sparc64_compat_rusage_be_values_v2'
def author():
 s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+NAME+')',f'fn {NAME}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)','block start(input:readbuf,output:mutbuf)','  il:usize = buffer.len(input)','  ol:usize = buffer.len(output)','  si:usize = const() {"value":144}','  so:usize = const() {"value":72}','  iok:bool = compare.eq(il,si)','  ook:bool = compare.eq(ol,so)','  valid:bool = bool.and(iok,ook)','  branch valid project(input,output) invalid()','block project(pi:readbuf,po:mutbuf)']
 for field in range(18):
  # Native rusage has two legacy timeval objects followed by 14 signed longs.
  # In timeval objects usec occupies first 4 bytes of its eight-byte slot.
  src=8*field+(0 if field in (1,3) else 4)
  for j in range(4):
   k=4*field+j;s+=[f'  ip{k}:usize = const() {{"value":{src+j}}}',f'  v{k}:u8 = buffer.load(pi,ip{k})',f'  op{k}:usize = const() {{"value":{k}}}',f'  _ = buffer.store(po,op{k},v{k})']
 s+=['  z:u64 = const() {"value":0}','  ret(z)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
 return '\n'.join(s)+'\n'
if __name__=='__main__':print(author(),end='')
