#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MIPS64 native UAPI daddr_t has full 64-bit width unlike x86-64."""
NAME='native_linux_ustat_mips64el_native_values_v1'
def author():
 s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+NAME+')',f'fn {NAME}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)','block start(input:readbuf,output:mutbuf)','  il:usize = buffer.len(input)','  ol:usize = buffer.len(output)','  si:usize = const() {"value":16}','  so:usize = const() {"value":32}','  iok:bool = compare.eq(il,si)','  ook:bool = compare.eq(ol,so)','  valid:bool = bool.and(iok,ook)','  branch valid project(input,output) invalid()','block project(pi:readbuf,po:mutbuf)','  z:u8 = const() {"value":0}']
 for i in range(32):
  s.append(f'  op{i}:usize = const() {{"value":{i}}}')
  if i<16:s += [f'  v{i}:u8 = buffer.load(pi,op{i})',f'  _ = buffer.store(po,op{i},v{i})']
  else:s.append(f'  _ = buffer.store(po,op{i},z)')
 s+=['  ok:u64 = const() {"value":0}','  ret(ok)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
 return '\n'.join(s)+'\n'
if __name__=='__main__':print(author(),end='')
