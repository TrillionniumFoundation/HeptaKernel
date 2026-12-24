#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous supplied struct sysinfo endian-layout adapter only, no sysinfo query."""
PROFILES=(('lp64',112,[(i,8) for i in range(0,80,8)]+[(80,2),(82,2),(88,8),(96,8),(104,4)]),('ilp32',64,[(i,4) for i in range(0,40,4)]+[(40,2),(42,2),(44,4),(48,4),(52,4)]))
EXPORTS=tuple('native_linux_sysinfo_wire_swap_'+m+'_values_v1' for m,*_ in PROFILES)
def author():
 s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(EXPORTS)+')']
 for name,(_,size,fields) in zip(EXPORTS,PROFILES):
  perm=list(range(size));used=set()
  for off,w in fields:
   assert not used.intersection(range(off,off+w));used.update(range(off,off+w));perm[off:off+w]=reversed(perm[off:off+w])
  assert sorted(perm)==list(range(size)) and all(perm[perm[i]]==i for i in range(size))
  s+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  n:usize = const() {{"value":{size}}}
  iok:bool = compare.eq(il,n)
  ook:bool = compare.eq(ol,n)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)'''.splitlines()
  for i,src in enumerate(perm):s+=[f'  in{i}:usize = const() {{"value":{src}}}',f'  byte{i}:u8 = buffer.load(pi,in{i})']
  for i in range(size):s+=[f'  out{i}:usize = const() {{"value":{i}}}',f'  _ = buffer.store(po,out{i},byte{i})']
  s+=['  status:u64 = const() {"value":0}','  ret(status)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
 return '\n'.join(s)+'\n'
if __name__=='__main__':print(author(),end='')
