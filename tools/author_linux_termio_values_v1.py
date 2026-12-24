# SPDX-License-Identifier: GPL-2.0-only
# Caller provides copied old/new record plus explicit initial record if required.
M1=[(i//4)*2+i%4 if i<16 and i%4<2 else 18+i for i in range(16)]+list(range(8,17))+list(range(18+25,18+44))
M2=[i//2*4+i%2 for i in range(8)]+list(range(16,25))+[None]
PROFILES=(('termio_ingest',62,44,M1),('termio_export',44,18,M2),('termios_ingest',80,44,list(range(36))+list(range(72,80))),('termios_export',44,36,list(range(36))),('termios2_copy',44,44,list(range(44))))
def author():
 names=['native_linux_'+p[0]+'_values_v1' for p in PROFILES];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
 for (name,si,so,m),fn in zip(PROFILES,names):
  assert len(m)==so
  l+=f'''fn {fn}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{si}}}
  so:usize = const() {{"value":{so}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  empty:u8 = const() {{"value":0}}'''.splitlines()
  for j,i in enumerate(m):
   if i is not None:l += [f'  inp{j}:usize = const() {{"value":{i}}}',f'  oct{j}:u8 = buffer.load(pi,inp{j})']
  for j,i in enumerate(m):l += [f'  out{j}:usize = const() {{"value":{j}}}',f'  _ = buffer.store(po,out{j},{"oct"+str(j) if i is not None else "empty"})']
  l+=['  zero:u64 = const() {"value":0}','  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
 return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
