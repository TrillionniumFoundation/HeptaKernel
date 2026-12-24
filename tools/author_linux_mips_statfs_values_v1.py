# SPDX-License-Identifier: GPL-2.0-only
# Original MIPS N64 ABI order, little endian: explicit normalized LE kstatfs fields.
INPUT_OFFSETS=(0,8,72,16,24,40,48,32,56,64,80)
def author():
 l='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_statfs_mips64el_values_v1)
fn native_linux_statfs_mips64el_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":120}
  so:usize = const() {"value":128}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  empty:u8 = const() {"value":0}'''.splitlines()
 n=0
 for off in INPUT_OFFSETS:
  for k in range(8):l += [f'  inp{n}:usize = const() {{"value":{off+k}}}',f'  oct{n}:u8 = buffer.load(pi,inp{n})'];n+=1
 assert n==88
 for i in range(128):l += [f'  out{i}:usize = const() {{"value":{i}}}',f'  _ = buffer.store(po,out{i},{"oct"+str(i) if i<88 else "empty"})']
 l+=['  zero:u64 = const() {"value":0}','  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end'];return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
