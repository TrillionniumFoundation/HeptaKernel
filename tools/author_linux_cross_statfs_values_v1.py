# SPDX-License-Identifier: GPL-2.0-only
# Target S390X field offsets: explicit LE normalized input -> BE target bytes.
INPUT_FIELDS=((0,4),(8,4),(16,8),(24,8),(32,8),(40,8),(48,8),(56,4),(60,4),(64,4),(72,4),(80,4))
def author():
    l='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_statfs_s390x_values_v1)
fn native_linux_statfs_s390x_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":120}
  so:usize = const() {"value":88}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  empty:u8 = const() {"value":0}'''.splitlines()
    i=0
    for off,n in INPUT_FIELDS:
        for k in range(n):
            l.extend([f'  inp{i}:usize = const() {{"value":{off+n-1-k}}}',f'  oct{i}:u8 = buffer.load(pi,inp{i})']);i+=1
    assert i==68
    for i in range(88):l += [f'  out{i}:usize = const() {{"value":{i}}}',f'  _ = buffer.store(po,out{i},{"oct"+str(i) if i<68 else "empty"})']
    l+=['  zero:u64 = const() {"value":0}','  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','end']
    return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
