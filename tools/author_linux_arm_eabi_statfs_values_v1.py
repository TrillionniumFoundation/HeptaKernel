#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original ARM EABI padded internal statfs numeric pure projection."""
from author_linux_statfs_values_v1 import author as prior_author
EXPORTS=('native_linux_statfs_arm_eabi_values_v1','native_linux_statfs64_arm_eabi_values_v1')
def function(s,n):
    a=s.index('fn '+n+'(');b=s.index('\nend\n',a)+len('\nend\n');return s[a:b]
def author():
    old=prior_author()
    native=function(old,'native_linux_statfs_native32_v1')
    assert native.count('si:usize = const() {"value":84}')==1
    native=native.replace('native_linux_statfs_native32_v1',EXPORTS[0]).replace('si:usize = const() {"value":84}','si:usize = const() {"value":88}').replace('sf_','asf_')
    helpers=''.join(function(old,n).replace('sf_','asf_') for n in ('sf_files_ok','sf_read','sf_write','sf_copy'))
    # Original do_statfs64 different-size branch assigns fields through f_flags
    # (bytes 0..67) and zeros spare. Input and output field positions verified
    # by true ARM EABI C; do not copy input spare or 4-byte internal padding.
    wide='''fn native_linux_statfs64_arm_eabi_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":88}
  so:usize = const() {"value":84}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  count:u64 = const() {"value":68}
  copied:u64 = call(pi,po,count) {"function":"asf_copy"}
  padzero:u64 = const() {"value":0}
  pad0:u64 = const() {"value":68}
  pad1:u64 = const() {"value":76}
  eight:u64 = const() {"value":8}
  qpad0:u32 = call(po,pad0,padzero,eight) {"function":"asf_write"}
  qpad1:u32 = call(po,pad1,padzero,eight) {"function":"asf_write"}
  status:u64 = const() {"value":0}
  ret(status)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
'''
    return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+native+wide+helpers
if __name__=='__main__':print(author(),end='')
