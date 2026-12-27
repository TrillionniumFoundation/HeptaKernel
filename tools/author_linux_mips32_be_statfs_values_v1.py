#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original MIPS O32 BE narrow statfs; reuse byte-opaque O32 wide provider."""
from author_linux_mips32_statfs_values_v1 import author as mips
from author_linux_sparc32_statfs_values_v1 import author as sparc
from author_linux_arm_eabi_statfs_values_v1 import function
EXPORTS=('native_linux_statfs_mips32_be_native_values_v1',)
def author():
 s=mips();n=function(s,'native_linux_statfs_mips32_native_values_v1').replace('native_linux_statfs_mips32_native_values_v1',EXPORTS[0])
 # Only the five 64->32 narrowed field byte ranges select the BE low half.
 for i in range(12,32):
  expected=(8,16,32,40,24)[(i-12)//4]+(i-12)%4
  old=f'inp{i}:usize = const() {{"value":{expected}}}'
  assert n.count(old)==1
  n=n.replace(old,f'inp{i}:usize = const() {{"value":{expected+4}}}')
 helpers=function(s,'ms_files_ok')+function(sparc(),'ss_read_be').replace('ss_read_be','ms_read')
 return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+(n+helpers).replace('ms_','mbs_')
if __name__=='__main__':print(author(),end='')
