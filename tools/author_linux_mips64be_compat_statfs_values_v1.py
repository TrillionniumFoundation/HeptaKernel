#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MIPS N64 BE original kernel copied compat statfs; exact endian specialization."""
from author_linux_mips64el_compat_statfs_values_v1 import author as prior,PROFILES
from author_linux_sparc32_statfs_values_v1 import author as sparc
from author_linux_arm_eabi_statfs_values_v1 import function
EXPORTS=tuple('native_linux_statfs_mips64be_'+m+'_values_v1' for m,*_ in PROFILES)
def author():
 s=prior();parts=[]
 for i,(mode,_,fields) in enumerate(PROFILES):
  old='native_linux_statfs_mips64el_'+mode+'_values_v1';n=function(s,old).replace(old,EXPORTS[i]);pos=0
  for off,width in fields:
   if off is not None and width==4:
    for k in range(4):
     a=f'inp{pos+k}:usize = const() {{"value":{off+k}}}';b=f'inp{pos+k}:usize = const() {{"value":{off+k+4}}}'
     assert n.count(a)==1;n=n.replace(a,b)
   pos+=width
  parts.append(n)
 helpers=function(s,'ms_files_ok')+function(sparc(),'ss_read_be').replace('ss_read_be','ms_read')
 return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+(''.join(parts)+helpers).replace('ms_','mbc_')
if __name__=='__main__':print(author(),end='')
