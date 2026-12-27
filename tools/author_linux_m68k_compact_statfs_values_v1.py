#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original BE compact 84-byte M68K kstatfs projections."""
from author_linux_sparc32_statfs_values_v1 import author as prior
EXPORTS=('native_linux_statfs_m68k_values_v1','native_linux_statfs64_m68k_values_v1')
def function(s,n):
    a=s.index('fn '+n+'(');b=s.index('\nend\n',a)+len('\nend\n');return s[a:b]
def author():
    s=prior()
    narrow=function(s,'native_linux_statfs_sparc32_values_v1')
    wide=function(s,'native_linux_statfs64_sparc32_values_v1')
    copy=function(s,'ss_copy')
    assert narrow.count('si:usize = const() {"value":88}')==1
    assert wide.count('si:usize = const() {"value":88}')==1 and wide.count('so:usize = const() {"value":88}')==1
    assert copy.count('limit:u64 = const() {"value":88}')==1
    narrow=narrow.replace('native_linux_statfs_sparc32_values_v1',EXPORTS[0]).replace('si:usize = const() {"value":88}','si:usize = const() {"value":84}')
    wide=wide.replace('native_linux_statfs64_sparc32_values_v1',EXPORTS[1]).replace('si:usize = const() {"value":88}','si:usize = const() {"value":84}').replace('so:usize = const() {"value":88}','so:usize = const() {"value":84}')
    copy=copy.replace('limit:u64 = const() {"value":88}','limit:u64 = const() {"value":84}')
    helpers=function(s,'ss_files_ok')+function(s,'ss_read_be')+copy
    return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+','.join(EXPORTS)+')\n'+(narrow+wide+helpers).replace('ss_','msf_')
if __name__=='__main__':print(author(),end='')
