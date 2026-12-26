#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select original copied-value LP64 profiles, specialize exact transport to BE."""
import re
from author_linux_itimerval_values_v1 import author as prior,PROFILES
SELECTED=[(i,p) for i,p in enumerate(PROFILES) if p[-1]==64]
def symbol(p):return 'native_linux_itimerval_sparc64_be_'+p[0]+'_v1'
def author():
 old=prior();parts={m[1]:m[0] for m in re.finditer(r'^fn (\S+)\([^\n]+\n.*?^end\n',old,re.M|re.S)}
 s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n','exports('+','.join(symbol(p) for _,p in SELECTED)+')\n']
 for _,p in SELECTED:
  n='native_linux_itimerval_'+p[0]+'_v1';s.append(parts[n].replace(n,symbol(p),1))
 for n in ('iv_signed_div1000','iv_div','iv_sign32','iv_read','iv_write'):
  code=parts[n]
  if n in ('iv_read','iv_write'):
   oldshift='  shift:u64 = int.mul.wrap(bn,bits)'
   assert code.count(oldshift)==1
   code=code.replace(oldshift,'  be_one:u64 = const() {"value":1}\n  be_last:u64 = int.sub.wrap(bc,be_one)\n  be_index:u64 = int.sub.wrap(be_last,bn)\n  shift:u64 = int.mul.wrap(be_index,bits)')
  s.append(code)
 return ''.join(s)
if __name__=='__main__':print(author(),end='')
