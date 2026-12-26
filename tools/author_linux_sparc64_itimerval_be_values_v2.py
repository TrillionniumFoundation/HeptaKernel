#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact SPARC64 legacy timeval width correction for copied value profiles."""
import re
from author_linux_sparc64_itimerval_be_values_v1 import author as old_author,SELECTED
def symbol(p):return 'native_linux_itimerval_sparc64_be_'+p[0]+'_v2'
def author():
 src=old_author();parts={m[1]:m[0] for m in re.finditer(r'^fn (\S+)\([^\n]+\n.*?^end\n',src,re.M|re.S)}
 result=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n','exports('+','.join(symbol(p) for _,p in SELECTED)+')\n']
 for _,p in SELECTED:
  old='native_linux_itimerval_sparc64_be_'+p[0]+'_v1';part=parts[old].replace(old,symbol(p),1)
  if p[0]=='get_lp64':
   for x in ('uw','iuw','iw1','iw3'):
    term=f'  {x}:u64 = const() {{"value":8}}';assert part.count(term)==1;part=part.replace(term,f'  {x}:u64 = const() {{"value":4}}')
  if p[0]=='put_lp64':
   for x in ('ow1','ow3'):
    term=f'  {x}:u64 = const() {{"value":8}}';assert part.count(term)==1;part=part.replace(term,f'  {x}:u64 = const() {{"value":4}}')
   oldret='  zero:u64 = const() {"value":0}\n  ret(zero)'
   assert part.count(oldret)==1
   part=part.replace(oldret,'  zero:u64 = const() {"value":0}\n  p0:u64 = const() {"value":12}\n  p1:u64 = const() {"value":28}\n  pw:u64 = const() {"value":4}\n  z0:u32 = call(po,p0,zero,pw) {"function":"iv_write"}\n  z1:u32 = call(po,p1,zero,pw) {"function":"iv_write"}\n  ret(zero)')
  result.append(part)
 for n in ('iv_signed_div1000','iv_div','iv_sign32','iv_read','iv_write'):result.append(parts[n])
 return ''.join(result)
if __name__=='__main__':print(author(),end='')
