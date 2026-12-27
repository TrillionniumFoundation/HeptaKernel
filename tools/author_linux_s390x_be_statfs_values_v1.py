#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw target BE120 s390x statfs values, distinct from normalized LE input."""
from author_linux_cross_statfs_values_v1 import author as prior,INPUT_FIELDS
EXPORTS=('native_linux_statfs_s390x_be_values_v1',)
def author():
 s=prior().replace('native_linux_statfs_s390x_values_v1',EXPORTS[0]);i=0
 for off,n in INPUT_FIELDS:
  add=4 if n==4 and off in (0,8,64,72,80) else 0
  for k in range(n):
   old=f'inp{i}:usize = const() {{"value":{off+n-1-k}}}';new=f'inp{i}:usize = const() {{"value":{off+add+k}}}';assert s.count(old)==1;s=s.replace(old,new);i+=1
 assert i==68
 return s
if __name__=='__main__':print(author(),end='')
