#!/usr/bin/env python3
"""Specialize old exact native32 reverse for different compat saturation."""
from pathlib import Path
import hashlib,argparse
def author(peer):
 s=peer.decode()
 old='native_linux_mips32_rlimit_rlim64_to_native_values_v1'
 name='native_linux_mips64el_compat_rlimit_to_32_values_v1'
 middle=s[s.index('fn '+old):s.index('fn mr_forward')]
 tail=s[s.index('fn mr_reverse'):]
 tail=tail.replace('threshold:u64 = const() {"value":4294967295}','threshold:u64 = const() {"value":2147483647}').replace('compare.ge(x,threshold)','compare.gt(x,threshold)')
 return s.splitlines()[0]+'\nexports('+name+')\n'+middle.replace(old,name)+tail
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('peer',type=Path);a=p.parse_args();print(author(a.peer.read_bytes()),end='')
