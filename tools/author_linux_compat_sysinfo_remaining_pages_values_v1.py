#!/usr/bin/env python3
"""Two remaining explicit page values; exact previous copied-field projector."""
import argparse,hashlib
from pathlib import Path
PIN='a216105bfba5dcb20a7f65d187dcc04f96dedad3f8cf5c858f404fad6be5662b'
def author(source):
    assert hashlib.sha256(source).hexdigest()==PIN
    s=source.decode().replace('native_linux_compat_sysinfo_large_values_v1','native_linux_compat_sysinfo_remaining_pages_values_v1')
    i=s.index('  p8:u64 =');j=s.index('block check_unit',i)
    new='''  p32:u64 = const() {"value":32768}
  p256:u64 = const() {"value":262144}
  s32:u64 = const() {"value":15}
  s256:u64 = const() {"value":18}
  ok32:bool = compare.eq(pg,p32)
  ok256:bool = compare.eq(pg,p256)
  branch ok32 check_unit(ai,ao,pg,s32) page256(ai,ao,pg,ok256,s256)
block page256(bi:readbuf,bo:mutbuf,bp:u64,bok:bool,bs:u64)
  branch bok check_unit(bi,bo,bp,bs) invalid()
'''
    return s[:i]+new+s[j:]
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('peer',type=Path);a=p.parse_args();print(author(a.peer.read_bytes()),end='')
