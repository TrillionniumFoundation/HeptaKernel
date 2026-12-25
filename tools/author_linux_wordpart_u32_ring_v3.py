#!/usr/bin/env python3
"""Exact scalar narrowing identity in Z/(2**32), no actual memory."""
from pathlib import Path
import argparse,hashlib,re,json
R=Path(__file__).resolve().parents[1]
PIN='3c920b4d193d0d18ae4bca0f5401d4612c1a771a97c16eac080ca7f03e1f7255'
OLD=b'''  factor:u64 = const() {"value":72340172838076673}
  product:u64 = int.mul.wrap(factor,value)
  mask:u64 = const() {"value":4294967295}
  out:u64 = bit.and(product,mask)
  ret(out)
'''
NEW=b'''  v:u32 = int.cast(value) {"mode":"wrap"}
  factor:u32 = const() {"value":16843009}
  product:u32 = int.mul.wrap(v,factor)
  out:u64 = int.cast(product) {"mode":"wrap"}
  ret(out)
'''
def derive(b):
 assert hashlib.sha256(b).hexdigest()==PIN and b.count(OLD)==1
 i=b.index(b'fn native_linux_repeat_byte_u32_value_v1(');j=b.index(b'\nend\n',i)+5;region=b[i:j];assert region.count(OLD)==1
 out=b[:i]+region.replace(OLD,NEW)+b[j:]
 assert out[:i]==b[:i] and out.endswith(b[j:])
 assert 72340172838076673%(1<<32)==16843009
 return out
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
 v=derive((R/'src/linux_wordpart_identities_v2.hepta').read_bytes());path=R/'src/linux_wordpart_u32_ring_v3.hepta'
 if a.check:assert path.read_bytes()==v
 else:path.write_bytes(v)
if __name__=='__main__':main()
