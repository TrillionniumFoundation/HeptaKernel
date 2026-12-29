#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous i386 bounded runtime loop over supplied 0..8 immediate arithmetic operations."""
import argparse,hashlib,struct
from pathlib import Path
import author_hia_neutral_i386_chain_object_v1 as chain
from author_hia_neutral_i386_chain_object_compact_v1 import author as compact_chain
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_loop_object_v1.hepta'
CODE=bytes.fromhex('8b4424048b4c240831d283f910773085c9742b909090909090909090909090909090909090909090909090909090909090909090909090909090904975d5c331c0ba01000000c3')
def structure():
 strings=b'\0native_hia_neutral_i386_loop_v1\0';shstrings=b'\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=168;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+3)&~3;b=bytearray(shoff+6*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9)
 struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,6,4)
 b[64:64+71]=CODE;struct.pack_into('<IIIBBH',b,152,1,0,71,0x12,0,1)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,71,0,0,16,0),(7,2,0,0,136,32,3,1,4,16),(15,3,0,0,stroff,len(strings),0,0,1,0),(23,3,0,0,shstroff,len(shstrings),0,0,1,0),(33,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 prior=chain.structure
 try:
  chain.structure=structure
  s=compact_chain().decode()
 finally:chain.structure=prior
 s=s.replace('native_hia_neutral_i386_chain_object_compact_v1','native_hia_neutral_i386_loop_object_v1').replace('max:u64 = const() {"value":17}','max:u64 = const() {"value":9}').replace('e68:u64 = const() {"value":68}','e68:u64 = const() {"value":83}').replace('i68:u64 = const() {"value":68}','i68:u64 = const() {"value":83}')
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
