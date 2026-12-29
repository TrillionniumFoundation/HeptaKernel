#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed ordinary neutral i386 data index object with external R_386_32 relocation."""
import argparse,hashlib,struct
from pathlib import Path
import author_hia_neutral_sysv_sret_object_v1 as base
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_dataref_object_v1.hepta'
CODE=bytes.fromhex('8b4424043dff00000077090fb6040500000000c3b800010000c3')
def structure():
 names=b'\0native_hia_neutral_i386_dataref_v1\0__ordinary_rodata\0';shnames=b'\0.text\0.rel.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=148;shstroff=stroff+len(names);noteoff=shstroff+len(shnames);shoff=(noteoff+3)&~3;b=bytearray(shoff+7*40)
 b[:16]=b'\x7fELF\x01\x01\x01'+bytes(9);struct.pack_into('<HHIIIIIHHHHHH',b,16,1,3,1,0,0,shoff,0,52,0,0,40,7,5)
 b[64:90]=CODE;struct.pack_into('<II',b,92,15,(2<<8)|1)
 struct.pack_into('<IIIBBH',b,116,1,0,26,0x12,0,1);struct.pack_into('<IIIBBH',b,132,names.index(b'__ordinary_rodata'),0,0,0x10,0,0)
 b[stroff:shstroff]=names;b[shstroff:noteoff]=shnames
 rows=[(0,)*10,(shnames.index(b'.text'),1,6,0,64,26,0,0,16,0),(shnames.index(b'.rel.text'),9,0x40,0,92,8,3,1,4,8),(shnames.index(b'.symtab'),2,0,0,100,48,4,1,4,16),(shnames.index(b'.strtab'),3,0,0,stroff,len(names),0,0,1,0),(shnames.index(b'.shstrtab'),3,0,0,shstroff,len(shnames),0,0,1,0),(shnames.index(b'.note.GNU-stack'),1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIIIIIIIII',b,shoff+40*i,*row)
 return b
def author():
 old=base.structure
 try:
  base.structure=structure;s=base.author().decode()
 finally:base.structure=old
 return s.replace('native_hia_neutral_sysv_sret_object_v1','native_hia_neutral_i386_dataref_object_v1').encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
