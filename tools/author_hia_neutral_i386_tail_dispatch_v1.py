#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate fixed ordinary no-frame AMD64 tail dispatch object emitter."""
import argparse,hashlib,struct
from pathlib import Path
import author_hia_neutral_sysv_sret_object_v1 as base
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_tail_dispatch_v1.hepta'
CODE=bytes.fromhex("4883ff0074454883ff01745b4883ff0274664883ff03747c4883ff040f84890000004883ff050f84930000004883ff060f84a00000004883ff070f84aa00000048b80000000000000080c34989d14889d031d241ba0500000049f7f24889c74c89cae9000000004889f74889d64889ca4c89c1e9000000004989d14889d031d241ba0500000049f7f24889c74c89cae9000000004883fa0575a60fb63e8b76014889ca4c89c1e9000000004883fa01758f0fb63e4889ce4c89c2e9000000004883fa040f8577ffffff8b3e4889ce4c89c2e9000000004885d20f8561ffffff4889cf4c89c6e9000000004889f74889d64889ca4c89c1e900000000")
NAMES=['native_hia_neutral_i386_tail_dispatch_v1','native_hia_neutral_i386_chain_object_compact_v1','native_hia_neutral_i386_branch_object_direct_v1','native_hia_neutral_i386_loop_object_v1','native_hia_neutral_i386_scalar_object_v1','native_hia_neutral_i386_binary_object_v1','native_hia_neutral_i386_call_object_v1','native_hia_neutral_i386_dataref_object_v1','native_hia_neutral_rodata_elf32_object_v1']
RELOCS=[0x63,0x74,0x90,0xa7,0xbb,0xd2,0xe6,0xf7]
def structure():
 strings=b'\0';offsets=[]
 for name in NAMES:offsets.append(len(strings));strings+=name.encode()+b'\0'
 shstrings=b'\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 stroff=752;shstroff=stroff+len(strings);noteoff=shstroff+len(shstrings);shoff=(noteoff+7)&~7;b=bytearray(shoff+7*64)
 b[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
 struct.pack_into('<HHIQQQIHHHHHH',b,16,1,62,1,0,0,shoff,0,64,0,0,64,7,5)
 b[64:64+len(CODE)]=CODE
 for i,at in enumerate(RELOCS):struct.pack_into('<QQq',b,320+i*24,at,((i+2)<<32)|4,-4)
 struct.pack_into('<IBBHQQ',b,536,offsets[0],0x12,0,1,0,len(CODE))
 for i,offset in enumerate(offsets[1:],2):struct.pack_into('<IBBHQQ',b,512+i*24,offset,0x10,0,0,0,0)
 b[stroff:shstroff]=strings;b[shstroff:noteoff]=shstrings
 rows=[(0,)*10,(1,1,6,0,64,len(CODE),0,0,16,0),(7,4,0x40,0,320,192,3,1,8,24),(18,2,0,0,512,240,4,1,8,24),(26,3,0,0,stroff,len(strings),0,0,1,0),(34,3,0,0,shstroff,len(shstrings),0,0,1,0),(44,1,0,0,noteoff,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into('<IIQQQQIIQQ',b,shoff+64*i,*row)
 return b
def author():
 old=base.structure
 try:
  base.structure=structure;s=base.author().decode()
 finally:base.structure=old
 return s.replace('native_hia_neutral_sysv_sret_object_v1','native_hia_neutral_i386_tail_dispatch_object_v1').encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
