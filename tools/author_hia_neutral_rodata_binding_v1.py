#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author independent neutral data emitter selecting GLOBAL or WEAK binding only."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_rodata_object_v1 import author as fixed_author
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_binding_v1.hepta'
def author():
 s=fixed_author().decode().replace('native_hia_neutral_rodata_object_v1','native_hia_neutral_rodata_binding_v1')
 s=s.replace('input:readbuf,out:mutbuf)','input:readbuf,out:mutbuf,binding:u64)')
 s=s.replace('  sok:bool = bool.and(sok1,sok2)','''  s2:u64 = const() {"value":2}
  sb:bool = compare.lt(binding,s2)
  slo:bool = bool.and(sok1,sok2)
  sok:bool = bool.and(slo,sb)''')
 s=s.replace('clear(input,out,s0)','clear(input,out,s0,binding)').replace('block clear(ci:readbuf,co:mutbuf,cj:u64)','block clear(ci:readbuf,co:mutbuf,cj:u64,cb:u64)').replace('clear(ci,co,cnext) headers(ci,co)','clear(ci,co,cnext,cb) headers(ci,co,cb)')
 s=s.replace('block headers(hi:readbuf,ho:mutbuf)','block headers(hi:readbuf,ho:mutbuf,hb:u64)')
 s=s.replace('  hz:u64 = const() {"value":0}','''  h16:u64 = const() {"value":16}
  h17:u64 = const() {"value":17}
  hdelta:u64 = int.mul.wrap(hb,h16)
  hinfo:u64 = int.add.wrap(h17,hdelta)
  hi8:u8 = int.cast(hinfo) {"mode":"wrap"}
  hat:usize = const() {"value":348}
  _ = buffer.store(ho,hat,hi8)
  hz:u64 = const() {"value":0}''')
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
