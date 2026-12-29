#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate bounded anonymous read-only ELF64 data emitter, not compiler syntax."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_rodata_object_v1 import author as fixed_author
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_bounded_v1.hepta'
def author():
 s=fixed_author().decode().replace('native_hia_neutral_rodata_object_v1','native_hia_neutral_rodata_bounded_v1')
 s=s.replace('s256:usize = const() {"value":256}','s257:usize = const() {"value":257}').replace('compare.eq(sil,s256)','compare.lt(sil,s257)')
 s=s.replace('  hz:u64 = const() {"value":0}\n  jump copy(hi,ho,hz)','''  hlen0:usize = buffer.len(hi)
  hlen:u64 = int.cast(hlen0) {"mode":"wrap"}
  h360:u64 = const() {"value":360}
  h536:u64 = const() {"value":536}
  ha:u64 = call(ho,h360,hlen) {"function":"write8"}
  hb:u64 = call(ho,h536,hlen) {"function":"write8"}
  hz:u64 = const() {"value":0}
  he:bool = compare.eq(hlen,hz)
  branch he done() copy(hi,ho,hz,hlen)''')
 s=s.replace('block copy(pi:readbuf,po:mutbuf,pj:u64)','block copy(pi:readbuf,po:mutbuf,pj:u64,plen:u64)').replace('  p256:u64 = const() {"value":256}\n','').replace('compare.lt(pnext,p256)','compare.lt(pnext,plen)').replace('copy(pi,po,pnext) done()','copy(pi,po,pnext,plen) done()')
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
