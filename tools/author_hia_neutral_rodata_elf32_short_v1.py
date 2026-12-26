#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an ordinary HIA emitter for two separate neutral 17-byte symbol ELF32 i386 data-only profiles."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PROFILES=("single","pair")
NAMES=("__ordinary_small_a","__ordinary_small_b")
def layout(profile):
 assert profile in PROFILES
 count=1 if profile=="single" else 2
 used=count*17; span=17 if count==1 else 37
 data_off=64; sym_off=(data_off+span+7)&~7; sym_size=16*(count+1)
 strings=b"\0"+b"".join(n.encode()+b"\0" for n in NAMES[:count])
 shstrings=b"\0.rodata\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
 str_off=sym_off+sym_size; shstr_off=str_off+len(strings); end=shstr_off+len(shstrings)
 shoff=(end+7)&~7; size=shoff+6*40
 return dict(count=count,used=used,span=span,data_off=data_off,sym_off=sym_off,sym_size=sym_size,
             strings=strings,shstrings=shstrings,str_off=str_off,shstr_off=shstr_off,end=end,shoff=shoff,size=size,
             offsets=[0] if count==1 else [0,20],
             symbol="native_hia_neutral_rodata_elf32_short_"+profile+"_v1")
def structural_template(profile):
 l=layout(profile);b=bytearray(l["size"])
 b[:16]=b"\x7fELF\x01\x01\x01"+bytes(9)
 struct.pack_into("<HHIIIIIHHHHHH",b,16,1,3,1,0,0,l["shoff"],0,52,0,0,40,6,4)
 nameoff=1
 for i,off in enumerate(l["offsets"]):
  struct.pack_into("<IIIBBH",b,l["sym_off"]+16*(i+1),nameoff,off,17,0x11,0,1)
  nameoff+=len(NAMES[i])+1
 b[l["str_off"]:l["shstr_off"]]=l["strings"]
 b[l["shstr_off"]:l["end"]]=l["shstrings"]
 shn=[0,1,9,17,25,35]
 rows=[(0,)*10,(shn[1],1,2,0,64,l["span"],0,0,32,0),
       (shn[2],2,0,0,l["sym_off"],l["sym_size"],3,1,4,16),
       (shn[3],3,0,0,l["str_off"],len(l["strings"]),0,0,1,0),
       (shn[4],3,0,0,l["shstr_off"],len(l["shstrings"]),0,0,1,0),
       (shn[5],1,0,0,l["end"],0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into("<IIIIIIIIII",b,l["shoff"]+i*40,*row)
 assert b[64:64+l["span"]]==bytes(l["span"])
 return b
def author(profile):
 l=layout(profile);SIZE=l["size"];DATA_SIZE=l["used"]
 template=structural_template(profile);words=[(i,int.from_bytes(template[i:i+8],"little")) for i in range(0,SIZE,8) if int.from_bytes(template[i:i+8],"little")]
 assert all(not 64<=i<64+l["span"] for i,_ in words)
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_rodata_elf32_object_v1)
fn native_hia_neutral_rodata_elf32_object_v1(input:readbuf,out:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,out:mutbuf)
  s256:usize = const() {"value":256}
  s664:usize = const() {"value":664}
  sil:usize = buffer.len(input)
  sol:usize = buffer.len(out)
  sok1:bool = compare.eq(sil,s256)
  sok2:bool = compare.eq(sol,s664)
  sok:bool = bool.and(sok1,sok2)
  s0:u64 = const() {"value":0}
  branch sok clear(input,out,s0) invalid()
block clear(ci:readbuf,co:mutbuf,cj:u64)
  c0:u8 = const() {"value":0}
  c1:u64 = const() {"value":1}
  c664:u64 = const() {"value":664}
  cidx:usize = int.cast(cj) {"mode":"wrap"}
  _ = buffer.store(co,cidx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cmore:bool = compare.lt(cnext,c664)
  branch cmore clear(ci,co,cnext) headers(ci,co)
block headers(hi:readbuf,ho:mutbuf)
  h0:u64 = call(ho) {"function":"header0"}
  h1:u64 = call(ho) {"function":"header1"}
  hz:u64 = const() {"value":0}
  jump copy(hi,ho,hz)
block copy(pi:readbuf,po:mutbuf,pj:u64)
  p1:u64 = const() {"value":1}
  p64:u64 = const() {"value":64}
  p256:u64 = const() {"value":256}
  psrc:usize = int.cast(pj) {"mode":"wrap"}
  pbyte:u8 = buffer.load(pi,psrc)
  pdst0:u64 = int.add.wrap(pj,p64)
  pdst:usize = int.cast(pdst0) {"mode":"wrap"}
  _ = buffer.store(po,pdst,pbyte)
  pnext:u64 = int.add.wrap(pj,p1)
  pmore:bool = compare.lt(pnext,p256)
  branch pmore copy(pi,po,pnext) done()
block done()
  result:u64 = const() {"value":664}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
 s=s.replace("native_hia_neutral_rodata_elf32_object_v1",l["symbol"]).replace("256",str(DATA_SIZE)).replace("664",str(SIZE))
 if profile=="pair":
  s=s.replace('  pdst0:u64 = int.add.wrap(pj,p64)',"""  p17:u64 = const() {"value":17}
  p3:u64 = const() {"value":3}
  p0:u64 = const() {"value":0}
  pfirst:bool = compare.lt(pj,p17)
  ppad:u64 = select(pfirst,p0,p3)
  ptmp:u64 = int.add.wrap(pj,p64)
  pdst0:u64 = int.add.wrap(ptmp,ppad)""")
 for k,items in enumerate((words[:len(words)//2],words[len(words)//2:])):
  s+=f'fn header{k}(out:mutbuf) -> (u64) effects(write,trap) entry(start)\nblock start(out:mutbuf)\n'
  for i,(offset,value) in enumerate(items):
   s+=f'  offset{i}:u64 = const() {{"value":{offset}}}\n  word{i}:u64 = const() {{"value":{value}}}\n  status{i}:u64 = call(out,offset{i},word{i}) {{"function":"write8"}}\n'
  s+='  z:u64 = const() {"value":0}\n  ret(z)\nend\n'
 s+='''fn write8(out:mutbuf,at:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,at:u64,word:u64)
  z0:u64 = const() {"value":0}
  jump loop(out,at,word,z0)
block loop(lo:mutbuf,la:u64,lw:u64,li:u64)
  l1:u64 = const() {"value":1}
  l8:u64 = const() {"value":8}
  lshift:u64 = int.mul.wrap(li,l8)
  lval:u64 = int.shr.checked(lw,lshift)
  lb:u8 = int.cast(lval) {"mode":"wrap"}
  lpos:u64 = int.add.wrap(la,li)
  lidx:usize = int.cast(lpos) {"mode":"wrap"}
  _ = buffer.store(lo,lidx,lb)
  lnext:u64 = int.add.wrap(li,l1)
  lmore:bool = compare.lt(lnext,l8)
  branch lmore loop(lo,la,lw,lnext) done()
block done()
  zz:u64 = const() {"value":0}
  ret(zz)
end
'''
 return s.encode()
if __name__=="__main__":
 p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args()
 for profile in PROFILES:
  raw=author(profile);out=R/"src"/("hia_neutral_rodata_elf32_short_"+profile+"_v1.hepta")
  if a.check:assert out.read_bytes()==raw
  else:out.write_bytes(raw)
  print(profile,layout(profile)["size"],hashlib.sha256(raw).hexdigest())
