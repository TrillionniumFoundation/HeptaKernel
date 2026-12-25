#!/usr/bin/env python3
"""Bounded neutral SPARC64 big-endian fixed 17-byte ELF data object."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PROFILES=("single",)
NAME=b"__ordinary_sparc_data"
def layout(profile):
 assert profile=="single"
 strings=b"\0"+NAME+b"\0";shstrings=b"\0.rodata\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
 symoff=88;stroff=symoff+48;shstroff=stroff+len(strings);end=shstroff+len(shstrings);shoff=(end+7)&~7
 return dict(used=17,span=17,size=shoff+6*64,strings=strings,shstrings=shstrings,symoff=symoff,stroff=stroff,shstroff=shstroff,end=end,shoff=shoff,symbol="native_hia_neutral_sparc64_rodata17_single_v1")
def structural_template(profile):
 l=layout(profile);b=bytearray(l["size"])
 b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,1,43,1,0,0,l["shoff"],2,64,0,0,64,6,4)
 struct.pack_into(">IBBHQQ",b,l["symoff"]+24,1,0x11,0,1,0,17)
 b[l["stroff"]:l["shstroff"]]=l["strings"];b[l["shstroff"]:l["end"]]=l["shstrings"]
 sh=l["shstrings"]
 rows=[(0,)*10,(1,1,2,0,64,17,0,0,32,0),(sh.index(b".symtab"),2,0,0,l["symoff"],48,3,1,8,24),(sh.index(b".strtab"),3,0,0,l["stroff"],len(l["strings"]),0,0,1,0),(sh.index(b".shstrtab"),3,0,0,l["shstroff"],len(sh),0,0,1,0),(sh.index(b".note.GNU-stack"),1,0,0,l["end"],0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into(">IIQQQQIIQQ",b,l["shoff"]+64*i,*row)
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
  raw=author(profile);out=R/"src"/("hia_neutral_sparc64_rodata17_"+profile+"_v1.hepta")
  if a.check:assert out.read_bytes()==raw
  else:out.write_bytes(raw)
  print(profile,layout(profile)["size"],hashlib.sha256(raw).hexdigest())
