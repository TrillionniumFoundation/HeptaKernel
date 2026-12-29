#!/usr/bin/env python3
"""Fixed neutral SPARC64 ordinary consumer with one external WDISP30 relocation."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1]
OUT=R/"src/hia_neutral_sparc64_call_object_v1.hepta"
CODE=bytes.fromhex("9de3bf50921000194000000090100018b01a205a81cfe00801000000")
NAMES=(b"__ordinary_sparc_call_add",b"__ordinary_sparc_add")
def template():
 strings=b"\0"+b"\0".join(NAMES)+b"\0"
 shstr=b"\0.text\0.rela.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0"
 textoff=64;relaoff=96;symoff=120;stroff=192;shstroff=stroff+len(strings);end=shstroff+len(shstr);shoff=(end+7)&~7
 size=shoff+7*64;b=bytearray(size);b[:16]=b"\x7fELF\x02\x02\x01"+bytes(9)
 struct.pack_into(">HHIQQQIHHHHHH",b,16,1,43,1,0,0,shoff,2,64,0,0,64,7,5)
 b[textoff:textoff+len(CODE)]=CODE
 struct.pack_into(">QQq",b,relaoff,8,(2<<32)|7,0)
 struct.pack_into(">IBBHQQ",b,symoff+24,strings.index(NAMES[0]),0x12,0,1,0,len(CODE))
 struct.pack_into(">IBBHQQ",b,symoff+48,strings.index(NAMES[1]),0x10,0,0,0,0)
 b[stroff:shstroff]=strings;b[shstroff:end]=shstr
 rows=[(0,)*10,(shstr.index(b".text"),1,6,0,textoff,len(CODE),0,0,4,0),
   (shstr.index(b".rela.text"),4,0x40,0,relaoff,24,3,1,8,24),
   (shstr.index(b".symtab"),2,0,0,symoff,72,4,1,8,24),
   (shstr.index(b".strtab"),3,0,0,stroff,len(strings),0,0,1,0),
   (shstr.index(b".shstrtab"),3,0,0,shstroff,len(shstr),0,0,1,0),
   (shstr.index(b".note.GNU-stack"),1,0,0,end,0,0,0,1,0)]
 for i,row in enumerate(rows):struct.pack_into(">IIQQQQIIQQ",b,shoff+i*64,*row)
 return b
def author():
 b=template();n=len(b);w=[(i,int.from_bytes(b[i:i+8],"little")) for i in range(0,n,8) if int.from_bytes(b[i:i+8],"little")]
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_sparc64_call_object_v1)
fn native_hia_neutral_sparc64_call_object_v1(out:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf)
  sl:usize = buffer.len(out)
  sn:usize = const() {"value":SIZE}
  sok:bool = compare.eq(sl,sn)
  sz:u64 = const() {"value":0}
  branch sok clear(out,sz) invalid()
block clear(co:mutbuf,cj:u64)
  c0:u8 = const() {"value":0}
  c1:u64 = const() {"value":1}
  cn:u64 = const() {"value":SIZE}
  cidx:usize = int.cast(cj) {"mode":"wrap"}
  _ = buffer.store(co,cidx,c0)
  cnext:u64 = int.add.wrap(cj,c1)
  cmore:bool = compare.lt(cnext,cn)
  branch cmore clear(co,cnext) headers(co)
block headers(ho:mutbuf)
  h0:u64 = call(ho) {"function":"header0"}
  h1:u64 = call(ho) {"function":"header1"}
  h2:u64 = call(ho) {"function":"header2"}
  result:u64 = const() {"value":SIZE}
  ret(result)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''.replace("SIZE",str(n))
 for k,items in enumerate((w[:len(w)//3],w[len(w)//3:2*len(w)//3],w[2*len(w)//3:])):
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
 p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(len(template()),hashlib.sha256(raw).hexdigest())
