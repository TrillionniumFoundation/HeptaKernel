#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate HIA shape check for anonymous immutable data-only ELF64; not a loader."""
import argparse,hashlib,struct
from pathlib import Path
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_rodata_check_v1.hepta'
def constants():
 # Independent field-by-field ELF64 specification. No emitter imports or generated result inputs.
 b=bytearray(824)
 b[0:16]=bytes([127,69,76,70,2,1,1]+[0]*9)
 struct.pack_into('<HHI',b,16,1,62,1)
 struct.pack_into('<Q',b,40,440)
 struct.pack_into('<HHHHHH',b,52,64,0,0,64,6,4)
 struct.pack_into('<IBBHQQ',b,344,1,17,0,1,0,0)
 b[368:387]=b'\0__ordinary_rodata\0';b[387:438]=b'\0.rodata\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0'
 for i,(name,typ,flags,off,size,link,info,align,ent) in enumerate([(0,0,0,0,0,0,0,0,0),(1,1,2,64,0,0,0,16,0),(9,2,0,320,48,3,1,8,24),(17,3,0,368,19,0,0,1,0),(25,3,0,387,51,0,0,1,0),(35,1,0,438,0,0,0,1,0)]):
  struct.pack_into('<IIQQQQIIQQ',b,440+64*i,name,typ,flags,0,off,size,link,info,align,ent)
 return b
def author():
 b=constants();words=[(i,int.from_bytes(b[i:i+8],'little')) for i in range(0,824,8) if not 64<=i<320 and i not in (344,360,536)]
 groups=[words[i:i+8] for i in range(0,len(words),8)]
 s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_hia_neutral_rodata_check_v1)
fn native_hia_neutral_rodata_check_v1(obj:readbuf) -> (u64) effects(read,trap) entry(start)
block start(obj:readbuf)
  size:usize = buffer.len(obj)
  need:usize = const() {"value":824}
  ok:bool = compare.eq(size,need)
  branch ok fields(obj) size_bad()
block fields(fo:readbuf)
  f344:u64 = const() {"value":344}
  f360:u64 = const() {"value":360}
  f536:u64 = const() {"value":536}
  fi:u64 = call(fo,f344) {"function":"read8"}
  flen:u64 = call(fo,f360) {"function":"read8"}
  fs:u64 = call(fo,f536) {"function":"read8"}
'''
 # Size, section and binding checks separate. Values are derived independently from ELF64 structure.
 s+=f'''  fg:u64 = const() {{"value":{int.from_bytes(b[344:352],'little')}}}
  fw:u64 = const() {{"value":{int.from_bytes(b[344:352],'little')+ (16<<32)}}}
  f257:u64 = const() {{"value":257}}
  f256:u64 = const() {{"value":256}}
  fsz:bool = compare.lt(flen,f257)
  fsame:bool = compare.eq(flen,fs)
  fbound:bool = bool.and(fsz,fsame)
  fstrong:bool = compare.eq(fi,fg)
  fweak:bool = compare.eq(fi,fw)
  ffull:bool = compare.eq(flen,f256)
  fweakok:bool = bool.and(fweak,ffull)
  fbind:bool = bool.or(fstrong,fweakok)
  fok:bool = bool.and(fbound,fbind)
  branch fok check0(fo,flen) metadata_bad()
'''
 for g in range(len(groups)):
  nextbl=f'check{g+1}(go,gn)' if g+1<len(groups) else 'tail(go,gn)'
  s+=f'''block check{g}(go:readbuf,gn:u64)
  result{g}:u64 = call(go) {{"function":"group{g}"}}
  zero{g}:u64 = const() {{"value":0}}
  okay{g}:bool = compare.eq(result{g},zero{g})
  branch okay{g} {nextbl} metadata_bad()
'''.replace('go:',f'go{g}:').replace('gn:',f'gn{g}:').replace('(go)',f'(go{g})').replace('(go,gn)',f'(go{g},gn{g})')
 s+='''block tail(to:readbuf,tn:u64)
  t256:u64 = const() {"value":256}
  te:bool = compare.eq(tn,t256)
  branch te good() loop(to,tn)
block loop(lo:readbuf,li:u64)
  l64:u64 = const() {"value":64}
  l1:u64 = const() {"value":1}
  l256:u64 = const() {"value":256}
  l0:u8 = const() {"value":0}
  lp:u64 = int.add.wrap(li,l64)
  lix:usize = int.cast(lp) {"mode":"wrap"}
  lb:u8 = buffer.load(lo,lix)
  lz:bool = compare.eq(lb,l0)
  branch lz advance(lo,li) padding_bad()
block advance(ao:readbuf,ai:u64)
  a1:u64 = const() {"value":1}
  a256:u64 = const() {"value":256}
  an:u64 = int.add.wrap(ai,a1)
  am:bool = compare.lt(an,a256)
  branch am loop(ao,an) good()
block good()
  goodval:u64 = const() {"value":0}
  ret(goodval)
block size_bad()
  sizeval:u64 = const() {"value":1}
  ret(sizeval)
block metadata_bad()
  metaval:u64 = const() {"value":2}
  ret(metaval)
block padding_bad()
  padval:u64 = const() {"value":3}
  ret(padval)
end
'''
 for g,items in enumerate(groups):
  s+=f'fn group{g}(o:readbuf) -> (u64) effects(read,trap) entry(start)\nblock start(o:readbuf)\n'
  for j,(offset,value) in enumerate(items):
   s+=f'  at{j}:u64 = const() {{"value":{offset}}}\n  want{j}:u64 = const() {{"value":{value}}}\n  got{j}:u64 = call(o,at{j}) {{"function":"read8"}}\n  eq{j}:bool = compare.eq(got{j},want{j})\n'
   if j:s+=f'  both{j}:bool = bool.and(eq{j},'+('eq0' if j==1 else f'both{j-1}')+')\n'
  final='eq0' if len(items)==1 else f'both{len(items)-1}'
  s+=f'  branch {final} yes() no()\nblock yes()\n  z:u64 = const() {{"value":0}}\n  ret(z)\nblock no()\n  e:u64 = const() {{"value":2}}\n  ret(e)\nend\n'
 s+='''fn read8(o:readbuf,at:u64) -> (u64) effects(read,trap) entry(start)
block start(o:readbuf,at:u64)
  z:u64 = const() {"value":0}
  jump loop(o,at,z,z)
block loop(lo:readbuf,la:u64,li:u64,lv:u64)
  l1:u64 = const() {"value":1}
  l8:u64 = const() {"value":8}
  lp:u64 = int.add.wrap(la,li)
  lix:usize = int.cast(lp) {"mode":"wrap"}
  lb:u8 = buffer.load(lo,lix)
  lu:u64 = int.cast(lb) {"mode":"wrap"}
  lshift:u64 = int.mul.wrap(li,l8)
  lword:u64 = int.shl.checked(lu,lshift)
  lm:u64 = bit.or(lv,lword)
  ln:u64 = int.add.wrap(li,l1)
  lmore:bool = compare.lt(ln,l8)
  branch lmore loop(lo,la,ln,lm) done(lm)
block done(final:u64)
  ret(final)
end
'''
 return s.encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
