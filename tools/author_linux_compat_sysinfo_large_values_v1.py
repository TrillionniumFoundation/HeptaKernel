#!/usr/bin/env python3
"""Reuse exact private field-projection helpers; new explicit-page ABI."""
from pathlib import Path
import argparse,hashlib
PIN='57b5dd35da84100686d7474d2be68deae41b00d8c7d8352cdbf0e056f00ed7e0'
def author(peer):
    assert hashlib.sha256(peer).hexdigest()==PIN
    s=peer.decode();offset=s.index('fn native_linux_compat_sysinfo_project_v1(')
    tail=s[s.index('block project(',offset):]
    return '''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_compat_sysinfo_large_values_v1)
fn native_linux_compat_sysinfo_large_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":120}
  so:usize = const() {"value":64}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid page(input,output) invalid()
block page(ai:readbuf,ao:mutbuf)
  pageoff:u64 = const() {"value":112}
  pg:u64 = call(ai,pageoff) {"function":"si_read"}
  p8:u64 = const() {"value":8192}
  p16:u64 = const() {"value":16384}
  p64:u64 = const() {"value":65536}
  s8:u64 = const() {"value":13}
  s16:u64 = const() {"value":14}
  s64:u64 = const() {"value":16}
  ok8:bool = compare.eq(pg,p8)
  ok16:bool = compare.eq(pg,p16)
  ok64:bool = compare.eq(pg,p64)
  branch ok8 check_unit(ai,ao,pg,s8) page16(ai,ao,pg,ok16,ok64,s16,s64)
block page16(bi:readbuf,bo:mutbuf,bp:u64,b16:bool,b64:bool,bs16:u64,bs64:u64)
  branch b16 check_unit(bi,bo,bp,bs16) page64(bi,bo,bp,b64,bs64)
block page64(ci:readbuf,co:mutbuf,cp:u64,ck:bool,cs:u64)
  branch ck check_unit(ci,co,cp,cs) invalid()
block check_unit(ui:readbuf,uo:mutbuf,up:u64,us:u64)
  unitoff:u64 = const() {"value":104}
  unitraw:u64 = call(ui,unitoff) {"function":"si_read"}
  u32max:u64 = const() {"value":4294967295}
  unit:u64 = bit.and(unitraw,u32max)
  eq_page:bool = compare.eq(unit,up)
  branch eq_page page_unit(ui,uo,up) check_one(ui,uo,up,us,unit)
block page_unit(di:readbuf,do_:mutbuf,dp:u64)
  dz:u64 = const() {"value":0}
  jump project(di,do_,dz,dz,dp)
block check_one(ei:readbuf,eo:mutbuf,ep:u64,es:u64,eu:u64)
  one:u64 = const() {"value":1}
  ok:bool = compare.eq(eu,one)
  branch ok upper(ei,eo,ep,es) invalid()
block upper(vi:readbuf,vo:mutbuf,vp:u64,vs:u64)
  roff:u64 = const() {"value":32}
  soff:u64 = const() {"value":64}
  ram:u64 = call(vi,roff) {"function":"si_read"}
  swap:u64 = call(vi,soff) {"function":"si_read"}
  bound:u64 = const() {"value":4294967295}
  rtoo:bool = compare.gt(ram,bound)
  stoo:bool = compare.gt(swap,bound)
  down:bool = bool.or(rtoo,stoo)
  branch down down_unit(vi,vo,vp,vs) one_unit(vi,vo)
block down_unit(fi:readbuf,fo:mutbuf,fp:u64,fs:u64)
  fz:u64 = const() {"value":0}
  jump project(fi,fo,fz,fs,fp)
block one_unit(gi:readbuf,go:mutbuf)
  gz:u64 = const() {"value":0}
  gu:u64 = const() {"value":1}
  jump project(gi,go,gz,gz,gu)
'''+tail
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('peer',type=Path);a=p.parse_args();print(author(a.peer.read_bytes()),end='')
