#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Scalar projection of fixed x86 Linux sysinfo, NO data acquisition or user copy."""
import hashlib,json,pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-compat-sysinfo-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,want in lock['source'].items():
        if ident((root/p).read_bytes())!=want:raise ValueError('wrong source: '+p)
    return lock
def author():
    result=['''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_compat_sysinfo_v1)
fn native_linux_compat_sysinfo_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":112}
  so:usize = const() {"value":64}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check_unit(input,output) invalid()
block check_unit(ui:readbuf,uo:mutbuf)
  unitoff:u64 = const() {"value":104}
  unitraw:u64 = call(ui,unitoff) {"function":"si_read"}
  u32max:u64 = const() {"value":4294967295}
  unit:u64 = bit.and(unitraw,u32max)
  pagesize:u64 = const() {"value":4096}
  unity:bool = compare.eq(unit,pagesize)
  branch unity initial(ui,uo) invalid()
block initial(ii:readbuf,io:mutbuf)
  roff:u64 = const() {"value":32}
  soff:u64 = const() {"value":64}
  ram:u64 = call(ii,roff) {"function":"si_read"}
  swap:u64 = call(ii,soff) {"function":"si_read"}
  sum:u64 = int.add.wrap(ram,swap)
  wrap_r:bool = compare.lt(sum,ram)
  wrap_s:bool = compare.lt(sum,swap)
  wraps:bool = bool.or(wrap_r,wrap_s)
  max_shift:u64 = const() {"value":4503599627370495}
  fits:bool = compare.le(sum,max_shift)
  branch wraps unchanged(ii,io) check_scale(ii,io,ram,swap,fits)
block check_scale(ci:readbuf,co:mutbuf,cr:u64,cs:u64,cf:bool)
  branch cf native_scale(ci,co,cr,cs) unchanged(ci,co)
block native_scale(ni:readbuf,no:mutbuf,nr:u64,ns:u64)
  twelve:u64 = const() {"value":12}
  rscaled:u64 = int.shl.checked(nr,twelve)
  sscaled:u64 = int.shl.checked(ns,twelve)
  max32:u64 = const() {"value":4294967295}
  rtoo:bool = compare.gt(rscaled,max32)
  stoo:bool = compare.gt(sscaled,max32)
  down:bool = bool.or(rtoo,stoo)
  branch down scaled_down(ni,no) scaled_only(ni,no)
block unchanged(ai:readbuf,ao:mutbuf)
  az:u64 = const() {"value":0}
  au:u64 = const() {"value":4096}
  jump project(ai,ao,az,az,au)
block scaled_only(bi:readbuf,bo:mutbuf)
  bz:u64 = const() {"value":0}
  bs:u64 = const() {"value":12}
  bu:u64 = const() {"value":1}
  jump project(bi,bo,bs,bz,bu)
block scaled_down(di:readbuf,do_:mutbuf)
  ds:u64 = const() {"value":12}
  du:u64 = const() {"value":4096}
  jump project(di,do_,ds,ds,du)
block project(pi:readbuf,po:mutbuf,pl:u64,pr:u64,pu:u64)''']
    # Read all fields before output stores: 4 fixed scalar words, 8 memory words,
    # procs low16. Padding input ignored. All memory shifts explicit wrap/checked.
    fields=[(0,0,4,False),(8,4,4,False),(16,8,4,False),(24,12,4,False),
      (32,16,4,True),(40,20,4,True),(48,24,4,True),(56,28,4,True),
      (64,32,4,True),(72,36,4,True),(80,40,2,False),(88,44,4,True),(96,48,4,True)]
    for k,(a,b,w,mem) in enumerate(fields):
        result += [f'  i{k}:u64 = const() {{"value":{a}}}',f'  x{k}:u64 = call(pi,i{k}) {{"function":"si_read"}}']
        if mem:result += [f'  l{k}:u64 = int.shl.checked(x{k},pl)',f'  v{k}:u64 = int.shr.checked(l{k},pr)']
    for k,(a,b,w,mem) in enumerate(fields):
        result += [f'  o{k}:u64 = const() {{"value":{b}}}',f'  w{k}:u64 = const() {{"value":{w}}}',f'  q{k}:u32 = call(po,o{k},{"v" if mem else "x"}{k},w{k}) {{"function":"si_write"}}']
    result += ['''  zout:u64 = const() {"value":0}
  opad:u64 = const() {"value":42}
  two:u64 = const() {"value":2}
  padret:u32 = call(po,opad,zout,two) {"function":"si_write"}
  uout:u64 = const() {"value":52}
  four:u64 = const() {"value":4}
  uret:u32 = call(po,uout,pu,four) {"function":"si_write"}
  tailout:u64 = const() {"value":56}
  eight:u64 = const() {"value":8}
  tret:u32 = call(po,tailout,zout,eight) {"function":"si_write"}
  ret(zout)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn si_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,first,first)
block loop(li:readbuf,lo:u64,ln:u64,lv:u64)
  width:u64 = const() {"value":8}
  more:bool = compare.lt(ln,width)
  branch more read_byte(li,lo,ln,lv) done(lv)
block read_byte(bi:readbuf,bo:u64,bn:u64,bv:u64)
  pos:u64 = int.add.wrap(bo,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  octet:u8 = buffer.load(bi,address)
  widened:u64 = int.cast(octet) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shl.checked(widened,shift)
  combined:u64 = bit.or(bv,shifted)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,advanced,combined)
block done(word:u64)
  ret(word)
end
fn si_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64,count:u64)
  first:u64 = const() {"value":0}
  jump loop(output,offset,value,count,first)
block loop(lo:mutbuf,lf:u64,lv:u64,lc:u64,ln:u64)
  more:bool = compare.lt(ln,lc)
  branch more write_byte(lo,lf,lv,lc,ln) done()
block write_byte(bo:mutbuf,bf:u64,bv:u64,bc:u64,bn:u64)
  pos:u64 = int.add.wrap(bf,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bf,bv,bc,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end''']
    return '\n'.join(result)+'\n'
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
    load(a.linux_root);a.output.write_text(author())
