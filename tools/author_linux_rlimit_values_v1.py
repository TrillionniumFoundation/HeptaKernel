#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure original Linux rlimit value conversions; no resource access."""
import argparse,hashlib,json,pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-rlimit-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    return lock
# Name / input word bytes / output word bytes / scalar conversion.
PROFILES=[
 ('compat32_to_native64',4,8,'promote'),('native64_to_compat32',8,4,'clamp32'),
 ('native64_to_old_compat32',8,4,'clamp31'),('native32_to_old_native32',4,4,'clamp31'),
 ('native64_to_old_native64',8,8,'clamp31'),('native32_to_rlim64',4,8,'promote'),
 ('rlim64_to_native32',8,4,'clamp32'),('native64_to_rlim64',8,8,'identity'),
 ('rlim64_to_native64',8,8,'identity')]
def author():
    names=['native_linux_rlimit_'+p[0]+'_v1' for p in PROFILES]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,a,b,kind) in zip(names,PROFILES):
      x=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{a*2}}}
  so:usize = const() {{"value":{b*2}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  z:u64 = const() {{"value":0}}
  isize:u64 = const() {{"value":{a}}}
  osize:u64 = const() {{"value":{b}}}
  cur:u64 = call(pi,z,isize) {{"function":"rl_read"}}
  max:u64 = call(pi,isize,isize) {{"function":"rl_read"}}
  c:u64 = call(cur) {{"function":"rl_{kind}"}}
  m:u64 = call(max) {{"function":"rl_{kind}"}}
  p1:u32 = call(po,z,c,osize) {{"function":"rl_write"}}
  p2:u32 = call(po,osize,m,osize) {{"function":"rl_write"}}
  ret(z)
block invalid()
  err:u64 = const() {{"value":18446744073709551594}}
  ret(err)
end'''
      s.append(x)
    s+=['''fn rl_promote(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  cap:u64 = const() {"value":4294967295}
  sentinel:bool = compare.eq(x,cap)
  branch sentinel infinity() finite(x)
block infinity()
  inf:u64 = const() {"value":18446744073709551615}
  ret(inf)
block finite(f:u64)
  ret(f)
end
fn rl_clamp32(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  cap:u64 = const() {"value":4294967295}
  overflow:bool = compare.gt(x,cap)
  branch overflow saturation(cap) finite(x)
block saturation(s:u64)
  ret(s)
block finite(f:u64)
  ret(f)
end
fn rl_clamp31(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  cap:u64 = const() {"value":2147483647}
  overflow:bool = compare.gt(x,cap)
  branch overflow saturation(cap) finite(x)
block saturation(s:u64)
  ret(s)
block finite(f:u64)
  ret(f)
end
fn rl_identity(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  ret(x)
end
fn rl_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64,count:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,count,first,first)
block loop(li:readbuf,lo:u64,lc:u64,ln:u64,lv:u64)
  more:bool = compare.lt(ln,lc)
  branch more read_byte(li,lo,lc,ln,lv) done(lv)
block read_byte(bi:readbuf,bo:u64,bc:u64,bn:u64,bv:u64)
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
  jump loop(bi,bo,bc,advanced,combined)
block done(word:u64)
  ret(word)
end
fn rl_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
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
    return '\n'.join(s)+'\n'
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
