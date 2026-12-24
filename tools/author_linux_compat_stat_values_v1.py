#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original x86 compat stat copied data with explicit mapped IDs and UID16 flag."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-compat-stat-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    for p,v in lock['related_helpers'].items():
        if ident((ROOT/p).read_bytes())!=v:raise ValueError('wrong helper source: '+p)
    return lock
def author():
    s=['''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_compat_stat_values_v1)
fn native_linux_compat_stat_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":216}
  so:usize = const() {"value":64}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check_flag(input,output) invalid()
block check_flag(fi:readbuf,fo:mutbuf)
  fp:u64 = const() {"value":208}
  fw:u64 = const() {"value":8}
  flag:u64 = call(fi,fp,fw) {"function":"cs_read"}
  one:u64 = const() {"value":1}
  ok:bool = compare.le(flag,one)
  branch ok check_ino(fi,fo,flag) invalid()
block check_ino(ii:readbuf,io:mutbuf,iflag:u64)
  ip:u64 = const() {"value":32}
  iw:u64 = const() {"value":8}
  ino:u64 = call(ii,ip,iw) {"function":"cs_read"}
  cap:u64 = const() {"value":4294967295}
  fits:bool = compare.le(ino,cap)
  branch fits check_nlink(ii,io,iflag) overflow()
block check_nlink(ni:readbuf,no:mutbuf,nflag:u64)
  np:u64 = const() {"value":8}
  nw:u64 = const() {"value":4}
  nlink:u64 = call(ni,np,nw) {"function":"cs_read"}
  ncap:u64 = const() {"value":65535}
  nfits:bool = compare.le(nlink,ncap)
  branch nfits check_size(ni,no,nflag) overflow()
block check_size(si_:readbuf,so_:mutbuf,sflag:u64)
  sp:u64 = const() {"value":56}
  sw:u64 = const() {"value":8}
  size:u64 = call(si_,sp,sw) {"function":"cs_read"}
  scap:u64 = const() {"value":2147483647}
  sfits:bool = compare.le(size,scap)
  branch sfits project(si_,so_,sflag) overflow()
block project(pi:readbuf,po:mutbuf,pflag:u64)''']
    rows=[(40,4,0,4,'dev'),(32,8,4,4,'id'),(4,2,8,2,'id'),(8,4,10,2,'id'),
      (192,4,12,2,'uid'),(196,4,14,2,'gid'),(44,4,16,4,'dev'),(56,8,20,4,'id'),(12,4,24,4,'id'),
      (128,8,28,4,'id'),(64,8,32,4,'id'),(72,8,36,4,'id'),(80,8,40,4,'id'),(88,8,44,4,'id'),(96,8,48,4,'id'),(104,8,52,4,'id')]
    for k,(a,w,b,ow,tr) in enumerate(rows):
      s += [f'  i{k}:u64 = const() {{"value":{a}}}',f'  iw{k}:u64 = const() {{"value":{w}}}',f'  x{k}:u64 = call(pi,i{k},iw{k}) {{"function":"cs_read"}}']
      v=f'x{k}'
      if tr=='dev':s += [f'  v{k}:u64 = call(x{k}) {{"function":"cs_dev"}}'];v=f'v{k}'
      elif tr in ('uid','gid'):
        off=200 if tr=='uid' else 204
        s += [f'  fallp{k}:u64 = const() {{"value":{off}}}',f'  fall{k}:u64 = call(pi,fallp{k},iw{k}) {{"function":"cs_read"}}',f'  v{k}:u64 = call(x{k},fall{k},pflag) {{"function":"cs_uid"}}'];v=f'v{k}'
      s += [f'  o{k}:u64 = const() {{"value":{b}}}',f'  ow{k}:u64 = const() {{"value":{ow}}}',f'  q{k}:u32 = call(po,o{k},{v},ow{k}) {{"function":"cs_write"}}']
    s += ['''  zero:u64 = const() {"value":0}
  pad:u64 = const() {"value":56}
  eight:u64 = const() {"value":8}
  qpad:u32 = call(po,pad,zero,eight) {"function":"cs_write"}
  ret(zero)
block overflow()
  over:u64 = const() {"value":18446744073709551541}
  ret(over)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn cs_dev(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  maj:u64 = int.shr.checked(x,twenty)
  minmask:u64 = const() {"value":1048575}
  minor:u64 = bit.and(x,minmask)
  lowmask:u64 = const() {"value":255}
  low:u64 = bit.and(minor,lowmask)
  uppermask:u64 = const() {"value":1048320}
  upper:u64 = bit.and(minor,uppermask)
  eight:u64 = const() {"value":8}
  twelve:u64 = const() {"value":12}
  mp:u64 = int.shl.checked(maj,eight)
  up:u64 = int.shl.checked(upper,twelve)
  first:u64 = bit.or(low,mp)
  encoded:u64 = bit.or(first,up)
  ret(encoded)
end
fn cs_uid(x:u64,fallback:u64,enabled:u64) -> (u64) effects() entry(start)
block start(x:u64,fallback:u64,enabled:u64)
  zero:u64 = const() {"value":0}
  off:bool = compare.eq(enabled,zero)
  branch off keep(x) check(x,fallback)
block check(cx:u64,cf:u64)
  max:u64 = const() {"value":65535}
  fits:bool = compare.le(cx,max)
  branch fits keep(cx) use_fallback(cf)
block keep(k:u64)
  ret(k)
block use_fallback(f:u64)
  ret(f)
end''']
    prev=(ROOT/'src/linux_time_abi_values_v1.hepta').read_text()
    return '\n'.join(s)+'\n'+prev[prev.index('fn ta_read('):].replace('ta_read','cs_read').replace('ta_write','cs_write')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
