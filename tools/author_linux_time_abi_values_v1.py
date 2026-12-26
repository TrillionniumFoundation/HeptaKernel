#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Linux copied timespec / itimerspec wire-value transforms."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-time-abi-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    return lock
# name, input per-field widths, output per-field widths, field transforms,
# number of records, original C target bitness, explicit compat flags.
BASE=[
 ('get64_lp64_native',(8,8),(8,8),('id','id'),1,64,0,0),
 ('get64_lp64_compat',(8,8),(8,8),('id','low32'),1,64,1,0),
 ('put64_lp64',(8,8),(8,8),('id','id'),1,64,0,0),
 ('get64_ilp32',(8,8),(8,4),('id','id'),1,32,0,0),
 ('put64_ilp32',(8,4),(8,8),('id','sign32'),1,32,0,0),
 ('get_old32_lp64',(4,4),(8,8),('sign32','sign32'),1,64,0,0),
 ('put_old32_lp64',(8,8),(4,4),('id','id'),1,64,0,0),
 ('get_old32_ilp32',(4,4),(8,4),('sign32','id'),1,32,0,0),
 ('put_old32_ilp32',(8,4),(4,4),('id','id'),1,32,0,0),
 ('get_old_x32',(8,8),(8,8),('id','id'),1,64,1,1),
 ('put_old_x32',(8,8),(8,8),('id','id'),1,64,1,1),
]
# Pair functions use the original two calls; old itimerspec32 always uses
# the internal old32 helper, not the x32 raw-copy single-record wrapper.
PROFILES=BASE+[(name.replace('get','get_pair',1) if name.startswith('get') else name.replace('put','put_pair',1),a,b,t,2,bits,comp,old) for name,a,b,t,_,bits,comp,old in BASE[:9]]
def author():
    names=['native_linux_time_abi_'+p[0]+'_v1' for p in PROFILES]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,aw,bw,trans,n,_,_,_) in zip(names,PROFILES):
      a=sum(aw);b=sum(bw)
      fn=[f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{a*n}}}
  so:usize = const() {{"value":{b*n}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)''']
      for r in range(n):
        for k in range(2):
          j=r*2+k;io=r*a+sum(aw[:k]);oo=r*b+sum(bw[:k]);tr=trans[k]
          fn += [f'  i{j}:u64 = const() {{"value":{io}}}',f'  iw{j}:u64 = const() {{"value":{aw[k]}}}',f'  x{j}:u64 = call(pi,i{j},iw{j}) {{"function":"ta_read"}}']
          if tr=='sign32':fn += [f'  v{j}:u64 = call(x{j}) {{"function":"ta_sign32"}}']
          elif tr=='low32':fn += [f'  mask{j}:u64 = const() {{"value":4294967295}}',f'  v{j}:u64 = bit.and(x{j},mask{j})']
          fn += [f'  o{j}:u64 = const() {{"value":{oo}}}',f'  ow{j}:u64 = const() {{"value":{bw[k]}}}']
      for r in range(n):
        for k in range(2):
          j=r*2+k;v='x' if trans[k]=='id' else 'v'
          fn += [f'  q{j}:u32 = call(po,o{j},{v}{j},ow{j}) {{"function":"ta_write"}}']
      fn += ['''  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end'''];s+=fn
    s+=['''fn ta_sign32(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  sign:u64 = const() {"value":2147483648}
  neg:bool = compare.ge(x,sign)
  branch neg extend(x) finite(x)
block extend(e:u64)
  high:u64 = const() {"value":18446744069414584320}
  v:u64 = bit.or(e,high)
  ret(v)
block finite(f:u64)
  ret(f)
end
fn ta_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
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
fn ta_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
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
end'''];return '\n'.join(s)+'\n'
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=pathlib.Path,required=True);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args();load(a.linux_root);a.output.write_text(author())
