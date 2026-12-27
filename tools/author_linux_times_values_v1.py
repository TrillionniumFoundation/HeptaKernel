#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original x86 nsec_to_clock_t, tms and times return supplied values."""
import argparse,json,pathlib,hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def ident(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob_sha1':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def load(root):
    lock=json.loads((ROOT/'compatibility/linux-times-values-v1-source-lock.json').read_text())
    if lock['linux_commit']!='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d':raise ValueError('wrong pin')
    for p,v in lock['source'].items():
        if ident((root/p).read_bytes())!=v:raise ValueError('wrong source: '+p)
    return lock
PROFILES=[('nsec_to_clock_t',8,8,'nsec',64),('tms_lp64_from_ns',32,32,'nsec',64),('tms_ilp32_from_ns',32,16,'nsec',32),('tms_lp64_to_compat',32,16,'copy',64),('compat_jiffies_return_lp64',16,8,'compat_jiffies',64),('native_times_return_ilp32',16,4,'native_jiffies',32)]
def author():
    names=['native_linux_times_'+p[0]+'_v1' for p in PROFILES]
    s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
    for name,(_,a,b,kind,_) in zip(names,PROFILES):
      fn=[f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{a}}}
  so:usize = const() {{"value":{b}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)''']
      if kind in ('compat_jiffies','native_jiffies'):
        fn += ['''  z:u64 = const() {"value":0}
  eight:u64 = const() {"value":8}
  raw:u64 = call(pi,z) {"function":"tt_read"}
  hz:u64 = call(pi,eight) {"function":"tt_read"}
  hok:bool = call(hz) {"function":"tt_hz_ok"}
  branch hok compute(po,raw,hz) invalid()
block compute(co:mutbuf,cr:u64,ch:u64)''']
        if kind=='compat_jiffies':fn+=['''  hundred:u64 = const() {"value":100}
  product:u64 = int.mul.wrap(cr,hundred)
  cv:u64 = call(product,ch) {"function":"tt_div"}
  jump emit(co,cv)''']
        else:fn+=['''  hundred:u64 = const() {"value":100}
  direct:bool = compare.eq(ch,hundred)
  branch direct emit(co,cr) tick(co,cr,ch)
block tick(to:mutbuf,tr:u64,th:u64)
  one:u64 = const() {"value":1}
  half:u64 = int.shr.checked(th,one)
  billion:u64 = const() {"value":1000000000}
  numerator:u64 = int.add.wrap(billion,half)
  tn:u64 = call(numerator,th) {"function":"tt_div"}
  product_t:u64 = int.mul.wrap(tr,tn)
  tenm:u64 = const() {"value":10000000}
  tv:u64 = call(product_t,tenm) {"function":"tt_div"}
  jump emit(to,tv)''']
        fn += [f'''block emit(eo:mutbuf,ev:u64)
  zero:u64 = const() {{"value":0}}
  ow:u64 = const() {{"value":{b}}}
  wr:u32 = call(eo,zero,ev,ow) {{"function":"tt_write"}}
  ret(zero)''']
      else:
        n=a//8;w=b//n
        for k in range(n):
          fn += [f'  i{k}:u64 = const() {{"value":{k*8}}}', f'  x{k}:u64 = call(pi,i{k}) {{"function":"tt_read"}}']
          if kind=='nsec':fn += [f'  denom{k}:u64 = const() {{"value":10000000}}',f'  v{k}:u64 = call(x{k},denom{k}) {{"function":"tt_div"}}']
          fn += [f'  o{k}:u64 = const() {{"value":{k*w}}}',f'  w{k}:u64 = const() {{"value":{w}}}']
        for k in range(n):
          v='v' if kind=='nsec' else 'x';fn += [f'  q{k}:u32 = call(po,o{k},{v}{k},w{k}) {{"function":"tt_write"}}']
        fn+=['''  zero:u64 = const() {"value":0}
  ret(zero)''']
      fn+=['''block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end'''];s+=fn
    s+=['''fn tt_hz_ok(h:u64) -> (bool) effects() entry(start)
block start(h:u64)
  c100:u64 = const() {"value":100}
  c250:u64 = const() {"value":250}
  c300:u64 = const() {"value":300}
  c1000:u64 = const() {"value":1000}
  e100:bool = compare.eq(h,c100)
  e250:bool = compare.eq(h,c250)
  e300:bool = compare.eq(h,c300)
  e1000:bool = compare.eq(h,c1000)
  a:bool = bool.or(e100,e250)
  b:bool = bool.or(e300,e1000)
  ok:bool = bool.or(a,b)
  ret(ok)
end
fn tt_div(x:u64,d:u64) -> (u64) effects(trap) entry(start)
block start(x:u64,d:u64)
  width:u64 = const() {"value":64}
  first:u64 = const() {"value":0}
  jump loop(x,d,width,first,first)
block loop(lx:u64,ld:u64,ln:u64,lr:u64,lq:u64)
  zero:u64 = const() {"value":0}
  more:bool = compare.gt(ln,zero)
  branch more step(lx,ld,ln,lr,lq) done(lq)
block step(sx:u64,sd:u64,sn:u64,sr:u64,sq:u64)
  one:u64 = const() {"value":1}
  index:u64 = int.sub.wrap(sn,one)
  shifted:u64 = int.shr.checked(sx,index)
  bit:u64 = bit.and(shifted,one)
  double:u64 = int.shl.checked(sr,one)
  rem:u64 = bit.or(double,bit)
  enough:bool = compare.ge(rem,sd)
  branch enough subtract(sx,sd,index,rem,sq) keep(sx,sd,index,rem,sq)
block subtract(ax:u64,ad:u64,ai:u64,ar:u64,aq:u64)
  rr:u64 = int.sub.wrap(ar,ad)
  aone:u64 = const() {"value":1}
  qbit:u64 = int.shl.checked(aone,ai)
  qq:u64 = bit.or(aq,qbit)
  jump loop(ax,ad,ai,rr,qq)
block keep(kx:u64,kd:u64,ki:u64,kr:u64,kq:u64)
  jump loop(kx,kd,ki,kr,kq)
block done(q:u64)
  ret(q)
end
fn tt_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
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
fn tt_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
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
