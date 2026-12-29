#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic HIA source from the exact original fixed-point degree table."""
import argparse,hashlib,re
from pathlib import Path
HEADER='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_sched_supplied_fixp_degree_v1)
import native_linux_div_u64_remainder_scalar_v1(u64,u32) -> (u32) effects(trap)
import native_linux_put_unaligned_le32_v1(mutbuf,u64,u64) -> (u64) effects(write,trap)
fn native_linux_sched_supplied_fixp_degree_v1(degrees:i64,mode:u64,output:mutbuf) -> (u64) effects(write,trap) entry(start)
block start(degrees:i64,mode:u64,output:mutbuf)
  low:i64 = const() {"value":-2147483648}
  high:i64 = const() {"value":2147483647}
  maxmode:u64 = const() {"value":3}
  four:usize = const() {"value":4}
  ol:usize = buffer.len(output)
  a:bool = compare.ge(degrees,low)
  b:bool = compare.le(degrees,high)
  c:bool = compare.le(mode,maxmode)
  d:bool = compare.eq(ol,four)
  ab:bool = bool.and(a,b)
  cd:bool = bool.and(c,d)
  good:bool = bool.and(ab,cd)
  branch good classify(degrees,mode,output) invalid()
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
block classify(ad:i64,am:u64,ao:mutbuf)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  zero_u:u64 = const() {"value":0}
  cosbit:u64 = bit.and(am,one)
  shortbit:u64 = bit.and(am,two)
  cos:bool = compare.ne(cosbit,zero_u)
  shortout:bool = compare.ne(shortbit,zero_u)
  branch cos check_cos(ad,shortout,ao) calculate(ad,shortout,ao)
block check_cos(cd0:i64,cs:bool,co:mutbuf)
  max_cos:i64 = const() {"value":2147483557}
  safe:bool = compare.le(cd0,max_cos)
  branch safe cosine(cd0,cs,co) invalid()
block cosine(dd:i64,ds:bool,doo:mutbuf)
  n90:i64 = const() {"value":90}
  shifted:i64 = int.add.wrap(dd,n90)
  jump calculate(shifted,ds,doo)
block calculate(ed:i64,es:bool,eo:mutbuf)
  result:i64 = call(ed) {"function":"fixp_degree_sin"}
  shift:i64 = const() {"value":16}
  narrowed:i64 = int.shr.checked(result,shift)
  taken:i64 = select(es,narrowed,result)
  bits:u64 = int.cast(taken) {"mode":"wrap"}
  offset:u64 = const() {"value":0}
  status:u64 = call(eo,offset,bits) {"function":"native_linux_put_unaligned_le32_v1"}
  ret(status)
end
fn fixp_degree_sin(angle:i64) -> (i64) effects(trap) entry(start)
block start(angle:i64)
  zero_s:i64 = const() {"value":0}
  neg:bool = compare.lt(angle,zero_s)
  signflip:i64 = int.sub.wrap(zero_s,angle)
  abs:i64 = select(neg,signflip,angle)
  magnitude:u64 = int.cast(abs) {"mode":"wrap"}
  per:u32 = const() {"value":360}
  mod0:u32 = call(magnitude,per) {"function":"native_linux_div_u64_remainder_scalar_v1"}
  rem:u64 = int.cast(mod0) {"mode":"wrap"}
  zero_r:u64 = const() {"value":0}
  nonzero:bool = compare.ne(rem,zero_r)
  negative_nonzero:bool = bool.and(neg,nonzero)
  per_u:u64 = const() {"value":360}
  reflected:u64 = int.sub.wrap(per_u,rem)
  normalized:u64 = select(negative_nonzero,reflected,rem)
  q180:u64 = const() {"value":180}
  below:bool = compare.gt(normalized,q180)
  fold0:u64 = int.sub.wrap(normalized,q180)
  half:u64 = select(below,fold0,normalized)
  q90:u64 = const() {"value":90}
  mirror:bool = compare.gt(half,q90)
  fold1:u64 = int.sub.wrap(q180,half)
  idx:u64 = select(mirror,fold1,half)
  raw:u64 = call(idx) {"function":"fixp_degree_table"}
  v:i64 = int.cast(raw) {"mode":"wrap"}
  negative:i64 = int.sub.wrap(zero_s,v)
  sine:i64 = select(below,negative,v)
  ret(sine)
end
'''
def values(src):
    s=src.decode();begin=s.index('static const s32 sin_table[] = {');end=s.index('};',begin)
    tab=[int(x,16) for x in re.findall(r'0x[0-9a-fA-F]+',s[begin:end])];assert len(tab)==91;return tab
def generate(src):
    tab=values(src);s=HEADER+'fn fixp_degree_table(idx:u64) -> (u64) effects(trap) entry(start)\nblock start(idx:u64)\n  jump group0(idx)\n'
    for g in range(10):
        s+=f'block group{g}(gi{g}:u64)\n'
        if g<9:
            s+=f'  end{g}:u64 = const() {{"value":{(g+1)*10}}}\n  hit{g}:bool = compare.lt(gi{g},end{g})\n  branch hit{g} route{g}(gi{g}) group{g+1}(gi{g})\n'
        else:s+=f'  jump route{g}(gi{g})\n'
        s+=f'block route{g}(ri{g}:u64)\n  rv{g}:u64 = call(ri{g}) {{"function":"fixp_group_{g}"}}\n  ret(rv{g})\n'
    s+='end\n'
    for g in range(10):
        first=g*10;last=min(first+9,90)
        s+=f'fn fixp_group_{g}(idx:u64) -> (u64) effects(trap) entry(start)\nblock start(idx:u64)\n  jump case{first}(idx)\n'
        for i in range(first,last+1):
            s+=f'block case{i}(ci{i}:u64)\n'
            if i<last:
                s+=f'  key{i}:u64 = const() {{"value":{i}}}\n  eq{i}:bool = compare.eq(ci{i},key{i})\n  branch eq{i} value{i}() case{i+1}(ci{i})\n'
            else:s+=f'  jump value{i}()\n'
            s+=f'block value{i}()\n  v{i}:u64 = const() {{"value":{tab[i]}}}\n  ret(v{i})\n'
        s+='end\n'
    return s.encode()
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--original',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();d=generate(a.original.read_bytes())
    if a.check:assert a.output.read_bytes()==d
    else:a.output.write_bytes(d)
    print(hashlib.sha256(d).hexdigest())
