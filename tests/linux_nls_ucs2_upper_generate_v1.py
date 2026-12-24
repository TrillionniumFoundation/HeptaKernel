#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed original UCS2 uppercase table generation, no mutable global or file state."""
from linux_string_native_v1 import ROOT,sha
from linux_sized_strscpy_native_v1 import locked
from linux_nls_cp437_native_v1 import lookupgen
import argparse,re
assert __debug__
BASE=ROOT/'tests/linux_reference/nls_ucs2_utils_locked/fs/nls';SRC=ROOT/'src/linux_nls_ucs2_upper_values_v1.hepta'
LOCK={'nls_ucs2_utils.c':('7b11d44fa6fae99659cbc07fc307a4cfcd38cba33f94e62a78804b7f330ef885','b81c298e4966ec2f2cc8b10dd0b7f0b0492b9faf'),'nls_ucs2_utils.h':('553162551b42315519370636e4ccf1c3fd169c8bdc04556dbff42aa30aa33ce4','ef18d30db1d01eb82ab4c58a01465d68407b9ea3'),'nls_ucs2_data.h':('e29e0bf4a7a3472e9dbd0eeadb318be50eccc43a1cac4014cd6c41f8cfd74cba','1f454dc0f4e0f59138d076195d285eea396dad3a')}
def original():return {p:locked(BASE/p,s,b) for p,(s,b) in LOCK.items()}
def values(raw):
    arrays={}
    for n,size,body in re.findall(r'(?:static )?signed char (\w+)\[(\d+)\]\s*=\s*\{(.*?)\};',raw,re.S):
        clean=re.sub(r'/\*.*?\*/','',body,flags=re.S);vals=[int(v) for v in re.findall(r'-?\d+',clean)];assert len(vals)<=int(size);arrays[n]=vals+[0]*(int(size)-len(vals))
    assert len(arrays)==6;d=[0]*65536;d[:512]=arrays['NlsUniUpperTable'];ranges=[]
    for a,b,n in re.findall(r'\{(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(\w+)\}',raw):
        a,b=int(a,16),int(b,16);assert len(arrays[n])==b-a+1;d[a:b+1]=arrays[n];ranges.append((a,b,n))
    assert len(ranges)==5 and all(-128<=v<=127 for v in d);return d,ranges

def generate(delta):
    pages={i//256:[x&255 for x in delta[i:i+256]] for i in range(0,65536,256) if any(delta[i:i+256])}
    s='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_ucs2_unitoupper_values_v1,native_linux_ucs2_unistrupr_values_v1)
import native_linux_put_unaligned_le16_v1(mutbuf,u64,u64) -> (u64) effects(write,trap)
fn native_linux_ucs2_unitoupper_values_v1(raw:u64) -> (u64) effects(trap) entry(start)
block start(raw:u64)
  mask:u64 = const() {"value":65535}
  code:u64 = bit.and(raw,mask)
  delta:u64 = call(code) {"function":"lookup_delta"}
  sign:u64 = const() {"value":128}
  mod:u64 = const() {"value":256}
  negative:bool = compare.ge(delta,sign)
  neg:u64 = int.sub.wrap(delta,mod)
  signed:u64 = select(negative,neg,delta)
  added:u64 = int.add.wrap(code,signed)
  result:u64 = bit.and(added,mask)
  ret(result)
end
fn native_linux_ucs2_unistrupr_values_v1(buffer:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(buffer:mutbuf)
  raw:usize = buffer.len(buffer)
  extent:u64 = int.cast(raw) {"mode":"wrap"}
  cap:u64 = const() {"value":65536}
  zero:u64 = const() {"value":0}
  ok:bool = compare.le(extent,cap)
  branch ok scan(buffer,extent,zero) invalid()
block scan(s_buf:mutbuf,s_extent:u64,s_at:u64)
  s_two:u64 = const() {"value":2}
  s_end:u64 = int.add.wrap(s_at,s_two)
  s_fits:bool = compare.le(s_end,s_extent)
  branch s_fits read(s_buf,s_extent,s_at,s_end) invalid()
block read(r_buf:mutbuf,r_extent:u64,r_at:u64,r_end:u64)
  r_code:u64 = call(r_buf,r_at) {"function":"read16"}
  r_zero:u64 = const() {"value":0}
  r_more:bool = compare.ne(r_code,r_zero)
  branch r_more scan(r_buf,r_extent,r_end) walk(r_buf,r_at,r_zero)
block walk(w_buf:mutbuf,w_len:u64,w_at:u64)
  w_more:bool = compare.lt(w_at,w_len)
  branch w_more convert(w_buf,w_len,w_at) done()
block convert(c_buf:mutbuf,c_len:u64,c_at:u64)
  c_code:u64 = call(c_buf,c_at) {"function":"read16"}
  c_upper:u64 = call(c_code) {"function":"native_linux_ucs2_unitoupper_values_v1"}
  c_rc:u64 = call(c_buf,c_at,c_upper) {"function":"native_linux_put_unaligned_le16_v1"}
  c_two:u64 = const() {"value":2}
  c_zero:u64 = const() {"value":0}
  c_ok:bool = compare.eq(c_rc,c_zero)
  c_next:u64 = int.add.wrap(c_at,c_two)
  branch c_ok walk(c_buf,c_len,c_next) invalid()
block done()
  d_zero:u64 = const() {"value":0}
  ret(d_zero)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
fn read16(buffer:mutbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(buffer:mutbuf,offset:u64)
  one:u64 = const() {"value":1}
  eight:u64 = const() {"value":8}
  next:u64 = int.add.wrap(offset,one)
  a0:usize = int.cast(offset) {"mode":"wrap"}
  a1:usize = int.cast(next) {"mode":"wrap"}
  b0:u8 = buffer.load(buffer,a0)
  b1:u8 = buffer.load(buffer,a1)
  v0:u64 = int.cast(b0) {"mode":"wrap"}
  v1:u64 = int.cast(b1) {"mode":"wrap"}
  high:u64 = int.shl.checked(v1,eight)
  result:u64 = bit.or(v0,high)
  ret(result)
end
fn lookup_delta(code:u64) -> (u64) effects(trap) entry(start)
block start(code:u64)
  shift:u64 = const() {"value":8}
  page:u64 = int.shr.checked(code,shift)
'''
    keys=sorted(pages);s+=f'  jump p{keys[0]}(code,page)\n'
    for i,k in enumerate(keys):
        nxt=f'p{keys[i+1]}(p{k}_code,p{k}_page)' if i+1<len(keys) else 'none()';s+=f'''block p{k}(p{k}_code:u64,p{k}_page:u64)
  p{k}_id:u64 = const() {{"value":{k}}}
  p{k}_ok:bool = compare.eq(p{k}_page,p{k}_id)
  branch p{k}_ok hit{k}(p{k}_code) {nxt}
block hit{k}(h{k}_code:u64)
  h{k}_result:u64 = call(h{k}_code) {{"function":"lookup_delta{k}"}}
  ret(h{k}_result)
'''
    s+='block none()\n  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n'
    for k,vals in pages.items():s+=lookupgen('delta'+str(k),vals,8)
    return s.encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=generate(values(original()['nls_ucs2_utils.c'])[0]);
    if a.write:SRC.write_bytes(data)
    assert SRC.read_bytes()==data;print(sha(data))
if __name__=='__main__':main()
