# SPDX-License-Identifier: GPL-2.0-only
# Explicit supplied 64-byte native32 sysinfo post-gather record, PAGE_SIZE=16384 or 65536.
FIELDS=(16,20,24,28,32,36,44,48)
def author():
 l='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_sysinfo32_scale_large_pages_values_v1)
fn native_linux_sysinfo32_scale_large_pages_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":64}
  so:usize = const() {"value":64}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid unit(input,output) invalid()
block unit(ui:readbuf,uo:mutbuf)
  offset:u64 = const() {"value":52}
  unit:u64 = call(ui,offset) {"function":"s32large_read"}
  p16:u64 = const() {"value":16384}
  p64:u64 = const() {"value":65536}
  sh16:u64 = const() {"value":14}
  sh64:u64 = const() {"value":16}
  cap16:u64 = const() {"value":262143}
  cap64:u64 = const() {"value":65535}
  ok16:bool = compare.eq(unit,p16)
  ok64:bool = compare.eq(unit,p64)
  branch ok16 bounds(ui,uo,sh16,cap16) check64(ui,uo,ok64,sh64,cap64)
block check64(ci:readbuf,co:mutbuf,ck:bool,cs:u64,cc:u64)
  branch ck bounds(ci,co,cs,cc) invalid()
block bounds(bi:readbuf,bo:mutbuf,bs:u64,bc:u64)
  rp:u64 = const() {"value":16}
  sp:u64 = const() {"value":32}
  ram:u64 = call(bi,rp) {"function":"s32large_read"}
  swap:u64 = call(bi,sp) {"function":"s32large_read"}
  sum:u64 = int.add.wrap(ram,swap)
  maxsum:u64 = const() {"value":4294967295}
  total:u64 = bit.and(sum,maxsum)
  wrap_r:bool = compare.lt(total,ram)
  wrap_s:bool = compare.lt(total,swap)
  wraps:bool = bool.or(wrap_r,wrap_s)
  fits:bool = compare.le(total,bc)
  branch wraps unchanged(bi,bo) scale_or_not(bi,bo,fits,bs)
block scale_or_not(ti:readbuf,to:mutbuf,fit:bool,ts:u64)
  branch fit scale(ti,to,ts) unchanged(ti,to)
block unchanged(ai:readbuf,ao:mutbuf)
  q:u32 = call(ai,ao) {"function":"s32large_copy"}
  zero:u64 = const() {"value":0}
  ret(zero)
block scale(pi:readbuf,po:mutbuf,shift:u64)'''.splitlines()
 for j,i in enumerate(FIELDS):l += [f'  off{j}:u64 = const() {{"value":{i}}}',f'  raw{j}:u64 = call(pi,off{j}) {{"function":"s32large_read"}}',f'  val{j}:u64 = int.shl.checked(raw{j},shift)']
 l+=['  copied:u32 = call(pi,po) {"function":"s32large_copy"}']
 for j in range(8):l.append(f'  wr{j}:u32 = call(po,off{j},val{j}) {{"function":"s32large_write"}}')
 l += '''  uoff:u64 = const() {"value":52}
  one:u64 = const() {"value":1}
  wu:u32 = call(po,uoff,one) {"function":"s32large_write"}
  z:u64 = const() {"value":0}
  ret(z)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn s32large_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,first,first)
block loop(li:readbuf,lo:u64,ln:u64,lv:u64)
  limit:u64 = const() {"value":4}
  more:bool = compare.lt(ln,limit)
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
fn s32large_write(output:mutbuf,offset:u64,value:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64)
  first:u64 = const() {"value":0}
  jump loop(output,offset,value,first)
block loop(lo:mutbuf,lf:u64,lv:u64,ln:u64)
  limit:u64 = const() {"value":4}
  more:bool = compare.lt(ln,limit)
  branch more write_byte(lo,lf,lv,ln) done()
block write_byte(bo:mutbuf,bf:u64,bv:u64,bn:u64)
  pos:u64 = int.add.wrap(bf,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bf,bv,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end
fn s32large_copy(input:readbuf,output:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  first:u64 = const() {"value":0}
  jump loop(input,output,first)
block loop(li:readbuf,lo:mutbuf,ln:u64)
  limit:u64 = const() {"value":64}
  more:bool = compare.lt(ln,limit)
  branch more copy_byte(li,lo,ln) done()
block copy_byte(bi:readbuf,bo:mutbuf,bn:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  octet:u8 = buffer.load(bi,address)
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end'''.splitlines();return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
