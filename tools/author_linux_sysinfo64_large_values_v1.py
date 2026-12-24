#!/usr/bin/env python3
"""Explicit LP64 post-gather copied record; three supplied large pages."""
FIELDS=(32,40,48,56,64,72,88,96)
def author():
    lines=['''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_sysinfo64_scale_large_pages_values_v1)
fn native_linux_sysinfo64_scale_large_pages_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":112}
  so:usize = const() {"value":112}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid unit(input,output) invalid()
block unit(ui:readbuf,uo:mutbuf)
  offset:u64 = const() {"value":104}
  unitraw:u64 = call(ui,offset) {"function":"s64large_read"}
  u32max:u64 = const() {"value":4294967295}
  value:u64 = bit.and(unitraw,u32max)
  p8:u64 = const() {"value":8192}
  p16:u64 = const() {"value":16384}
  p64:u64 = const() {"value":65536}
  s8:u64 = const() {"value":13}
  s16:u64 = const() {"value":14}
  s64:u64 = const() {"value":16}
  ok8:bool = compare.eq(value,p8)
  ok16:bool = compare.eq(value,p16)
  ok64:bool = compare.eq(value,p64)
  branch ok8 bounds(ui,uo,s8) check16(ui,uo,ok16,ok64,s16,s64)
block check16(ci:readbuf,co:mutbuf,c16:bool,c64:bool,cs16:u64,cs64:u64)
  branch c16 bounds(ci,co,cs16) check64(ci,co,c64,cs64)
block check64(di:readbuf,do:mutbuf,dk:bool,ds:u64)
  branch dk bounds(di,do,ds) invalid()
block bounds(bi:readbuf,bo:mutbuf,bs:u64)
  rp:u64 = const() {"value":32}
  sp:u64 = const() {"value":64}
  ram:u64 = call(bi,rp) {"function":"s64large_read"}
  swap:u64 = call(bi,sp) {"function":"s64large_read"}
  sum:u64 = int.add.wrap(ram,swap)
  wrap_r:bool = compare.lt(sum,ram)
  wrap_s:bool = compare.lt(sum,swap)
  wraps:bool = bool.or(wrap_r,wrap_s)
  maxsum:u64 = const() {"value":18446744073709551615}
  cap:u64 = int.shr.checked(maxsum,bs)
  fits:bool = compare.le(sum,cap)
  branch wraps unchanged(bi,bo) scale_or_not(bi,bo,fits,bs)
block scale_or_not(ti:readbuf,to:mutbuf,fit:bool,ts:u64)
  branch fit scale(ti,to,ts) unchanged(ti,to)
block unchanged(ai:readbuf,ao:mutbuf)
  q:u32 = call(ai,ao) {"function":"s64large_copy"}
  zero:u64 = const() {"value":0}
  ret(zero)
block scale(pi:readbuf,po:mutbuf,shift:u64)
  width8:u64 = const() {"value":8}
  width4:u64 = const() {"value":4}''']
    for j,i in enumerate(FIELDS):
        lines += [f'  off{j}:u64 = const() {{"value":{i}}}',f'  raw{j}:u64 = call(pi,off{j}) {{"function":"s64large_read"}}',f'  val{j}:u64 = int.shl.checked(raw{j},shift)']
    lines+=['  copied:u32 = call(pi,po) {"function":"s64large_copy"}']
    for j in range(8):lines += [f'  wr{j}:u32 = call(po,off{j},val{j},width8) {{"function":"s64large_write"}}']
    lines.append('''  uoff:u64 = const() {"value":104}
  one:u64 = const() {"value":1}
  wu:u32 = call(po,uoff,one,width4) {"function":"s64large_write"}
  z:u64 = const() {"value":0}
  ret(z)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn s64large_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,offset:u64)
  first:u64 = const() {"value":0}
  jump loop(input,offset,first,first)
block loop(li:readbuf,lo:u64,ln:u64,lv:u64)
  limit:u64 = const() {"value":8}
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
fn s64large_write(output:mutbuf,offset:u64,value:u64,width:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64,width:u64)
  first:u64 = const() {"value":0}
  jump loop(output,offset,value,width,first)
block loop(lo:mutbuf,lf:u64,lv:u64,lw:u64,ln:u64)
  more:bool = compare.lt(ln,lw)
  branch more write_byte(lo,lf,lv,lw,ln) done()
block write_byte(bo:mutbuf,bf:u64,bv:u64,bw:u64,bn:u64)
  pos:u64 = int.add.wrap(bf,bn)
  address:usize = int.cast(pos) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bf,bv,bw,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end
fn s64large_copy(input:readbuf,output:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  first:u64 = const() {"value":0}
  jump loop(input,output,first)
block loop(li:readbuf,lo:mutbuf,ln:u64)
  limit:u64 = const() {"value":112}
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
end''')
    return '\n'.join(lines)+'\n'
if __name__=='__main__':print(author(),end='')
