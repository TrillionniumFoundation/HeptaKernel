# SPDX-License-Identifier: GPL-2.0-only
PROFILES=(('native_to_rlim64',9223372036854775807,18446744073709551615),('rlim64_to_native',18446744073709551615,9223372036854775807))
def author():
 names=['native_linux_alpha_rlimit_'+p[0]+'_values_v1' for p in PROFILES];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
 for name,(_,old,new) in zip(names,PROFILES):
  l+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":16}}
  so:usize = const() {{"value":16}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  zero:u64 = const() {{"value":0}}
  eight:u64 = const() {{"value":8}}
  old:u64 = const() {{"value":{old}}}
  new:u64 = const() {{"value":{new}}}
  cur:u64 = call(pi,zero) {{"function":"ar_read"}}
  max:u64 = call(pi,eight) {{"function":"ar_read"}}
  mapped_cur:u64 = call(cur,old,new) {{"function":"ar_map"}}
  mapped_max:u64 = call(max,old,new) {{"function":"ar_map"}}
  q0:u32 = call(po,zero,mapped_cur) {{"function":"ar_write"}}
  q1:u32 = call(po,eight,mapped_max) {{"function":"ar_write"}}
  ret(zero)
block invalid()
  err:u64 = const() {{"value":18446744073709551594}}
  ret(err)
end'''.splitlines()
 l += '''fn ar_map(x:u64,old:u64,new:u64) -> (u64) effects() entry(start)
block start(x:u64,old:u64,new:u64)
  equal:bool = compare.eq(x,old)
  branch equal replace(new) keep(x)
block replace(r:u64)
  ret(r)
block keep(k:u64)
  ret(k)
end
fn ar_read(input:readbuf,offset:u64) -> (u64) effects(read,trap) entry(start)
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
fn ar_write(output:mutbuf,offset:u64,value:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,offset:u64,value:u64)
  first:u64 = const() {"value":0}
  jump loop(output,offset,value,first)
block loop(lo:mutbuf,lf:u64,lv:u64,ln:u64)
  limit:u64 = const() {"value":8}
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
end'''.splitlines();return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
