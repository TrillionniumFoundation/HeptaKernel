# SPDX-License-Identifier: GPL-2.0-only
PROFILES=(('native_to_rlim64',8,16),('rlim64_to_native',16,8))
def author():
 names=['native_linux_mips32_rlimit_'+p[0]+'_values_v1' for p in PROFILES];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
 for i,(name,(_,si,so)) in enumerate(zip(names,PROFILES)):
  l+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":{si}}}
  so:usize = const() {{"value":{so}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  zero:u64 = const() {{"value":0}}
  four:u64 = const() {{"value":4}}
  eight:u64 = const() {{"value":8}}
  cur:u64 = call(pi,zero,{'four' if i==0 else 'eight'}) {{"function":"mr_read"}}
  max:u64 = call(pi,{'four' if i==0 else 'eight'},{'four' if i==0 else 'eight'}) {{"function":"mr_read"}}
  mapped_cur:u64 = call(cur) {{"function":"mr_{'forward' if i==0 else 'reverse'}"}}
  mapped_max:u64 = call(max) {{"function":"mr_{'forward' if i==0 else 'reverse'}"}}
  q0:u32 = call(po,zero,mapped_cur,{'eight' if i==0 else 'four'}) {{"function":"mr_write"}}
  q1:u32 = call(po,{'eight' if i==0 else 'four'},mapped_max,{'eight' if i==0 else 'four'}) {{"function":"mr_write"}}
  ret(zero)
block invalid()
  err:u64 = const() {{"value":18446744073709551594}}
  ret(err)
end'''.splitlines()
 l+='''fn mr_forward(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  sentinel:u64 = const() {"value":2147483647}
  infinity:u64 = const() {"value":18446744073709551615}
  equal:bool = compare.eq(x,sentinel)
  branch equal replace(infinity) keep(x)
block replace(r:u64)
  ret(r)
block keep(k:u64)
  ret(k)
end
fn mr_reverse(x:u64) -> (u64) effects() entry(start)
block start(x:u64)
  threshold:u64 = const() {"value":4294967295}
  sentinel:u64 = const() {"value":2147483647}
  large:bool = compare.ge(x,threshold)
  branch large replace(sentinel) keep(x)
block replace(r:u64)
  ret(r)
block keep(k:u64)
  ret(k)
end
fn mr_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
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
fn mr_write(output:mutbuf,offset:u64,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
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
end'''.splitlines();return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
