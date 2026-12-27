# SPDX-License-Identifier: GPL-2.0-only
PROFILES=(('old_valid',4,1,'old_valid'),('old_encode',4,2,'old_encode'),('old_decode',2,4,'old_decode'),('new_encode',4,4,'new_encode'),('new_decode',4,4,'new_decode'),('huge_encode',4,8,'new_encode'),('huge_decode',8,4,'new_decode'),('sysv_valid',4,4,'sysv_valid'),('sysv_encode',4,4,'sysv_encode'),('sysv_major',4,4,'sysv_major'),('sysv_minor',4,4,'sysv_minor'))
def author():
 names=['native_linux_kdev_'+p[0]+'_values_v1' for p in PROFILES];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
 for name,(_,si,so,op) in zip(names,PROFILES):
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
  ni:u64 = const() {{"value":{si}}}
  nout:u64 = const() {{"value":{so}}}
  x:u64 = call(pi,ni) {{"function":"kd_read"}}
  y:u64 = call(x) {{"function":"kd_{op}"}}
  written:u32 = call(po,y,nout) {{"function":"kd_write"}}
  zero:u64 = const() {{"value":0}}
  ret(zero)
block invalid()
  err:u64 = const() {{"value":18446744073709551594}}
  ret(err)
end'''.splitlines()
 l+='''fn kd_old_valid(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  mask:u64 = const() {"value":1048575}
  limit:u64 = const() {"value":256}
  major:u64 = int.shr.checked(x,twenty)
  minor:u64 = bit.and(x,mask)
  ma:bool = compare.lt(major,limit)
  mi:bool = compare.lt(minor,limit)
  ok:bool = bool.and(ma,mi)
  branch ok fits() rejects()
block fits()
  one:u64 = const() {"value":1}
  ret(one)
block rejects()
  zero:u64 = const() {"value":0}
  ret(zero)
end
fn kd_old_encode(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  eight:u64 = const() {"value":8}
  mask:u64 = const() {"value":1048575}
  major:u64 = int.shr.checked(x,twenty)
  minor:u64 = bit.and(x,mask)
  shifted:u64 = int.shl.checked(major,eight)
  encoded:u64 = bit.or(shifted,minor)
  ret(encoded)
end
fn kd_old_decode(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  eight:u64 = const() {"value":8}
  mask:u64 = const() {"value":255}
  major:u64 = int.shr.checked(x,eight)
  minor:u64 = bit.and(x,mask)
  shifted:u64 = int.shl.checked(major,twenty)
  decoded:u64 = bit.or(shifted,minor)
  ret(decoded)
end
fn kd_new_encode(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  eight:u64 = const() {"value":8}
  twelve:u64 = const() {"value":12}
  mask:u64 = const() {"value":1048575}
  lowmask:u64 = const() {"value":255}
  highmask:u64 = const() {"value":1048320}
  major:u64 = int.shr.checked(x,twenty)
  minor:u64 = bit.and(x,mask)
  lo:u64 = bit.and(minor,lowmask)
  hi:u64 = bit.and(minor,highmask)
  p:u64 = int.shl.checked(major,eight)
  q:u64 = int.shl.checked(hi,twelve)
  mix:u64 = bit.or(lo,p)
  encoded:u64 = bit.or(mix,q)
  ret(encoded)
end
fn kd_new_decode(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  rawmask:u64 = const() {"value":4294967295}
  raw:u64 = bit.and(x,rawmask)
  twenty:u64 = const() {"value":20}
  eight:u64 = const() {"value":8}
  twelve:u64 = const() {"value":12}
  midmask:u64 = const() {"value":1048320}
  lowmask:u64 = const() {"value":255}
  mid:u64 = bit.and(raw,midmask)
  part:u64 = int.shr.checked(mid,eight)
  major:u64 = int.shl.checked(part,twenty)
  slow:u64 = bit.and(raw,lowmask)
  shi:u64 = int.shr.checked(raw,twelve)
  shigh:u64 = bit.and(shi,midmask)
  minor:u64 = bit.or(slow,shigh)
  decoded:u64 = bit.or(major,minor)
  ret(decoded)
end
fn kd_sysv_valid(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  mask:u64 = const() {"value":1048575}
  malimit:u64 = const() {"value":16384}
  milimit:u64 = const() {"value":262144}
  major:u64 = int.shr.checked(x,twenty)
  minor:u64 = bit.and(x,mask)
  ma:bool = compare.lt(major,malimit)
  mi:bool = compare.lt(minor,milimit)
  ok:bool = bool.and(ma,mi)
  branch ok fits() rejects()
block fits()
  one:u64 = const() {"value":1}
  ret(one)
block rejects()
  zero:u64 = const() {"value":0}
  ret(zero)
end
fn kd_sysv_encode(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  twenty:u64 = const() {"value":20}
  eighteen:u64 = const() {"value":18}
  mask:u64 = const() {"value":1048575}
  major:u64 = int.shr.checked(x,twenty)
  minor:u64 = bit.and(x,mask)
  shifted:u64 = int.shl.checked(major,eighteen)
  encoded:u64 = bit.or(shifted,minor)
  ret(encoded)
end
fn kd_sysv_major(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  eighteen:u64 = const() {"value":18}
  mask:u64 = const() {"value":16383}
  shifted:u64 = int.shr.checked(x,eighteen)
  major:u64 = bit.and(shifted,mask)
  ret(major)
end
fn kd_sysv_minor(x:u64) -> (u64) effects(trap) entry(start)
block start(x:u64)
  mask:u64 = const() {"value":262143}
  minor:u64 = bit.and(x,mask)
  ret(minor)
end
fn kd_read(input:readbuf,count:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,count:u64)
  first:u64 = const() {"value":0}
  jump loop(input,count,first,first)
block loop(li:readbuf,lc:u64,ln:u64,lv:u64)
  more:bool = compare.lt(ln,lc)
  branch more read_byte(li,lc,ln,lv) done(lv)
block read_byte(bi:readbuf,bc:u64,bn:u64,bv:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  octet:u8 = buffer.load(bi,address)
  widened:u64 = int.cast(octet) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shl.checked(widened,shift)
  combined:u64 = bit.or(bv,shifted)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bc,advanced,combined)
block done(word:u64)
  ret(word)
end
fn kd_write(output:mutbuf,value:u64,count:u64) -> (u32) effects(write,trap) entry(start)
block start(output:mutbuf,value:u64,count:u64)
  first:u64 = const() {"value":0}
  jump loop(output,value,count,first)
block loop(lo:mutbuf,lv:u64,lc:u64,ln:u64)
  more:bool = compare.lt(ln,lc)
  branch more write_byte(lo,lv,lc,ln) done()
block write_byte(bo:mutbuf,bv:u64,bc:u64,bn:u64)
  address:usize = int.cast(bn) {"mode":"wrap"}
  bits:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(bn,bits)
  shifted:u64 = int.shr.checked(bv,shift)
  octet:u8 = int.cast(shifted) {"mode":"wrap"}
  _ = buffer.store(bo,address,octet)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bo,bv,bc,advanced)
block done()
  zero:u32 = const() {"value":0}
  ret(zero)
end'''.splitlines();return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
