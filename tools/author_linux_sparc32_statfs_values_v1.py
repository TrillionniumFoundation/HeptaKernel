# SPDX-License-Identifier: GPL-2.0-only
# Original BE SPARC32 kstatfs 88 bytes; native statfs 64 and statfs64 raw 88.
NATIVE=((0,4),(4,4),(12,4),(20,4),(28,4),(36,4),(44,4),(48,8),(56,4),(60,4),(64,4))
def author():
 l='''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(native_linux_statfs_sparc32_values_v1,native_linux_statfs64_sparc32_values_v1)
fn native_linux_statfs_sparc32_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":88}
  so:usize = const() {"value":64}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid check(input,output) invalid()
block check(ci:readbuf,co:mutbuf)
  four:u64 = const() {"value":4}
  eight:u64 = const() {"value":8}
  cap:u64 = const() {"value":4294967295}
  sign:u64 = const() {"value":2147483648}'''.splitlines()
 for i,(off,w) in enumerate(((4,4),(60,4),(8,8),(16,8),(24,8),(32,8),(40,8))):
  l += [f'  p{i}:u64 = const() {{"value":{off}}}',f'  v{i}:u64 = call(ci,p{i},{"four" if w==4 else "eight"}) {{"function":"ss_read_be"}}']
  l.append(f'  valid{i}:bool = '+(f'compare.lt(v{i},sign)' if i<2 else f'compare.le(v{i},cap)' if i<5 else f'call(v{i}) {{"function":"ss_files_ok"}}'))
 l+=['  pair:bool = bool.and(valid0,valid1)']+[f'  chk{i}:bool = bool.and({"pair" if i==2 else "chk"+str(i-1)},valid{i})' for i in range(2,7)]+['  branch chk6 project(ci,co) overflow()','block project(pi:readbuf,po:mutbuf)','  empty:u8 = const() {"value":0}'];j=0
 for off,w in NATIVE:
  for i in range(w):l += [f'  inp{j}:usize = const() {{"value":{off+i}}}',f'  oct{j}:u8 = buffer.load(pi,inp{j})'];j+=1
 assert j==48
 for i in range(64):l += [f'  out{i}:usize = const() {{"value":{i}}}',f'  _ = buffer.store(po,out{i},{"oct"+str(i) if i<48 else "empty"})']
 l+=['  zero:u64 = const() {"value":0}','  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)','block overflow()','  ov:u64 = const() {"value":18446744073709551541}','  ret(ov)','end']
 l+='''fn native_linux_statfs64_sparc32_values_v1(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {"value":88}
  so:usize = const() {"value":88}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)
  branch valid project(input,output) invalid()
block project(pi:readbuf,po:mutbuf)
  q:u32 = call(pi,po) {"function":"ss_copy"}
  zero:u64 = const() {"value":0}
  ret(zero)
block invalid()
  err:u64 = const() {"value":18446744073709551594}
  ret(err)
end
fn ss_files_ok(x:u64) -> (bool) effects() entry(start)
block start(x:u64)
  cap:u64 = const() {"value":4294967295}
  inf:u64 = const() {"value":18446744073709551615}
  narrow:bool = compare.le(x,cap)
  sentinel:bool = compare.eq(x,inf)
  ok:bool = bool.or(narrow,sentinel)
  ret(ok)
end
fn ss_read_be(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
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
  shifted:u64 = int.shl.checked(bv,bits)
  combined:u64 = bit.or(shifted,widened)
  one:u64 = const() {"value":1}
  advanced:u64 = int.add.wrap(bn,one)
  jump loop(bi,bo,bc,advanced,combined)
block done(word:u64)
  ret(word)
end
fn ss_copy(input:readbuf,output:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  first:u64 = const() {"value":0}
  jump loop(input,output,first)
block loop(li:readbuf,lo:mutbuf,ln:u64)
  limit:u64 = const() {"value":88}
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
