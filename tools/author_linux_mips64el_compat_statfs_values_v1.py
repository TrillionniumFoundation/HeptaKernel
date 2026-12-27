# SPDX-License-Identifier: GPL-2.0-only
# Actual LP64 MIPS compat kstatfs input=120 LE, native output=68, statfs64 output=96.
NATIVE=((0,4),(8,4),(72,4),(16,4),(24,4),(40,4),(48,4),(32,4),(56,8),(64,4),(80,4))
LARGE=((0,4),(8,4),(72,4),(None,4),(16,8),(24,8),(40,8),(48,8),(32,8),(56,8),(64,4),(80,4))
PROFILES=(('compat32',68,NATIVE),('compat64',96,LARGE))
def author():
 names=['native_linux_statfs_mips64el_'+m+'_values_v1' for m,*_ in PROFILES];l=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports('+','.join(names)+')']
 for name,(mode,so,fields) in zip(names,PROFILES):
  l+=f'''fn {name}(input:readbuf,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,output:mutbuf)
  il:usize = buffer.len(input)
  ol:usize = buffer.len(output)
  si:usize = const() {{"value":120}}
  so:usize = const() {{"value":{so}}}
  iok:bool = compare.eq(il,si)
  ook:bool = compare.eq(ol,so)
  valid:bool = bool.and(iok,ook)'''.splitlines()
  if mode in ('compat32','compat64'):
   l+=['  branch valid check(input,output) invalid()','block check(ci:readbuf,co:mutbuf)','  four:u64 = const() {"value":4}','  eight:u64 = const() {"value":8}','  cap:u64 = const() {"value":4294967295}','  sign:u64 = const() {"value":2147483648}']
   checks=((8,8),(72,8),(16,8),(24,8),(32,8),(40,8),(48,8)) if mode=='compat32' else ((8,8),(72,8))
   for i,(off,w) in enumerate(checks):
    l += [f'  p{i}:u64 = const() {{"value":{off}}}',f'  v{i}:u64 = call(ci,p{i},{"four" if w==4 else "eight"}) {{"function":"ms_read"}}']
    l.append(f'  valid{i}:bool = '+(f'compare.le(v{i},cap)' if i<5 else f'call(v{i}) {{"function":"ms_files_ok"}}'))
   l+=['  pair:bool = bool.and(valid0,valid1)']+[f'  chk{i}:bool = bool.and({"pair" if i==2 else "chk"+str(i-1)},valid{i})' for i in range(2,len(checks))]+[f'  branch {"chk6" if mode=="compat32" else "pair"} project(ci,co) overflow()']
  else:l.append('  branch valid project(input,output) invalid()')
  l+=['block project(pi:readbuf,po:mutbuf)','  empty:u8 = const() {"value":0}'];n=0;used=set()
  for off,width in fields:
   for k in range(width):
    if off is not None:l += [f'  inp{n}:usize = const() {{"value":{off+k}}}',f'  oct{n}:u8 = buffer.load(pi,inp{n})'];used.add(n)
    n+=1
  for i in range(so):l += [f'  out{i}:usize = const() {{"value":{i}}}',f'  _ = buffer.store(po,out{i},{"oct"+str(i) if i in used else "empty"})']
  l+=['  zero:u64 = const() {"value":0}','  ret(zero)','block invalid()','  err:u64 = const() {"value":18446744073709551594}','  ret(err)']
  if mode in ('compat32','compat64'):l+=['block overflow()','  ov:u64 = const() {"value":18446744073709551541}','  ret(ov)']
  l+=['end']
 l+='''fn ms_files_ok(x:u64) -> (bool) effects() entry(start)
block start(x:u64)
  cap:u64 = const() {"value":4294967295}
  inf:u64 = const() {"value":18446744073709551615}
  narrow:bool = compare.le(x,cap)
  sentinel:bool = compare.eq(x,inf)
  ok:bool = bool.or(narrow,sentinel)
  ret(ok)
end
fn ms_read(input:readbuf,offset:u64,count:u64) -> (u64) effects(read,trap) entry(start)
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
end'''.splitlines();return '\n'.join(l)+'\n'
if __name__=='__main__':print(author(),end='')
