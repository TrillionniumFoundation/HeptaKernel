#!/usr/bin/env python3
"""Independent pure u64 floor square root via monotone integer Newton."""
import hashlib,pathlib,sys,re
raw=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='890bf1f86f1b5bf55ad7a501a67d93d79ab16222'
assert b'fn native_linux_int_sqrt64_v1(value:u64) -> (u64) effects(trap)' in raw
s=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf','exports(native_linux_int_sqrt64_v1)','fn native_linux_int_sqrt64_v1(value:u64) -> (u64) effects(trap) entry(start)','block start(value:u64)','  one:u64 = const() {"value":1}','  small:bool = compare.le(value,one)','  branch small done(value) estimate(value)','block estimate(n:u64)','  zero:u64 = const() {"value":0}']
last='n';total='zero'
for k in [32,16,8,4,2,1]:
    s += [f'  threshold{k}:u64 = const() {{"value":{1<<k}}}',f'  above{k}:bool = compare.ge({last},threshold{k})',f'  bits{k}:u64 = const() {{"value":{k}}}',f'  take{k}:u64 = select(above{k},bits{k},zero)',f'  high{k}:u64 = int.shr.checked({last},take{k})',f'  count{k}:u64 = int.add.wrap({total},take{k})']
    last=f'high{k}';total=f'count{k}'
s+=['  two:u64 = const() {"value":2}','  single:u64 = const() {"value":1}',f'  bitlen_plus_one:u64 = int.add.wrap({total},two)','  half:u64 = int.shr.checked(bitlen_plus_one,single)','  first:u64 = int.shl.checked(single,half)','  jump iterate(n,first)','block iterate(x:u64,r:u64)','  quotient:u64 = int.div.checked(x,r)','  sum:u64 = int.add.wrap(r,quotient)','  onehalf:u64 = const() {"value":1}','  next:u64 = int.shr.checked(sum,onehalf)','  finished:bool = compare.ge(next,r)','  branch finished done(r) iterate(x,next)','block done(d:u64)','  ret(d)','end']
print('\n'.join(s))
