#!/usr/bin/env python3
"""Keep basic reciprocal multiplier/packing/divide exact; replace only bit-length loop."""
import pathlib,hashlib,sys
raw=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='c662c2fecebb9762e7390b598261f92171db739b'
s=raw.decode();start=s.index('  jump bits(d,dec,zero)');end=s.index('block multiplier(',start)
lines=['  invalid_zero:bool = compare.eq(d,zero)','  branch invalid_zero old_zero(d) valid(d,dec)','block old_zero(zd:u64)','  old_count64:u64 = const() {"value":64}','  jump multiplier(zd,old_count64)','block valid(vd:u64,vv:u64)','  vz:u64 = const() {"value":0}','  empty:bool = compare.eq(vv,vz)','  branch empty multiplier(vd,vz) binary_count(vd,vv)','block binary_count(bd:u64,bv:u64)','  nz:u64 = const() {"value":0}']
last='bv';total='nz'
for k in (16,8,4,2,1):
    lines += [f'  threshold{k}:u64 = const() {{"value":{1<<k}}}',f'  above{k}:bool = compare.ge({last},threshold{k})',f'  bits{k}:u64 = const() {{"value":{k}}}',f'  take{k}:u64 = select(above{k},bits{k},nz)',f'  high{k}:u64 = int.shr.checked({last},take{k})',f'  count{k}:u64 = int.add.wrap({total},take{k})']
    last=f'high{k}';total=f'count{k}'
lines+=['  one_count:u64 = const() {"value":1}',f'  length:u64 = int.add.wrap({total},one_count)','  jump multiplier(bd,length)']
out=s[:start]+'\n'.join(lines)+'\n'+s[end:]
assert out[out.index('block multiplier('):]==s[end:]
sys.stdout.write(out)
