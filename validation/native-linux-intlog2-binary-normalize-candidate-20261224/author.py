#!/usr/bin/env python3
"""Isolated pure intlog2 scalar; fixed five-step normalization instead of bit-by-bit loop."""
import pathlib,re,sys,hashlib
raw=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6a1662e5dbf7d3454f5dadccba1588d7925a62f5299c6b3460572eebac20f901'
s=raw.decode()
func={m.group(1):m.group(0) for m in re.finditer(r'^fn (\w+)\(.*?^end\n',s,re.M|re.S)}
wanted=['native_linux_intlog2_scalar_v1','log_prepare','log_compute','log_finish','log_table','log_chunk_0','log_chunk_1','log_chunk_2','log_chunk_3']
assert len(func)==16 and all(n in func for n in wanted)
lines=['fn log_prepare(value:u32) -> (u64) effects(trap) entry(start)','block start(value:u32)','  w:u64 = int.cast(value) {"mode":"wrap"}','  zero:u64 = const() {"value":0}','  empty:bool = compare.eq(w,zero)','  branch empty zero_result() normalize(w)','block zero_result()','  zr:u64 = const() {"value":0}','  ret(zr)','block normalize(v:u64)','  nz:u64 = const() {"value":0}']
last='v';total='nz'
for k in [16,8,4,2,1]:
    lines += [f'  threshold{k}:u64 = const() {{"value":{1<<(32-k)}}}',f'  below{k}:bool = compare.lt({last},threshold{k})',f'  bits{k}:u64 = const() {{"value":{k}}}',f'  take{k}:u64 = select(below{k},bits{k},nz)',f'  normalized{k}:u64 = int.shl.checked({last},take{k})',f'  count{k}:u64 = int.add.wrap({total},take{k})']
    last=f'normalized{k}';total=f'count{k}'
lines += ['  maxmsb:u64 = const() {"value":31}',f'  msb:u64 = int.sub.wrap(maxmsb,{total})','  five:u64 = const() {"value":5}',f'  high:u64 = int.shl.checked({last},five)','  packed:u64 = bit.or(high,msb)','  ret(packed)','end']
func['log_prepare']='\n'.join(lines)+'\n'
print('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_intlog2_scalar_v1)\n'+''.join(func[n] for n in wanted),end='')
