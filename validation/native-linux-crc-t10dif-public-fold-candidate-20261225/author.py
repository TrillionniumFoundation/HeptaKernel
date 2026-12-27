"""Generate a single GF(2) basis candidate from the pinned ordinary numeric source."""
import hashlib,sys
from pathlib import Path
P=Path(__file__).parent
stage=Path(sys.argv[1])
old=(stage/'src/linux_crc_t10dif_supplied_values_v1.hepta').read_bytes()
assert hashlib.sha256(old).hexdigest()=='424ac1614296843bd6b1f3a2b788f57aaeba2aaf025e971d25e1e6e699667c9b'
def advance(v):
 for _ in range(8):v=((v<<1)&65535)^(0x8bb7 if v&32768 else 0)
 return v
basis=[advance(1<<(j+8)) for j in range(8)]
def fold(v):
 r=(v<<8)&65535
 for j,b in enumerate(basis):
  if v&(1<<(j+8)):r^=b
 return r
assert all(advance(v)==fold(v) for v in range(65536))
prefix=old.split(b'fn round_byte(')[0]
lines=['fn round_byte(v:u64) -> (u64) effects(trap) entry(start)','block start(v:u64)','  eight:u64 = const() {"value":8}','  mask:u64 = const() {"value":65535}','  z:u64 = const() {"value":0}','  sh:u64 = int.shl.checked(v,eight)','  r0:u64 = bit.and(sh,mask)']
for j,b in enumerate(basis):
 lines += [f'  m{j}:u64 = const() {{"value":{1<<(j+8)}}}',f'  t{j}:u64 = bit.and(v,m{j})',f'  c{j}:bool = compare.ne(t{j},z)',f'  k{j}:u64 = const() {{"value":{b}}}',f'  s{j}:u64 = select(c{j},k{j},z)',f'  r{j+1}:u64 = bit.xor(r{j},s{j})']
lines+=['  ret(r8)','end','']
(P/'candidate.hepta').write_bytes(prefix+'\n'.join(lines).encode())
print(basis)
