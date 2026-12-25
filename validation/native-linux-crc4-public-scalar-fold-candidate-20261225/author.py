#!/usr/bin/env python3
"""Independent public CRC4 scalar using fixed polynomial folding only."""
import pathlib,hashlib,re,sys
raw=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='2a529d34ea7617a81df1324322934e846040591d'
s=re.search(rb'^fn native_linux_crc4_supplied_values_v1\(.*?^end\n',raw,re.M|re.S).group(0).decode()
a=s.index('  jump loop(s_crc,masked,aligned)');b=s.index('block invalid()',a)
prefix=s[:a];suffix=s[b:]
algo='''  seven:u64 = const() {"value":7}
  fourteen:u64 = const() {"value":14}
  twenty8:u64 = const() {"value":28}
  fifty6:u64 = const() {"value":56}
  x7:u64 = int.shr.checked(masked,seven)
  f7:u64 = bit.xor(masked,x7)
  x14:u64 = int.shr.checked(f7,fourteen)
  f14:u64 = bit.xor(f7,x14)
  x28:u64 = int.shr.checked(f14,twenty8)
  f28:u64 = bit.xor(f14,x28)
  x56:u64 = int.shr.checked(f28,fifty6)
  f56:u64 = bit.xor(f28,x56)
  low7:u64 = const() {"value":127}
  folded:u64 = bit.and(f56,low7)
  pad_mod:u64 = int.rem.checked(aligned,seven)
  seeded:u64 = int.shl.checked(s_crc,pad_mod)
  four:u64 = const() {"value":4}
  data_term:u64 = int.shl.checked(folded,four)
  combined:u64 = bit.xor(seeded,data_term)
  upper:u64 = int.shr.checked(combined,seven)
  merged:u64 = bit.xor(combined,upper)
  ring:u64 = bit.and(merged,low7)
  zero:u64 = const() {"value":0}
  bit6:u64 = const() {"value":64}
  bit5:u64 = const() {"value":32}
  bit4:u64 = const() {"value":16}
  poly6:u64 = const() {"value":92}
  poly5:u64 = const() {"value":46}
  poly4:u64 = const() {"value":23}
  high6:bool = compare.ge(ring,bit6)
  reduce6:u64 = select(high6,poly6,zero)
  r6:u64 = bit.xor(ring,reduce6)
  high5:bool = compare.ge(r6,bit5)
  reduce5:u64 = select(high5,poly5,zero)
  r5:u64 = bit.xor(r6,reduce5)
  high4:bool = compare.ge(r5,bit4)
  reduce4:u64 = select(high4,poly4,zero)
  r4:u64 = bit.xor(r5,reduce4)
  ret(r4)
'''
out='hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_crc4_supplied_values_v1)\n'+prefix+algo+suffix
assert 'native_linux_crc7' not in out
sys.stdout.write(out)
