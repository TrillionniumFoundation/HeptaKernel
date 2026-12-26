import pathlib,hashlib,sys
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='56efe57c674f298b50b995c76479d12a1f8eedbd3a509b45e5ab90e0aa390c46'
a=b'  wide:u64 = int.cast(exp) {"mode":"wrap"}\n  one:u64 = const() {"value":1}\n  jump loop(base,wide,one)'
b=b'''  one:u64 = const() {"value":1}
  wide:u64 = int.cast(exp) {"mode":"wrap"}
  sixtyfour:u64 = const() {"value":64}
  zero:u64 = const() {"value":0}
  low:u64 = bit.and(base,one)
  even:bool = compare.eq(low,zero)
  high:bool = compare.ge(wide,sixtyfour)
  kills:bool = bool.and(even,high)
  branch kills done(zero) loop(base,wide,one)'''
# SSA names are globally unique per function.
b=b.replace(b'zero:u64',b'zero_start:u64').replace(b'compare.eq(low,zero)',b'compare.eq(low,zero_start)').replace(b'done(zero)',b'done(zero_start)').replace(b'low:u64',b'low_start:u64').replace(b'compare.eq(low,zero_start)',b'compare.eq(low_start,zero_start)')
assert old.count(a)==1
(P/'candidate.hepta').write_bytes(old.replace(a,b))
