import pathlib,sys,hashlib
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='6bbe5dcf12e8d27c15666bf93cf0dc6d0b20083640c4af217b2d9211ca9dc258'
a=b'block start(x:u64)\n  y:u64 = call(x) {"function":"native_linux_int_sqrt64_v1"}\n  jump trial(x,y)'
b=b'''block start(x:u64)
  two:u64 = const() {"value":2}
  small:bool = compare.le(x,two)
  branch small small_value(x) parity(x)
block small_value(sx:u64)
  z:u64 = const() {"value":0}
  nonzero:bool = compare.ne(sx,z)
  ret(nonzero)
block parity(px:u64)
  parity_one:u64 = const() {"value":1}
  low:u64 = bit.and(px,parity_one)
  odd:bool = compare.eq(low,parity_one)
  branch odd root(px) even_false()
block even_false()
  even_no:bool = const() {"value":false}
  ret(even_no)
block root(rootx:u64)
  y:u64 = call(rootx) {"function":"native_linux_int_sqrt64_v1"}
  root_zero:u64 = const() {"value":0}
  absent:bool = compare.eq(y,root_zero)
  branch absent final(y) odd_root(rootx,y)
block odd_root(ox:u64,oy:u64)
  root_one:u64 = const() {"value":1}
  root_low:u64 = bit.and(oy,root_one)
  already:bool = compare.eq(root_low,root_one)
  prev_odd:u64 = int.sub.wrap(oy,root_one)
  selected:u64 = select(already,oy,prev_odd)
  jump trial(ox,selected)'''
assert old.count(a)==1
s=old.replace(a,b)
a=b'd_one:u64 = const() {"value":1}'
assert s.count(a)==1;s=s.replace(a,b'd_one:u64 = const() {"value":2}')
(P/'candidate.hepta').write_bytes(s)
