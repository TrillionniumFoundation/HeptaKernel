"""Specialize exactly the two calls with constant present=1 and preserve branch order."""
import pathlib,sys,hashlib
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='9be07376f82f7207a6cbd538d23310e841f28b1b9b87e724b0c6705bcacc64d3'
a=b'import native_linux_linear_range_count_v1(u32,u32,u64) -> (u64) effects(trap)\n';assert old.count(a)==1
s=old.replace(a,b'')
for orig,new in [(b'  a:u64 = call(fl,fh,one) {"function":"native_linux_linear_range_count_v1"}',b'  onea:u32 = const() {"value":1}\n  deltaa:u32 = int.sub.wrap(fh,fl)\n  counta:u32 = int.add.wrap(deltaa,onea)\n  a:u64 = int.cast(counta) {"mode":"wrap"}'),(b'  one2:u64 = const() {"value":1}\n  b:u64 = call(sl2,sh2,one2) {"function":"native_linux_linear_range_count_v1"}',b'  oneb:u32 = const() {"value":1}\n  deltab:u32 = int.sub.wrap(sh2,sl2)\n  countb:u32 = int.add.wrap(deltab,oneb)\n  b:u64 = int.cast(countb) {"mode":"wrap"}')]:
 assert s.count(orig)==1;s=s.replace(orig,new)
(P/'candidate.hepta').write_bytes(s)
