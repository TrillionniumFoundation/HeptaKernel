"""Remove only mathematically redundant initial width projections in three approved numeric exports."""
import pathlib,sys,hashlib
p=pathlib.Path(sys.argv[1]);raw=p.read_bytes()
assert hashlib.sha256(raw).hexdigest()=='b0833be23d7cdc83f38b85e3963bc711a11567d509caad11f9ccc17d9348b172'
out=raw
for n,m in [('swab32',4294967295),('swab64',18446744073709551615),('swahb32',4294967295)]:
 i=out.index(('fn native_linux_'+n+'_value_v1(').encode());j=out.index(b'\nend\n',i)+5;seg=out[i:j];remove=b'  mask:u64 = const() {"value":'+str(m).encode()+b'}\n  initial:u64 = bit.and(value,mask)\n';assert seg.count(remove)==1;seg=seg.replace(remove,b'');assert seg.count(b'initial,')==2 and b'initial' not in seg.replace(b'initial,',b'value,');out=out[:i]+seg.replace(b'initial,',b'value,')+out[j:]
sys.stdout.buffer.write(out)
