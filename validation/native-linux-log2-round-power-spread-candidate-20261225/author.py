"""Replace only two numeric round power implementations with fixed bit spread."""
import pathlib,sys,hashlib,re
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(old).hexdigest()=='d27945ebff1a816d2c6949fa53c0400d9aa4dd71e65d18cee7fba6930619a2e3'
s=old.decode()
for name,up in [('roundup',True),('rounddown',False)]:
 pat=r'fn native_linux_'+name+r'_pow2_value_v1\([^\n]+\n.*?\nend'
 m=re.search(pat,s,re.S);assert m
 body=m.group();prefix=body[:body.index('block compute(')]
 lines=[prefix.rstrip(),'block compute(cn:u64)']
 if up:lines+=['  one:u64 = const() {"value":1}','  v0:u64 = int.sub.wrap(cn,one)'];last='v0'
 else:last='cn'
 for i,n in enumerate((1,2,4,8,16,32)):
  lines += [f'  shift{i}:u64 = const() {{"value":{n}}}',f'  part{i}:u64 = int.shr.checked({last},shift{i})',f'  spread{i}:u64 = bit.or({last},part{i})'];last=f'spread{i}'
 if up:lines+=['  result:u64 = int.add.wrap(spread5,one)']
 else:lines+=['  half:u64 = int.shr.checked(spread5,shift0)','  result:u64 = int.sub.wrap(spread5,half)']
 lines+=['  ret(result)','end'];s=s[:m.start()]+'\n'.join(lines)+s[m.end():]
(P/'candidate.hepta').write_text(s)
