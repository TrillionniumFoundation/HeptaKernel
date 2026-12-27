import pathlib,hashlib,sys
P=pathlib.Path(__file__).resolve().parent
old=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha1(b'blob '+str(len(old)).encode()+b'\0'+old).hexdigest()=='890bf1f86f1b5bf55ad7a501a67d93d79ab16222'
s=old
for v in (1073741824,4611686018427387904):
 x=f'  initial_power:u64 = const() {{"value":{v}}}'.encode();assert s.count(x)==1
 s=s.replace(x,b'  initial_power:u64 = call(normalized) {"function":"sqrt_initial_power"}')
lines=['fn sqrt_initial_power(n:u64) -> (u64) effects(trap) entry(start)','block start(n:u64)','  z:u64 = const() {"value":0}']
word='n';count='z'
for i,k in enumerate((32,16,8,4,2)):
 lines += [f'  shift{i}:u64 = const() {{"value":{k}}}',f'  upper{i}:u64 = int.shr.checked({word},shift{i})',f'  nonzero{i}:bool = compare.ne(upper{i},z)',f'  next_word{i}:u64 = select(nonzero{i},upper{i},{word})',f'  delta{i}:u64 = select(nonzero{i},shift{i},z)',f'  next_count{i}:u64 = int.add.wrap({count},delta{i})']
 word=f'next_word{i}';count=f'next_count{i}'
lines+=['  one:u64 = const() {"value":1}',f'  initial:u64 = int.shl.checked(one,{count})','  ret(initial)','end','']
(P/'candidate.hepta').write_bytes(s+'\n'.join(lines).encode())
