#!/usr/bin/env python3
import pathlib,hashlib,re,sys
P=pathlib.Path;s=P(sys.argv[1]).read_text()
assert hashlib.sha1(b'blob '+str(len(s.encode())).encode()+b'\0'+s.encode()).hexdigest()=='e070e94f0726784facaf84ad2685993d0a6abaad'
a=s.index('fn cordic_atan(');table=[int(v) for _,v in re.findall(r'v_(\d+)_\d+:i64 = const\(\) \{"value":(\d+)\}',s[a:])]
assert len(table)==18 and all(0<=x<1<<22 for x in table)
packed=[table[i]|(table[i+1]<<22) for i in range(0,18,2)]
def tree(lo,hi):
 n=f'{lo}_{hi}';t=f'block t_{n}(a_{n}:i64)\n'
 if hi-lo==1:return t+f'  v_{n}:u64 = const() {{"value":{packed[lo]}}}\n  jump unpack(a_{n},v_{n})\n'
 mid=(lo+hi)//2
 return t+f'  k_{n}:i64 = const() {{"value":{2*mid}}}\n  b_{n}:bool = compare.lt(a_{n},k_{n})\n  branch b_{n} t_{lo}_{mid}(a_{n}) t_{mid}_{hi}(a_{n})\n'+tree(lo,mid)+tree(mid,hi)
s=s[:a]+'''fn cordic_atan(iter:i64) -> (i64) effects(trap) entry(start)
block start(iter:i64)
  jump t_0_9(iter)
'''+tree(0,9)+'''block unpack(ui:i64,up:u64)
  raw:u64 = int.cast(ui) {"mode":"wrap"}
  one:u64 = const() {"value":1}
  lane:u64 = bit.and(raw,one)
  w:u64 = const() {"value":22}
  shift:u64 = int.mul.wrap(lane,w)
  v:u64 = int.shr.checked(up,shift)
  mask:u64 = const() {"value":4194303}
  low:u64 = bit.and(v,mask)
  r:i64 = int.cast(low) {"mode":"wrap"}
  ret(r)
end
'''
print(s,end='')
