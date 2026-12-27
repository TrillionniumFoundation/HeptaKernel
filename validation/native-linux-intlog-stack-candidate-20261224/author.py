#!/usr/bin/env python3
"""Lower ordinary fixed numeric table frame by splitting existing packed leaves."""
import pathlib,re,sys,hashlib
P=pathlib.Path
old=P(sys.argv[1]).read_text()
assert hashlib.sha256(old.encode()).hexdigest()=='cf681fe5ec2113099bb0eaa143dd12ec74777286c80b05dad3fb3a6a3bee2932'
a=old.index('fn log_table(');b=old.index('fn log_read(',a)
packed={int(i):int(v) for i,v in re.findall(r'packed_(\d+)_\d+:u64 = const\(\) \{"value":(\d+)\}',old[a:b])};assert set(packed)==set(range(64))
text='''fn log_table(index:u64) -> (u64) effects(trap) entry(start)
block start(index:u64)
  half:u64 = const() {"value":128}
  lower:bool = compare.lt(index,half)
  branch lower low(index) high(index)
block low(li:u64)
  q1:u64 = const() {"value":64}
  lowerlow:bool = compare.lt(li,q1)
  branch lowerlow part0(li) part1(li)
block high(hi:u64)
  q3:u64 = const() {"value":192}
  upperlow:bool = compare.lt(hi,q3)
  branch upperlow part2(hi) part3(hi)
'''
for i in range(4):
 text+=f'block part{i}(p{i}:u64)\n  r{i}:u64 = call(p{i}) {{"function":"log_table_{i}"}}\n  ret(r{i})\n'
text+='end\n'
unpack=old[old.index('block unpack(',a):b]
def subtree(lo,hi):
 name=f'{lo}_{hi}'
 t=f'block n_{name}(i_{name}:u64)\n'
 if hi-lo==1:return t+f'  packed_{name}:u64 = const() {{"value":{packed[lo]}}}\n  jump unpack(i_{name},packed_{name})\n'
 mid=(lo+hi)//2
 return t+f'  threshold_{name}:u64 = const() {{"value":{mid*4}}}\n  lt_{name}:bool = compare.lt(i_{name},threshold_{name})\n  branch lt_{name} n_{lo}_{mid}(i_{name}) n_{mid}_{hi}(i_{name})\n'+subtree(lo,mid)+subtree(mid,hi)
for i in range(4):
 lo=i*16;hi=lo+16
 text+=f'fn log_table_{i}(index:u64) -> (u64) effects(trap) entry(start)\nblock start(index:u64)\n  jump n_{lo}_{hi}(index)\n'+subtree(lo,hi)+unpack
print(old[:a]+text+old[b:],end='')
