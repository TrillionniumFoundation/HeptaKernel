#!/usr/bin/env python3
"""Exact full reviewed anonymous metadata object, no generic jump allowance."""
import hashlib,struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
BASE=ROOT/'src/hia_view_prelink32.hepta'
BASE_SHA='917036282f62fe65766ae357827629bd956b2e502b0df1487a2fd0d7f5a9595d'
OBJECT_SHA='ae8607d5ecc36701d5be8bbd51e11168c0ac95a9db31fc3b9df3750787ded0aa'
def sha(b):return hashlib.sha256(b).hexdigest()
def object_bytes():
 b=bytes.fromhex((HERE/'reviewed-object.hex').read_text());assert sha(b)==OBJECT_SHA and len(b)==1648
 return b
# Seven fixed small matcher functions, each at most 32 checked qwords;
# no hash collision route or wildcard byte, and only original uint helper reads.
def matcher_fn(fn,words,start):
 lines=[f'fn f{fn}(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)']
 v=0
 for i,x in enumerate(words):
  s,b=f'v{v}',f'v{v+1}';v+=2
  lines.append(f'block b{i}({s}:readbuf,{b}:u64)')
  c,a,n,k,h,t=[f'v{v+j}' for j in range(6)];v+=6
  lines += [f'  {c}:u64 = const() {{"value":{8*(start+i)}}}',f'  {a}:u64 = int.add.wrap({b},{c})',f'  {n}:u64 = const() {{"value":8}}',f'  {k}:u64 = call({s},{a},{n}) {{"function":"f2"}}',f'  {h}:u64 = const() {{"value":{x}}}',f'  {t}:bool = compare.eq({k},{h})',f'  branch {t} b{i+1}({s},{b}) b{len(words)+1}()']
 lines += [f'block b{len(words)}(v{v}:readbuf,v{v+1}:u64)',f'  v{v+2}:u64 = const() {{"value":1}}',f'  ret(v{v+2})',f'block b{len(words)+1}()',f'  v{v+3}:u64 = const() {{"value":0}}',f'  ret(v{v+3})','end']
 return '\n'.join(lines)+'\n'
def all_matchers():
 words=struct.unpack('<206Q',object_bytes());groups=[words[i:i+32] for i in range(0,len(words),32)]
 lines=['fn f19(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)']
 v=0
 for i,g in enumerate(groups):
  s,b=f'v{v}',f'v{v+1}';v+=2
  lines.append(f'block b{i}({s}:readbuf,{b}:u64)')
  x,n,t=[f'v{v+j}' for j in range(3)];v+=3
  lines += [f'  {x}:u64 = call({s},{b}) {{"function":"f{20+i}"}}',f'  {n}:u64 = const() {{"value":1}}',f'  {t}:bool = compare.eq({x},{n})',f'  branch {t} b{i+1}({s},{b}) b{len(groups)+1}()']
 lines += [f'block b{len(groups)}(v{v}:readbuf,v{v+1}:u64)',f'  v{v+2}:u64 = const() {{"value":1}}',f'  ret(v{v+2})',f'block b{len(groups)+1}()',f'  v{v+3}:u64 = const() {{"value":0}}',f'  ret(v{v+3})','end']
 return '\n'.join(lines)+'\n'+''.join(matcher_fn(20+i,g,32*i) for i,g in enumerate(groups))
def source():
 raw=BASE.read_bytes();assert sha(raw)==BASE_SHA;s=raw.decode();a=s.index('fn f12(');z=s.index('fn f13(',a)
 f=s[a:z]
 old='  branch v237 b21(v218,v219,v220,v221,v223,v224,v237) b20(v218,v219,v220,v221,v223,v224)\n'
 new='  branch v237 b31(v218,v219,v220,v221,v223,v224,v235,v237) b20(v218,v219,v220,v221,v223,v224)\n'
 assert f.count(old)==1 and f.endswith('end\n');f=f.replace(old,new)
 # The original E8 branch stays identical. On only E9+exact relocation offset,
 # obtain the already bounded object's size/start from its already parsed row.
 # A success returns into original zero displacement and all typed checks.
 ext='''block b31(v400:readbuf,v401:mutbuf,v402:u64,v403:u64,v404:u64,v405:u64,v406:u64,v407:bool)
  v408:u64 = const() {"value":233}
  v409:bool = compare.eq(v406,v408)
  v410:u64 = const() {"value":82}
  v411:bool = compare.eq(v404,v410)
  v412:bool = bool.and(v409,v411)
  branch v412 b32(v400,v401,v402,v403,v404,v405,v407) b21(v400,v401,v402,v403,v404,v405,v407)
block b32(v413:readbuf,v414:mutbuf,v415:u64,v416:u64,v417:u64,v418:u64,v419:bool)
  v420:u64 = const() {"value":8}
  v421:u64 = int.add.wrap(v415,v420)
  v422:u64 = call(v414,v421) {"function":"f3"}
  v423:u64 = const() {"value":1648}
  v424:bool = compare.eq(v422,v423)
  branch v424 b33(v413,v414,v415,v416,v417,v418,v419) b21(v413,v414,v415,v416,v417,v418,v419)
block b33(v425:readbuf,v426:mutbuf,v427:u64,v428:u64,v429:u64,v430:u64,v431:bool)
  v432:u64 = call(v426,v427) {"function":"f3"}
  v433:u64 = call(v425,v432) {"function":"f19"}
  v434:u64 = const() {"value":1}
  v435:bool = compare.eq(v433,v434)
  branch v435 b20(v425,v426,v427,v428,v429,v430) b21(v425,v426,v427,v428,v429,v430,v431)
'''
 f=f[:-4]+ext+'end\n';out=s[:a]+f+s[z:]+all_matchers()
 assert out[:a]==s[:a] and out[a+len(f):a+len(f)+len(s[z:])]==s[z:]
 return out.encode()
if __name__=='__main__':
 p=Path(sys.argv[1]);assert not p.exists();p.write_bytes(source());print(sha(source()))
