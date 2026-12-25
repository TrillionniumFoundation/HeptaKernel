#!/usr/bin/env python3
"""Exact byte matcher for previously approved neutral 9608-byte object, preserving prior one-object profile."""
import hashlib,itertools,struct,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[1]
BASE=ROOT/'src/hia_view_prelink32_exact_neutral_tail.hepta'
PIN='41b61024c0c7192405a764f7d0890300ad65f1391aecf3c78f6a522149bf81c2'
DISPATCH_SHA='6e343848f7e58c4b6e18fecf20205e30d351370ba126a5fcccfd081a53169c23'
OFFS=(0x63,0x74,0x90,0xa7,0xbb,0xd2,0xe6,0xf7)
def sha(b):return hashlib.sha256(b).hexdigest()
def object_bytes():
 b=bytes.fromhex((HERE/'reviewed-dispatch-object.hex').read_text());assert len(b)==9608 and sha(b)==DISPATCH_SHA;return b
def runs():
 words=struct.unpack('<1201Q',object_bytes());rows=[];start=0
 for value,g in itertools.groupby(words):
  n=len(list(g));rows.append((start,n,value));start+=n
 assert start==1201 and len(rows)==341 and max(x[1] for x in rows)==618
 assert tuple(v for start,n,v in rows for _ in range(n))==words
 return rows
# Every run has a fixed start and length and every qword is read and compared;
# no hash or skipped bytes. Compress consecutive constants only in source.
def matcher(fn,rows):
 lines=[f'fn f{fn}(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)']
 v=2;lines+=['block b0(v0:readbuf,v1:u64)','  v2:u64 = const() {"value":0}','  jump b1(v0,v1,v2)'];v=3
 end=1+2*len(rows);fail=end+1
 for i,(start,n,word) in enumerate(rows):
  here=1+2*i;body=here+1;next_=here+2
  s,b,j=[f'v{v+k}' for k in range(3)];v+=3
  c,base,addr,size,got,want,ok=[f'v{v+k}' for k in range(7)];v+=7
  lines += [f'block b{here}({s}:readbuf,{b}:u64,{j}:u64)',
   f'  {c}:u64 = const() {{"value":{start*8}}}',f'  {base}:u64 = int.add.wrap({b},{c})',f'  {addr}:u64 = int.add.wrap({base},{j})',f'  {size}:u64 = const() {{"value":8}}',
   f'  {got}:u64 = call({s},{addr},{size}) {{"function":"f2"}}',f'  {want}:u64 = const() {{"value":{word}}}',f'  {ok}:bool = compare.eq({got},{want})',f'  branch {ok} b{body}({s},{b},{j}) b{fail}()']
  s,b,j=[f'v{v+k}' for k in range(3)];v+=3
  c,new,lim,more,zero=[f'v{v+k}' for k in range(5)];v+=5
  lines += [f'block b{body}({s}:readbuf,{b}:u64,{j}:u64)',f'  {c}:u64 = const() {{"value":8}}',f'  {new}:u64 = int.add.wrap({j},{c})',
   f'  {lim}:u64 = const() {{"value":{n*8}}}',f'  {more}:bool = compare.lt({new},{lim})',f'  {zero}:u64 = const() {{"value":0}}',
   f'  branch {more} b{here}({s},{b},{new}) b{next_}({s},{b},{zero})']
 lines += [f'block b{end}(v{v}:readbuf,v{v+1}:u64,v{v+2}:u64)',f'  v{v+3}:u64 = const() {{"value":1}}',f'  ret(v{v+3})',f'block b{fail}()',f'  v{v+4}:u64 = const() {{"value":0}}',f'  ret(v{v+4})','end']
 return '\n'.join(lines)+'\n'
def all_matchers():
 rows=runs();groups=[rows[i:i+18] for i in range(0,len(rows),18)]
 lines=['fn f27(v0:readbuf,v1:u64) -> (u64) effects(read,write,trap) entry(b0)'];v=0
 for i,g in enumerate(groups):
  s,b=f'v{v}',f'v{v+1}';v+=2
  lines.append(f'block b{i}({s}:readbuf,{b}:u64)')
  x,n,t=[f'v{v+j}' for j in range(3)];v+=3
  lines += [f'  {x}:u64 = call({s},{b}) {{"function":"f{28+i}"}}',f'  {n}:u64 = const() {{"value":1}}',f'  {t}:bool = compare.eq({x},{n})',f'  branch {t} b{i+1}({s},{b}) b{len(groups)+1}()']
 lines += [f'block b{len(groups)}(v{v}:readbuf,v{v+1}:u64)',f'  v{v+2}:u64 = const() {{"value":1}}',f'  ret(v{v+2})',f'block b{len(groups)+1}()',f'  v{v+3}:u64 = const() {{"value":0}}',f'  ret(v{v+3})','end']
 return '\n'.join(lines)+'\n'+''.join(matcher(28+i,g) for i,g in enumerate(groups))
def source():
 raw=BASE.read_bytes();assert sha(raw)==PIN;s=raw.decode();a=s.index('fn f12(');z=s.index('fn f13(',a);f=s[a:z]
 old='  branch v412 b32(v400,v401,v402,v403,v404,v405,v407) b21(v400,v401,v402,v403,v404,v405,v407)\n'
 # Preserve prior single exact object success/mismatch route. Only original
 # opcode233 at one of the eight disjoint offsets enters the new shape.
 new='  branch v412 b32(v400,v401,v402,v403,v404,v405,v407) b34(v400,v401,v402,v403,v404,v405,v407,v409)\n'
 assert f.count(old)==1 and f.endswith('end\n');f=f.replace(old,new)
 ext=['block b34(v440:readbuf,v441:mutbuf,v442:u64,v443:u64,v444:u64,v445:u64,v446:bool,v447:bool)']
 v=448;flags=[]
 for off in OFFS:
  ext += [f'  v{v}:u64 = const() {{"value":{off}}}',f'  v{v+1}:bool = compare.eq(v444,v{v})'];flags.append(f'v{v+1}');v+=2
 a0=flags[0]
 for x in flags[1:]:ext.append(f'  v{v}:bool = bool.or({a0},{x})');a0=f'v{v}';v+=1
 ext+= [f'  v{v}:bool = bool.and(v447,{a0})',f'  branch v{v} b35(v440,v441,v442,v443,v444,v445,v446) b21(v440,v441,v442,v443,v444,v445,v446)']
 ext+= ['block b35(v480:readbuf,v481:mutbuf,v482:u64,v483:u64,v484:u64,v485:u64,v486:bool)',
 '  v487:u64 = const() {"value":8}',
 '  v488:u64 = int.add.wrap(v482,v487)',
 '  v489:u64 = call(v481,v488) {"function":"f3"}',
 '  v490:u64 = const() {"value":9608}',
 '  v491:bool = compare.eq(v489,v490)',
 '  branch v491 b36(v480,v481,v482,v483,v484,v485,v486) b21(v480,v481,v482,v483,v484,v485,v486)',
 'block b36(v492:readbuf,v493:mutbuf,v494:u64,v495:u64,v496:u64,v497:u64,v498:bool)',
 '  v499:u64 = call(v493,v494) {"function":"f3"}',
 '  v500:u64 = call(v492,v499) {"function":"f27"}',
 '  v501:u64 = const() {"value":1}',
 '  v502:bool = compare.eq(v500,v501)',
 '  branch v502 b20(v492,v493,v494,v495,v496,v497) b21(v492,v493,v494,v495,v496,v497,v498)']
 f=f[:-4]+'\n'.join(ext)+'\nend\n'
 out=s[:a]+f+s[z:]+all_matchers()
 assert out[:a]==s[:a] and out[a+len(f):a+len(f)+len(s[z:])]==s[z:]
 return out.encode()
if __name__=='__main__':
 p=Path(sys.argv[1]);assert not p.exists();p.write_bytes(source());print(sha(source()))
