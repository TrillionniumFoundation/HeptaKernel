#!/usr/bin/env python3
"""Exact piecewise affine regrouping of ordinary copied cp1255 table words."""
import argparse,hashlib,re,pathlib as P
p=argparse.ArgumentParser();p.add_argument('--old',type=P.Path,required=True);p.add_argument("--leaf",type=int,default=6);a=p.parse_args()
raw=a.old.read_bytes();assert hashlib.sha256(raw).hexdigest()=='d1ef80e00e2ddb6c640184a58f5f0a84a22b92cc5f203a682abbc14ceba5a157'
text=raw.decode();tables={}
for m in re.finditer(r'^fn (word_[a-z0-9]+)\(index:u64\).*?^end\n',text,re.M|re.S):
 n=m[1][5:];word=[0]*(64 if n=='charset2uni' else 32)
 for q in re.finditer(r'  c(\d+)_id:u64 = const\(\) \{"value":(\d+)\}\n.*?^block v\1\(\)\n  v\1_word:u64 = const\(\) \{"value":(\d+)\}',m[0],re.S|re.M):
  a0,k,value=map(int,q.groups());assert a0==k;word[k]=value
 width=16 if n=='charset2uni' else 8
 tables[n]=[x>>(j*width)&((1<<width)-1) for x in word for j in range(64//width)]
assert set(tables)=={'charset2uni','charset2lower','charset2upper','page00','page01','page02','page05','page20','page21'} and all(len(v)==256 for v in tables.values())
def ranges(values,default):
 out=[]
 for i,v in enumerate(values):
  if v==default(i):continue
  if out and i==out[-1][1]+1 and v-i==out[-1][2]-out[-1][0]:out[-1][1]=i
  else:out.append([i,i,v])
 assert all((next((start+i-lo for lo,hi,start in out if lo<=i<=hi),default(i)))==v for i,v in enumerate(values))
 return out
def co(v,n):return f'  {v}:u64 = const() {{"value":{n}}}\n'
def fn(name,values,masked,fallback):
 vals=[v or i if fallback else v for i,v in enumerate(values)]
 rows=ranges(vals,(lambda i:i) if fallback else (lambda i:0))
 funcs=[]
 def emit(n,rows,mask):
  s=f'fn {n}(raw:u64) -> (u64) effects(trap) entry(start)\nblock start(raw:u64)\n'
  if mask:s+=co('mask',255)+'  value:u64 = bit.and(raw,mask)\n';x='value'
  else:x='raw'
  if len(rows)<=a.leaf:
   if fallback:prev=x
   else:s+=co('zero',0);prev='zero'
   for i,(lo,hi,v) in enumerate(rows):
    tag=f'r{i}';s+=co(tag+'_lo',lo)+co(tag+'_span',hi-lo)+co(tag+'_start',v)+f'  {tag}_offset:u64 = int.sub.wrap({x},{tag}_lo)\n  {tag}_inside:bool = compare.le({tag}_offset,{tag}_span)\n  {tag}_mapped:u64 = int.add.wrap({tag}_offset,{tag}_start)\n  {tag}_res:u64 = select({tag}_inside,{tag}_mapped,{prev})\n';prev=tag+'_res'
   s+=f'  ret({prev})\nend\n'
  else:
   chunks=[rows[i:i+a.leaf] for i in range(0,len(rows),a.leaf)];kids=[f'{n}_split_{i}' for i in range(len(chunks))]
   for i,k in enumerate(kids):
    idx=x if i==0 else f't{i}_index'
    if i:s+=f'block t{i}({idx}:u64)\n'
    if i+1<len(kids):
     s+=co(f't{i}_pivot',chunks[i+1][0][0])+f'  t{i}_less:bool = compare.lt({idx},t{i}_pivot)\n  branch t{i}_less c{i}({idx}) t{i+1}({idx})\n'
     s+=f'block c{i}(c{i}_index:u64)\n  c{i}_result:u64 = call(c{i}_index) {{"function":"{k}"}}\n  ret(c{i}_result)\n'
    else:s+=f'  t{i}_result:u64 = call({idx}) {{"function":"{k}"}}\n  ret(t{i}_result)\n'
   s+='end\n'
   for k,ch in zip(kids,chunks):emit(k,ch,False)
  funcs.append(s)
 emit(name,rows,masked)
 return ''.join(reversed(funcs))
top=text[:text.index('fn lookup_charset2uni(')]
for name,table in [('native_linux_nls_cp1255_toupper_v1','charset2upper'),('lower','charset2lower')]:
 top,n=re.subn(r'^fn '+name+r'\(raw:u64\).*?^end\n',lambda m:fn(name,tables[table],True,True),top,flags=re.M|re.S);assert n==1
reverse=[0]*65536
for page in (0,1,2,5,32,33):reverse[page*256:(page+1)*256]=tables[f'page{page:02x}']
out=top+fn('lookup_charset2uni',tables['charset2uni'],True,False)+fn('lookup_uni',reverse,False,False)
print(out,end='')
