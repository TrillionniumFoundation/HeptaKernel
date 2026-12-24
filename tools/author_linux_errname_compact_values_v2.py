#!/usr/bin/env python3
import argparse,hashlib,re,pathlib as P
p=argparse.ArgumentParser();p.add_argument('--old',type=P.Path,required=True);p.add_argument('--leaf',type=int,required=True);p.add_argument('--fanout',type=int,required=True);a=p.parse_args()
raw=a.old.read_bytes();assert hashlib.sha256(raw).hexdigest()=='ffd86eec70af2e5c91b0b9d6eb68a54c02e0876334dc66cd8b85e0243d6c4a45'
text=raw.decode();top=text[:text.index('fn lookup(code:')];entries=[]
for m in re.finditer(r'  b(\d+)_id:u64 = const\(\) \{"value":(\d+)\}\n.*?^block v\1\(v\1_part:u64\)\n  v\1_n:u64 = const\(\) \{"value":(\d+)\}\n  v\1_w0:u64 = const\(\) \{"value":(\d+)\}\n  v\1_w1:u64 = const\(\) \{"value":(\d+)\}\n  v\1_w2:u64 = const\(\) \{"value":(\d+)\}',text,re.S|re.M):
 _,n,size,a0,b0,c0=map(int,m.groups());entries.append((n,size,a0,b0,c0))
assert len(entries)==149 and len(entries)==len({x[0] for x in entries});entries.sort()
for j,(code,tag) in enumerate([('magnitude','zero'),('w_code','w_one'),('w_code','w_two'),('w_code','w_three')]):
 top=top.replace(f'call({code},{tag}) {{"function":"lookup"}}',f'call({code}) {{"function":"lookup_{j}"}}')
# Keep unknown check first. Pure lookup of label words precedes the unchanged capacity check inside writer.
scan=top[top.index('block scan('):top.index('block missing()')]
top=top[:top.index('block capacity(')].replace('branch known capacity(output,magnitude,negative,size) missing()','branch known words(output,magnitude,negative,size) missing()')+ '''block words(w_output:mutbuf,w_code:u64,w_negative:bool,w_size:u64)
  w_two:u64 = const() {"value":2}
  w_one:u64 = const() {"value":1}
  w_zero:u64 = const() {"value":0}
  w_neg:u64 = select(w_negative,w_one,w_zero)
  w_meta0:u64 = int.mul.wrap(w_size,w_two)
  w_meta:u64 = int.add.wrap(w_meta0,w_neg)
  w_a:u64 = call(w_code) {"function":"lookup_1"}
  w_b:u64 = call(w_code) {"function":"lookup_2"}
  w_c:u64 = call(w_code) {"function":"lookup_3"}
  w_res:u64 = call(w_output,w_meta,w_a,w_b,w_c) {"function":"emit_words"}
  ret(w_res)
block missing()
  absent:u64 = const() {"value":18446744073709551615}
  ret(absent)
end
fn emit_words(out:mutbuf,meta:u64,a:u64,b:u64,c:u64) -> (u64) effects(write,trap) entry(start)
block start(out:mutbuf,meta:u64,a:u64,b:u64,c:u64)
  one:u64 = const() {"value":1}
  zero:u64 = const() {"value":0}
  neg:u64 = bit.and(meta,one)
  skip:u64 = int.sub.wrap(one,neg)
  size:u64 = int.shr.checked(meta,one)
  len:u64 = int.sub.wrap(size,skip)
  need:u64 = int.add.wrap(len,one)
  extent0:usize = buffer.len(out)
  extent:u64 = int.cast(extent0) {"mode":"wrap"}
  ok:bool = compare.ge(extent,need)
  branch ok scan(out,skip,len,zero,a,b,c) invalid()
'''+scan+'''block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
top=top.replace('  signbit:u64 = const() {"value":2147483648}', '  shift31:u64 = const() {"value":31}').replace('  sign:u64 = bit.and(code,signbit)','  sign:u64 = int.shr.checked(code,shift31)').replace('words(output,magnitude,negative,size)','words(output,magnitude,sign,size)').replace('w_negative:bool','w_negative:u64').replace('  w_one:u64 = const() {"value":1}\n','').replace('  w_zero:u64 = const() {"value":0}\n','').replace('  w_neg:u64 = select(w_negative,w_one,w_zero)\n','').replace('int.add.wrap(w_meta0,w_neg)','int.add.wrap(w_meta0,w_negative)')
funcs=[];counter=0
def co(v,n):return f'  {v}:u64 = const() {{"value":{n}}}\n'
def emit(name,rows,part):
 global counter
 s=f'fn {name}(code:u64) -> (u64) effects(trap) entry(start)\nblock start(code:u64)\n'
 if len(rows)<=a.leaf:
  s+=co('absent',0);prev='absent';vals={0:'absent'}
  for i,row in enumerate(rows):
   n=row[0];v=row[part]
   val=vals.get(v)
   if val is None: val=f'b{i}_val';s+=co(val,v);vals[v]=val
   s+=co(f'b{i}_id',n)+f'  b{i}_ok:bool = compare.eq(code,b{i}_id)\n  b{i}_result:u64 = select(b{i}_ok,{val},{prev})\n'
   prev=f'b{i}_result'
  s+=f'  ret({prev})\nend\n'
 else:
  g=min(a.fanout,max(2,(len(rows)+a.leaf-1)//a.leaf));chunks=[rows[i*len(rows)//g:(i+1)*len(rows)//g] for i in range(g)]
  kids=[]
  for ch in chunks:k=f'lookup_split_{counter}';counter+=1;kids.append(k)

  for i,k in enumerate(kids):
   if i: s+=f'block t{i}(t{i}_code:u64)\n'
   if i+1<len(kids):
    s+=co(f't{i}_pivot',chunks[i+1][0][0])+f'  t{i}_less:bool = compare.lt(t{i}_code,t{i}_pivot)\n  branch t{i}_less c{i}(t{i}_code) t{i+1}(t{i}_code)\n'
    s+=f'block c{i}(c{i}_code:u64)\n  c{i}_result:u64 = call(c{i}_code) {{"function":"{k}"}}\n  ret(c{i}_result)\n'
   else:s+=f'  t{i}_result:u64 = call(t{i}_code) {{"function":"{k}"}}\n  ret(t{i}_result)\n'
  s=s.replace('t0_code','code')
  s+='end\n'
  for k,ch in zip(kids,chunks):emit(k,ch,part)
 funcs.append(s)
for i in range(4):
 emit(f'lookup_{i}',[r for r in entries if r[1+i]!=0],1+i)
print(top+''.join(reversed(funcs)),end='')
