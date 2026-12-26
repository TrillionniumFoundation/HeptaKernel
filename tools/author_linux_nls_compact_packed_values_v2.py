#!/usr/bin/env python3
"""Exact numeric packed regrouping for six frozen ordinary single-byte mapping tables."""
import argparse,hashlib,re,pathlib as P,struct
PINS={
'cp737':'f2f20fffeb5c8bbb1df1a93181b74450f43eb0cb80af80e49dedf80941c4d3ad',
'cp775':'7d07c20f7ea6d982bc4147751cc2d6356b6d462a38baffec9eb809c9b92149de',
'cp852':'642e0a00d0440fce2dff8b54103e303a1a92b49faaa9cad803027dc5e35e6358',
'cp855':'256a820b99f153f3f2fe2a633ba44c7bff6c1e93520edde2e6488554050203e8',
'cp857':'a462243ae2e5d27692f9d9e0966188601228f30c1051eac42167026f0d1a4493',
'cp860':'42b3b55a141cd57ea7973459866231f262fecc53832e8d312d31982e33f7b458'}
p=argparse.ArgumentParser();p.add_argument('--old',type=P.Path,required=True);p.add_argument('--profile',choices=sorted(PINS),required=True);p.add_argument('--leaf',type=int,required=True);p.add_argument('--fanout',type=int,required=True);p.add_argument('--case-leaf',type=int,required=True);p.add_argument('--case-fanout',type=int,required=True);p.add_argument('--reverse-leaf',type=int,required=True);p.add_argument('--reverse-fanout',type=int,required=True);a=p.parse_args()
raw=a.old.read_bytes();assert hashlib.sha256(raw).hexdigest()==PINS[a.profile];text=raw.decode();tables={}
for m in re.finditer(r'^fn (word_[a-z0-9]+)\(index:u64\).*?^end\n',text,re.M|re.S):
 n=m[1][5:];word=[0]*(64 if n=='charset2uni' else 32)
 for q in re.finditer(r'  c(\d+)_id:u64 = const\(\) \{"value":(\d+)\}\n.*?^block v\1\(\)\n  v\1_word:u64 = const\(\) \{"value":(\d+)\}',m[0],re.S|re.M):
  a0,k,value=map(int,q.groups());assert a0==k;word[k]=value
 width=16 if n=='charset2uni' else 8
 tables[n]=[x>>(j*width)&((1<<width)-1) for x in word for j in range(64//width)]
assert {'charset2uni','charset2lower','charset2upper','page00'}<=set(tables) and all(len(v)==256 for v in tables.values())
def co(v,n):return f'  {v}:u64 = const() {{"value":{n}}}\n'
def emit_words(name,rows):
 assert rows and len(rows)==len({k for k,v in rows});funcs=[];cnt=0
 leaf,fanout=(a.reverse_leaf,a.reverse_fanout) if name=='packed_lookup_uni' else (a.leaf,a.fanout) if name=='packed_lookup_charset2uni' else (a.case_leaf,a.case_fanout)
 def emit(fn,rows):
  nonlocal cnt
  s=f'fn {fn}(index:u64) -> (u64) effects(trap) entry(start)\nblock start(index:u64)\n'
  if len(rows)<=leaf:
   s+=co('zero',0);prev='zero';vals={0:'zero'}
   for k,w in rows:
    val=vals.get(w)
    if val is None:val=f'v{k}_word';s+=co(val,w);vals[w]=val
    s+=co(f'c{k}_id',k)+f'  c{k}_ok:bool = compare.eq(index,c{k}_id)\n  c{k}_result:u64 = select(c{k}_ok,{val},{prev})\n';prev=f'c{k}_result'
   s+=f'  ret({prev})\nend\n'
  else:
   g=min(fanout,max(2,(len(rows)+leaf-1)//leaf));chunks=[rows[i*len(rows)//g:(i+1)*len(rows)//g] for i in range(g)];kids=[]
   for ch in chunks:k=f'{name}_split_{cnt}';cnt+=1;kids.append(k)
   for i,k in enumerate(kids):
    idx='index' if i==0 else f't{i}_index'
    if i:s+=f'block t{i}({idx}:u64)\n'
    if i+1<len(kids):
     s+=co(f't{i}_pivot',chunks[i+1][0][0])+f'  t{i}_less:bool = compare.lt({idx},t{i}_pivot)\n  branch t{i}_less c{i}({idx}) t{i+1}({idx})\n'
     s+=f'block c{i}(c{i}_index:u64)\n  c{i}_result:u64 = call(c{i}_index) {{"function":"{k}"}}\n  ret(c{i}_result)\n'
    else:s+=f'  t{i}_result:u64 = call({idx}) {{"function":"{k}"}}\n  ret(t{i}_result)\n'
   s+='end\n'
   for k,ch in zip(kids,chunks):emit(k,ch)
  funcs.append(s)
 emit(name,rows);return ''.join(reversed(funcs))
funcs=[]
def lookup(name,vals,width,masked,delta=False):
 assert width in (8,16) and len(vals)%(64//width)==0
 original=list(vals)
 if delta:
  vals=[((v or k)-k)&255 for k,v in enumerate(vals)]
  base=65 if name=='lower' else 97;change=32 if name=='lower' else 224
  assert vals[:128]==[change if base<=k<base+26 else 0 for k in range(128)]
  vals=[0]*128+vals[128:]
 prefix=0
 if not delta:
  while prefix<len(vals) and vals[prefix]==prefix:prefix+=1
  prefix-=prefix%(64//width)
  vals=[0]*prefix+vals[prefix:]
 step=2 if width==16 else 3;chunk=64//width;lowmask=chunk-1
 rows=[(i//chunk,sum(x<<(j*width) for j,x in enumerate(vals[i:i+chunk]))) for i in range(0,len(vals),chunk)]
 rows=[(k,v) for k,v in rows if v]
 words=dict(rows)
 for k in range(len(original)):
  r=(words.get(k//chunk,0)>>(width*(k%chunk)))&((1<<width)-1)
  if delta:r=(k+(change if k<128 and base<=k<base+26 else r))&255;expect=original[k] or k
  else:r=k if k<prefix else r;expect=original[k]
  assert r==expect,(name,k,r,expect)
 wordname='packed_'+name;s=f'fn {name}(raw:u64) -> (u64) effects(trap) entry(start)\nblock start(raw:u64)\n'
 if masked:s+=co('mask',255)+'  value:u64 = bit.and(raw,mask)\n';x='value'
 else:x='raw'
 if delta:
  s+=co('ascii_limit',128)+f'  ascii:bool = compare.lt({x},ascii_limit)\n  branch ascii ascii_case({x}) packed({x})\nblock ascii_case(a:u64)\n'+co('ascii_lo',base)+co('ascii_span',25)+co('ascii_change',change)+co('ascii_mask',255)+'  ascii_off:u64 = int.sub.wrap(a,ascii_lo)\n  ascii_inside:bool = compare.le(ascii_off,ascii_span)\n  ascii_add:u64 = int.add.wrap(a,ascii_change)\n  ascii_mapped:u64 = bit.and(ascii_add,ascii_mask)\n  ascii_result:u64 = select(ascii_inside,ascii_mapped,a)\n  ret(ascii_result)\nblock packed(p:u64)\n';x='p'
 if prefix:
  s+=co('prefix',prefix)+f'  early:bool = compare.lt({x},prefix)\n  branch early identity({x}) packed({x})\nblock identity(i:u64)\n  ret(i)\nblock packed(p:u64)\n';x='p'
 s+=co('step',step)+co('lowmask',lowmask)+co('width',width)+co('value_mask',(1<<width)-1)
 s+=f'  wordindex:u64 = int.shr.checked({x},step)\n  low:u64 = bit.and({x},lowmask)\n  bitoff:u64 = int.mul.wrap(low,width)\n  word:u64 = call(wordindex) {{"function":"{wordname}"}}\n  shifted:u64 = int.shr.checked(word,bitoff)\n'
 if delta:s=s.replace('  width:u64 = const() {"value":8}\n','').replace('int.mul.wrap(low,width)','int.shl.checked(low,step)')
 if delta:s+=f'  added:u64 = int.add.wrap({x},shifted)\n  result:u64 = bit.and(added,value_mask)\n'
 else:s+='  result:u64 = bit.and(shifted,value_mask)\n'
 s+='  ret(result)\nend\n'

 if delta:
  start=s.index('block ascii_case(a:u64)');end=s.index('block packed(p:u64)',start)
  hname='ascii_'+name
  h=s[start:end].replace('block ascii_case(a:u64)',f'fn {hname}(a:u64) -> (u64) effects(trap) entry(ascii_case)\nblock ascii_case(a:u64)')+'end\n'
  s=s[:start]+f'block ascii_case(a:u64)\n  a_result:u64 = call(a) {{"function":"{hname}"}}\n  ret(a_result)\n'+s[end:]
  funcs.append(h)
 funcs.append(emit_words(wordname,rows));return s
top=text[:text.index('fn lookup_charset2uni(')]
for n,t in [(f'native_linux_nls_{a.profile}_toupper_v1','charset2upper'),('lower','charset2lower')]:
 top,k=re.subn(r'^fn '+n+r'\(raw:u64\).*?^end\n',lambda m:lookup(n,tables[t],8,True,True),top,flags=re.M|re.S);assert k==1
reverse=[0]*65536
for n,v in tables.items():
 if n.startswith('page'):page=int(n[4:],16);reverse[page*256:(page+1)*256]=v

# Compact caller block arguments; unchanged error/capacity precedence.
start=top.index('block fit(f_output:mutbuf,f_uni:u64)');end=top.index('block nametoolong()',start);write_body=top[start:end]
top=top[:start]+"""block fit(f_output:mutbuf,f_uni:u64)
  f_result:u64 = call(f_output,f_uni) {"function":"store_known"}
  ret(f_result)
"""+top[end:]
uend=top.index('fn native_linux_nls_'+a.profile+'_char2uni_v1(');pre=top[:uend];post=top[uend:];pre=pre.replace('block invalid()\n  bad:u64 = const() {"value":9223372036854775808}\n  ret(bad)\n','');top=pre+post
write_body=write_body.replace('block fit(f_output:mutbuf,f_uni:u64)','fn store_known(f_output:mutbuf,f_uni:u64) -> (u64) effects(write,trap) entry(fit)\nblock fit(f_output:mutbuf,f_uni:u64)')
top+=write_body+"""block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
"""
top=top.replace('scan(p_a,p_b,p_count,p_x,p_y,p_zero)','scan(p_a,p_b,p_count,p_zero)')
top=top.replace('block scan(s_a:readbuf,s_b:readbuf,s_count:u64,s_x:u64,s_y:u64,s_i:u64)','block scan(s_a:readbuf,s_b:readbuf,s_count:u64,s_i:u64)').replace('fit(s_a,s_b,s_count,s_x,s_y,s_i)','fit(s_a,s_b,s_count,s_i)')
top=top.replace('block fit(f_a:readbuf,f_b:readbuf,f_count:u64,f_x:u64,f_y:u64,f_i:u64)','block fit(f_a:readbuf,f_b:readbuf,f_count:u64,f_i:u64)\n  f_x0:usize = buffer.len(f_a)\n  f_y0:usize = buffer.len(f_b)\n  f_x:u64 = int.cast(f_x0) {"mode":"wrap"}\n  f_y:u64 = int.cast(f_y0) {"mode":"wrap"}').replace('compare_byte(f_a,f_b,f_count,f_x,f_y,f_i)','compare_byte(f_a,f_b,f_count,f_i)')
top=top.replace('block compare_byte(b_a:readbuf,b_b:readbuf,b_count:u64,b_x:u64,b_y:u64,b_i:u64)','block compare_byte(b_a:readbuf,b_b:readbuf,b_count:u64,b_i:u64)').replace('scan(b_a,b_b,b_count,b_x,b_y,b_next)','scan(b_a,b_b,b_count,b_next)')

uend=top.index('fn native_linux_nls_'+a.profile+'_char2uni_v1(');pre=top[:uend];post=top[uend:]
pre=pre.replace('  c_zero:u64 = const() {"value":0}\n','').replace('  c_ok:bool = compare.ne(c_byte,c_zero)\n  branch c_ok fit(c_output,c_byte) einval()\nblock fit(f_output:mutbuf,f_uni:u64)\n  f_result:u64 = call(f_output,f_uni) {"function":"store_known"}\n  ret(f_result)','  c_result:u64 = call(c_output,c_byte) {"function":"store_known"}\n  ret(c_result)').replace('block einval()\n  error:u64 = const() {"value":18446744073709551594}\n  ret(error)\n','')
top=pre+post
top=top.replace('fn store_known(f_output:mutbuf,f_uni:u64)','fn store_known(a_output:mutbuf,a_uni:u64)').replace('entry(fit)\nblock fit(f_output:mutbuf,f_uni:u64)','entry(start)\nblock start(a_output:mutbuf,a_uni:u64)\n  z:u64 = const() {"value":0}\n  valid:bool = compare.ne(a_uni,z)\n  branch valid fit(a_output,a_uni) einval()\nblock einval()\n  error:u64 = const() {"value":18446744073709551594}\n  ret(error)\nblock fit(f_output:mutbuf,f_uni:u64)')
assert top.count('  mask:u64 = const() {"value":4294967295}\n  sign:u64 = const() {"value":2147483648}\n  zero:u64 = const() {"value":0}\n  count:u64 = bit.and(raw_count,mask)\n  valid:bool = compare.lt(count,sign)\n  empty:bool = compare.eq(count,zero)\n')==1
top=top.replace('  mask:u64 = const() {"value":4294967295}\n  sign:u64 = const() {"value":2147483648}\n  zero:u64 = const() {"value":0}\n  count:u64 = bit.and(raw_count,mask)\n  valid:bool = compare.lt(count,sign)\n  empty:bool = compare.eq(count,zero)\n','  n:i32 = int.cast(raw_count) {"mode":"wrap"}\n  zero:i32 = const() {"value":0}\n  valid:bool = compare.le(zero,n)\n  empty:bool = compare.eq(n,zero)\n  count:u64 = int.cast(n) {"mode":"wrap"}\n')
top+=lookup('lookup_charset2uni',tables['charset2uni'],16,True)+lookup('lookup_uni',reverse,8,False)
print(top+''.join(funcs),end='')
