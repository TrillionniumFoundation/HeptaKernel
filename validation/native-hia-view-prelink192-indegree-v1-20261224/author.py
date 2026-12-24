#!/usr/bin/env python3
"""Replace only f16 topology in the exact existing neutral metadata gate."""
import hashlib,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/'src/hia_view_prelink192.hepta'
PIN='fa5018c6b99222ec1e002cc0194abdd1cb54d967f39b1b5b1d0fc3c099c56972'
def sha(b):return hashlib.sha256(b).hexdigest()
# One byte per object in previous unused gap [110592,111000), cleared before
# return including cycle. Counts <=191 for valid acyclic metadata, <=192
# including a self edge; both fit u8. Every edge is unique in boolean matrix.
def topology():
 lines=[];v=0;labels={}
 def fresh(t):
  nonlocal v
  name=f'v{v}';v+=1;return name
 def block(label,*types):
  if label not in labels:labels[label]=f'b{len(labels)}'
  args=[fresh(t) for t in types]
  lines.append(f'block {labels[label]}('+','.join(f'{a}:{t}' for a,t in zip(args,types))+')')
  return args
 def lbl(s):
  if s not in labels:labels[s]=f'b{len(labels)}'
  return labels[s]
 def emit(t,op,*a,attr=''):
  x=fresh(t);lines.append(f'  {x}:{t} = {op}('+','.join(a)+')'+(' '+attr if attr else ''));return x
 def c(n):return emit('u64','const',attr='{"value":'+str(n)+'}')
 def op(o,a,b):return emit('u64','int.'+o+'.wrap',a,b)
 def compare(o,a,b):return emit('bool','compare.'+o,a,b)
 def cast(t,a):return emit(t,'int.cast',a,attr='{"mode":"wrap"}')
 def get(w,at):return cast('u64',emit('u8','buffer.load',w,cast('usize',at)))
 def put(w,at,x):lines.append('  _ = buffer.store('+','.join([w,cast('usize',at),cast('u8',x)])+')')
 def add(a,b):return op('add',a,b)
 def row(i,j):return add(add(c(73728),op('mul',i,c(192))),j)
 def count(i):return add(c(110592),i)
 def flag(i):return add(c(111000),i)
 def jump(l,*a):lines.append('  jump '+lbl(l)+'('+','.join(a)+')')
 def branch(x,l,a,m,b):lines.append('  branch '+x+' '+lbl(l)+'('+','.join(a)+') '+lbl(m)+'('+','.join(b)+')')
 def ret(a):lines.append('  ret('+a+')')
 labels['entry']='b0'
 w,=block('entry','mutbuf')
 n=emit('u64','call',w,c(16),attr='{"function":"f3"}')
 jump('init_row',w,n,c(0))
 w,n,i=block('init_row','mutbuf','u64','u64')
 branch(compare('lt',i,n),'init_inner',[w,n,i,c(0),c(0)],'outer',[w,n,c(0)])
 w,n,i,j,z=block('init_inner','mutbuf','u64','u64','u64','u64')
 branch(compare('lt',j,n),'init_add',[w,n,i,j,z],'init_finish',[w,n,i,z])
 w,n,i,j,z=block('init_add','mutbuf','u64','u64','u64','u64')
 v0=get(w,row(i,j));jump('init_inner',w,n,i,add(j,c(1)),add(z,v0))
 w,n,i,z=block('init_finish','mutbuf','u64','u64','u64')
 put(w,count(i),z);jump('init_row',w,n,add(i,c(1)))
 w,n,f=block('outer','mutbuf','u64','u64')
 branch(compare('lt',f,n),'scan',[w,n,f,c(0),c(0)],'cleanup',[w,n,c(0),c(0)])
 w,n,f,i,ch=block('scan','mutbuf','u64','u64','u64','u64')
 branch(compare('lt',i,n),'scan_check',[w,n,f,i,ch],'scan_end',[w,n,f,ch])
 w,n,f,i,ch=block('scan_check','mutbuf','u64','u64','u64','u64')
 a=get(w,flag(i));b=get(w,count(i));ready=compare('eq',add(a,b),c(0))
 branch(ready,'emit',[w,n,f,i],'scan_next',[w,n,f,i,ch])
 w,n,f,i=block('emit','mutbuf','u64','u64','u64')
 put(w,flag(i),c(1))
 at=add(c(111200),op('mul',f,c(8)));emit('u64','call',w,at,i,attr='{"function":"f4"}')
 jump('update',w,n,add(f,c(1)),i,c(0))
 w,n,f,i,j=block('update','mutbuf','u64','u64','u64','u64')
 branch(compare('lt',j,n),'update_check',[w,n,f,i,j],'scan_next',[w,n,f,i,c(1)])
 w,n,f,i,j=block('update_check','mutbuf','u64','u64','u64','u64')
 x=get(w,row(j,i));branch(compare('ne',x,c(0)),'dec',[w,n,f,i,j],'update_next',[w,n,f,i,j])
 w,n,f,i,j=block('dec','mutbuf','u64','u64','u64','u64')
 at=count(j);x=get(w,at);put(w,at,op('sub',x,c(1)));jump('update_next',w,n,f,i,j)
 w,n,f,i,j=block('update_next','mutbuf','u64','u64','u64','u64')
 jump('update',w,n,f,i,add(j,c(1)))
 w,n,f,i,ch=block('scan_next','mutbuf','u64','u64','u64','u64')
 jump('scan',w,n,f,add(i,c(1)),ch)
 w,n,f,ch=block('scan_end','mutbuf','u64','u64','u64')
 branch(compare('eq',ch,c(0)),'cleanup',[w,n,c(11),c(0)],'outer',[w,n,f])
 w,n,code,i=block('cleanup','mutbuf','u64','u64','u64')
 branch(compare('lt',i,n),'clear',[w,n,code,i],'done',[code])
 w,n,code,i=block('clear','mutbuf','u64','u64','u64')
 put(w,count(i),c(0));jump('cleanup',w,n,code,add(i,c(1)))
 code,=block('done','u64');ret(code)
 return 'fn f16(v0:mutbuf) -> (u64) effects(read,write,trap) entry(b0)\n'+'\n'.join(lines)+'\nend\n'
def source():
 b=BASE.read_bytes();assert sha(b)==PIN
 text=b.decode();a=text.index('fn f16(');z=text.index('fn f17(',a)
 x=topology();out=text[:a]+x+text[z:]
 assert out[:a]==text[:a] and out[a+len(x):]==text[z:]
 return out.encode()
if __name__=='__main__':
 p=Path(sys.argv[1]);assert not p.exists();p.write_bytes(source());print(sha(source()))
