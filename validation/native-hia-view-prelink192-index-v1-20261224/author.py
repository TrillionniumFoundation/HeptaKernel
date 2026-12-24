#!/usr/bin/env python3
"""Separate neutral-only f15 hash index; exact full name equality on collisions."""
import hashlib,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
BASE=ROOT/'src/hia_view_prelink192_indegree.hepta'
PIN='7a52c75640a2af1e62a8b610a4d969162ded946bab4dc6accb49ce04ee0890d9'
def sha(b):return hashlib.sha256(b).hexdigest()
class Build:
 def __init__(self):self.lines=[];self.v=0;self.labels={'entry':'b0'}
 def fresh(self):
  v=f'v{self.v}';self.v+=1;return v
 def lbl(self,s):
  if s not in self.labels:self.labels[s]=f'b{len(self.labels)}'
  return self.labels[s]
 def block(self,label,*types):
  args=[self.fresh() for t in types];self.lines.append(f'block {self.lbl(label)}('+','.join(f'{a}:{t}' for a,t in zip(args,types))+')');return args
 def emit(self,t,op,*a,attr=''):
  x=self.fresh();self.lines.append(f'  {x}:{t} = {op}('+','.join(a)+')'+(' '+attr if attr else ''));return x
 def c(self,n):return self.emit('u64','const',attr='{"value":'+str(n)+'}')
 def op(self,o,a,b):return self.emit('u64','int.'+o+'.wrap',a,b)
 def add(self,a,b):return self.op('add',a,b)
 def cmp(self,o,a,b):return self.emit('bool','compare.'+o,a,b)
 def cast(self,t,a):return self.emit(t,'int.cast',a,attr='{"mode":"wrap"}')
 def call(self,f,*a):return self.emit('u64','call',*a,attr='{"function":"'+f+'"}')
 def get(self,w,a):return self.call('f3',w,a)
 def put(self,w,a,x):return self.call('f4',w,a,x)
 def uint(self,s,a,n):return self.call('f2',s,a,self.c(n))
 def byte(self,s,at):return self.cast('u64',self.emit('u8','buffer.load',s,self.cast('usize',at)))
 def store(self,w,a,x):self.lines.append('  _ = buffer.store('+','.join([w,self.cast('usize',a),self.cast('u8',x)])+')')
 def entry(self,w,i):return self.get(w,self.add(self.c(40960),self.op('mul',i,self.c(32))))
 def slot(self,i):return self.add(self.c(112736),self.op('mul',i,self.c(8)))
 def mask(self,x):return self.emit('u64','bit.and',x,self.c(2047))
 def jump(self,l,*a):self.lines.append('  jump '+self.lbl(l)+'('+','.join(a)+')')
 def branch(self,x,l,a,m,b):self.lines.append('  branch '+x+' '+self.lbl(l)+'('+','.join(a)+') '+self.lbl(m)+'('+','.join(b)+')')
 def ret(self,x):self.lines.append('  ret('+x+')')
 def done(self,sig):return sig+' effects(read,write,trap) entry(b0)\n'+'\n'.join(self.lines)+'\nend\n'
def find_slot():
 b=Build();s,w,first=b.block('entry','readbuf','mutbuf','u64')
 n=b.uint(s,b.add(first,b.c(8)),8);at=b.add(first,b.c(168));b.jump('hash',s,w,first,at,n,b.c(0),b.c(0))
 s,w,first,at,n,i,h=b.block('hash','readbuf','mutbuf','u64','u64','u64','u64','u64')
 b.branch(b.cmp('lt',i,n),'acc',[s,w,first,at,n,i,h],'probe',[s,w,first,b.mask(h)])
 s,w,first,at,n,i,h=b.block('acc','readbuf','mutbuf','u64','u64','u64','u64','u64')
 x=b.byte(s,b.add(at,i));h=b.add(b.op('mul',h,b.c(131)),x);b.jump('hash',s,w,first,at,n,b.add(i,b.c(1)),h)
 s,w,first,i=b.block('probe','readbuf','mutbuf','u64','u64');at=b.slot(i);x=b.get(w,at)
 b.branch(b.cmp('eq',x,b.c(0)),'ret',[at],'equal',[s,w,first,i,at,x])
 s,w,first,i,at,x=b.block('equal','readbuf','mutbuf','u64','u64','u64','u64')
 second=b.entry(w,b.op('sub',b.mask(x),b.c(1)));z=b.call('f13',s,first,second)
 b.branch(b.cmp('eq',z,b.c(1)),'ret',[at],'probe',[s,w,first,b.mask(b.add(i,b.c(1)))])
 at,=b.block('ret','u64');b.ret(at)
 return b.done('fn f19(v0:readbuf,v1:mutbuf,v2:u64) -> (u64)')
def resolve():
 b=Build();s,w=b.block('entry','readbuf','mutbuf');n=b.get(w,b.c(0));cnt=b.get(w,b.c(16))
 b.jump('index',s,w,n,cnt,b.c(0))
 s,w,n,cnt,i=b.block('index','readbuf','mutbuf','u64','u64','u64')
 b.branch(b.cmp('lt',i,n),'index_record',[s,w,n,cnt,i],'resolve',[s,w,n,cnt,b.c(0)])
 s,w,n,cnt,i=b.block('index_record','readbuf','mutbuf','u64','u64','u64')
 first=b.entry(w,i);kind=b.uint(s,first,8)
 b.branch(b.cmp('eq',kind,b.c(2)),'index_export',[s,w,n,cnt,i,first],'index_next',[s,w,n,cnt,i])
 s,w,n,cnt,i,first=b.block('index_export','readbuf','mutbuf','u64','u64','u64','u64')
 at=b.call('f19',s,w,first);x=b.get(w,at)
 b.branch(b.cmp('eq',x,b.c(0)),'index_new',[s,w,n,cnt,i,at],'index_dup',[s,w,n,cnt,i,at,x])
 s,w,n,cnt,i,at=b.block('index_new','readbuf','mutbuf','u64','u64','u64','u64')
 b.put(w,at,b.add(i,b.c(1)));b.jump('index_next',s,w,n,cnt,i)
 s,w,n,cnt,i,at,x=b.block('index_dup','readbuf','mutbuf','u64','u64','u64','u64','u64')
 b.put(w,at,b.add(b.mask(x),b.c(2048)));b.jump('index_next',s,w,n,cnt,i)
 s,w,n,cnt,i=b.block('index_next','readbuf','mutbuf','u64','u64','u64');b.jump('index',s,w,n,cnt,b.add(i,b.c(1)))
 s,w,n,cnt,i=b.block('resolve','readbuf','mutbuf','u64','u64','u64')
 b.branch(b.cmp('lt',i,n),'lookup',[s,w,n,cnt,i],'cleanup',[w,b.c(0),b.c(0)])
 s,w,n,cnt,i=b.block('lookup','readbuf','mutbuf','u64','u64','u64')
 first=b.entry(w,i);at=b.call('f19',s,w,first);x=b.get(w,at)
 b.branch(b.cmp('lt',x,b.c(2048)),'kind',[s,w,n,cnt,i,first,x],'cleanup',[w,b.c(9),b.c(0)])
 s,w,n,cnt,i,first,x=b.block('kind','readbuf','mutbuf','u64','u64','u64','u64','u64')
 k=b.uint(s,first,8)
 b.branch(b.cmp('eq',k,b.c(1)),'missing',[s,w,n,cnt,i,first,x],'next',[s,w,n,cnt,i])
 s,w,n,cnt,i,first,x=b.block('missing','readbuf','mutbuf','u64','u64','u64','u64','u64')
 b.branch(b.cmp('eq',x,b.c(0)),'cleanup',[w,b.c(10),b.c(0)],'signature',[s,w,n,cnt,i,first,x])
 s,w,n,cnt,i,first,x=b.block('signature','readbuf','mutbuf','u64','u64','u64','u64','u64')
 second=b.entry(w,b.op('sub',x,b.c(1)));ok=b.call('f14',s,first,second)
 b.branch(b.cmp('eq',ok,b.c(0)),'cleanup',[w,b.c(8),b.c(0)],'bind',[s,w,n,cnt,i,x])
 s,w,n,cnt,i,x=b.block('bind','readbuf','mutbuf','u64','u64','u64','u64')
 off=b.op('mul',i,b.c(32));b.put(w,b.add(b.c(40976),off),x)
 def triple(index):
  v=b.get(w,b.add(b.c(40968),b.op('mul',index,b.c(32))))
  return b.emit('u64','int.shr.checked',b.op('sub',v,b.c(256)),b.c(6))
 a=triple(i);c=triple(b.op('sub',x,b.c(1)))
 b.jump('row_loop',s,w,n,cnt,i,a,c,b.c(0))
 s,w,n,cnt,i,a,c,j=b.block('row_loop','readbuf','mutbuf','u64','u64','u64','u64','u64','u64')
 b.branch(b.cmp('lt',j,cnt),'row_check',[s,w,n,cnt,i,a,c,j],'next',[s,w,n,cnt,i])
 s,w,n,cnt,i,a,c,j=b.block('row_check','readbuf','mutbuf','u64','u64','u64','u64','u64','u64')
 b.branch(b.cmp('eq',a,b.op('mul',j,b.c(3))),'col_loop',[s,w,n,cnt,i,a,c,j,b.c(0)],'row_next',[s,w,n,cnt,i,a,c,j])
 s,w,n,cnt,i,a,c,j,k=b.block('col_loop','readbuf','mutbuf','u64','u64','u64','u64','u64','u64','u64')
 b.branch(b.cmp('lt',k,cnt),'col_check',[s,w,n,cnt,i,a,c,j,k],'row_next',[s,w,n,cnt,i,a,c,j])
 s,w,n,cnt,i,a,c,j,k=b.block('col_check','readbuf','mutbuf','u64','u64','u64','u64','u64','u64','u64')
 b.branch(b.cmp('eq',c,b.op('mul',k,b.c(3))),'store',[s,w,n,cnt,i,a,c,j,k],'col_next',[s,w,n,cnt,i,a,c,j,k])
 s,w,n,cnt,i,a,c,j,k=b.block('store','readbuf','mutbuf','u64','u64','u64','u64','u64','u64','u64')
 b.store(w,b.add(b.add(b.c(73728),b.op('mul',j,b.c(192))),k),b.c(1))
 b.jump('col_next',s,w,n,cnt,i,a,c,j,k)
 s,w,n,cnt,i,a,c,j,k=b.block('col_next','readbuf','mutbuf','u64','u64','u64','u64','u64','u64','u64')
 b.jump('col_loop',s,w,n,cnt,i,a,c,j,b.add(k,b.c(1)))
 s,w,n,cnt,i,a,c,j=b.block('row_next','readbuf','mutbuf','u64','u64','u64','u64','u64','u64')
 b.jump('row_loop',s,w,n,cnt,i,a,c,b.add(j,b.c(1)))
 s,w,n,cnt,i=b.block('next','readbuf','mutbuf','u64','u64','u64');b.jump('resolve',s,w,n,cnt,b.add(i,b.c(1)))
 w,code,i=b.block('cleanup','mutbuf','u64','u64')
 b.branch(b.cmp('lt',i,b.c(2048)),'clear',[w,code,i],'ret',[code])
 w,code,i=b.block('clear','mutbuf','u64','u64');b.put(w,b.slot(i),b.c(0));b.jump('cleanup',w,code,b.add(i,b.c(1)))
 code,=b.block('ret','u64');b.ret(code)
 return b.done('fn f15(v0:readbuf,v1:mutbuf) -> (u64)')
def source():
 raw=BASE.read_bytes();assert sha(raw)==PIN
 text=raw.decode();a=text.index('fn f15(');z=text.index('fn f16(',a);rep=resolve();out=text[:a]+rep+text[z:]+find_slot()
 assert out[:a]==text[:a] and out[a+len(rep):a+len(rep)+len(text[z:])]==text[z:]
 return out.encode()
if __name__=='__main__':
 p=Path(sys.argv[1]);assert not p.exists();p.write_bytes(source());print(sha(source()))
