#!/usr/bin/env python3
"""Same-ABI bounded neutral ELF32 shape alternate: independent phase passes; no loader."""
import argparse,hashlib
from pathlib import Path
P=Path(__file__).resolve().parents[1]/'src/hia_neutral_elf32_section_shape_stack_alt_v1.hepta'
N='native_hia_neutral_elf32_section_shape_v1'
class G:
 def __init__(self):self.lines=['hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf',f'exports({N})'];self.i=0
 def line(self,s):self.lines.append(s)
 def fn(self,n,args,r='bool'):
  self.line(f'fn {n}({args}) -> ({r}) effects(read,trap) entry(start)')
  self.block('start',args)
 def block(self,n,args=''):self.line(f'block {n}({args})')
 def v(self,t,op):self.i+=1;n=f'v{self.i}';self.line(f'  {n}:{t} = {op}');return n
 def c(self,x,t='u64'):return self.v(t,'const() {"value":'+('true' if x else 'false')+'}' if t=='bool' else 'const() {"value":'+str(x)+'}')
 def r(self,b,p):return self.v('u64',f'call({b},{p}) {{"function":"read4"}}')
 def byte(self,b,p):return self.v('u64',f'int.cast({self.v("u8",f"buffer.load({b},{self.v('usize',f'int.cast({p}) {{\"mode\":\"wrap\"}}')})")}) {{"mode":"wrap"}}')
 def op(self,k,a,b,t='u64'):return self.v(t,f'{k}({a},{b})')
 def cmp(self,k,a,b):return self.op('compare.'+k,a,b,'bool')
 def add(self,a,b):return self.op('int.add.wrap',a,b)
 def mul(self,a,b):return self.op('int.mul.wrap',a,b)
 def bit(self,a,b):return self.op('bit.and',a,b)
 def shift(self,a,b):return self.op('int.shr.checked',a,b)
 def eq(self,a,b):return self.cmp('eq',a,b)
 def le(self,a,b):return self.cmp('le',a,b)
 def lt(self,a,b):return self.cmp('lt',a,b)
 def AND(self,*xs):
  a=xs[0]
  for x in xs[1:]:a=self.op('bool.and',a,x,'bool')
  return a
 def OR(self,*xs):
  a=xs[0]
  for x in xs[1:]:a=self.op('bool.or',a,x,'bool')
  return a
 def NOT(self,a):return self.v('bool',f'bool.not({a})')
 def call(self,n,*args,t='bool'):return self.v(t,f'call({",".join(args)}) {{"function":"{n}"}}')
 def jump(self,n,*args):self.line(f'  jump {n}({",".join(args)})')
 def br(self,b,yes,no):self.line(f'  branch {b} {yes} {no}')
 def ret(self,r):self.line(f'  ret({r})')
 def end(self):self.line('end')
 def field(self,b,base,delta):return self.r(b,self.add(base,self.c(delta)))
 def len(self,b):return self.v('u64',f'int.cast({self.v("usize",f"buffer.len({b})")}) {{"mode":"wrap"}}')
 def bad(self,t='bool'):self.block('bad');self.ret(self.c(0,t));self.end()
g=G()
# All shape passes are called from the entry, not composed through nested
# per-section helper frames. Geometry completes before any value payload byte read.
g.fn(N,'b:readbuf','u64');l=g.len('b');g.br(g.AND(g.le(g.c(52),l),g.le(l,g.c(2048))),'header(b)','bad()')
g.block('header','hb:readbuf');g.br(g.call('header_fixed','hb'),'decode(hb)','bad()')
g.block('decode','db:readbuf');t=g.r('db',g.c(32));z=g.r('db',g.c(48));n=g.bit(z,g.c(65535));s=g.shift(z,g.c(16));g.br(g.call('table_bounds','db',t,n,s),f'geometry(db,{t},{n},{s})','bad()')
g.block('geometry','gb:readbuf,gt:u64,gn:u64,gs:u64');q=g.AND(g.call('null_record','gb','gt'),g.call('geometry_pass','gb','gt','gn'));g.br(q,'shape(gb,gt,gn,gs)','bad()')
g.block('shape','sb:readbuf,st:u64,sn:u64,ss:u64');q=g.AND(g.call('names_pass','sb','st','sn','ss'),g.call('type_pass','sb','st','sn'),g.call('string_pass','sb','st','sn'),g.call('symbol_pass','sb','st','sn'),g.call('rel_pass','sb','st','sn'),g.call('pair_pass','sb','st','sn'));g.br(q,'yes()','bad()');g.block('yes');g.ret(g.c(1));g.bad('u64')
# Exact baseline functions with renumbered SSA names (same text per function).
orig=P.with_name('hia_neutral_elf32_section_shape_v1.hepta').read_bytes();assert hashlib.sha256(orig).hexdigest()=='9ab6d9a779183f47403661ba2341c26824a0c23dbf199e6b1b7c8a03f55c8d94'
for name in ('read4','header_fixed','table_bounds','null_record'):
 text=orig.decode().split('fn '+name+'(',1)[1].split('\nend\n',1)[0]
 g.line('fn '+name+'('+text+'\nend')
# Each pass has one loop and uses only direct read4, no nested per-section validation.
def start(name):
 g.fn(name,'b:readbuf,t:u64,n:u64');g.jump('loop','b','t','n',g.c(1))
 g.block('loop','lb:readbuf,lt:u64,ln:u64,li:u64')
 return g.add('lt',g.mul('li',g.c(40)))
def finish(q,b='lb',t='lt',n='ln',i='li'):
 j=g.add(i,g.c(1));g.br(q,f'next({b},{t},{n},{j})','bad()')
 g.block('next','xb:readbuf,xt:u64,xn:u64,xi:u64');g.br(g.lt('xi','xn'),'loop(xb,xt,xn,xi)','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
base=start('geometry_pass');p=g.field('lb',base,16);z=g.field('lb',base,20);a=g.field('lb',base,32);addr=g.field('lb',base,12);e=g.add(p,z);end=g.add('lt',g.mul('ln',g.c(40)));minus=g.op('int.sub.wrap',a,g.c(1));gooda=g.OR(g.eq(a,g.c(0)),g.AND(g.le(a,g.c(64)),g.eq(g.bit(a,minus),g.c(0)),g.eq(g.bit(p,minus),g.c(0))));finish(g.AND(g.eq(addr,g.c(0)),g.le(g.c(52),p),g.le(e,g.len('lb')),gooda,g.OR(g.eq(z,g.c(0)),g.le(e,'lt'),g.le(end,p))))
g.fn('names_pass','b:readbuf,t:u64,n:u64,s:u64');base=g.add('t',g.mul('s',g.c(40)));ty=g.field('b',base,4);z=g.field('b',base,20);g.br(g.AND(g.eq(ty,g.c(3)),g.le(g.c(2),z)),f'begin(b,t,n,{z})','bad()')
g.block('begin','bb:readbuf,bt:u64,bn:u64,bz:u64');g.jump('loop','bb','bt','bn','bz',g.c(1))
g.block('loop','lb:readbuf,lt:u64,ln:u64,lz:u64,li:u64');nm=g.field('lb',g.add('lt',g.mul('li',g.c(40))),0);j=g.add('li',g.c(1));g.br(g.AND(g.le(g.c(1),nm),g.lt(nm,'lz')),f'next(lb,lt,ln,lz,{j})','bad()');g.block('next','nb:readbuf,nt:u64,nn:u64,nz:u64,ni:u64');g.br(g.lt('ni','nn'),'loop(nb,nt,nn,nz,ni)','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
base=start('type_pass');ty=g.field('lb',base,4);f=g.field('lb',base,8);link=g.field('lb',base,24);info=g.field('lb',base,28);ent=g.field('lb',base,36);zero=g.c(0);plain=g.eq(g.op('bit.or',g.op('bit.or',link,info),ent),zero)
prog=g.AND(g.eq(ty,g.c(1)),g.le(f,g.c(7)),g.NOT(g.eq(g.bit(f,g.c(5)),g.c(5))),plain)
others=g.AND(g.eq(f,zero),g.OR(g.AND(g.eq(ty,g.c(3)),plain),g.eq(ty,g.c(2)),g.eq(ty,g.c(9))));finish(g.OR(prog,others))
base=start('string_pass');ty=g.field('lb',base,4);g.br(g.eq(ty,g.c(3)),f'str(lb,lt,ln,li,{base})','again(lb,lt,ln,li)')
g.block('str','sb:readbuf,st:u64,sn:u64,si:u64,sbase:u64');p=g.field('sb','sbase',16);z=g.field('sb','sbase',20);g.br(g.le(g.c(1),z),f'bytes(sb,st,sn,si,{p},{g.add(p,z)})','bad()')
g.block('bytes','bb:readbuf,bt:u64,bn:u64,bi:u64,bp:u64,be:u64');ok=g.AND(g.eq(g.byte('bb','bp'),g.c(0)),g.eq(g.byte('bb',g.op('int.sub.wrap','be',g.c(1))),g.c(0)));g.br(ok,'again(bb,bt,bn,bi)','bad()')
g.block('again','ab:readbuf,at:u64,an:u64,ai:u64');finish(g.c(1,'bool'),'ab','at','an','ai')
base=start('symbol_pass');ty=g.field('lb',base,4);g.br(g.eq(ty,g.c(2)),f'sym(lb,lt,ln,li,{base})','again(lb,lt,ln,li)')
g.block('sym','sb:readbuf,st:u64,sn:u64,si:u64,sbase:u64');link=g.field('sb','sbase',24);info=g.field('sb','sbase',28);z=g.field('sb','sbase',20);ent=g.field('sb','sbase',36);q=g.AND(g.le(g.c(1),link),g.lt(link,'sn'),g.eq(ent,g.c(16)),g.eq(g.bit(z,g.c(15)),g.c(0)),g.le(info,g.shift(z,g.c(4))));g.br(q,f'check(sb,st,sn,si,{link})','bad()')
g.block('check','cb:readbuf,ct:u64,cn:u64,ci:u64,cl:u64');q=g.eq(g.field('cb',g.add('ct',g.mul('cl',g.c(40))),4),g.c(3));g.br(q,'again(cb,ct,cn,ci)','bad()')
g.block('again','ab:readbuf,at:u64,an:u64,ai:u64');finish(g.c(1,'bool'),'ab','at','an','ai')
base=start('rel_pass');ty=g.field('lb',base,4);g.br(g.eq(ty,g.c(9)),f'rel(lb,lt,ln,li,{base})','again(lb,lt,ln,li)')
g.block('rel','rb:readbuf,rt:u64,rn:u64,ri:u64,rbase:u64');link=g.field('rb','rbase',24);info=g.field('rb','rbase',28);z=g.field('rb','rbase',20);ent=g.field('rb','rbase',36);q=g.AND(g.le(g.c(1),link),g.lt(link,'rn'),g.le(g.c(1),info),g.lt(info,'rn'),g.eq(ent,g.c(8)),g.eq(g.bit(z,g.c(7)),g.c(0)));g.br(q,f'check(rb,rt,rn,ri,{link},{info})','bad()')
g.block('check','cb:readbuf,ct:u64,cn:u64,ci:u64,cl:u64,cf:u64');q=g.AND(g.eq(g.field('cb',g.add('ct',g.mul('cl',g.c(40))),4),g.c(2)),g.eq(g.field('cb',g.add('ct',g.mul('cf',g.c(40))),4),g.c(1)));g.br(q,'again(cb,ct,cn,ci)','bad()')
g.block('again','ab:readbuf,at:u64,an:u64,ai:u64');finish(g.c(1,'bool'),'ab','at','an','ai')
# Pairwise pass iterates unordered pairs, no extra call frame.
g.fn('pair_pass','b:readbuf,t:u64,n:u64');g.br(g.lt(g.c(2),'n'),'begin(b,t,n)','yes()')
g.block('begin','bb:readbuf,bt:u64,bn:u64');g.jump('outer','bb','bt','bn',g.c(2))
g.block('outer','ob:readbuf,ot:u64,on:u64,oi:u64');base=g.add('ot',g.mul('oi',g.c(40)));p=g.field('ob',base,16);z=g.field('ob',base,20);e=g.add(p,z);g.br(g.eq(z,g.c(0)),'outer_next(ob,ot,on,oi)',f'inner(ob,ot,on,oi,{p},{e},{g.c(1)})')
g.block('inner','ib:readbuf,it:u64,inn:u64,ii:u64,ip:u64,ie:u64,ij:u64');base=g.add('it',g.mul('ij',g.c(40)));p=g.field('ib',base,16);z=g.field('ib',base,20);e=g.add(p,z);ok=g.OR(g.eq(z,g.c(0)),g.le(e,'ip'),g.le('ie',p));j=g.add('ij',g.c(1));g.br(ok,f'inner_next(ib,it,inn,ii,ip,ie,{j})','bad()')
g.block('inner_next','nb:readbuf,nt:u64,nn:u64,ni:u64,np:u64,ne:u64,nj:u64');g.br(g.lt('nj','ni'),'inner(nb,nt,nn,ni,np,ne,nj)','outer_next(nb,nt,nn,ni)')
g.block('outer_next','xb:readbuf,xt:u64,xn:u64,xi:u64');j=g.add('xi',g.c(1));g.br(g.lt(j,'xn'),f'outer(xb,xt,xn,{j})','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
raw=('\n'.join(g.lines)+'\n').encode()
ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
if a.check:assert P.read_bytes()==raw
else:P.write_bytes(raw)
print(hashlib.sha256(raw).hexdigest())
