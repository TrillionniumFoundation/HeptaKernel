#!/usr/bin/env python3
"""Bounded anonymous ELF32 ET_REL metadata shape only; no loader or payload execution."""
import argparse,hashlib
from pathlib import Path
P=Path(__file__).resolve().parents[1]/'src/hia_neutral_elf32_section_shape_v1.hepta'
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
# Expand the public flow in small, nonrecursive helper frames.
g.fn(N,'b:readbuf','u64');l=g.len('b');safe=g.AND(g.le(g.c(52),l),g.le(l,g.c(2048)));g.br(safe,'header(b)','bad()')
g.block('header','hb:readbuf');h=g.call('header_fixed','hb');g.br(h,'decode(hb)','bad()')
g.block('decode','db:readbuf');t=g.r('db',g.c(32));z=g.r('db',g.c(48));n=g.bit(z,g.c(65535));s=g.shift(z,g.c(16));valid=g.call('table_bounds','db',t,n,s);g.br(valid,f'body(db,{t},{n},{s})','bad()')
g.block('body','bb:readbuf,bt:u64,bn:u64,bs:u64');ok=g.call('shape','bb','bt','bn','bs');g.br(ok,'yes()','bad()');g.block('yes');g.ret(g.c(1));g.bad('u64')
# Four bytes only: caller has already established the containing view.
g.fn('read4','b:readbuf,p:u64','u64');g.jump('loop','b','p',g.c(0),g.c(0))
g.block('loop','lb:readbuf,lp:u64,li:u64,lv:u64');q=g.byte('lb',g.add('lp','li'));sh=g.mul('li',g.c(8));v=g.op('bit.or','lv',g.op('int.shl.checked',q,sh));j=g.add('li',g.c(1));g.br(g.lt(j,g.c(4)),f'loop(lb,lp,{j},{v})',f'done({v})');g.block('done','dv:u64');g.ret('dv');g.end()
g.fn('header_fixed','b:readbuf')
# ELF ident 16 bytes (ELFCLASS32, ELFDATA2LSB, EV_CURRENT, SYSV ABI), ET_REL/EM_386, EV_CURRENT, zero entry/phoff/flags, fixed widths.
fixed={0:0x464c457f,4:0x00010101,8:0,12:0,16:0x00030001,20:1,24:0,28:0,36:0,40:52,44:40<<16}
cs=[g.eq(g.r('b',g.c(k)),g.c(v)) for k,v in fixed.items()];g.ret(g.AND(*cs));g.end()
g.fn('table_bounds','b:readbuf,t:u64,n:u64,s:u64');e=g.add('t',g.mul('n',g.c(40)));q=g.AND(g.le(g.c(52),'t'),g.eq(g.bit('t',g.c(3)),g.c(0)),g.le(g.c(2),'n'),g.le('n',g.c(16)),g.le(g.c(1),'s'),g.lt('s','n'),g.le(e,g.len('b')));g.ret(q);g.end()
g.fn('null_record','b:readbuf,t:u64');g.jump('loop','b','t',g.c(0));g.block('loop','lb:readbuf,lt:u64,li:u64');x=g.r('lb',g.add('lt','li'));j=g.add('li',g.c(4));g.br(g.eq(x,g.c(0)),f'next(lb,lt,{j})','bad()');g.block('next','nb:readbuf,nt:u64,ni:u64');g.br(g.lt('ni',g.c(40)),'loop(nb,nt,ni)','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
g.fn('shape','b:readbuf,t:u64,n:u64,s:u64');q=g.call('null_record','b','t');g.br(q,'names(b,t,n,s)','bad()');g.block('names','nb:readbuf,nt:u64,nn:u64,ns:u64');q=g.call('names_shape','nb','nt','nn','ns');g.br(q,'begin(nb,nt,nn)','bad()');g.block('begin','bb:readbuf,bt:u64,bn:u64');g.jump('loop','bb','bt','bn',g.c(1));g.block('loop','lb:readbuf,lt:u64,ln:u64,li:u64');base=g.add('lt',g.mul('li',g.c(40)));end=g.add('lt',g.mul('ln',g.c(40)));q=g.call('geometry','lb',base,'lt',end);g.br(q,f'kinds(lb,lt,ln,li,{base})','bad()')
g.block('kinds','kb:readbuf,kt:u64,kn:u64,ki:u64,kbase:u64');q=g.call('kind','kb','kbase','kt','kn');g.br(q,'pair(kb,kt,kn,ki)','bad()');g.block('pair','pb:readbuf,pt:u64,pn:u64,pi:u64');q=g.call('pairwise','pb','pt','pi');g.br(q,'next(pb,pt,pn,pi)','bad()');g.block('next','xb:readbuf,xt:u64,xn:u64,xi:u64');j=g.add('xi',g.c(1));g.br(g.lt(j,'xn'),f'loop(xb,xt,xn,{j})','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
g.fn('geometry','b:readbuf,base:u64,t:u64,end:u64');p=g.field('b','base',16);z=g.field('b','base',20);a=g.field('b','base',32);addr=g.field('b','base',12);e=g.add(p,z);minus=g.op('int.sub.wrap',a,g.c(1));gooda=g.OR(g.eq(a,g.c(0)),g.AND(g.le(a,g.c(64)),g.eq(g.bit(a,minus),g.c(0)),g.eq(g.bit(p,minus),g.c(0))));good=g.AND(g.eq(addr,g.c(0)),g.le(g.c(52),p),g.le(e,g.len('b')),gooda,g.OR(g.eq(z,g.c(0)),g.le(e,'t'),g.le('end',p)));g.ret(good);g.end()
g.fn('kind','b:readbuf,base:u64,t:u64,n:u64');ty=g.field('b','base',4);flags=g.field('b','base',8);isprog=g.eq(ty,g.c(1));g.br(isprog,f'prog(b,base,{flags})',f'nonprog(b,base,t,n,{ty},{flags})')
g.block('prog','pb:readbuf,pa:u64,pf:u64');ok=g.AND(g.le('pf',g.c(7)),g.NOT(g.eq(g.bit('pf',g.c(5)),g.c(5))),g.eq(g.field('pb','pa',24),g.c(0)),g.eq(g.field('pb','pa',28),g.c(0)),g.eq(g.field('pb','pa',36),g.c(0)));g.ret(ok)
g.block('nonprog','nb:readbuf,na:u64,nt:u64,nn:u64,ny:u64,nf:u64');g.br(g.eq('nf',g.c(0)),'type(nb,na,nt,nn,ny)','bad()')
g.block('type','tb:readbuf,ta:u64,tt:u64,tn:u64,tya:u64');g.br(g.eq('tya',g.c(3)),'str(tb,ta)','typed(tb,ta,tt,tn,tya)')
g.block('str','sb:readbuf,sa:u64');g.ret(g.call('string_record','sb','sa'))
g.block('typed','yb:readbuf,ya:u64,yt:u64,yn:u64,yy:u64');g.ret(g.call('linked_record','yb','ya','yt','yn','yy'));g.bad()
g.fn('string_record','b:readbuf,base:u64');z=g.field('b','base',20);p=g.field('b','base',16);e=g.add(p,z);ok=g.AND(g.le(g.c(1),z),g.le(g.c(52),p),g.le(e,g.len('b')),g.eq(g.field('b','base',24),g.c(0)),g.eq(g.field('b','base',28),g.c(0)),g.eq(g.field('b','base',36),g.c(0)));g.br(ok,f'bytes(b,{p},{e})','bad()');g.block('bytes','bb:readbuf,bp:u64,be:u64');g.ret(g.AND(g.eq(g.byte('bb','bp'),g.c(0)),g.eq(g.byte('bb',g.op('int.sub.wrap','be',g.c(1))),g.c(0))));g.bad()
g.fn('linked_record','b:readbuf,base:u64,t:u64,n:u64,ty:u64');ln=g.field('b','base',24);info=g.field('b','base',28);size=g.field('b','base',20);es=g.field('b','base',36);ok=g.AND(g.le(g.c(1),ln),g.lt(ln,'n'));g.br(ok,f'check(b,t,n,ty,{ln},{info},{size},{es})','bad()')
g.block('check','cb:readbuf,ct:u64,cn:u64,cy:u64,cl:u64,ci:u64,cz:u64,ce:u64');linked=g.field('cb',g.add('ct',g.mul('cl',g.c(40))),4);g.br(g.eq('cy',g.c(2)),f'sym({linked},ci,cz,ce)',f'rel(cb,ct,cn,cy,{linked},ci,cz,ce)')
g.block('sym','sy:u64,si:u64,sz:u64,se:u64');g.ret(g.AND(g.eq('sy',g.c(3)),g.eq('se',g.c(16)),g.eq(g.bit('sz',g.c(15)),g.c(0)),g.le('si',g.shift('sz',g.c(4)))))
g.block('rel','rb:readbuf,rt:u64,rn:u64,ry:u64,rl:u64,ri:u64,rz:u64,re:u64');ok=g.AND(g.eq('ry',g.c(9)),g.eq('rl',g.c(2)),g.eq('re',g.c(8)),g.eq(g.bit('rz',g.c(7)),g.c(0)),g.le(g.c(1),'ri'),g.lt('ri','rn'));g.br(ok,'target(rb,rt,ri)','bad()')
g.block('target','tb:readbuf,tt:u64,ti:u64');g.ret(g.eq(g.field('tb',g.add('tt',g.mul('ti',g.c(40))),4),g.c(1)));g.bad()
g.fn('names_shape','b:readbuf,t:u64,n:u64,s:u64');base=g.add('t',g.mul('s',g.c(40)));ty=g.field('b',base,4);z=g.field('b',base,20);ok=g.AND(g.eq(ty,g.c(3)),g.le(g.c(2),z),g.call('string_record','b',base));g.br(ok,f'begin(b,t,n,{z})','bad()')
g.block('begin','bb:readbuf,bt:u64,bn:u64,bz:u64');g.jump('loop','bb','bt','bn','bz',g.c(1))
g.block('loop','lb:readbuf,lt:u64,ln:u64,lz:u64,li:u64');name=g.field('lb',g.add('lt',g.mul('li',g.c(40))),0);j=g.add('li',g.c(1));g.br(g.AND(g.le(g.c(1),name),g.lt(name,'lz')),f'next(lb,lt,ln,lz,{j})','bad()');g.block('next','nb:readbuf,nt:u64,nn:u64,nz:u64,ni:u64');g.br(g.lt('ni','nn'),'loop(nb,nt,nn,nz,ni)','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
g.fn('pairwise','b:readbuf,t:u64,i:u64');base=g.add('t',g.mul('i',g.c(40)));p=g.field('b',base,16);z=g.field('b',base,20);g.br(g.OR(g.eq(z,g.c(0)),g.eq('i',g.c(1))),'yes()',f'loop(b,t,i,{p},{g.add(p,z)},{g.c(1)})')
g.block('loop','lb:readbuf,lt:u64,li:u64,lp:u64,le:u64,lj:u64');base=g.add('lt',g.mul('lj',g.c(40)));p=g.field('lb',base,16);z=g.field('lb',base,20);e=g.add(p,z);ok=g.OR(g.eq(z,g.c(0)),g.le(e,'lp'),g.le('le',p));j=g.add('lj',g.c(1));g.br(ok,f'next(lb,lt,li,lp,le,{j})','bad()')
g.block('next','nb:readbuf,nt:u64,ni:u64,np:u64,ne:u64,nj:u64');g.br(g.lt('nj','ni'),'loop(nb,nt,ni,np,ne,nj)','yes()');g.block('yes');g.ret(g.c(1,'bool'));g.bad()
raw=('\n'.join(g.lines)+'\n').encode()
ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
if a.check:assert P.read_bytes()==raw
else:P.write_bytes(raw)
print(hashlib.sha256(raw).hexdigest())
