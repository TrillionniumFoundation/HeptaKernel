#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive initial-domain physical transfer without legacy owner relabelling.

The original shape/mode/plan/byte-copy functions remain intact except the
versioned plan magic, the exact initial roles and explicit dynamic rejection.
The new protected context and root checks bind the actual HKDDOM01 and
HKDVMC01/HKDVMS01 records and original physical PTEs.
"""
from pathlib import Path
import hashlib,re,sys
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'src/disk_init_usercopy_transfer.hepta'
OUTPUT=ROOT/'src/default_task_domain_usercopy_transfer_initial_v1.hepta'
def magic(x):return int.from_bytes(x.encode(),'little')
def once(s,x,y):assert s.count(x)==1,x;return s.replace(x,y,1)
def split(s):
    rows=re.findall(r'^fn ([A-Za-z0-9_]+)\([^\n]*\n.*?^end\n',s,re.M|re.S)
    bodies={n:re.search(r'^fn '+n+r'\([^\n]*\n.*?^end\n',s,re.M|re.S).group() for n in rows}
    assert len(rows)==len(bodies);return rows,bodies
class Code:
    def __init__(self,name,args,types='bool',effects='privilege,read,trap'):
        self.name=name;self.head=f'fn {name}({args}) -> ({types}) effects({effects}) entry(start)\nblock start({args})\n'
        self.rows=[];self.i=0
    def v(self,op,t='u64'):
        self.i+=1;name='d'+str(self.i);self.rows.append(f'  {name}:{t} = {op}\n');return name
    def c(self,n):return self.v(f'const() {{"value":{n}}}')
    def load(self,base,offset):return self.call('av_load64',base,self.c(offset) if isinstance(offset,int) else offset)
    def call(self,fn,*args,t='u64'):return self.v('call('+','.join(args)+') {"function":"'+fn+'"}',t)
    def op(self,op,*args,t='u64'):return self.v(op+'('+','.join(args)+')',t)
    def eq(self,a,b):return self.op('compare.eq',a,self.c(b) if isinstance(b,int) else b,t='bool')
    def le(self,a,b):return self.op('compare.le',a,b,t='bool')
    def land(self,checks):
        assert checks
        x=checks[0]
        for y in checks[1:]:x=self.op('bool.and',x,y,t='bool')
        return x
    def ret(self,v):return self.head+''.join(self.rows)+f'  ret({v})\nend\n'
    def branch(self,v,a,b):return self.head+''.join(self.rows)+f'  branch {v} {a} {b}\n'
def dt_header():
    c=Code('dt_header','owners:u64,root:u64,endv:u64,copy:u64,guard:u64,slot:u64')
    add=lambda a,n:c.op('int.add.wrap',a,c.c(n))
    domain=lambda i:c.load('owners',40960+i)
    exp=[magic('HKDVMC01'),1,1048576,'endv','root',add('root',4096),add('root',8192),
         add('root',16384),'owners',40960,add('owners',32768),add('owners',36864),1075838976,64,
         domain(24),domain(32),add('owners',40960),16384,add('owners',4096),4640,4096,544,4096,
         'slot','copy','guard',24704,122880,domain(40),domain(48),domain(64),0]
    checks=[c.eq(c.load('owners',i*8),v) for i,v in enumerate(exp)]
    return c.ret(c.land(checks))
def dt_state():
    c=Code('dt_state','owners:u64,slot:u64')
    domain=lambda i:c.load('owners',40960+i)
    exp=[magic('HKDVMS01'),1,1,0,domain(40),domain(48),0,domain(64),0,0,0,0,0,0,0,0]
    checks=[c.eq(c.load('owners',256+i*8),v) for i,v in enumerate(exp)]
    checks += [c.eq(domain(i),v) for i,v in ((0,magic('HKDDOM01')),(8,1),(16,'slot'),(88,6),(96,4096),(104,2),(112,6),(120,0))]
    checks += [c.eq(c.load('owners',8192),magic('HKVM0001')),c.eq(c.load('owners',8200),1),c.eq(c.load('owners',8208),1)]
    a=c.eq('slot',0);low=c.v(f'select({a},{c.c(12587008)},{c.c(33554432)})');high=c.v(f'select({a},{c.c(33554432)},{c.c(67108864)})')
    checks += [c.eq(domain(24),low),c.eq(domain(32),high)]
    for start,count in ((8224,64),(32768,512),(36864,512)):
        checks.append(c.call('dt_zero','owners',c.c(start),c.c(count),t='bool'))
    return c.ret(c.land(checks))
def dt_geometry():
    c=Code('dt_geometry','plan:u64,owners:u64,stage:u64,root:u64,endv:u64,copy:u64,guard:u64,slot:u64')
    checks=[c.eq(c.load('owners',57344),1),c.eq(c.load('owners',57352),1048576),
            c.eq(c.load('owners',57392),'owners'),c.le('slot',c.c(1)),
            c.eq(c.op('bit.and','endv',c.c(4095)),0),c.le('endv',c.c(6152192))]
    regions=[('plan',192,7),('owners',65600,4095),('stage',4096,3),('root',24576,4095),('copy',8192,4095),('guard',4096,4095)]
    for name,n,mask in regions:
        checks += [c.call('av_numeric',name,c.c(n),c.c(mask),t='bool'),c.le(c.op('int.add.wrap',name,c.c(n)),'endv')]
    for i,(x,xn,_) in enumerate(regions):
        for y,yn,_ in regions[i+1:]:checks.append(c.call('av_disjoint',x,c.c(xn),y,c.c(yn),t='bool'))
    checks.append(c.le(c.c(4194304),'root'))
    checks += [c.call('dt_header','owners','root','endv','copy','guard','slot',t='bool'),
               c.call('dt_state','owners','slot',t='bool')]
    return c.ret(c.land(checks))
def dt_actual():
    c=Code('dt_actual','plan:u64,owners:u64,stage:u64,root:u64')
    # This function is entered only after complete resident numeric checks
    # and an actual CR3 equality check.
    checks=[]
    for parent,offset,child,flags in ((0,0,4096,7),(0,2048,4096,3),(4096,0,8192,7),
            (4096,8,16384,7),(8192,24,12288,7),(16384,0,20480,7)):
        p='root' if not parent else c.op('int.add.wrap','root',c.c(parent))
        e=c.op('bit.or',c.op('int.add.wrap','root',c.c(child)),c.c(flags))
        checks.append(c.call('av_parent',p,c.c(offset),e,t='bool'))
    userpd=c.op('int.add.wrap','root',c.c(16384))
    checks.append(c.eq(c.load(userpd,8),0)) # No anonymous bank installed.
    for name,n in (('plan',192),('owners',65600),('stage',4096),('root',24576)):
        checks.extend([c.call('ut_identity','root',name,t='bool'),
            c.call('ut_identity','root',c.op('int.add.wrap',name,c.c(n-1)),t='bool')])
    return c.ret(c.land(checks))
def context():
    c=Code('ut_context','plan:u64,owners:u64,stage:u64')
    root,end,copy,guard,slot=[c.load('owners',offset) for offset in (57368,57360,57376,57384,57400)]
    okay=c.call('dt_geometry','plan','owners','stage',root,end,copy,guard,slot,t='bool')
    return c.branch(okay,f'active(plan,owners,stage,{root})','no()')+'''block active(p:u64,o:u64,s:u64,r:u64)
  current:u64 = x86.cr3.read()
  matches:bool = compare.eq(current,r)
  branch matches actual(p,o,s,r) no()
block actual(ap:u64,ao:u64,ast:u64,ar:u64)
  checked:bool = call(ap,ao,ast,ar) {"function":"dt_actual"}
  ret(checked)
block no()
  refused:bool = const() {"value":false}
  ret(refused)
end
'''
ZERO='''fn dt_zero(base:u64,offset:u64,count:u64) -> (bool) effects(privilege,read,trap) entry(start)
block start(base:u64,offset:u64,count:u64)
  zero:u64 = const() {"value":0}
  jump loop(base,offset,count,zero)
block loop(b:u64,o:u64,n:u64,i:u64)
  more:bool = compare.lt(i,n)
  branch more read(b,o,n,i) yes()
block read(rb:u64,ro:u64,rn:u64,ri:u64)
  scale:u64 = const() {"value":8}
  delta:u64 = int.mul.wrap(ri,scale)
  position:u64 = int.add.wrap(ro,delta)
  seen:u64 = call(rb,position) {"function":"av_load64"}
  rz:u64 = const() {"value":0}
  empty:bool = compare.eq(seen,rz)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ri,one)
  branch empty loop(rb,ro,rn,next) no()
block yes()
  y:bool = const() {"value":true}
  ret(y)
block no()
  refused:bool = const() {"value":false}
  ret(refused)
end
'''
def frame_window():
    c=Code('dt_frame_window','owners:u64,frame:u64')
    slot=c.load('owners',57400);zero=c.eq(slot,0)
    low=c.v(f'select({zero},{c.c(12587008)},{c.c(33554432)})')
    high=c.v(f'select({zero},{c.c(33554432)},{c.c(67108864)})')
    return c.ret(c.land([c.le(low,'frame'),c.op('compare.lt','frame',high,t='bool')]))
def derive():
    raw=BASE.read_text();assert hashlib.sha256(raw.encode()).hexdigest()=='b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff';order,b=split(raw);assert len(order)==16
    # Refuse anonymous plans rather than silently using legacy authority.
    b['ut_plan']=once(b['ut_plan'],'3544386028025760584',str(magic('HKDCP001')))
    b['ut_context']=context()
    old=b['ut_segment'];start=old.index('block anonymous(');end=old.index('block no()',start)
    s=old[:start]+old[end:]
    s=once(s,'branch ut_v497 initial(ro,rr,rv,rp,re) anonymous(ro,rr,rv,rp,re)','branch ut_v497 initial(ro,rr,rv,rp,re) no()')
    s=once(s,'{"value":53440}','{"value":41088}')
    s=once(s,'ut_v506:u64 = const() {"value":1}','ut_v506:u64 = const() {"value":0}')
    s=once(s,'  ret(ut_v540)','  domain_frame:bool = call(co,cp) {"function":"dt_frame_window"}\n  final:bool = bool.and(ut_v540,domain_frame)\n  ret(final)')
    b['ut_segment']=s
    s=b['ut_initial_index']
    s=once(s,'ut_v593:u64 = const() {"value":1}','ut_v593:u64 = const() {"value":0}')
    s=once(s,'ut_v596:u64 = const() {"value":0}','ut_v596:u64 = const() {"value":1}')
    b['ut_initial_index']=s
    b['f0']=once(b['f0'],'  branch ut_v58 transfer(tp,ts) stale()','''  root_at:u64 = const() {"value":32}
  bound_root:u64 = call(to,root_at) {"function":"av_load64"}
  active_root:u64 = x86.cr3.read()
  same_root:bool = compare.eq(bound_root,active_root)
  stable_root:bool = bool.and(ut_v58,same_root)
  branch stable_root transfer(tp,ts) stale()''')
    header=raw[:raw.index('fn f0(')]
    return (header+''.join(b[n] for n in order)+dt_header()+dt_state()+dt_geometry()+dt_actual()+ZERO+frame_window()).encode()
if __name__=='__main__':
    raw=derive()
    if '--check' in sys.argv:assert OUTPUT.read_bytes()==raw
    else:OUTPUT.write_bytes(raw)
