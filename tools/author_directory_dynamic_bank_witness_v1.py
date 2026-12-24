#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary witness for versioned two-domain dynamic bank requalification.

This is a read-only relation, not a privilege grant or PTE publication.
"""
import hashlib,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUTPUT=ROOT/'src/directory_dynamic_bank_witness_v1.hepta'
LEASE=ROOT/'src/directory_workspace327_lease.hepta'
RETIRE=ROOT/'src/directory_workspace327_retirement.hepta'
TOTAL=352896
H,LC,LS,C0CFG,C1CFG,C0,C1,A0,A1,R0,R1,B0,B1=0,128,256,512,576,640,123520,246400,270976,295552,320128,344704,348800
MASK=(1<<64)-1
def magic(s):return int.from_bytes(s.encode(),'little')
def body(raw,n):return re.search(r'^fn '+n+r'\([^\n]*\n.*?^end\n',raw,re.M|re.S).group()
class Code:
    def __init__(self,name,args,result='bool',effects='read,trap'):
        self.head=f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)\nblock start({args})\n'
        self.rows=[];self.i=0
    def v(self,op,t='u64'):
        self.i+=1;n='w'+str(self.i);self.rows.append(f'  {n}:{t} = {op}\n');return n
    def c(self,n,t='u64'):return self.v(f'const() {{"value":{n}}}',t)
    def call(self,n,*args,t='u64'):return self.v('call('+','.join(args)+') {"function":"'+n+'"}',t)
    def op(self,n,*args,t='u64'):return self.v(n+'('+','.join(args)+')',t)
    def r(self,off,p='p'):return self.call('d327r_word',p,self.c(off) if isinstance(off,int) else off)
    def eq(self,a,b):return self.op('compare.eq',a,self.c(b) if isinstance(b,int) else b,t='bool')
    def le(self,a,b):return self.op('compare.le',a,b,t='bool')
    def ands(self,checks):
        assert checks;x=checks[0]
        for y in checks[1:]:x=self.op('bool.and',x,y,t='bool')
        return x
    def ret(self,x):return self.head+''.join(self.rows)+f'  ret({x})\nend\n'
    def branch(self,x,a,b):return self.head+''.join(self.rows)+f'  branch {x} {a} {b}\n'
def header():
    c=Code('dw_header','p:readbuf')
    token,slot=c.r(24),c.r(32);lc=lambda i:c.r(LC+8*i);ls=lambda i:c.r(LS+8*i)
    checks=[c.eq(c.r(i*8),v) for i,v in [(0,magic('HKDBW001')),(1,1),(2,TOTAL),(13,0),(14,0),(15,0)]]
    for i,v in {0:magic('HKD327C1'),1:1,8:0x620000,9:1339392,10:1336192,11:0x61f000,12:0x767000,14:0,15:0}.items():
        checks.append(c.eq(lc(i),v))
    cfgaddr=ls(5);stateaddr=lc(13)
    exp=[magic('HKD327L1'),1,256,0x620000,1339392,cfgaddr,327,2,token,0,0,0,0,0,0,0]
    checks.extend(c.eq(ls(i),v) for i,v in enumerate(exp))
    checks+=[c.call('dw_equal','p',c.c(LC),'p',c.c(LS+128),c.c(16),t='bool'),
        c.le(slot,c.c(1)),c.le(token,c.c(MASK-4)),
        c.eq(c.op('bit.and',token,c.c(3)),c.op('int.add.wrap',c.op('int.mul.wrap',slot,c.c(2)),c.c(1))),
        c.eq(c.op('bit.and',lc(2),c.c(4095)),0),c.le(lc(2),c.c(0x5de000))]
    # Split geometry from massive pairwise sequential SSA to reduce native stack.
    checks.append(c.call('dw_geometry','p',t='bool'))
    return c.ret(c.ands(checks))
def geom():
    c=Code('dw_geometry','p:readbuf');lc=lambda i:c.r(LC+8*i);ls=lambda i:c.r(LS+8*i)
    end=lc(2);checks=[]
    regs=[(ls(5),128,7,0x400000),(lc(13),256,63,0x400000),
        *[(lc(i),24576,4095,0x400000) for i in range(3,7)],(lc(7),24640,7,0x400000),
        (c.r(40),122880,4095,0x100000),(c.r(48),122880,4095,0x100000),
        (c.r(56),4096,4095,0x400000),(c.r(64),4096,4095,0x400000)]
    for a,n,m,l in regs:
        checks.append(c.call('dw_extent',a,c.c(n),c.c(m),c.c(l),end,t='bool'))
    for i,(a,n,_,_) in enumerate(regs):
        for b,m,_,_ in regs[i+1:]:
            checks.append(c.call('d327l_apart',a,c.c(n),b,c.c(m),t='bool'))
    return c.ret(c.ands(checks))
def context(slot):
    c=Code('dw_domain'+str(slot),'p:readbuf')
    cfg,ctx,actual,ref,bankref=(C0CFG,C0,A0,R0,B0) if slot==0 else (C1CFG,C1,A1,R1,B1)
    gen,bank,ctxaddr,root=c.r(72+8*slot),c.r(88+8*slot),c.r(40+8*slot),c.r(LC+8*(3+slot))
    checks=[c.eq(c.r(cfg),1),c.eq(c.r(cfg+24),root),c.eq(c.r(cfg+48),ctxaddr),c.eq(c.r(cfg+56),slot),
        c.call('dw_equal','p',c.c(cfg),'p',c.c(ctx+57344),c.c(8),t='bool'),
        c.eq(c.r(ctx),magic('HKDVMC01')),c.eq(c.r(ctx+32),root),c.eq(c.r(ctx+64),ctxaddr),
        c.eq(c.r(ctx+256),magic('HKDVMS01')),c.eq(c.r(ctx+264),1),c.eq(c.r(ctx+272),gen),c.eq(c.r(ctx+280),bank),
        c.eq(c.r(ctx+8208),gen),c.eq(c.r(ctx+40960),magic('HKDDOM01')),c.eq(c.r(ctx+40960+16),slot),
        c.le(c.c(1),gen),c.le(bank,c.c(1))]
    checks+=[c.eq(bank,c.op('bit.and',c.op('int.sub.wrap',gen,c.c(1)),c.c(1)))]
    # Initial generation has no anonymous parent; dynamic generation binds the
    # exact current active bank pointer, independent of the old root ref bytes.
    ptr=c.op('int.add.wrap',ctxaddr,c.op('int.add.wrap',c.c(32768),c.op('int.mul.wrap',bank,c.c(4096))))
    canonical=c.op('bit.or',ptr,c.c(7))
    wanted=c.v(f'select({c.eq(gen,1)},{c.c(0)},{canonical})')
    checks.append(c.eq(c.r(ref+2049*8),wanted))
    for index,offset,flags in ((0,4096,7),(256,4096,3),(512,8192,7),(513,16384,7),(1027,12288,7),(2048,20480,7)):
        expected=c.op('bit.or',c.op('int.add.wrap',root,c.c(offset)),c.c(flags))
        checks.append(c.eq(c.op('bit.and',c.r(ref+8*index),c.c(MASK^32)),expected))
    checks.append(c.call('dw_root','p',c.c(actual),c.c(ref),t='bool'))
    bankat=c.op('int.add.wrap',c.c(ctx+32768),c.op('int.mul.wrap',bank,c.c(4096)))
    checks.append(c.call('dw_bank','p',bankat,c.c(bankref),t='bool'))
    return c.ret(c.ands(checks))
EQUAL='''fn dw_equal(a:readbuf,ao:u64,b:readbuf,bo:u64,count:u64) -> (bool) effects(read,trap) entry(start)
block start(a:readbuf,ao:u64,b:readbuf,bo:u64,count:u64)
  zero:u64 = const() {"value":0}
  jump loop(a,ao,b,bo,count,zero)
block loop(la:readbuf,lao:u64,lb:readbuf,lbo:u64,ln:u64,li:u64)
  more:bool = compare.lt(li,ln)
  branch more read(la,lao,lb,lbo,ln,li) yes()
block read(ra:readbuf,rao:u64,rb:readbuf,rbo:u64,rn:u64,ri:u64)
  eight:u64 = const() {"value":8}
  delta:u64 = int.mul.wrap(ri,eight)
  aa:u64 = int.add.wrap(rao,delta)
  ba:u64 = int.add.wrap(rbo,delta)
  av:u64 = call(ra,aa) {"function":"d327r_word"}
  bv:u64 = call(rb,ba) {"function":"d327r_word"}
  same:bool = compare.eq(av,bv)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ri,one)
  branch same loop(ra,rao,rb,rbo,rn,next) no()
block yes()
  y:bool = const() {"value":true}
  ret(y)
block no()
  n:bool = const() {"value":false}
  ret(n)
end
'''
ROOTCHECK='''fn dw_root(p:readbuf,actual:u64,reference:u64) -> (bool) effects(read,trap) entry(start)
block start(p:readbuf,actual:u64,reference:u64)
  zero:u64 = const() {"value":0}
  jump loop(p,actual,reference,zero)
block loop(lp:readbuf,la:u64,lr:u64,li:u64)
  total:u64 = const() {"value":3072}
  more:bool = compare.lt(li,total)
  branch more read(lp,la,lr,li) yes()
block read(rp:readbuf,ra:u64,rr:u64,ri:u64)
  eight:u64 = const() {"value":8}
  delta:u64 = int.mul.wrap(ri,eight)
  aa:u64 = int.add.wrap(ra,delta)
  ea:u64 = int.add.wrap(rr,delta)
  observed:u64 = call(rp,aa) {"function":"d327r_word"}
  expected:u64 = call(rp,ea) {"function":"d327r_word"}
  structural:bool = call(expected,ri) {"function":"d327l_reference_word"}
  monotone:bool = call(observed,expected,ri) {"function":"d327l_same_current"}
  accepted:bool = bool.and(structural,monotone)
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ri,one)
  branch accepted loop(rp,ra,rr,next) no()
block yes()
  y:bool = const() {"value":true}
  ret(y)
block no()
  n:bool = const() {"value":false}
  ret(n)
end
'''
BANK='''fn dw_bank(p:readbuf,actual:u64,reference:u64) -> (bool) effects(read,trap) entry(start)
block start(p:readbuf,actual:u64,reference:u64)
  zero:u64 = const() {"value":0}
  jump loop(p,actual,reference,zero)
block loop(lp:readbuf,la:u64,lr:u64,li:u64)
  total:u64 = const() {"value":512}
  more:bool = compare.lt(li,total)
  branch more read(lp,la,lr,li) yes()
block read(rp:readbuf,ra:u64,rr:u64,ri:u64)
  eight:u64 = const() {"value":8}
  delta:u64 = int.mul.wrap(ri,eight)
  aa:u64 = int.add.wrap(ra,delta)
  ea:u64 = int.add.wrap(rr,delta)
  observed:u64 = call(rp,aa) {"function":"d327r_word"}
  expected:u64 = call(rp,ea) {"function":"d327r_word"}
  leaf:u64 = const() {"value":2560}
  index:u64 = int.add.wrap(leaf,ri)
  monotone:bool = call(observed,expected,index) {"function":"d327l_same_current"}
  one:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ri,one)
  branch monotone loop(rp,ra,rr,next) no()
block yes()
  y:bool = const() {"value":true}
  ret(y)
block no()
  n:bool = const() {"value":false}
  ret(n)
end
'''
# The caller must qualify each context with the actual original VM-state
# check on these nonoverlapping views before trusting this witness.
def vmcheck():
    c=Code('native_directory_dynamic_bank_context_check_v1','p:readbuf,slot:u64','u64')
    ok=c.ands([c.eq(c.v('buffer.len(p)','usize'),c.c(TOTAL,'usize')),c.le('slot',c.c(1))])
    return c.branch(ok,'views(p,slot)','bad()')+f'''block views(vp:readbuf,vs:u64)
  zero:u64 = const() {{"value":0}}
  first:bool = compare.eq(vs,zero)
  cfg0:usize = const() {{"value":{C0CFG}}}
  cfg1:usize = const() {{"value":{C1CFG}}}
  ctx0:usize = const() {{"value":{C0}}}
  ctx1:usize = const() {{"value":{C1}}}
  co:usize = select(first,cfg0,cfg1)
  xo:usize = select(first,ctx0,ctx1)
  cn:usize = const() {{"value":64}}
  xn:usize = const() {{"value":122880}}
  cv:readbuf = borrow.read_range(vp,co,cn)
  xv:readbuf = borrow.read_range(vp,xo,xn)
  result:u64 = call(cv,xv) {{"function":"native_default_task_domain_vm_state_check"}}
  _ = loan.end(xv)
  _ = loan.end(cv)
  ret(result)
block bad()
  error:u64 = const() {{"value":{MASK-21}}}
  ret(error)
end
'''
WITNESS=f'''fn native_directory_dynamic_bank_witness_v1(p:readbuf) -> (u64) effects(read,trap) entry(start)
block start(p:readbuf)
  n:usize = buffer.len(p)
  wanted:usize = const() {{"value":{TOTAL}}}
  good:bool = compare.eq(n,wanted)
  branch good header(p) invalid()
block header(hp:readbuf)
  h:bool = call(hp) {{"function":"dw_header"}}
  branch h first(hp) invalid()
block first(fp:readbuf)
  f:bool = call(fp) {{"function":"dw_domain0"}}
  branch f second(fp) corrupt()
block second(sp:readbuf)
  s:bool = call(sp) {{"function":"dw_domain1"}}
  branch s yes() corrupt()
block yes()
  success:u64 = const() {{"value":0}}
  ret(success)
block invalid()
  invalid_code:u64 = const() {{"value":{MASK-21}}}
  ret(invalid_code)
block corrupt()
  corrupt_code:u64 = const() {{"value":{MASK-4}}}
  ret(corrupt_code)
end
'''
def transition(domain):
    c=Code('dw_transition'+str(domain),'before:readbuf,after:readbuf')
    rb=lambda x:c.r(x,'before');ra=lambda x:c.r(x,'after')
    selected_gen=72+8*domain;selected_bank=88+8*domain;other=1-domain
    before_gen=rb(selected_gen);new_gen=ra(selected_gen)
    checks=[c.op('compare.lt',before_gen,c.c(MASK),t='bool'),c.eq(new_gen,c.op('int.add.wrap',before_gen,c.c(1))),
        c.eq(ra(selected_bank),c.op('bit.xor',rb(selected_bank),c.c(1)))]
    for i in range(16):
        if i*8 not in (selected_gen,selected_bank):checks.append(c.eq(rb(i*8),ra(i*8)))
    # Current lease config, entire state and both cached paging configs remain
    # immutable. Only the selected domain's new ordinary VM context is mutable.
    checks.append(c.call('dw_equal','before',c.c(LC),'after',c.c(LC),c.c((C0-LC)//8),t='bool'))
    ctx=C1 if other else C0;bref=B1 if other else B0;rr=R1 if other else R0
    checks.extend([c.call('dw_equal','before',c.c(ctx),'after',c.c(ctx),c.c(122880//8),t='bool'),
        c.call('dw_equal','before',c.c(bref),'after',c.c(bref),c.c(512),t='bool'),
        c.call('dw_equal','before',c.c(rr),'after',c.c(rr),c.c(3072),t='bool')])
    selected_ctx=C0 if domain==0 else C1
    # The immutable domain record and opaque suffix (including the live
    # directory protocol) cannot be modified by an anonymous transition.
    checks.extend([c.call('dw_equal','before',c.c(selected_ctx+40960),'after',c.c(selected_ctx+40960),c.c((122880-40960)//8),t='bool'),
        c.call('dw_delta','before','after',c.c(A0),c.c(3072),c.c(0 if domain else 1),t='bool'),
        c.call('dw_delta','before','after',c.c(A1),c.c(3072),c.c(1 if domain else 0),t='bool')])
    old_bank=c.op('int.add.wrap',c.c(selected_ctx+32768),c.op('int.mul.wrap',rb(selected_bank),c.c(4096)))
    checks.append(c.call('dw_delta','before','after',old_bank,c.c(512),c.c(2),t='bool'))
    rr=R0 if domain==0 else R1
    checks.extend([c.call('dw_equal','before',c.c(rr),'after',c.c(rr),c.c(2049),t='bool'),
        c.call('dw_equal','before',c.c(rr+2050*8),'after',c.c(rr+2050*8),c.c(3072-2050),t='bool')])
    return c.ret(c.ands(checks))
DELTA='''fn dw_delta(before:readbuf,after:readbuf,base:u64,count:u64,kind:u64) -> (bool) effects(read,trap) entry(start)
block start(before:readbuf,after:readbuf,base:u64,count:u64,kind:u64)
  zero:u64 = const() {"value":0}
  jump loop(before,after,base,count,kind,zero)
block loop(lb:readbuf,la:readbuf,lbase:u64,ln:u64,lk:u64,li:u64)
  more:bool = compare.lt(li,ln)
  branch more classify(lb,la,lbase,ln,lk,li) yes()
block classify(cb:readbuf,ca:readbuf,cbase:u64,cn:u64,ck:u64,ci:u64)
  one:u64 = const() {"value":1}
  selected:bool = compare.eq(ck,one)
  parent:u64 = const() {"value":2049}
  edited:bool = compare.eq(ci,parent)
  exempt:bool = bool.and(selected,edited)
  branch exempt advance(cb,ca,cbase,cn,ck,ci) read(cb,ca,cbase,cn,ck,ci)
block read(rb:readbuf,ra:readbuf,rbase:u64,rn:u64,rk:u64,ri:u64)
  eight:u64 = const() {"value":8}
  delta:u64 = int.mul.wrap(ri,eight)
  offset:u64 = int.add.wrap(rbase,delta)
  old:u64 = call(rb,offset) {"function":"d327r_word"}
  new:u64 = call(ra,offset) {"function":"d327r_word"}
  two:u64 = const() {"value":2}
  bank:bool = compare.eq(rk,two)
  leaf:u64 = const() {"value":2560}
  leafindex:u64 = int.add.wrap(leaf,ri)
  index:u64 = select(bank,leafindex,ri)
  monotone:bool = call(new,old,index) {"function":"d327l_same_current"}
  branch monotone advance(rb,ra,rbase,rn,rk,ri) no()
block advance(ab:readbuf,aa:readbuf,abase:u64,an:u64,ak:u64,ai:u64)
  increment:u64 = const() {"value":1}
  next:u64 = int.add.wrap(ai,increment)
  jump loop(ab,aa,abase,an,ak,next)
block yes()
  y:bool = const() {"value":true}
  ret(y)
block no()
  n:bool = const() {"value":false}
  ret(n)
end
'''
TRANS=f'''fn native_directory_dynamic_bank_transition_v1(before:readbuf,after:readbuf) -> (u64) effects(read,trap) entry(start)
block start(before:readbuf,after:readbuf)
  a:u64 = call(before) {{"function":"native_directory_dynamic_bank_witness_v1"}}
  zero:u64 = const() {{"value":0}}
  good:bool = compare.eq(a,zero)
  branch good second(before,after) refused(a)
block second(bp:readbuf,ap:readbuf)
  b:u64 = call(ap) {{"function":"native_directory_dynamic_bank_witness_v1"}}
  sz:u64 = const() {{"value":0}}
  valid:bool = compare.eq(b,sz)
  branch valid choose(bp,ap) refused(b)
block choose(cp:readbuf,dp:readbuf)
  domain_at:u64 = const() {{"value":32}}
  domain:u64 = call(cp,domain_at) {{"function":"d327r_word"}}
  first_domain:u64 = const() {{"value":0}}
  first:bool = compare.eq(domain,first_domain)
  branch first first_slot(cp,dp) second_slot(cp,dp)
block first_slot(fp:readbuf,fa:readbuf)
  same0:bool = call(fp,fa) {{"function":"dw_transition0"}}
  branch same0 yes() bad()
block second_slot(sp:readbuf,sa:readbuf)
  same1:bool = call(sp,sa) {{"function":"dw_transition1"}}
  branch same1 yes() bad()
block yes()
  accepted:u64 = const() {{"value":0}}
  ret(accepted)
block bad()
  error:u64 = const() {{"value":{MASK-4}}}
  ret(error)
block refused(status:u64)
  ret(status)
end
'''
def derive():
    l=LEASE.read_text();r=RETIRE.read_text()
    assert hashlib.sha256(l.encode()).hexdigest()=='27488409c84637e20fda82ecca67318a8fc4478527c0b99bda4fa05266b8197f'
    assert hashlib.sha256(r.encode()).hexdigest()=='551d9b3dedf0aa4c4fc5ac272ca5cb67cd0fa6a114e6f600621d14c2c7e66b55'
    extent=body(l,'d327l_extent').replace('fn d327l_extent(base:u64,bytes:u64,mask:u64,limit:u64)','fn dw_extent(base:u64,bytes:u64,mask:u64,minimum:u64,limit:u64)').replace('block start(base:u64,bytes:u64,mask:u64,limit:u64)','block start(base:u64,bytes:u64,mask:u64,minimum:u64,limit:u64)').replace('  minimum:u64 = const() {"value":4194304}\n','')
    kept=['d327l_apart','d327l_reference_word','d327l_leaf','d327l_same_current','d327l_workspace_word','d327l_fixed_absent']
    return ('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\n'
      'exports(native_directory_dynamic_bank_context_check_v1,native_directory_dynamic_bank_witness_v1,native_directory_dynamic_bank_transition_v1)\n'
      'import native_default_task_domain_vm_state_check(readbuf,readbuf) -> (u64) effects(read,trap)\n'
      +vmcheck()+WITNESS+TRANS+header()+geom()+context(0)+context(1)+transition(0)+transition(1)
      +EQUAL+ROOTCHECK+BANK+DELTA+extent+''.join(body(l,n) for n in kept)+body(r,'d327r_word')).encode()
if __name__=='__main__':
    raw=derive()
    if '--check' in sys.argv:assert OUTPUT.read_bytes()==raw
    else:OUTPUT.write_bytes(raw)
