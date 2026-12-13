#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author owned-page transport using existing native HIA operations."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned user-copy authoring requires Python assertions')
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_usercopy_transfer.hepta'
ABI = ROOT / 'compatibility/disk-init-usercopy-transfer-abi.json'
ORIGINAL = ROOT / 'src/disk_init_arena_anon_zero.hepta'
PLANNER = ROOT / 'src/disk_init_usercopy_plan.hepta'
EXPORT = 'native_disk_init_usercopy'
PROFILE = 'hepta.hia.program.kernel-tlb.v1'
ARGUMENTS = 'plan:u64,plan_bytes:u64,owners:u64,owners_bytes:u64,stage:u64,stage_bytes:u64'
ROOT_BYTES = [192, 65600, 4096]
MASK = (1 << 64) - 1
NX = 1 << 63
PLAN_MAGIC = int.from_bytes(b'HKUCP001', 'little')
CONFIG_MAGIC = int.from_bytes(b'HKVMC001', 'little')
STATE_MAGIC = int.from_bytes(b'HKVMR001', 'little')
RETAINED = ('av_numeric', 'av_disjoint', 'av_mode', 'av_parent')
sha = lambda value: hashlib.sha256(value).hexdigest()
def functions(source):
    rows = re.findall(rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)', source, re.M | re.S)
    result = {name.decode(): body for body, name in rows}
    assert len(result) == len(rows)
    return result
class Text:
    def __init__(self): self.lines, self.serial = [], 0
    def line(self, text): self.lines.append(text)
    def value(self, kind, expression):
        self.serial += 1
        name = 'ut_v' + str(self.serial)
        self.line('  ' + name + ':' + kind + ' = ' + expression)
        return name
    def c(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))
    def op(self, kind, name, *values):
        return self.value(kind, name + '(' + ','.join(values) + ')')
    def call(self, kind, name, *values):
        return self.value(kind, 'call(' + ','.join(values) + ') ' + json.dumps({'function': name}, separators=(',', ':')))
    def read(self, base, offset):
        return self.call('u64', 'av_load64', base, self.c(offset) if isinstance(offset, int) else offset)
    def eq(self, value, other):
        return self.op('bool', 'compare.eq', value, self.c(other) if isinstance(other, int) else other)
    def all(self, values):
        result = values[0]
        for value in values[1:]: result = self.op('bool', 'bool.and', result, value)
        return result
    def between(self, value, start, end):
        return self.all([self.op('bool', 'compare.ge', value, self.c(start)), self.op('bool', 'compare.lt', value, self.c(end))])
    def add(self, left, right):
        return self.op('u64', 'int.add.wrap', left, self.c(right) if isinstance(right, int) else right)
    def ret(self, value): self.line('  ret(' + value + ')')
    def boolean_returns(self):
        self.line('block yes()'); self.ret(self.c(True, 'bool'))
        self.line('block no()'); self.ret(self.c(False, 'bool')); self.line('end')
    def text(self): return ('\n'.join(self.lines) + '\n').encode()


def entry(t):
    t.line('fn f0(' + ARGUMENTS + ') -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(' + ARGUMENTS + ')')
    flags = t.op('u64', 'x86.rflags.read')
    quiet = t.eq(t.op('u64', 'bit.and', flags, t.c(0x600)), 0)
    t.line('  branch ' + quiet + ' mode(plan,plan_bytes,owners,owners_bytes,stage,stage_bytes) busy()')
    t.line('block mode(mp:u64,mpn:u64,mo:u64,mon:u64,ms:u64,msn:u64)')
    mode = t.call('bool', 'av_mode')
    t.line('  branch ' + mode + ' geometry(mp,mpn,mo,mon,ms,msn) stale()')
    t.line('block geometry(gp:u64,gpn:u64,go:u64,gon:u64,gs:u64,gsn:u64)')
    checks = [t.eq('gpn', 192), t.eq('gon', 65600), t.eq('gsn', 4096)]
    for base, size, mask in [('gp',192,7), ('go',65600,4095), ('gs',4096,3)]:
        checks.append(t.call('bool', 'av_numeric', base, t.c(size), t.c(mask)))
    for a, an, b, bn in [('gp',192,'go',65600),('gp',192,'gs',4096),('go',65600,'gs',4096)]:
        checks.append(t.call('bool', 'av_disjoint', a, t.c(an), b, t.c(bn)))
    t.line('  branch ' + t.all(checks) + ' plan(gp,go,gs) invalid()')
    t.line('block plan(pp:u64,po:u64,ps:u64)')
    valid = t.call('bool', 'ut_plan', 'pp')
    t.line('  branch ' + valid + ' context(pp,po,ps) invalid()')
    t.line('block context(cp:u64,co:u64,cs:u64)')
    valid = t.call('bool', 'ut_context', 'cp','co','cs')
    t.line('  branch ' + valid + ' segments(cp,co,cs,' + t.c(0) + ') stale()')
    t.line('block segments(sp:u64,so:u64,ss:u64,si:u64)')
    more = t.op('bool', 'compare.lt', 'si', t.read('sp',48))
    t.line('  branch ' + more + ' segment(sp,so,ss,si) stable(sp,so,ss)')
    t.line('block segment(rp:u64,ro:u64,rs:u64,ri:u64)')
    valid = t.call('bool','ut_segment','rp','ro','ri')
    t.line('  branch ' + valid + ' segments(rp,ro,rs,' + t.add('ri',1) + ') stale()')
    t.line('block stable(tp:u64,to:u64,ts:u64)')
    valid = t.all([t.eq(t.read('tp',56),t.read('to',272)),
                   t.eq(t.read('to',272),t.read('to',8208))])
    t.line('  branch ' + valid + ' transfer(tp,ts) stale()')
    t.line('block transfer(xp:u64,xs:u64)')
    t.ret(t.call('u64','ut_copy','xp','xs'))
    for label, error in [('invalid',-22),('stale',-5),('busy',-16)]:
        t.line('block '+label+'()');t.ret(t.c(error & MASK))
    t.line('end')


def plan_validation(t):
    t.line('fn ut_plan(plan:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64)')
    count, prefix, segments = t.read('plan',32),t.read('plan',40),t.read('plan',48)
    checks = [t.eq(t.read('plan',0),PLAN_MAGIC),t.eq(t.read('plan',8),1),
        t.op('bool','compare.le',t.read('plan',16),t.c(1)),
        t.op('bool','compare.le',count,t.c(4096)),
        t.op('bool','compare.le',prefix,count),t.op('bool','compare.le',segments,t.c(2))]
    t.line('  branch '+t.all(checks)+' count(plan,'+count+','+prefix+','+segments+') no()')
    t.line('block count(cp:u64,cc:u64,cn:u64,cs:u64)')
    t.line('  branch '+t.eq('cc',0)+' empty(cp,cn,cs) address(cp,cc,cn,cs)')
    t.line('block address(ap:u64,ac:u64,an:u64,aseg:u64)')
    address=t.read('ap',24);end=t.add(address,'ac')
    initial=t.between(address,0x40000000,0x40008000)
    anonymous=t.between(address,0x40200000,0x40240000)
    okay=t.all([t.op('bool','bool.or',initial,anonymous),t.op('bool','compare.gt',end,address),
        t.op('bool','compare.le',end,t.c(0x7ffffffff000))])
    t.line('  branch '+okay+' prefix(ap,an,aseg,'+address+') no()')
    t.line('block prefix(pp:u64,pn:u64,ps:u64,pa:u64)')
    t.line('  branch '+t.eq('pn',0)+' empty(pp,pn,ps) positive(pp,pn,ps,pa)')
    t.line('block empty(ep:u64,en:u64,es:u64)')
    okay=t.all([t.eq('en',0),t.eq('es',0),t.call('bool','ut_zero_records','ep',t.c(64))])
    t.ret(okay)
    t.line('block positive(ppos:u64,npos:u64,spos:u64,apos:u64)')
    off=t.op('u64','bit.and','apos',t.c(4095));first_room=t.op('u64','int.sub.wrap',t.c(4096),off)
    two=t.op('bool','compare.gt','npos',first_room)
    expected=t.op('u64','select',two,t.c(2),t.c(1))
    first=t.op('u64','select',two,first_room,'npos');second=t.op('u64','int.sub.wrap','npos',first)
    page=t.op('u64','bit.and','apos',t.c(MASK-4095))
    checks=[t.eq('spos',expected),t.eq(t.read('ppos',64),page),t.eq(t.read('ppos',80),off),
        t.eq(t.read('ppos',88),first),t.eq(t.read('ppos',96),0)]
    t.line('  branch '+t.all(checks)+' second(ppos,'+two+','+page+','+first+','+second+') no()')
    t.line('block second(sp:u64,two_pages:bool,spage:u64,first_count:u64,second_count:u64)')
    t.line('  branch two_pages pair(sp,spage,first_count,second_count) unused(sp)')
    t.line('block pair(bp:u64,bpage:u64,bfirst:u64,bsecond:u64)')
    checks=[t.eq(t.read('bp',128),t.add('bpage',4096)),t.eq(t.read('bp',144),0),
        t.eq(t.read('bp',152),'bsecond'),t.eq(t.read('bp',160),'bfirst'),
        t.op('bool','compare.ne',t.read('bp',72),t.read('bp',136))]
    t.ret(t.all(checks))
    t.line('block unused(up:u64)');t.ret(t.call('bool','ut_zero_records','up',t.c(128)))
    t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')
    t.line('fn ut_zero_records(plan:u64,at:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,at:u64)');t.line('  jump loop(plan,at)')
    t.line('block loop(lp:u64,li:u64)')
    t.line('  branch '+t.op('bool','compare.lt','li',t.c(192))+' word(lp,li) yes()')
    t.line('block word(wp:u64,wi:u64)')
    t.line('  branch '+t.eq(t.read('wp','wi'),0)+' loop(wp,'+t.add('wi',8)+') no()')
    t.boolean_returns()


def context_validation(t):
    t.line('fn ut_context(plan:u64,owners:u64,stage:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,stage:u64)')
    root=t.read('owners',32);end=t.read('owners',24);generation=t.read('owners',272);active=t.read('owners',280)
    checks=[t.eq(t.read('owners',0),CONFIG_MAGIC),t.eq(t.read('owners',8),1),
        t.eq(t.read('owners',16),0x100000),t.eq(t.op('u64','bit.and',end,t.c(4095)),0),
        t.op('bool','compare.le',end,t.c(0x5df000)),t.op('bool','compare.gt',end,t.c(0x100000)),
        t.eq(t.read('owners',64),'owners'),t.eq(t.read('owners',72),40960),
        t.eq(t.read('owners',40),t.add(root,4096)),t.eq(t.read('owners',48),t.add(root,8192)),
        t.eq(t.read('owners',56),t.add(root,16384)),
        t.eq(t.read('owners',80),t.add('owners',32768)),t.eq(t.read('owners',88),t.add('owners',36864)),
        t.eq(t.read('owners',96),0x40200000),t.eq(t.read('owners',104),64),
        t.eq(t.read('owners',112),0xc01000),t.eq(t.read('owners',120),0x4000000),
        t.eq(t.read('owners',128),t.add('owners',40960)),t.eq(t.read('owners',136),12288),
        t.eq(t.read('owners',144),t.add('owners',53312)),t.eq(t.read('owners',152),12288),
        t.eq(t.read('owners',256),STATE_MAGIC),t.eq(t.read('owners',264),1),
        t.op('bool','compare.ge',generation,t.c(1)),t.eq(generation,t.read('plan',56)),
        t.eq(generation,t.read('owners',8208)),t.op('bool','compare.le',active,t.c(1)),
        t.eq(active,t.op('u64','bit.and',t.op('u64','int.sub.wrap',generation,t.c(1)),t.c(1))),
        t.call('bool','av_numeric',root,t.c(24576),t.c(4095))]
    for base,size in [('plan',192),('owners',65600),('stage',4096)]:
        checks += [t.op('bool','compare.le',t.add(base,size),end),
            t.call('bool','av_disjoint',base,t.c(size),root,t.c(24576))]
    checks.append(t.op('bool','compare.le',t.add(root,24576),end))
    t.line('  branch '+t.all(checks)+' roots(plan,owners,stage,'+root+','+active+') no()')
    t.line('block roots(rp:u64,ro:u64,rs:u64,root:u64,active:u64)')
    cr3=t.op('u64','x86.cr3.read')
    t.line('  branch '+t.eq(cr3,'root')+' parents(rp,ro,rs,root,active) no()')
    t.line('block parents(pp:u64,po:u64,ps:u64,pr:u64,pa:u64)')
    pdpt=t.add('pr',4096);kpd=t.add('pr',8192);upd=t.add('pr',16384);upt=t.add('pr',20480)
    table=t.add('po',t.op('u64','select',t.eq('pa',0),t.c(32768),t.c(36864)))
    checks=[]
    for base,offset,target,flags in [('pr',0,pdpt,7),('pr',2048,pdpt,3),(pdpt,0,kpd,7),(pdpt,8,upd,7),(upd,0,upt,7),(upd,8,table,7)]:
        checks.append(t.call('bool','av_parent',base,t.c(offset),t.op('u64','bit.or',target,t.c(flags))))
    for base,size in [('pp',192),('po',65600),('ps',4096),('pr',24576)]:
        checks += [t.call('bool','ut_identity','pr',base),
                   t.call('bool','ut_identity','pr',t.add(base,size-1))]
    t.ret(t.all(checks))
    t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')


def mapping_validation(t):
    t.line('fn ut_identity(root:u64,address:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(root:u64,address:u64)')
    index=t.op('u64','int.shr.checked','address',t.c(21))
    offset=t.op('u64','int.mul.wrap',index,t.c(8))
    word=t.read(t.add('root',8192),offset)
    actual=t.op('u64','bit.and',word,t.c(MASK^0x60))
    expected=t.op('u64','bit.or',t.op('u64','bit.and','address',t.c(MASK^0x1fffff)),t.c(0x83))
    t.ret(t.eq(actual,expected));t.line('end')
    t.line('fn ut_segment(plan:u64,owners:u64,index:u64) -> (bool) effects(privilege,read,trap) entry(start)')
    t.line('block start(plan:u64,owners:u64,index:u64)')
    at=t.add(t.op('u64','int.mul.wrap','index',t.c(64)),64)
    record=t.add('plan',at);page=t.read(record,0);physical=t.read(record,8);pte=t.read(record,56)
    checks=[t.eq(t.op('u64','bit.and',physical,t.c(4095)),0),t.between(physical,0xc01000,0x4000000),
        t.eq(t.op('u64','bit.and',pte,t.c(0x000ffffffffff000)),physical),
        t.eq(t.op('u64','bit.and',pte,t.c(0x60)),0),
        t.eq(t.op('u64','bit.and',pte,t.c(5)),5)]
    can_write=t.eq(t.op('u64','bit.and',pte,t.c(2)),2)
    checks.append(t.op('bool','bool.or',t.eq(t.read('plan',16),0),can_write))
    t.line('  branch '+t.all(checks)+' region(owners,'+record+','+page+','+physical+','+pte+') no()')
    t.line('block region(ro:u64,rr:u64,rv:u64,rp:u64,re:u64)')
    initial=t.between('rv',0x40000000,0x40008000)
    t.line('  branch '+initial+' initial(ro,rr,rv,rp,re) anonymous(ro,rr,rv,rp,re)')
    t.line('block initial(io:u64,ir:u64,iv:u64,ip:u64,ie:u64)')
    index=t.call('u64','ut_initial_index','iv')
    t.line('  branch '+t.op('bool','compare.lt',index,t.c(6))+' claimed(io,ir,iv,ip,ie,'+index+') no()')
    t.line('block claimed(co:u64,cr:u64,cv:u64,cp:u64,ce:u64,ci:u64)')
    expected_pa=t.read('co',t.add(t.op('u64','int.mul.wrap','ci',t.c(8)),53440))
    flags=t.op('u64','select',t.eq('ci',1),t.c(5),t.c(NX|7))
    root=t.read('co',32)
    offset=t.op('u64','int.mul.wrap',t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','cv',t.c(0x40000000)),t.c(12)),t.c(8))
    actual=t.read(t.add(root,20480),offset)
    checks=[t.eq(t.read('cr',40),0),t.eq(t.read('cr',48),'ci'),t.eq('cp',expected_pa),
        t.eq('ce',t.op('u64','bit.or',expected_pa,flags)),
        t.eq(t.op('u64','bit.and',actual,t.c(MASK^0x60)),'ce'),
        t.call('bool','ut_identity',root,'cp')]
    t.ret(t.all(checks))
    t.line('block anonymous(ao:u64,ar:u64,av:u64,ap:u64,ae:u64)')
    t.line('  branch '+t.between('av',0x40200000,0x40240000)+' owned(ao,ar,av,ap,ae) no()')
    t.line('block owned(oo:u64,orr:u64,ov:u64,op:u64,oe:u64)')
    slot=t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','ov',t.c(0x40200000)),t.c(12))
    offset=t.op('u64','int.mul.wrap',slot,t.c(8));root=t.read('oo',32)
    physical=t.read('oo',t.add(offset,8224))
    selected=t.op('u64','select',t.eq(t.read('oo',280),0),t.c(32768),t.c(36864))
    actual=t.read('oo',t.add(selected,offset))
    read_flags=t.eq('oe',t.op('u64','bit.or',physical,t.c(NX|5)))
    write_flags=t.eq('oe',t.op('u64','bit.or',physical,t.c(NX|7)))
    checks=[t.eq(t.read('orr',40),1),t.eq(t.read('orr',48),slot),t.eq('op',physical),
        t.op('bool','bool.or',read_flags,write_flags),
        t.eq(t.op('u64','bit.and',actual,t.c(MASK^0x60)),'oe'),t.call('bool','ut_identity',root,'op')]
    t.ret(t.all(checks));t.line('block no()');t.ret(t.c(False,'bool'));t.line('end')
    t.line('fn ut_initial_index(page:u64) -> (u64) effects(trap) entry(start)')
    t.line('block start(page:u64)')
    t.line('  branch '+t.eq('page',0x40000000)+' code() stack(page)')
    t.line('block code()');t.ret(t.c(1))
    t.line('block stack(sp:u64)');t.line('  branch '+t.eq('sp',0x40002000)+' stack_index() data(sp)')
    t.line('block stack_index()');t.ret(t.c(0))
    t.line('block data(dp:u64)');t.line('  branch '+t.between('dp',0x40004000,0x40008000)+' data_index(dp) absent()')
    t.line('block data_index(ip:u64)')
    slot=t.op('u64','int.shr.checked',t.op('u64','int.sub.wrap','ip',t.c(0x40004000)),t.c(12))
    t.ret(t.add(slot,2));t.line('block absent()');t.ret(t.c(MASK));t.line('end')


def transport(t):
    t.line('fn ut_copy(plan:u64,stage:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(plan:u64,stage:u64)');t.line('  jump segment(plan,stage,'+t.c(0)+')')
    t.line('block segment(sp:u64,ss:u64,si:u64)')
    t.line('  branch '+t.op('bool','compare.lt','si',t.read('sp',48))+' prepare(sp,ss,si) done(sp)')
    t.line('block prepare(pp:u64,ps:u64,pi:u64)')
    record=t.add('pp',t.add(t.op('u64','int.mul.wrap','pi',t.c(64)),64))
    physical=t.add(t.read(record,8),t.read(record,16));resident=t.add('ps',t.read(record,32))
    direction=t.read('pp',16);to_user=t.eq(direction,1)
    source=t.op('u64','select',to_user,resident,physical);destination=t.op('u64','select',to_user,physical,resident)
    result=t.call('u64','ut_copy_bytes',source,destination,t.read(record,24))
    t.line('  jump segment(pp,ps,'+t.add('pi',1)+')')
    t.line('block done(dp:u64)');t.ret(t.read('dp',40));t.line('end')
    t.line('fn ut_copy_bytes(source:u64,destination:u64,count:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(source:u64,destination:u64,count:u64)')
    t.line('  jump loop(source,destination,count,'+t.c(0)+')')
    t.line('block loop(ls:u64,ld:u64,ln:u64,li:u64)')
    t.line('  branch '+t.op('bool','compare.lt','li','ln')+' byte(ls,ld,ln,li) done(ln)')
    t.line('block byte(bs:u64,bd:u64,bn:u64,bi:u64)')
    value=t.call('u64','ut_byte',t.add('bs','bi'))
    result=t.call('u64','ut_store_byte',t.add('bd','bi'),value)
    t.line('  jump loop(bs,bd,bn,'+t.add('bi',1)+')')
    t.line('block done(dn:u64)');t.ret('dn');t.line('end')
    t.line('fn ut_byte(address:u64) -> (u64) effects(privilege,read,trap) entry(start)')
    t.line('block start(address:u64)')
    aligned=t.op('u64','bit.and','address',t.c(MASK^3))
    word=t.op('u32','x86.mmio.read32',aligned)
    wide=t.value('u64','int.cast('+word+') {"mode":"wrap"}')
    shift=t.op('u64','int.mul.wrap',t.op('u64','bit.and','address',t.c(3)),t.c(8))
    t.ret(t.op('u64','bit.and',t.op('u64','int.shr.checked',wide,shift),t.c(255)));t.line('end')
    t.line('fn ut_store_byte(address:u64,value:u64) -> (u64) effects(privilege,read,write,trap) entry(start)')
    t.line('block start(address:u64,value:u64)')
    aligned=t.op('u64','bit.and','address',t.c(MASK^3));word=t.op('u32','x86.mmio.read32',aligned)
    wide=t.value('u64','int.cast('+word+') {"mode":"wrap"}')
    shift=t.op('u64','int.mul.wrap',t.op('u64','bit.and','address',t.c(3)),t.c(8))
    mask=t.op('u64','int.shl.checked',t.c(255),shift)
    preserve=t.op('u64','bit.and',wide,t.op('u64','bit.xor',mask,t.c(MASK)))
    new=t.op('u64','bit.or',preserve,t.op('u64','int.shl.checked','value',shift))
    narrow=t.value('u32','int.cast('+new+') {"mode":"wrap"}')
    t.line('  _ = x86.mmio.write32('+aligned+','+narrow+')')
    t.ret(t.c(0));t.line('end')
    t.line('fn av_load64(base:u64,offset:u64) -> (u64) effects(privilege,read,trap) entry(start)')
    t.line('block start(base:u64,offset:u64)')
    address=t.add('base','offset');lo=t.op('u32','x86.mmio.read32',address)
    hi=t.op('u32','x86.mmio.read32',t.add(address,4))
    low=t.value('u64','int.cast('+lo+') {"mode":"wrap"}')
    high=t.value('u64','int.cast('+hi+') {"mode":"wrap"}')
    t.ret(t.op('u64','bit.or',low,t.op('u64','int.shl.checked',high,t.c(32))));t.line('end')


def compose():
    original=ORIGINAL.read_bytes();retained=functions(original)
    t=Text();t.line('hia-asm.v1 '+PROFILE+' selfhost_elf');t.line('exports(f0)')
    entry(t);plan_validation(t);context_validation(t);mapping_validation(t);transport(t)
    authored=t.text();source=authored+b''.join(retained[name] for name in RETAINED)
    contract=dict(schema='heptakernel.disk-init-usercopy-transfer-abi.v1',
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),profile=PROFILE,
        native_export='f0',linked_export=EXPORT,argument=ARGUMENTS,
        view_parameters=['readbuf','readbuf','mutbuf'],result='u64',effect_mask=30,
        effects=['privilege','read','write','trap'],root_bytes=ROOT_BYTES,root_alignments=[8,4096,4],
        public_symbol_rename_only=True,literal_kernel_range=[0x100000,0x5df000],
        physical_pool=[0xc01000,0x4000000],initial_window=[0x40000000,0x40008000],
        anonymous_window=[0x40200000,0x40240000],plan_magic=PLAN_MAGIC,plan_version=1,
        plan_source=dict(path=str(PLANNER.relative_to(ROOT)),sha256=sha(PLANNER.read_bytes())),
        statuses=dict(copied_prefix=[0,4096],invalid_geometry_or_plan=-22,
            stale_owner_mapping_or_mode=-5,interrupts_or_direction_flag=-16),
        generation_offsets=dict(plan=56,publication=272,book=8208,active=280),
        owner_offsets=dict(initial_frames=53440,anonymous_frames=8224,table_a=32768,table_b=36864),
        permission_contract=dict(from_user='present user page',to_user='present writable user page',
            initial_code_read_only=True,anonymous_nx=True,ignore_leaf_ad_bits=0x60,ignore_parent_a_bit=0x20),
        transport=dict(physical_identity_alias=True,existing_read_operation='x86.mmio.read32',
            existing_write_operation='x86.mmio.write32',aligned_word_bytes=4,
            byte_write='masked read-modify-write of its containing aligned word',
            may_touch_surrounding_bytes_in_same_owned_page=True,surrounding_byte_values_preserved=True,
            no_page_table_stores=True,no_cr3_write=True,no_new_intrinsic=True,
            no_page_fault_recovery=True,all_ordinary_refusals_precede_first_store=True,
            zero_prefix_does_not_access_user_or_stage_data=True,user_pte_ad_bits_not_simulated=True),
        caller_preconditions=['Complete unchanged planner admission of the same owner snapshot and plan.',
            'Exclusive single BSP; no nested entry, NMI work, preemption or concurrent mapping/owner mutation.',
            'Resident kernel code, stack and the exact build-bound roots; no live kernel red zone.',
            'Supplied numeric kernel roots denote their owned identity-mapped backing.',
            'IF and DF clear; actual four-level CR3 and admitted supervisor identity mappings remain stable.'],
        selected_checks=['Exact plan structure and segment continuity, count and unused records.',
            'Actual owner-context address and matching plan/publication/book generation.',
            'Selected initial claim or anonymous book, expected flags and physical frame.',
            'Actual CR3, all required parents, selected current PTE and supervisor identity leaf.',
            'Both segments checked completely before the first data write.'],
        full_pmm_graph_revalidation=False,privileged_success_executed_on_host=False,
        runtime_qualified=False,mixed_profile_prelink_claimed=False,full_linux_acceptance='HOLD',
        authoring=dict(machine_code_emitted_by_python=False,authored_body_sha256=sha(authored),
            retained_source=str(ORIGINAL.relative_to(ROOT)),retained_source_sha256=sha(original),
            exact_retained_functions={name:dict(bytes=len(retained[name]),sha256=sha(retained[name])) for name in RETAINED}))
    return source,contract


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--check',action='store_true');args=p.parse_args()
    source,contract=compose();abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if args.check:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    else:
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),abi_sha256=sha(abi))))


if __name__=='__main__':main()
