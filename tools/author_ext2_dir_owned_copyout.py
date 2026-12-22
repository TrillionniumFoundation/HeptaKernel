#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate User-view directory copy transaction; no machine code."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/ext2_dir_owned_copyout.hepta'
ABI = ROOT / 'compatibility/native-ext2-dir-owned-copyout-abi.json'
PROFILE = 'hepta.hia.program.userviews.v1'
EXPORTS = ['native_ext2_dir_owned_begin', 'native_ext2_dir_owned_copy']
U64 = (1 << 64) - 1
MAGIC = int.from_bytes(b'DIRCPY01', 'little')
PROTO, CONTROL, SNAPSHOT, FIELD = 18784, 80320, 80448, 80000
SAVED, ADAPTER, PROCESS = 79136, 79264, 79280
REQUEST, PLAN, STAGE = 79448, 79512, 66016
PINS = {
    'src/x86_vfs_syscall_frame.hepta': (16242, '4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326'),
    'src/ext2_dir_owned_enumeration.hepta': (50207, '30c2f724937f143ae3c7789ececf4f82763defa627fb83f53287658c7cff92dc'),
    'src/ext2_dir_owned_field_plan.hepta': (20514, '8d5032a42a1fe15492ce3d5992ce188a31529ddb12f35c1aa35c8d1d7e0d9f6d'),
    'src/disk_init_usercopy_plan.hepta': (73856, '0e6cc54e9e1223075fbbc55e0fdf4f929d769a74949ec00b9e56fea1b8536cfe'),
    'src/disk_init_usercopy_transfer.hepta': (38195, 'b7a6ca842e04585c817825f9974f907b97d2a6f3313b8f727056303adb16f1ff'),
}
IMPORTS = {
    'native_ext2_dir_owned_field_plan': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_usercopy_plan': ([6, 6, 7], 1, 14, 1),
    'native_disk_init_usercopy': ([6, 6, 7], 1, 30, 1),
}


def sha(raw): return hashlib.sha256(raw).hexdigest()


class Text:
    def __init__(self): self.lines, self.n = [], 0
    def line(self, value): self.lines.append(value)
    def block(self, name, fields=''):
        fields = fields.split(',') if fields else []
        names = [name + '_' + f.split(':')[0] for f in fields]
        self.line('block ' + name + '(' + ','.join(n + ':' + f.split(':')[1] for n, f in zip(names, fields)) + ')')
        return names
    def function(self, name, fields, effects='read,write,trap', result='u64'):
        self.n = 0
        self.line('fn ' + name + '(' + ','.join('start_' + f for f in fields.split(',')) + ') -> (' + result + ') effects(' + effects + ') entry(start)')
        return self.block('start', fields)
    def op(self, kind, expression):
        name = 'v' + str(self.n); self.n += 1
        self.line('  ' + name + ':' + kind + ' = ' + expression); return name
    def const(self, value, kind='u64'): return self.op(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))
    def calc(self, operation, args, kind='u64'): return self.op(kind, operation + '(' + ','.join(args) + ')')
    def call(self, function, args, kind='u64'): return self.op(kind, 'call(' + ','.join(args) + ') {"function":"' + function + '"}')
    def cast(self, value, kind): return self.op(kind, 'int.cast(' + value + ') {"mode":"wrap"}')
    def add(self, value, other): return self.calc('int.add.wrap', [value, self.const(other) if isinstance(other, int) else other])
    def mul(self, value, other): return self.calc('int.mul.wrap', [value, self.const(other)])
    def cmp(self, op, left, right): return self.calc('compare.' + op, [left, self.const(right) if isinstance(right, int) else right], 'bool')
    def eq(self, left, right): return self.cmp('eq', left, right)
    def combine(self, op, items):
        result = items[0]
        for item in items[1:]: result = self.calc(op, [result, item], 'bool')
        return result
    def all(self, *items): return self.combine('bool.and', items)
    def any(self, *items): return self.combine('bool.or', items)
    def read(self, root, at, width=8): return self.call('doc_enum_read', [root, self.const(at) if isinstance(at, int) else at, self.const(width)])
    def write(self, root, at, value): return self.call('doc_enum_write', [root, self.const(at) if isinstance(at, int) else at, value], 'u32')
    def control(self, system, at): return self.read(system, CONTROL + at)
    def set(self, system, at, value): return self.write(system, CONTROL + at, value)
    def enum(self, owner, at): return self.read(owner, PROTO + at)
    def loan(self, root, at, size, mutable=False):
        return self.calc('borrow.mut_range' if mutable else 'borrow.read_range',
            [root, self.const(at, 'usize'), self.const(size, 'usize')], 'mutbuf' if mutable else 'readbuf')
    def endloan(self, *loans):
        for loan in reversed(loans): self.line('  _ = loan.end(' + loan + ')')
    def branch(self, condition, yes, ya, no, na): self.line('  branch ' + condition + ' ' + yes + '(' + ','.join(ya) + ') ' + no + '(' + ','.join(na) + ')')
    def jump(self, label, args): self.line('  jump ' + label + '(' + ','.join(args) + ')')
    def ret(self, value): self.line('  ret(' + value + ')')
    def error(self, label, number): self.block(label); self.ret(self.const(number & U64))
    def end(self): self.line('end')


def retained():
    for path, (size, digest) in PINS.items():
        raw = (ROOT / path).read_bytes()
        if len(raw) != size or sha(raw) != digest: raise ValueError('Pinned input differs: ' + path)
    rows, output = [], []
    selections = [
        ('src/x86_vfs_syscall_frame.hepta', ['f0'], lambda n: 'doc_adapter' if n == 'f0' else 'doc_adapter_' + n),
        ('src/ext2_dir_owned_enumeration.hepta',
         ['doe_protocol', 'doe_lookup', 'doe_ofd', 'doe_authority', 'doe_candidate', 'doe_request_same', 'doe_write'],
         lambda n: 'doc_enum_' + n.removeprefix('doe_')),
    ]
    for path, seeds, rename in selections:
        matches = list(re.finditer(r'^fn ([A-Za-z0-9_]+)\(.*?^end\n', (ROOT / path).read_text(), re.M | re.S))
        functions = {m.group(1): m.group(0) for m in matches}
        if len(matches) != len(functions): raise ValueError('Duplicate pinned function')
        needed = set(seeds)
        while True:
            called = {callee for name in needed for callee in re.findall(r'"function":"([A-Za-z0-9_]+)"', functions[name])}
            if not called <= functions.keys(): raise ValueError('Retained helper imports an external function')
            if called <= needed: break
            needed |= called
        for name, original in functions.items():
            if name not in needed: continue
            changed = original.replace('fn ' + name + '(', 'fn ' + rename(name) + '(', 1)
            for callee in needed: changed = changed.replace('"function":"' + callee + '"', '"function":"' + rename(callee) + '"')
            inverse = changed.replace('fn ' + rename(name) + '(', 'fn ' + name + '(', 1)
            for callee in needed: inverse = inverse.replace('"function":"' + rename(callee) + '"', '"function":"' + callee + '"')
            if inverse != original: raise ValueError('Complete helper inverse differs')
            output.append(changed)
            rows.append(dict(source=path, original=name, retained=rename(name), original_bytes=len(original.encode()),
                original_sha256=sha(original.encode()), retained_sha256=sha(changed.encode()), complete_inverse_match=True))
    return ''.join(output), rows


def helpers(h):
    raw, system, owner = h.function('doc_shape', 'raw:mutbuf,system:mutbuf,owner:mutbuf', 'read,trap', 'bool')
    h.ret(h.all(*(h.calc('compare.eq', [h.calc('buffer.len', [root], 'usize'), h.const(size, 'usize')], 'bool')
        for root, size in ((raw, 160), (system, 122880), (owner, 1336192))))); h.end()
    system, = h.function('doc_process', 'system:mutbuf', 'read,trap', 'bool')
    h.ret(h.all(*(h.eq(h.read(system, PROCESS + off), 0) for off in (0, 8, 16, 24)))); h.end()
    system, = h.function('doc_control', 'system:mutbuf', 'read,trap', 'bool')
    phase = h.control(system, 16)
    h.ret(h.all(h.eq(h.control(system, 0), MAGIC), h.eq(h.control(system, 8), 1),
        h.cmp('gt', h.control(system, 24), 0), h.cmp('ge', phase, 1), h.cmp('le', phase, 5),
        h.eq(h.control(system, 112), 0), h.eq(h.control(system, 120), 0))); h.end()
    a, b, kind = h.function('doc_equal', 'a:mutbuf,b:mutbuf,kind:u64', 'read,trap', 'bool')
    raw=h.eq(kind,0)
    left=h.calc('select',[raw,h.const(0),h.const(8)])
    right=h.calc('select',[raw,h.const(SNAPSHOT),h.const(SAVED+8)])
    length=h.calc('select',[raw,h.const(160),h.const(120)])
    h.jump('loop', [a,b,left,right,length,h.const(0)])
    fields = 'a:mutbuf,b:mutbuf,left:u64,right:u64,length:u64,index:u64'
    a,b,left,right,length,i = h.block('loop', fields)
    h.branch(h.cmp('lt', i, length), 'byte', [a,b,left,right,length,i], 'good', [])
    a,b,left,right,length,i = h.block('byte', fields)
    h.branch(h.eq(h.read(a,h.add(left,i),1),h.read(b,h.add(right,i),1)), 'loop', [a,b,left,right,length,h.add(i,1)], 'bad', [])
    h.block('good'); h.ret(h.const(True, 'bool')); h.block('bad'); h.ret(h.const(False, 'bool')); h.end()
    a, b, kind = h.function('doc_move', 'a:mutbuf,b:mutbuf,kind:u64', result='u32')
    raw=h.eq(kind,0)
    left=h.calc('select',[raw,h.const(0),h.const(SAVED)])
    right=h.calc('select',[raw,h.const(SNAPSHOT),h.const(0)])
    length=h.calc('select',[raw,h.const(160),h.const(128)])
    h.jump('loop', [a,b,left,right,length,h.const(0)])
    a,b,left,right,length,i = h.block('loop', fields)
    h.branch(h.cmp('lt', i, length), 'byte', [a,b,left,right,length,i], 'done', [])
    a,b,left,right,length,i = h.block('byte', fields)
    byte=h.calc('buffer.load',[a,h.cast(h.add(left,i),'usize')],'u8')
    h.line('  _ = buffer.store('+','.join([b,h.cast(h.add(right,i),'usize'),byte])+')')
    h.jump('loop',[a,b,left,right,length,h.add(i,1)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()
    system, = h.function('doc_reset', 'system:mutbuf', 'write,trap', 'u32')
    h.jump('loop',[system,h.const(0)])
    system,i=h.block('loop','system:mutbuf,index:u64')
    h.branch(h.cmp('lt',i,128),'word',[system,i],'done',[])
    system,i=h.block('word','system:mutbuf,index:u64');h.write(system,h.add(i,CONTROL),h.const(0));h.jump('loop',[system,h.add(i,8)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()
    raw, system, owner = h.function('doc_bound', 'raw:mutbuf,system:mutbuf,owner:mutbuf', 'read,trap', 'bool')
    fullraw=h.call('doc_equal',[raw,system,h.const(0)],'bool')
    saved=h.all(*(h.eq(h.read(system,SAVED+i*8),h.read(system,SNAPSHOT+at))
        for i,at in enumerate((112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144))))
    request=h.call('doc_equal',[owner,system,h.const(1)],'bool')
    number=h.calc('bit.and',[h.read(system,SAVED),h.const(0xffffffff)])
    h.ret(h.all(fullraw,saved,request,h.eq(h.read(owner,0),217),h.eq(number,217),h.call('doc_enum_request_same',[owner],'bool')));h.end()
    owner, system = h.function('doc_original', 'owner:mutbuf,system:mutbuf', 'read,trap', 'bool')
    index=h.call('doc_enum_lookup',[owner]);h.branch(h.eq(index,h.enum(owner,56)),'index',[owner,system,index],'bad',[])
    owner,system,index=h.block('index','owner:mutbuf,system:mutbuf,index:u64')
    h.branch(h.cmp('lt',index,8),'valid',[owner,system,index],'absent',[owner])
    owner,system,index=h.block('valid','owner:mutbuf,system:mutbuf,index:u64')
    at=h.add(h.mul(index,48),81920+704+384-128)
    h.ret(h.all(h.eq(h.enum(owner,64),h.read(system,at)),h.eq(h.enum(owner,40),h.read(system,h.add(at,16)))));
    owner,=h.block('absent','owner:mutbuf');h.ret(h.all(h.eq(h.enum(owner,64),0),h.eq(h.enum(owner,40),0)))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()
    system,reason,status=h.function('doc_fatal','system:mutbuf,reason:u64,status:u64')
    for off,value in ((16,h.const(5)),(64,h.const((-5)&U64)),(72,reason),(88,status)):h.set(system,off,value)
    h.ret(h.const(3));h.end()
    owner,system,fault=h.function('doc_replay','owner:mutbuf,system:mutbuf,fault:u64')
    h.write(owner,PROTO+80,h.control(system,32));h.write(owner,PROTO+88,fault)
    h.set(system,96,fault);h.set(system,16,h.const(3));h.ret(h.const(2));h.end()
    raw,system,result=h.function('doc_publish','raw:mutbuf,system:mutbuf,result:u64')
    h.set(system,16,h.const(2));h.set(system,64,result)
    h.write(system,ADAPTER,h.const(1));h.write(system,ADAPTER+8,result)
    request=h.loan(system,ADAPTER,16);saved=h.loan(system,SAVED,128,True)
    status=h.call('doc_adapter',[request,saved,raw],'u32');h.endloan(request,saved)
    h.branch(h.eq(h.cast(status,'u64'),0),'done',[system],'fatal',[system,h.cast(status,'u64')])
    system,=h.block('done','system:mutbuf');h.set(system,16,h.const(4));h.ret(h.const(0))
    system,status=h.block('fatal','system:mutbuf,status:u64');h.ret(h.call('doc_fatal',[system,h.const(7),status]));h.end()


def begin(h):
    raw,system,owner=h.function(EXPORTS[0],'raw:mutbuf,system:mutbuf,owner:mutbuf','privilege,read,write,trap')
    h.branch(h.call('doc_shape',[raw,system,owner],'bool'),'select',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('select','raw:mutbuf,system:mutbuf,owner:mutbuf')
    number=h.calc('bit.and',[h.read(raw,112),h.const(0xffffffff)])
    h.branch(h.eq(number,217),'process',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('process','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('doc_process',[system],'bool'),'copy_control',[raw,system,owner],'busy',[])
    raw,system,owner=h.block('copy_control','raw:mutbuf,system:mutbuf,owner:mutbuf')
    fresh=h.call('doc_enum_zero',[system,h.const(CONTROL),h.const(128)],'bool')
    h.branch(fresh,'enum_control',[raw,system,owner,h.const(True,'bool')],'known',[raw,system,owner])
    raw,system,owner=h.block('known','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('doc_control',[system],'bool'),'idle',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('idle','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.control(system,16),4),'enum_control',[raw,system,owner,h.const(False,'bool')],'busy',[])
    fields='raw:mutbuf,system:mutbuf,owner:mutbuf,fresh:bool'
    raw,system,owner,fresh=h.block('enum_control',fields)
    empty=h.call('doc_enum_zero',[owner,h.const(PROTO),h.const(416)],'bool')
    h.branch(empty,'empty',[raw,system,owner,fresh],'enum_known',[raw,system,owner,fresh])
    raw,system,owner,fresh=h.block('empty',fields)
    h.branch(fresh,'capture',[raw,system,owner,h.const(1)],'invalid',[])
    raw,system,owner,fresh=h.block('enum_known',fields)
    h.branch(h.call('doc_enum_protocol',[owner],'bool'),'enum_idle',[raw,system,owner,fresh],'invalid',[])
    raw,system,owner,fresh=h.block('enum_idle',fields)
    h.branch(h.eq(h.enum(owner,16),4),'sequence',[raw,system,owner,fresh],'busy',[])
    raw,system,owner,fresh=h.block('sequence',fields)
    h.branch(h.any(fresh,h.eq(h.control(system,24),h.enum(owner,24))),'maximum',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('maximum','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.cmp('lt',h.enum(owner,24),U64),'capture',[raw,system,owner,h.add(h.enum(owner,24),1)],'overflow',[])
    raw,system,owner,seq=h.block('capture','raw:mutbuf,system:mutbuf,owner:mutbuf,sequence:u64')
    request=h.loan(system,PROCESS,16);saved=h.loan(system,SAVED,128,True)
    status=h.call('doc_adapter',[request,saved,raw],'u32');h.endloan(request,saved)
    h.branch(h.eq(h.cast(status,'u64'),0),'initialize',[raw,system,owner,seq],'invalid',[])
    raw,system,owner,seq=h.block('initialize','raw:mutbuf,system:mutbuf,owner:mutbuf,sequence:u64')
    h.call('doc_reset',[system],'u32')
    for off,value in ((0,h.const(MAGIC)),(8,h.const(1)),(16,h.const(1)),(24,seq)):h.set(system,off,value)
    h.call('doc_move',[raw,system,h.const(0)],'u32')
    h.call('doc_move',[system,owner,h.const(1)],'u32')
    h.write(owner,0,h.const(217));h.ret(h.const(1))
    h.error('invalid',-22);h.error('busy',-16);h.error('overflow',-75);h.end()


def transfer(h):
    system,address,count,partial=h.function('doc_transfer','system:mutbuf,address:u64,count:u64,partial:bool','privilege,read,write,trap')
    words=[h.const(int.from_bytes(b'HKUCQ001','little')),h.const(1),h.const(1),address,count,h.const(0),h.const(0),h.const(0)]
    for index,value in enumerate(words):h.write(system,REQUEST+8*index,value)
    request=h.loan(system,REQUEST,64);owners=h.loan(system,0,65600);plan=h.loan(system,PLAN,192,True)
    status=h.call('native_disk_init_usercopy_plan',[request,owners,plan]);h.endloan(request,owners,plan)
    h.set(system,88,status)
    h.branch(h.eq(status,0),'prefix',[system,count,partial],'planner_error',[system,status])
    system,status=h.block('planner_error','system:mutbuf,status:u64')
    h.branch(h.eq(status,(-14)&U64),'fault',[],'planner_fatal',[system,status])
    system,status=h.block('planner_fatal','system:mutbuf,status:u64')
    h.ret(h.call('doc_fatal',[system,h.const(3),status]))
    system,count,partial=h.block('prefix','system:mutbuf,count:u64,partial:bool')
    prefix=h.read(system,PLAN+40)
    h.branch(h.cmp('le',prefix,count),'admitted',[system,count,partial,prefix],'bad_count',[system,prefix])
    system,count,partial,prefix=h.block('admitted','system:mutbuf,count:u64,partial:bool,prefix:u64')
    complete=h.eq(prefix,count)
    h.branch(h.any(complete,partial),'nonzero',[system,count,prefix],'fault',[])
    system,count,prefix=h.block('nonzero','system:mutbuf,count:u64,prefix:u64')
    h.branch(h.cmp('gt',prefix,0),'terminal',[system,count,prefix],'fault',[])
    system,count,prefix=h.block('terminal','system:mutbuf,count:u64,prefix:u64')
    plan=h.loan(system,PLAN,192);owners=h.loan(system,0,65600);stage=h.loan(system,STAGE,4096,True)
    copied=h.call('native_disk_init_usercopy',[plan,owners,stage]);h.endloan(plan,owners,stage)
    h.set(system,88,copied)
    h.branch(h.cmp('le',copied,4096),'copied',[system,count,prefix,copied],'terminal_fatal',[system,copied])
    system,copied=h.block('terminal_fatal','system:mutbuf,copied:u64')
    h.ret(h.call('doc_fatal',[system,h.const(4),copied]))
    system,count,prefix,copied=h.block('copied','system:mutbuf,count:u64,prefix:u64,copied:u64')
    h.branch(h.eq(copied,prefix),'complete',[count,copied],'bad_count',[system,copied])
    count,copied=h.block('complete','count:u64,copied:u64')
    h.branch(h.eq(copied,count),'good',[],'fault',[])
    system,status=h.block('bad_count','system:mutbuf,status:u64')
    h.ret(h.call('doc_fatal',[system,h.const(5),status]))
    h.block('good');h.ret(h.const(0));h.block('fault');h.ret(h.const(1));h.end()

    owner,system,descriptor=h.function('doc_pack','owner:mutbuf,system:mutbuf,descriptor:u64',result='bool')
    length,kind,value=(h.read(system,h.add(descriptor,off)) for off in (8,16,24))
    good=h.all(h.cmp('gt',length,0),h.cmp('le',length,255),h.cmp('le',kind,1))
    h.branch(good,'kind',[owner,system,length,kind,value],'bad',[])
    owner,system,length,kind,value=h.block('kind','owner:mutbuf,system:mutbuf,length:u64,kind:u64,value:u64')
    inline=h.eq(kind,0)
    safe=h.calc('select',[inline,h.cmp('le',length,8),h.cmp('le',value,h.calc('int.sub.wrap',[h.const(4096),length]))],'bool')
    h.branch(safe,'loop',[owner,system,length,kind,value,h.const(0)],'bad',[])
    fields='owner:mutbuf,system:mutbuf,length:u64,kind:u64,value:u64,index:u64'
    owner,system,length,kind,value,i=h.block('loop',fields)
    h.branch(h.cmp('lt',i,length),'source',[owner,system,length,kind,value,i],'good',[])
    owner,system,length,kind,value,i=h.block('source',fields)
    h.branch(h.eq(kind,0),'inline',[owner,system,length,kind,value,i],'stage',[owner,system,length,kind,value,i])
    owner,system,length,kind,value,i=h.block('inline',fields)
    byte=h.cast(h.calc('int.shr.checked',[value,h.mul(i,8)]),'u8')
    h.jump('store',[owner,system,length,kind,value,i,byte])
    owner,system,length,kind,value,i=h.block('stage',fields)
    byte=h.calc('buffer.load',[owner,h.cast(h.add(h.add(value,19200),i),'usize')],'u8')
    h.jump('store',[owner,system,length,kind,value,i,byte])
    owner,system,length,kind,value,i,byte=h.block('store',fields+',byte:u8')
    h.line('  _ = buffer.store('+','.join([system,h.cast(h.add(i,STAGE),'usize'),byte])+')')
    h.jump('loop',[owner,system,length,kind,value,h.add(i,1)])
    h.block('good');h.ret(h.const(True,'bool'));h.block('bad');h.ret(h.const(False,'bool'));h.end()


def run_copy(h):
    owner,system=h.function('doc_run','owner:mutbuf,system:mutbuf','privilege,read,write,trap')
    h.set(system,16,h.const(2));h.jump('record',[owner,system])
    owner,system=h.block('record','owner:mutbuf,system:mutbuf')
    index=h.control(system,40)
    h.branch(h.cmp('lt',index,h.enum(owner,144)),'plan_request',[owner,system,index],'all_done',[owner,system])
    owner,system,index=h.block('plan_request','owner:mutbuf,system:mutbuf,index:u64')
    h.set(system,48,index);h.set(system,104,h.control(system,32));h.set(system,80,h.const(0))
    values=[index,h.enum(owner,32),h.enum(owner,144),h.enum(owner,152),h.read(owner,32),h.const(0),h.const(0),h.const(0)]
    for i,value in enumerate(values):h.write(system,FIELD+8*i,value)
    stage=h.loan(owner,19200,4096);slots=h.loan(owner,1072000,264192);plan=h.loan(system,FIELD,320,True)
    status=h.call('native_ext2_dir_owned_field_plan',[stage,slots,plan]);h.endloan(stage,slots,plan)
    h.set(system,88,status)
    h.branch(h.eq(status,0),'field_plan',[owner,system],'plan_error',[owner,system,status])
    owner,system,status=h.block('plan_error','owner:mutbuf,system:mutbuf,status:u64')
    h.branch(h.eq(status,(-14)&U64),'fault',[owner,system],'plan_fatal',[system,status])
    system,status=h.block('plan_fatal','system:mutbuf,status:u64')
    h.ret(h.call('doc_fatal',[system,h.const(2),status]))
    owner,system=h.block('field_plan','owner:mutbuf,system:mutbuf')
    start,length=h.read(system,FIELD+64),h.read(system,FIELD+72)
    valid=h.all(h.eq(h.read(system,FIELD+120),int.from_bytes(b'DIRFLD01','little')),
        h.eq(start,h.control(system,32)),h.cmp('ge',length,24),h.cmp('le',length,280),
        h.eq(h.calc('bit.and',[length,h.const(7)]),0),h.cmp('le',h.add(start,length),h.enum(owner,32)))
    h.branch(valid,'field',[owner,system,h.const(0)],'plan_fatal',[system,h.const((-5)&U64)])
    owner,system,index=h.block('field','owner:mutbuf,system:mutbuf,index:u64')
    h.branch(h.cmp('lt',index,6),'descriptor',[owner,system,index],'record_done',[owner,system])
    owner,system,index=h.block('descriptor','owner:mutbuf,system:mutbuf,index:u64')
    h.set(system,80,index)
    descriptor=h.add(h.mul(index,32),FIELD+128)
    h.branch(h.call('doc_pack',[owner,system,descriptor],'bool'),'copy',[owner,system,index,descriptor],'plan_fatal',[system,h.const((-22)&U64)])
    owner,system,index,descriptor=h.block('copy','owner:mutbuf,system:mutbuf,index:u64,descriptor:u64')
    address,length=h.read(system,descriptor),h.read(system,h.add(descriptor,8))
    status=h.call('doc_transfer',[system,address,length,h.eq(index,5)])
    h.branch(h.eq(status,0),'field',[owner,system,h.add(index,1)],'copy_error',[owner,system,status])
    owner,system,status=h.block('copy_error','owner:mutbuf,system:mutbuf,status:u64')
    h.branch(h.eq(status,1),'fault',[owner,system],'fatal_result',[status])
    status,=h.block('fatal_result','status:u64');h.ret(status)
    owner,system=h.block('record_done','owner:mutbuf,system:mutbuf')
    start,length=h.read(system,FIELD+64),h.read(system,FIELD+72)
    h.set(system,32,h.add(start,length));records=h.add(h.control(system,40),1)
    h.set(system,40,records);h.set(system,48,records);h.set(system,56,start);h.set(system,80,h.const(6))
    h.jump('record',[owner,system])
    owner,system=h.block('fault','owner:mutbuf,system:mutbuf');h.ret(h.call('doc_replay',[owner,system,h.const(1)]))
    owner,system=h.block('all_done','owner:mutbuf,system:mutbuf');h.ret(h.call('doc_replay',[owner,system,h.const(0)]));h.end()


def finish(h):
    owner,system=h.function('doc_pending','owner:mutbuf,system:mutbuf','read,trap','bool')
    total,count,done,records,fault,last=(h.enum(owner,32),h.enum(owner,144),h.control(system,32),h.control(system,40),h.control(system,96),h.control(system,56))
    empty=h.eq(records,0)
    prefix=h.calc('select',[empty,h.all(h.eq(done,0),h.eq(last,0)),
        h.all(h.cmp('gt',done,0),h.cmp('lt',last,done),h.cmp('ge',h.calc('int.sub.wrap',[done,last]),24),
            h.cmp('le',h.calc('int.sub.wrap',[done,last]),280))],'bool')
    full=h.all(h.eq(done,total),h.eq(records,count),h.eq(h.control(system,80),6),h.eq(h.control(system,104),last))
    partial=h.all(h.cmp('lt',done,total),h.cmp('lt',records,count),h.cmp('le',h.control(system,80),5),h.eq(h.control(system,104),done))
    h.ret(h.all(h.cmp('gt',total,0),h.cmp('le',total,4096),h.cmp('ge',count,1),h.cmp('le',count,64),
        h.cmp('le',done,total),h.cmp('le',records,count),h.eq(h.control(system,48),records),h.cmp('le',fault,1),
        h.eq(h.calc('bit.and',[done,h.const(7)]),0),h.eq(h.calc('bit.and',[last,h.const(7)]),0),
        h.eq(h.control(system,64),0),h.eq(h.control(system,72),0),prefix,
        h.calc('select',[h.eq(fault,0),full,partial],'bool'),h.eq(h.enum(owner,80),done),h.eq(h.enum(owner,88),fault)));h.end()
    owner,system=h.function('doc_prefix','owner:mutbuf,system:mutbuf','read,trap','bool')
    h.jump('loop',[owner,system,h.const(0),h.const(0)])
    fields='owner:mutbuf,system:mutbuf,index:u64,position:u64'
    owner,system,i,pos=h.block('loop',fields)
    h.branch(h.cmp('lt',i,h.control(system,40)),'extent',[owner,system,i,pos],'done',[system,pos])
    owner,system,i,pos=h.block('extent',fields)
    h.branch(h.cmp('le',h.add(pos,24),h.control(system,32)),'record',[owner,system,i,pos],'bad',[])
    owner,system,i,pos=h.block('record',fields)
    length=h.read(owner,h.add(pos,19216),2);last=h.eq(h.add(i,1),h.control(system,40))
    good=h.all(h.cmp('ge',length,24),h.cmp('le',length,280),h.eq(h.calc('bit.and',[length,h.const(7)]),0),
        h.cmp('le',h.add(pos,length),h.control(system,32)),h.any(h.calc('bool.not',[last],'bool'),h.eq(pos,h.control(system,56))))
    h.branch(good,'loop',[owner,system,h.add(i,1),h.add(pos,length)],'bad',[])
    system,pos=h.block('done','system:mutbuf,position:u64');h.ret(h.eq(pos,h.control(system,32)))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()
    raw,system,owner=h.function('doc_finish','raw:mutbuf,system:mutbuf,owner:mutbuf','privilege,read,write,trap')
    h.branch(h.call('doc_pending',[owner,system],'bool'),'commit',[raw,system,owner],'fatal',[system])
    raw,system,owner=h.block('commit','raw:mutbuf,system:mutbuf,owner:mutbuf')
    done=h.control(system,32);positive=h.cmp('gt',done,0)
    result=h.calc('select',[positive,done,h.const((-14)&U64)])
    provider=h.calc('select',[positive,done,h.const((-22)&U64)])
    good=h.all(h.eq(h.enum(owner,128),0),h.eq(h.enum(owner,120),result),h.eq(h.enum(owner,104),provider),
        h.eq(h.enum(owner,96),h.enum(owner,112)),h.eq(h.enum(owner,160),h.read(owner,40)),
        h.call('doc_original',[owner,system],'bool'),h.call('doc_prefix',[owner,system],'bool'),
        h.call('doc_enum_authority',[owner,system,h.enum(owner,112),h.const(True,'bool')],'bool'))
    h.branch(good,'cursor',[raw,system,owner],'fatal',[system])
    raw,system,owner=h.block('cursor','raw:mutbuf,system:mutbuf,owner:mutbuf')
    records=h.control(system,40)
    h.branch(h.cmp('gt',records,0),'nonempty',[raw,system,owner,records],'empty',[raw,system,owner])
    raw,system,owner=h.block('empty','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.enum(owner,112),h.enum(owner,152)),'empty_publish',[raw,system],'fatal',[system])
    raw,system=h.block('empty_publish','raw:mutbuf,system:mutbuf')
    h.ret(h.call('doc_publish',[raw,system,h.const((-14)&U64)]))
    raw,system,owner,records=h.block('nonempty','raw:mutbuf,system:mutbuf,owner:mutbuf,records:u64')
    at=h.add(h.mul(h.calc('int.sub.wrap',[records,h.const(1)]),4128),1072008)
    h.branch(h.eq(h.enum(owner,112),h.read(owner,at)),'final_address',[raw,system,owner],'fatal',[system])
    raw,system,owner=h.block('final_address','raw:mutbuf,system:mutbuf,owner:mutbuf')
    base,last=h.read(owner,32),h.control(system,56)
    limit=h.const(1<<47);end=h.add(last,16)
    valid=h.all(h.cmp('lt',base,limit),h.cmp('le',base,h.calc('int.sub.wrap',[limit,end])))
    h.branch(valid,'patch',[raw,system,owner,h.add(h.add(base,last),8)],'address_fault',[raw,system])
    raw,system=h.block('address_fault','raw:mutbuf,system:mutbuf')
    h.ret(h.call('doc_publish',[raw,system,h.const((-14)&U64)]))
    raw,system,owner,address=h.block('patch','raw:mutbuf,system:mutbuf,owner:mutbuf,address:u64')
    h.set(system,16,h.const(2));h.write(system,STAGE,h.enum(owner,112))
    status=h.call('doc_transfer',[system,address,h.const(8),h.const(False,'bool')])
    h.branch(h.eq(status,0),'publish',[raw,system,h.control(system,32)],'patch_error',[raw,system,status])
    raw,system,status=h.block('patch_error','raw:mutbuf,system:mutbuf,status:u64')
    h.branch(h.eq(status,1),'publish',[raw,system,h.const((-14)&U64)],'returned',[status])
    raw,system,result=h.block('publish','raw:mutbuf,system:mutbuf,result:u64')
    h.ret(h.call('doc_publish',[raw,system,result]))
    status,=h.block('returned','status:u64');h.ret(status)
    system,=h.block('fatal','system:mutbuf');h.ret(h.call('doc_fatal',[system,h.const(6),h.const((-5)&U64)]));h.end()


def copy_entry(h):
    raw,system,owner=h.function(EXPORTS[1],'raw:mutbuf,system:mutbuf,owner:mutbuf','privilege,read,write,trap')
    h.branch(h.call('doc_shape',[raw,system,owner],'bool'),'process',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('process','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('doc_process',[system],'bool'),'control',[raw,system,owner],'busy',[])
    raw,system,owner=h.block('control','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('doc_control',[system],'bool'),'phase',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('phase','raw:mutbuf,system:mutbuf,owner:mutbuf')
    phase=h.control(system,16)
    h.branch(h.any(h.eq(phase,1),h.eq(phase,3)),'bound',[raw,system,owner],'busy',[])
    raw,system,owner=h.block('bound','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.call('doc_bound',[raw,system,owner],'bool'),'enumeration',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('enumeration','raw:mutbuf,system:mutbuf,owner:mutbuf')
    good=h.all(h.call('doc_enum_protocol',[owner],'bool'),h.eq(h.enum(owner,24),h.control(system,24)))
    h.branch(good,'enum_phase',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('enum_phase','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.enum(owner,16),5),'enum_fatal',[system,owner],'choose',[raw,system,owner])
    system,owner=h.block('enum_fatal','system:mutbuf,owner:mutbuf')
    h.ret(h.call('doc_fatal',[system,h.const(1),h.enum(owner,120)]))
    raw,system,owner=h.block('choose','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.control(system,16),1),'probe',[raw,system,owner],'replayed',[raw,system,owner])
    raw,system,owner=h.block('replayed','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.enum(owner,16),4),'finish',[raw,system,owner],'busy',[])
    raw,system,owner=h.block('finish','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.ret(h.call('doc_finish',[raw,system,owner]))
    raw,system,owner=h.block('probe','raw:mutbuf,system:mutbuf,owner:mutbuf')
    good=h.all(*(h.eq(h.control(system,at),0) for at in (32,40,48,56,64,72,80,88,96,104)))
    h.branch(good,'probe_phase',[raw,system,owner],'invalid',[])
    raw,system,owner=h.block('probe_phase','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.enum(owner,16),1),'ready',[system,owner],'nonpositive_phase',[raw,system,owner])
    raw,system,owner=h.block('nonpositive_phase','raw:mutbuf,system:mutbuf,owner:mutbuf')
    h.branch(h.eq(h.enum(owner,16),4),'nonpositive',[raw,system,owner],'busy',[])
    system,owner=h.block('ready','system:mutbuf,owner:mutbuf')
    good=h.all(*(h.eq(h.enum(owner,at),0) for at in (80,88,96,104,112,120,128)),
        h.call('doc_original',[owner,system],'bool'),h.call('doc_enum_candidate',[owner],'bool'),
        h.call('doc_enum_authority',[owner,system,h.enum(owner,40),h.const(False,'bool')],'bool'))
    h.branch(good,'copy',[owner,system],'invalid',[])
    owner,system=h.block('copy','owner:mutbuf,system:mutbuf');h.ret(h.call('doc_run',[owner,system]))
    raw,system,owner=h.block('nonpositive','raw:mutbuf,system:mutbuf,owner:mutbuf')
    result,index=h.enum(owner,32),h.enum(owner,56)
    nonpositive=h.any(h.eq(result,0),h.cmp('ge',result,1<<63))
    good=h.all(nonpositive,h.eq(result,h.enum(owner,120)),h.eq(h.enum(owner,160),h.read(owner,40)),
        *(h.eq(h.enum(owner,at),0) for at in (80,88,96,104,112,128,144,152)),
        h.call('doc_original',[owner,system],'bool'),
        h.eq(h.call('doc_enum_ofd',[owner,index,h.const(16)]),h.enum(owner,48)),
        h.eq(h.call('doc_enum_ofd',[owner,index,h.const(0)]),h.enum(owner,72)),
        h.call('doc_enum_authority',[owner,system,h.enum(owner,48),h.cmp('lt',index,8)],'bool'))
    h.branch(good,'publish',[raw,system,result],'invalid',[])
    raw,system,result=h.block('publish','raw:mutbuf,system:mutbuf,result:u64');h.ret(h.call('doc_publish',[raw,system,result]))
    h.error('invalid',-22);h.error('busy',-16);h.end()


def author():
    originals,rows=retained()
    h=Text();h.line('hia-asm.v1 '+PROFILE+' selfhost_elf');h.line('exports('+','.join(EXPORTS)+')')
    for name,(_,_,effects,_) in IMPORTS.items():
        h.line('import '+name+'(readbuf,readbuf,mutbuf) -> (u64) effects('+('privilege,' if effects&16 else '')+'read,write,trap)')
    begin(h);copy_entry(h);helpers(h);transfer(h);run_copy(h);finish(h)
    raw=('\n'.join(h.lines)+'\n'+originals).encode()
    functions=re.findall(rb'^fn ([A-Za-z0-9_]+)\(',raw,re.M)
    if len(functions)!=len(set(functions)):raise ValueError('Duplicate composed function')
    for name,signature in IMPORTS.items():
        if raw.count(('"function":"'+name+'"').encode())!=signature[3]:raise ValueError('Import call inventory differs')
    if any(token in raw for token in (b'x86.',b'buffer.address',b'borrow.address')):raise ValueError('User-view caller contains a hardware/address intrinsic')
    abi=dict(schema='heptakernel.native-ext2-dir-owned-copyout-abi.v1',profile=PROFILE,exports=EXPORTS,
        parameters=['raw:mutbuf','system:mutbuf','owner:mutbuf'],parameter_codes=[7,7,7],root_bytes=[160,122880,1336192],
        result='u64',result_code=1,effects=30,contract=4,register_words=6,
        imports={name:dict(parameters=params,result=result,effects=effects,calls=calls) for name,(params,result,effects,calls) in IMPORTS.items()},
        actions={'COMPLETE':0,'NEED_PROBE':1,'NEED_REPLAY':2,'FATAL':3},
        local_refusals={'invalid_shape_or_binding':-22,'valid_wrong_phase_or_process_busy':-16,'begin_sequence_exhausted':-75},
        local_refusals_preserve_all_roots=True,
        control=dict(offset=CONTROL,bytes=128,magic=MAGIC,version=1,
            words={'magic':0,'version':8,'phase':16,'enum_sequence':24,'completed_bytes':32,'completed_records':40,
                'record_index':48,'last_record_start':56,'linux_result':64,'fatal_reason':72,'field_index':80,
                'operation_status':88,'copy_fault':96,'record_start':104},reserved_zero=[112,120],
            phases={'WAIT_PROBE':1,'COPYING':2,'WAIT_REPLAY':3,'DONE':4,'FATAL':5}),
        system_regions={'field_plan':dict(offset=FIELD,bytes=320),'copy_control':dict(offset=CONTROL,bytes=128),
            'raw_snapshot':dict(offset=SNAPSHOT,bytes=160),'saved':dict(offset=SAVED,bytes=128),
            'adapter':dict(offset=ADAPTER,bytes=16),'process':dict(offset=PROCESS,bytes=32),
            'owners':dict(offset=0,bytes=65600),'stage':dict(offset=STAGE,bytes=4096),
            'planner_request':dict(offset=REQUEST,bytes=64),'planner_plan':dict(offset=PLAN,bytes=192),
            'enum_authority_backup':dict(offset=81920,bytes=18560)},
        owner_regions={'enumeration':dict(offset=PROTO,bytes=416),'private_stage':dict(offset=19200,bytes=4096),
            'slots':dict(offset=1072000,bytes=264192),'authority':dict(offset=128,bytes=18560)},
        fatal_reasons={'enumeration':1,'field_plan':2,'usercopy_planner':3,'terminal':4,'impossible_copy_count':5,
            'replay_commit_binding':6,'raw_publication_adapter':7},
        fatal_writes={'phase':5,'linux_result':(-5)&U64,'reason':'reason argument','operation_status':'raw status argument'},
        transaction=['begin','probe','copy','replay','copy(finalize)'],
        syscall_selector='raw RAX low32 == 217; x32 bit is significant',raw_rax_offset=112,
        begin_capture_request='read-only process[0:16], already required zero; refusal writes nothing',
        saved_raw_offsets=[112,104,64,72,80,88,56,48,40,24,16,8,0,96,32,144],
        owner_request_normalization='copy complete saved128; replace only nr with exactly217',
        only_enum_caller_writes=[80,88],padding_copied=False,scalar_short_prefix_skips_terminal=True,
        final_patch_after_real_replay_commit=True,final_patch_failure_keeps_cursor=True,
        borrowed_view_lifetimes_explicit=True,privileged_import_whitelist_unchanged=True,
        no_page_fault_recovery=True,exact_user_fault_footprint_qualified=False,
        default_runtime_integrated=False,full_linux_acceptance='HOLD',source_bytes=len(raw),source_sha256=sha(raw),
        functions=len(functions),retained_helpers=rows,pinned_inputs={path:dict(bytes=size,sha256=digest) for path,(size,digest) in PINS.items()})
    return raw,abi


def check():
    raw,abi=author();encoded=(json.dumps(abi,sort_keys=True,indent=2)+'\n').encode()
    if SOURCE.read_bytes()!=raw or ABI.read_bytes()!=encoded:raise ValueError('Complete source or ABI authoring differs')
    return abi


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');args=parser.parse_args()
    raw,abi=author();encoded=(json.dumps(abi,sort_keys=True,indent=2)+'\n').encode()
    if args.write:SOURCE.write_bytes(raw);ABI.write_bytes(encoded)
    check();print(json.dumps(dict(source_exact=True,bytes=len(raw),functions=abi['functions'],imports=len(IMPORTS),native_calls=0,guest_executions=0),sort_keys=True))
