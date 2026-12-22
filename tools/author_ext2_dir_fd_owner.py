#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a typed directory owner with the unchanged canonical state ABI."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'src/ext2_dir_fd_owner.hepta'
U64 = (1 << 64) - 1
MAGIC = int.from_bytes(b'DIROFD01', 'little')
ROWS, ROW_BYTES = 192, 64
STATE, STATE_BYTES, MIRROR = 704, 8992, 9696
REPLY, STAGE, COORD = 18688, 19200, 23296
OUTPUT_BYTES, COORD_BYTES, CONTEXT_BYTES = 4096, 1312896, 1336192
EXPORTS = ['native_ext2_dir_fd_init', 'native_ext2_dir_fd_open', 'native_ext2_dir_fd_dispatch']
PINS = {
    'src/x86_vfs_open_syscalls.hepta': (47878, 'fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635', ['op_state_valid', 'op_allocate', 'op_publish']),
    'src/x86_vfs_lifecycle_syscalls.hepta': (44044, 'f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a', ['vfs_lifecycle_syscalls']),
    'src/x86_vfs_replace_syscalls.hepta': (39718, '3b00a3a5ed73396bb08cf624694c08955b13259d36c8525e506c6811ee43d1b0', ['vfs_replace_syscalls']),
    'src/x86_vfs_dense_seek_syscalls.hepta': (40442, 'ab197d36b2ef825f03d375ebc46fcd04d931a0f705b7a81704c8de3252dfa12a', ['vfs_dense_seek_syscalls']),
}

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

class HIA:
    def __init__(self): self.lines, self.n = [], 0
    def line(self, text): self.lines.append(text)
    def block(self, name, fields=''):
        fields = fields.split(',') if fields else []
        names = [name + '_' + f.split(':')[0] for f in fields]
        types = [f.split(':')[1] for f in fields]
        self.line('block ' + name + '(' + ','.join(n + ':' + t for n,t in zip(names,types)) + ')')
        return names
    def function(self, name, fields, effects='read,write,trap', result='u64'):
        self.line('fn ' + name + '(' + ','.join('start_' + f for f in fields.split(',')) + ') -> (' + result + ') effects(' + effects + ') entry(start)')
        return self.block('start', fields)
    def op(self, kind, expr):
        name = 'v' + str(self.n); self.n += 1
        self.line('  ' + name + ':' + kind + ' = ' + expr)
        return name
    def const(self, value, kind='u64'): return self.op(kind, 'const() ' + json.dumps({'value':value},separators=(',',':')))
    def call(self, name, args, kind='u64'): return self.op(kind, 'call(' + ','.join(args) + ') ' + json.dumps({'function':name},separators=(',',':')))
    def calc(self, op, args, kind='u64'): return self.op(kind, op + '(' + ','.join(args) + ')')
    def cast(self, value, kind): return self.op(kind, 'int.cast(' + value + ') {"mode":"wrap"}')
    def branch(self, condition, yes, ya, no, na): self.line('  branch ' + condition + ' ' + yes + '(' + ','.join(ya) + ') ' + no + '(' + ','.join(na) + ')')
    def jump(self, target, args): self.line('  jump ' + target + '(' + ','.join(args) + ')')
    def loan(self, root, at, size, mutable=False):
        return self.calc('borrow.mut_range' if mutable else 'borrow.read_range', [root,self.const(at,'usize'),self.const(size,'usize')], 'mutbuf' if mutable else 'readbuf')
    def endloan(self, value): self.line('  _ = loan.end(' + value + ')')
    def read(self, root, at): return self.call('dfo_op_state_at', [root,self.const(at) if isinstance(at,int) else at])
    def write(self, root, at, value): return self.call('dfo_op_put', [root,self.const(at) if isinstance(at,int) else at,value], 'u32')
    def add(self, value, constant): return self.calc('int.add.wrap', [value,self.const(constant)])
    def equal(self, left, right): return self.calc('compare.eq',[left,self.const(right) if isinstance(right,int) else right],'bool')
    def all(self, *conditions):
        result=conditions[0]
        for condition in conditions[1:]: result=self.calc('bool.and',[result,condition],'bool')
        return result
    def ret(self, value): self.line('  ret(' + value + ')')
    def error(self, name, number): self.block(name); self.ret(self.const(number & U64))
    def end(self): self.line('end')

def original_helpers(root):
    output, records, names = [], [], set()
    for path, (length,digest,seeds) in PINS.items():
        raw=(root/path).read_bytes()
        if len(raw)!=length or sha(raw)!=digest: raise ValueError('Pinned original source changed: '+path)
        matches=list(re.finditer(r'^fn ([A-Za-z0-9_]+)\(.*?^end\n',raw.decode(),re.M|re.S))
        functions={m.group(1):m.group(0) for m in matches}
        if len(functions)!=len(matches): raise ValueError('Duplicate original definition: '+path)
        needed=set(seeds)
        while True:
            calls={n for name in needed for n in re.findall(r'"function":"([A-Za-z0-9_]+)"',functions[name])}
            if not calls<=functions.keys(): raise ValueError('Unresolved original helper call: '+path)
            if calls<=needed: break
            needed|=calls
        for name,old in functions.items():
            if name not in needed: continue
            if name in names: raise ValueError('Original helper namespaces overlap')
            names.add(name)
            new=old.replace('fn '+name+'(','fn dfo_'+name+'(',1)
            for callee in needed: new=new.replace('"function":"'+callee+'"','"function":"dfo_'+callee+'"')
            inverse=new.replace('fn dfo_'+name+'(','fn '+name+'(',1)
            for callee in needed: inverse=inverse.replace('"function":"dfo_'+callee+'"','"function":"'+callee+'"')
            if inverse!=old: raise ValueError('Complete original helper inverse mismatch: '+name)
            output.append(new)
            records.append(dict(source=path,name=name,bytes=len(old.encode()),sha256=sha(old.encode()),renamed_bytes=len(new.encode()),renamed_sha256=sha(new.encode()),complete_inverse_match=True))
    return ''.join(output),records

def byte_helpers(h):
    c,a,b,n=h.function('dfo_equal_span','context:mutbuf,left:u64,right:u64,length:u64','read,trap','bool')
    h.jump('loop',[c,a,b,n,h.const(0)])
    c,a,b,n,i=h.block('loop','context:mutbuf,left:u64,right:u64,length:u64,index:u64')
    h.branch(h.calc('compare.lt',[i,n],'bool'),'byte',[c,a,b,n,i],'good',[])
    c,a,b,n,i=h.block('byte','context:mutbuf,left:u64,right:u64,length:u64,index:u64')
    x=h.calc('buffer.load',[c,h.cast(h.calc('int.add.wrap',[a,i]),'usize')],'u8')
    y=h.calc('buffer.load',[c,h.cast(h.calc('int.add.wrap',[b,i]),'usize')],'u8')
    h.branch(h.equal(x,y),'loop',[c,a,b,n,h.add(i,1)],'bad',[])
    h.block('good');h.ret(h.const(True,'bool'))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()

    c,a,n=h.function('dfo_zero_span','context:mutbuf,first:u64,length:u64','read,trap','bool')
    h.jump('loop',[c,a,n,h.const(0)])
    c,a,n,i=h.block('loop','context:mutbuf,first:u64,length:u64,index:u64')
    h.branch(h.calc('compare.lt',[i,n],'bool'),'byte',[c,a,n,i],'good',[])
    c,a,n,i=h.block('byte','context:mutbuf,first:u64,length:u64,index:u64')
    x=h.calc('buffer.load',[c,h.cast(h.calc('int.add.wrap',[a,i]),'usize')],'u8')
    h.branch(h.calc('compare.eq',[x,h.const(0,'u8')],'bool'),'loop',[c,a,n,h.add(i,1)],'bad',[])
    h.block('good');h.ret(h.const(True,'bool'))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()

    c,a,b,n=h.function('dfo_copy_span','context:mutbuf,source:u64,destination:u64,length:u64',result='u32')
    h.jump('loop',[c,a,b,n,h.const(0)])
    c,a,b,n,i=h.block('loop','context:mutbuf,source:u64,destination:u64,length:u64,index:u64')
    h.branch(h.calc('compare.lt',[i,n],'bool'),'byte',[c,a,b,n,i],'done',[])
    c,a,b,n,i=h.block('byte','context:mutbuf,source:u64,destination:u64,length:u64,index:u64')
    x=h.calc('buffer.load',[c,h.cast(h.calc('int.add.wrap',[a,i]),'usize')],'u8')
    at=h.cast(h.calc('int.add.wrap',[b,i]),'usize')
    h.line('  _ = buffer.store('+','.join([c,at,x])+')')
    h.jump('loop',[c,a,b,n,h.add(i,1)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()

    c,a,n=h.function('dfo_clear_span','context:mutbuf,first:u64,length:u64','write,trap','u32')
    h.jump('loop',[c,a,n,h.const(0)])
    c,a,n,i=h.block('loop','context:mutbuf,first:u64,length:u64,index:u64')
    h.branch(h.calc('compare.lt',[i,n],'bool'),'byte',[c,a,n,i],'done',[])
    c,a,n,i=h.block('byte','context:mutbuf,first:u64,length:u64,index:u64')
    at=h.cast(h.calc('int.add.wrap',[a,i]),'usize');zero=h.const(0,'u8')
    h.line('  _ = buffer.store('+','.join([c,at,zero])+')')
    h.jump('loop',[c,a,n,h.add(i,1)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()

    for name,reverse in [('dfo_stage_output',False),('dfo_commit_output',True)]:
        c,o=h.function(name,'context:mutbuf,output:mutbuf',result='u32')
        h.jump('loop',[c,o,h.const(0,'usize')])
        c,o,i=h.block('loop','context:mutbuf,output:mutbuf,index:usize')
        h.branch(h.calc('compare.lt',[i,h.const(OUTPUT_BYTES,'usize')],'bool'),'byte',[c,o,i],'done',[])
        c,o,i=h.block('byte','context:mutbuf,output:mutbuf,index:usize')
        at=h.calc('int.add.wrap',[i,h.const(STAGE,'usize')],'usize')
        source,si,destination,di=(c,at,o,i) if reverse else (o,i,c,at)
        value=h.calc('buffer.load',[source,si],'u8')
        h.line('  _ = buffer.store('+','.join([destination,di,value])+')')
        nxt=h.calc('int.add.wrap',[i,h.const(1,'usize')],'usize');h.jump('loop',[c,o,nxt])
        h.block('done');h.ret(h.const(0,'u32'));h.end()

def common_helpers(h):
    c,o=h.function('dfo_shape','context:mutbuf,output:mutbuf','read,trap','bool')
    a=h.calc('compare.eq',[h.calc('buffer.len',[c],'usize'),h.const(CONTEXT_BYTES,'usize')],'bool')
    b=h.calc('compare.eq',[h.calc('buffer.len',[o],'usize'),h.const(OUTPUT_BYTES,'usize')],'bool')
    h.ret(h.all(a,b));h.end()
    c,=h.function('dfo_canonical_valid','context:mutbuf','read,trap','bool')
    s=h.loan(c,STATE,STATE_BYTES,True)
    result=h.call('dfo_op_state_valid',[s],'bool');h.endloan(s);h.ret(result);h.end()
    c,raw=h.function('dfo_lookup','context:mutbuf,rawfd:u64','read,trap')
    fd=h.calc('bit.and',[raw,h.const(0xffffffff)])
    h.branch(h.calc('compare.lt',[fd,h.const(8)],'bool'),'slot',[c,fd],'bad',[])
    c,fd=h.block('slot','context:mutbuf,fd:u64')
    at=h.add(h.calc('int.mul.wrap',[fd,h.const(32)]),STATE+8);obj=h.read(c,at)
    h.branch(h.calc('compare.ne',[obj,h.const(0)],'bool'),'live',[obj],'bad',[])
    obj,=h.block('live','object:u64');h.ret(h.calc('int.sub.wrap',[obj,h.const(1)]))
    h.block('bad');h.ret(h.const(U64));h.end()

def owner_binding(h):
    c,=h.function('dfo_bound','context:mutbuf','read,trap','bool')
    good=h.all(h.equal(h.read(c,128),MAGIC),h.equal(h.read(c,136),1),
        h.call('dfo_zero_span',[c,h.const(144),h.const(48)],'bool'))
    h.branch(good,'canonical',[c],'bad',[])
    c,=h.block('canonical','context:mutbuf')
    h.branch(h.call('dfo_canonical_valid',[c],'bool'),'mirror',[c],'bad',[])
    c,=h.block('mirror','context:mutbuf')
    same=h.call('dfo_equal_span',[c,h.const(STATE),h.const(MIRROR),h.const(STATE_BYTES)],'bool')
    h.branch(same,'rows',[c,h.const(0)],'bad',[])
    c,i=h.block('rows','context:mutbuf,index:u64')
    h.branch(h.calc('compare.lt',[i,h.const(8)],'bool'),'row',[c,i],'good',[])
    c,i=h.block('row','context:mutbuf,index:u64')
    at=h.add(h.calc('int.mul.wrap',[i,h.const(ROW_BYTES)]),ROWS)
    ob=h.add(h.calc('int.mul.wrap',[i,h.const(48)]),STATE+384)
    ino=h.read(c,h.add(ob,8))
    h.branch(h.equal(ino,0),'free',[c,i,at],'live',[c,i,at,ob,ino])
    c,i,at=h.block('free','context:mutbuf,index:u64,row:u64')
    good=h.call('dfo_zero_span',[c,at,h.const(ROW_BYTES)],'bool')
    h.branch(good,'rows',[c,h.add(i,1)],'bad',[])
    c,i,at,ob,ino=h.block('live','context:mutbuf,index:u64,row:u64,ofd:u64,inode:u64')
    kind=h.read(c,at)
    good=h.all(h.equal(h.read(c,h.add(at,8)),h.read(c,ob)),h.equal(h.read(c,h.add(at,16)),ino),
        h.call('dfo_zero_span',[c,h.add(at,40),h.const(24)],'bool'))
    h.branch(good,'kind',[c,i,at,ob,ino,kind],'bad',[])
    c,i,at,ob,ino,kind=h.block('kind','context:mutbuf,index:u64,row:u64,ofd:u64,inode:u64,kind:u64')
    h.branch(h.equal(kind,1),'regular',[c,i,at],'directory_kind',[c,i,at,ob,ino,kind])
    c,i,at=h.block('regular','context:mutbuf,index:u64,row:u64')
    good=h.call('dfo_zero_span',[c,h.add(at,24),h.const(16)],'bool')
    h.branch(good,'rows',[c,h.add(i,1)],'bad',[])
    c,i,at,ob,ino,kind=h.block('directory_kind','context:mutbuf,index:u64,row:u64,ofd:u64,inode:u64,kind:u64')
    h.branch(h.equal(kind,2),'directory',[c,i,at,ob,ino],'bad',[])
    c,i,at,ob,ino=h.block('directory','context:mutbuf,index:u64,row:u64,ofd:u64,inode:u64')
    ext,size=h.read(c,h.add(at,24)),h.read(c,h.add(at,32))
    good=h.all(h.equal(ino,1),h.equal(h.read(c,h.add(ob,24)),1),h.equal(h.read(c,h.add(ob,32)),0),
        h.calc('compare.gt',[ext,h.const(0)],'bool'),h.calc('compare.le',[ext,h.const(0xffffffff)],'bool'),
        h.calc('compare.gt',[size,h.const(0)],'bool'),h.calc('compare.le',[size,h.const(1048576)],'bool'),
        h.equal(h.calc('bit.and',[size,h.const(1023)]),0))
    h.branch(good,'rows',[c,h.add(i,1)],'bad',[])
    h.block('good');h.ret(h.const(True,'bool'))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()

    c,=h.function('dfo_refresh','context:mutbuf',result='u32')
    h.jump('rows',[c,h.const(0)])
    c,i=h.block('rows','context:mutbuf,index:u64')
    h.branch(h.calc('compare.lt',[i,h.const(8)],'bool'),'row',[c,i],'mirror',[c])
    c,i=h.block('row','context:mutbuf,index:u64')
    at=h.add(h.calc('int.mul.wrap',[i,h.const(ROW_BYTES)]),ROWS)
    ob=h.add(h.calc('int.mul.wrap',[i,h.const(48)]),STATE+384)
    ino=h.read(c,h.add(ob,8))
    h.branch(h.equal(ino,0),'free',[c,i,at],'live',[c,i,at,ob,ino])
    c,i,at=h.block('free','context:mutbuf,index:u64,row:u64')
    h.call('dfo_clear_span',[c,at,h.const(ROW_BYTES)],'u32');h.jump('rows',[c,h.add(i,1)])
    c,i,at,ob,ino=h.block('live','context:mutbuf,index:u64,row:u64,ofd:u64,inode:u64')
    h.write(c,h.add(at,8),h.read(c,ob));h.write(c,h.add(at,16),ino);h.jump('rows',[c,h.add(i,1)])
    c,=h.block('mirror','context:mutbuf')
    h.ret(h.call('dfo_copy_span',[c,h.const(STATE),h.const(MIRROR),h.const(STATE_BYTES)],'u32'));h.end()

def owner_entries(h):
    im,c,o=h.function(EXPORTS[0],'image:readbuf,context:mutbuf,output:mutbuf')
    h.branch(h.call('dfo_shape',[c,o],'bool'),'fresh',[c],'invalid',[])
    c,=h.block('fresh','context:mutbuf')
    fresh=h.all(h.call('dfo_zero_span',[c,h.const(128),h.const(STATE-128)],'bool'),
        h.call('dfo_zero_span',[c,h.const(MIRROR),h.const(STATE_BYTES)],'bool'))
    h.branch(fresh,'canonical',[c],'invalid',[])
    c,=h.block('canonical','context:mutbuf')
    h.branch(h.call('dfo_canonical_valid',[c],'bool'),'rows',[c,h.const(0)],'bad',[])
    c,i=h.block('rows','context:mutbuf,index:u64')
    h.branch(h.calc('compare.lt',[i,h.const(8)],'bool'),'row',[c,i],'publish',[c])
    c,i=h.block('row','context:mutbuf,index:u64')
    at=h.add(h.calc('int.mul.wrap',[i,h.const(ROW_BYTES)]),ROWS)
    ob=h.add(h.calc('int.mul.wrap',[i,h.const(48)]),STATE+384)
    live=h.calc('compare.ne',[h.read(c,h.add(ob,8)),h.const(0)],'bool')
    kind=h.calc('select',[live,h.const(1),h.const(0)]);h.write(c,at,kind)
    h.jump('rows',[c,h.add(i,1)])
    c,=h.block('publish','context:mutbuf')
    h.call('dfo_refresh',[c],'u32');h.write(c,136,h.const(1));h.write(c,128,h.const(MAGIC));h.ret(h.const(0))
    h.error('invalid',-22);h.error('bad',-5);h.end()

    im,c,o=h.function(EXPORTS[1],'image:readbuf,context:mutbuf,output:mutbuf')
    h.branch(h.call('dfo_shape',[c,o],'bool'),'bound',[im,c],'invalid',[])
    im,c=h.block('bound','image:readbuf,context:mutbuf')
    h.branch(h.call('dfo_bound',[c],'bool'),'flags',[im,c],'bad',[])
    im,c=h.block('flags','image:readbuf,context:mutbuf')
    flags=h.calc('bit.and',[h.read(c,32),h.const(0xffffffff)])
    access=h.calc('bit.and',[flags,h.const(3)])
    h.branch(h.equal(access,0),'supported',[im,c,flags],'write_mode',[])
    im,c,flags=h.block('supported','image:readbuf,context:mutbuf,flags:u64')
    unknown=h.calc('bit.and',[flags,h.const(U64 ^ (65536|524288))])
    h.branch(h.equal(unknown,0),'allocate',[im,c,flags],'unsupported',[])
    im,c,flags=h.block('allocate','image:readbuf,context:mutbuf,flags:u64')
    s=h.loan(c,STATE,STATE_BYTES,True);plan=h.call('dfo_op_allocate',[s]);h.endloan(s)
    okay=h.calc('compare.lt',[plan,h.const(1<<63)],'bool')
    h.branch(okay,'linear',[im,c,flags,plan],'returned',[plan])
    im,c,flags,plan=h.block('linear','image:readbuf,context:mutbuf,flags:u64,plan:u64')
    ino=h.read(c,24);h.write(c,COORD+32,ino)
    request=h.loan(c,COORD+32,8);data=h.loan(c,COORD+128,1048576,True)
    size=h.call('native_ext2_dir_linear',[im,request,data]);h.endloan(data);h.endloan(request)
    h.branch(h.calc('compare.lt',[size,h.const(1<<63)],'bool'),'publish',[c,flags,plan,ino,size],'returned',[size])
    c,flags,plan,ino,size=h.block('publish','context:mutbuf,flags:u64,plan:u64,inode:u64,size:u64')
    s=h.loan(c,STATE,STATE_BYTES,True)
    cleanflags=h.calc('bit.and',[flags,h.const(524288)])
    fd=h.call('dfo_op_publish',[s,plan,cleanflags,h.const(1)],'u32');h.endloan(s)
    index=h.calc('int.shr.checked',[plan,h.const(8)])
    at=h.add(h.calc('int.mul.wrap',[index,h.const(ROW_BYTES)]),ROWS)
    h.write(c,at,h.const(2));h.write(c,h.add(at,24),ino);h.write(c,h.add(at,32),size)
    h.call('dfo_refresh',[c],'u32');h.ret(h.cast(fd,'u64'))
    value,=h.block('returned','value:u64');h.ret(value)
    h.error('invalid',-22);h.error('bad',-5);h.error('unsupported',-95);h.error('write_mode',-21);h.end()

    im,c,o=h.function(EXPORTS[2],'image:readbuf,context:mutbuf,output:mutbuf')
    h.branch(h.call('dfo_shape',[c,o],'bool'),'bound',[im,c,o],'invalid',[])
    im,c,o=h.block('bound','image:readbuf,context:mutbuf,output:mutbuf')
    h.branch(h.call('dfo_bound',[c],'bool'),'number',[im,c,o],'bad',[])
    im,c,o=h.block('number','image:readbuf,context:mutbuf,output:mutbuf')
    nr=h.read(c,0)
    life=h.calc('bool.or',[h.equal(nr,3),h.equal(nr,32)],'bool')
    h.branch(life,'lifecycle',[c],'replace_number',[im,c,o,nr])
    im,c,o,nr=h.block('replace_number','image:readbuf,context:mutbuf,output:mutbuf,number:u64')
    replacing=h.calc('bool.or',[h.equal(nr,33),h.equal(nr,292)],'bool')
    h.branch(replacing,'replacement',[c],'fd_number',[im,c,o,nr])
    im,c,o,nr=h.block('fd_number','image:readbuf,context:mutbuf,output:mutbuf,number:u64')
    selected=h.equal(nr,8)
    for number in (217,0,1,17,18,19,20,77,5,72): selected=h.calc('bool.or',[selected,h.equal(nr,number)],'bool')
    h.branch(selected,'lookup',[im,c,o,nr],'nosys',[])
    im,c,o,nr=h.block('lookup','image:readbuf,context:mutbuf,output:mutbuf,number:u64')
    index=h.call('dfo_lookup',[c,h.read(c,24)])
    h.branch(h.calc('compare.lt',[index,h.const(8)],'bool'),'kind',[im,c,o,nr,index],'badfd',[])
    im,c,o,nr,index=h.block('kind','image:readbuf,context:mutbuf,output:mutbuf,number:u64,index:u64')
    at=h.add(h.calc('int.mul.wrap',[index,h.const(ROW_BYTES)]),ROWS);kind=h.read(c,at)
    h.branch(h.equal(nr,217),'directory_number',[im,c,o,index,kind],'seek_number',[c,nr,index,kind])
    im,c,o,index,kind=h.block('directory_number','image:readbuf,context:mutbuf,output:mutbuf,index:u64,kind:u64')
    h.branch(h.equal(kind,2),'getdents',[im,c,o,index],'notdir',[])
    im,c,o,index=h.block('getdents','image:readbuf,context:mutbuf,output:mutbuf,index:u64')
    h.ret(h.call('dfo_getdents',[im,c,o,index]))
    c,nr,index,kind=h.block('seek_number','context:mutbuf,number:u64,index:u64,kind:u64')
    h.branch(h.equal(nr,8),'seek_kind',[c,index,kind],'fcntl_number',[c,nr,kind])
    c,index,kind=h.block('seek_kind','context:mutbuf,index:u64,kind:u64')
    h.branch(h.equal(kind,2),'directory_seek',[c,index],'regular_seek',[c])
    c,index=h.block('directory_seek','context:mutbuf,index:u64');h.ret(h.call('dfo_directory_seek',[c,index]))
    c,=h.block('regular_seek','context:mutbuf');h.ret(h.call('dfo_run_seek',[c]))
    c,nr,kind=h.block('fcntl_number','context:mutbuf,number:u64,kind:u64')
    h.branch(h.equal(nr,72),'fcntl',[c],'type_operation',[nr,kind])
    c,=h.block('fcntl','context:mutbuf')
    command=h.calc('bit.and',[h.read(c,32),h.const(0xffffffff)])
    h.branch(h.equal(command,1),'regular_seek',[c],'unsupported',[])
    nr,kind=h.block('type_operation','number:u64,kind:u64')
    h.branch(h.equal(kind,2),'directory_type',[nr],'unsupported',[])
    nr,=h.block('directory_type','number:u64')
    reading=h.calc('bool.or',[h.equal(nr,0),h.equal(nr,17)],'bool')
    reading=h.calc('bool.or',[reading,h.equal(nr,19)],'bool')
    h.branch(reading,'isdir',[],'write_number',[nr])
    nr,=h.block('write_number','number:u64')
    writing=h.calc('bool.or',[h.equal(nr,1),h.equal(nr,18)],'bool')
    writing=h.calc('bool.or',[writing,h.equal(nr,20)],'bool')
    h.branch(writing,'badfd',[],'truncate_number',[nr])
    nr,=h.block('truncate_number','number:u64')
    h.branch(h.equal(nr,77),'invalid',[],'unsupported',[])
    c,=h.block('lifecycle','context:mutbuf');h.ret(h.call('dfo_run_lifecycle',[c]))
    c,=h.block('replacement','context:mutbuf');h.ret(h.call('dfo_run_replace',[c]))
    for name,number in [('invalid',-22),('bad',-5),('badfd',-9),('notdir',-20),('isdir',-21),('nosys',-38),('unsupported',-95)]: h.error(name,number)
    h.end()

def owner_operations(h):
    for suffix,callee in [('lifecycle','vfs_lifecycle_syscalls'),('replace','vfs_replace_syscalls'),('seek','vfs_dense_seek_syscalls')]:
        c,=h.function('dfo_run_'+suffix,'context:mutbuf')
        q=h.loan(c,0,128);r=h.loan(c,REPLY,96,True);s=h.loan(c,STATE,STATE_BYTES,True)
        code=h.call('dfo_'+callee,[q,r,s],'u32');h.endloan(s);h.endloan(r);h.endloan(q)
        good=h.calc('compare.eq',[code,h.const(0,'u32')],'bool')
        h.branch(good,'published',[c],'bad',[])
        c,=h.block('published','context:mutbuf')
        result=h.read(c,REPLY);h.call('dfo_refresh',[c],'u32');h.ret(result)
        h.error('bad',-5);h.end()

    c,index,position=h.function('dfo_commit_cursor','context:mutbuf,index:u64,position:u64')
    ob=h.add(h.calc('int.mul.wrap',[index,h.const(48)]),STATE+384)
    current=h.read(c,h.add(ob,16))
    h.branch(h.equal(current,position),'unchanged',[position],'capacity',[c,ob,position])
    c,ob,position=h.block('capacity','context:mutbuf,ofd:u64,position:u64')
    gen=h.read(c,ob)
    h.branch(h.calc('compare.lt',[gen,h.const(U64)],'bool'),'publish',[c,ob,gen,position],'exhausted',[])
    c,ob,gen,position=h.block('publish','context:mutbuf,ofd:u64,generation:u64,position:u64')
    h.write(c,ob,h.add(gen,1));h.write(c,h.add(ob,16),position);h.call('dfo_refresh',[c],'u32');h.ret(position)
    position,=h.block('unchanged','position:u64');h.ret(position)
    h.error('exhausted',-75);h.end()

    c,index=h.function('dfo_directory_seek','context:mutbuf,index:u64')
    offset=h.read(c,32);origin=h.calc('bit.and',[h.read(c,40),h.const(0xffffffff)])
    h.branch(h.equal(offset,0),'origin',[c,index,origin],'unsupported',[])
    c,index,origin=h.block('origin','context:mutbuf,index:u64,origin:u64')
    h.branch(h.equal(origin,0),'rewind',[c,index],'current',[c,index,origin])
    c,index=h.block('rewind','context:mutbuf,index:u64')
    h.ret(h.call('dfo_commit_cursor',[c,index,h.const(0)]))
    c,index,origin=h.block('current','context:mutbuf,index:u64,origin:u64')
    h.branch(h.equal(origin,1),'tell',[c,index],'unsupported',[])
    c,index=h.block('tell','context:mutbuf,index:u64')
    ob=h.add(h.calc('int.mul.wrap',[index,h.const(48)]),STATE+384+16);h.ret(h.read(c,ob))
    h.error('unsupported',-95);h.end()

    im,c,o,index=h.function('dfo_getdents','image:readbuf,context:mutbuf,output:mutbuf,index:u64')
    capacity=h.calc('bit.and',[h.read(c,40),h.const(0xffffffff)])
    h.branch(h.calc('compare.le',[capacity,h.const(OUTPUT_BYTES)],'bool'),'prepare',[im,c,o,index,capacity],'invalid',[])
    im,c,o,index,capacity=h.block('prepare','image:readbuf,context:mutbuf,output:mutbuf,index:u64,capacity:u64')
    row=h.add(h.calc('int.mul.wrap',[index,h.const(ROW_BYTES)]),ROWS)
    ob=h.add(h.calc('int.mul.wrap',[index,h.const(48)]),STATE+384)
    h.write(c,COORD,h.read(c,h.add(row,24)));h.write(c,COORD+8,h.read(c,h.add(ob,16)))
    h.write(c,COORD+16,capacity);h.write(c,COORD+24,h.const(0))
    h.call('dfo_stage_output',[c,o],'u32')
    working=h.loan(c,COORD,COORD_BYTES,True);stage=h.loan(c,STAGE,OUTPUT_BYTES,True)
    result=h.call('native_ext2_dir_emit_batch',[im,working,stage]);h.endloan(stage);h.endloan(working)
    position=h.read(c,COORD+8)
    committed=h.call('dfo_commit_cursor',[c,index,position])
    good=h.calc('compare.lt',[committed,h.const(1<<63)],'bool')
    h.branch(good,'output',[c,o,result],'returned',[committed])
    c,o,result=h.block('output','context:mutbuf,output:mutbuf,result:u64')
    h.call('dfo_commit_output',[c,o],'u32');h.ret(result)
    value,=h.block('returned','value:u64');h.ret(value)
    h.error('invalid',-22);h.end()

def author(root=ROOT):
    h=HIA()
    h.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    h.line('exports('+','.join(EXPORTS)+')')
    h.line('import native_ext2_dir_linear(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
    h.line('import native_ext2_dir_emit_batch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    owner_entries(h);owner_binding(h);owner_operations(h);common_helpers(h);byte_helpers(h)
    unchanged,records=original_helpers(root)
    result=('\n'.join(h.lines)+'\n'+unchanged).encode()
    definitions=re.findall(rb'^fn ([A-Za-z0-9_]+)\(',result,re.M)
    imports={b'native_ext2_dir_linear',b'native_ext2_dir_emit_batch'}
    calls=set(re.findall(rb'"function":"([A-Za-z0-9_]+)"',result))
    if len(definitions)!=len(set(definitions)) or not calls<=set(definitions)|imports:
        raise ValueError('Generated owner function closure is incomplete')
    if len(definitions)>128 or len(result)>1048576:
        raise ValueError('Generated owner exceeds the admitted compiler profile')
    return result,dict(schema='heptakernel.ext2-dir-fd-owner-authorship.v1',
        original_sources={p:dict(bytes=v[0],sha256=v[1]) for p,v in PINS.items()},
        original_helpers=records,unchanged_complete_inverse_helpers=len(records),
        functions=len(definitions),source_bytes=len(result),source_sha256=sha(result),
        canonical_state_bytes=STATE_BYTES,canonical_abi_changed=False,exports=EXPORTS,
        imports=sorted(x.decode() for x in imports),default_runtime_integrated=False,
        native_compilations=0,native_calls=0,guest_executions=0)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');p.add_argument('--manifest',type=Path);a=p.parse_args()
    raw,report=author()
    if a.write: TARGET.write_bytes(raw)
    elif not TARGET.is_file() or TARGET.read_bytes()!=raw:
        raise SystemExit('Directory FD owner source differs from the complete authored bytes')
    report['source_exact']=TARGET.read_bytes()==raw
    if a.manifest:
        a.manifest.parent.mkdir(parents=True,exist_ok=True)
        a.manifest.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))

if __name__=='__main__': main()
