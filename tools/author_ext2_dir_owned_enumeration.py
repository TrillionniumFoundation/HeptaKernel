#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author the resident probe/replay transaction around the unchanged directory owner."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'src/ext2_dir_owned_enumeration.hepta'
U64 = (1 << 64) - 1
MAGIC = int.from_bytes(b'DIRENUM1', 'little')
PROTOCOL, PROTOCOL_BYTES = 18784, 416
AUTHORITY, AUTHORITY_BYTES, BACKUP = 128, 18560, 81920
OWNER_BYTES, SYSTEM_BYTES, OUTPUT, OUTPUT_BYTES = 1336192, 122880, 66016, 4096
STATE, MIRROR, ROWS, STAGE, COORD, SLOTS = 704, 9696, 192, 19200, 23296, 1072000
EXPORTS = ['native_ext2_dir_owned_probe', 'native_ext2_dir_owned_replay']
PINS = {
    'src/ext2_dir_fd_owner.hepta': (189105, '28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700'),
    'src/ext2_dir_emit_batch.hepta': (13463, '07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c'),
    'compatibility/native-ext2-dir-fd-owner-abi.json': (9167, '19fffe5e48a76ff4f4ba96546157d4f8003a2723a277d6275bb6b1f9fd9f7e2b'),
    'compatibility/native-ext2-dir-emit-batch-abi.json': (3901, '664fa817b0e3f4c864a5f112c2aec06e6cacd735e2cdcc8c03dd357a8a4ee981'),
    'compatibility/native-ext2-dir-snapshot-abi.json': (4586, 'b9b751e0dd3869c44e866497f4d53dbdc0552c5b663116ff589499ef7bea8f90'),
    'compatibility/native-linux-dirent64-batch-abi.json': (4166, '772a0f65c8f177360acc226bb23b85df94015d5f4fc3b26ee5ce7ba951eaa1c2'),
    'compatibility/hia-link-disjoint-toolchain-lock.json': (4436, 'c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04'),
}

class HIA:
    def __init__(self): self.lines, self.n = [], 0
    def line(self, value): self.lines.append(value)
    def block(self, name, fields=''):
        fields = fields.split(',') if fields else []
        names = [name+'_'+f.split(':')[0] for f in fields]
        self.line('block '+name+'('+','.join(n+':'+f.split(':')[1] for n,f in zip(names,fields))+')')
        return names
    def function(self, name, fields, effects='read,write,trap', result='u64'):
        self.n=0
        self.line('fn '+name+'('+','.join('start_'+f for f in fields.split(','))+') -> ('+result+') effects('+effects+') entry(start)')
        return self.block('start',fields)
    def op(self,kind,expression):
        name='v'+str(self.n);self.n+=1;self.line('  '+name+':'+kind+' = '+expression);return name
    def const(self,value,kind='u64'):return self.op(kind,'const() '+json.dumps({'value':value},separators=(',',':')))
    def calc(self,operation,arguments,kind='u64'):return self.op(kind,operation+'('+','.join(arguments)+')')
    def call(self,function,arguments,kind='u64'):return self.op(kind,'call('+','.join(arguments)+') {"function":"'+function+'"}')
    def cast(self,value,kind):return self.op(kind,'int.cast('+value+') {"mode":"wrap"}')
    def add(self,value,number):return self.calc('int.add.wrap',[value,self.const(number) if isinstance(number,int) else number])
    def mul(self,value,number):return self.calc('int.mul.wrap',[value,self.const(number)])
    def eq(self,left,right):return self.cmp('eq',left,right)
    def cmp(self,operation,left,right):return self.calc('compare.'+operation,[left,self.const(right) if isinstance(right,int) else right],'bool')
    def combine(self,operation,conditions):
        value=conditions[0]
        for condition in conditions[1:]:value=self.calc(operation,[value,condition],'bool')
        return value
    def all(self,*conditions):return self.combine('bool.and',conditions)
    def any(self,*conditions):return self.combine('bool.or',conditions)
    def read(self,root,at,width=8):return self.call('doe_read',[root,self.const(at) if isinstance(at,int) else at,self.const(width)])
    def write(self,root,at,value):return self.call('doe_write',[root,self.const(at) if isinstance(at,int) else at,value],'u32')
    def field(self,owner,offset):return self.read(owner,PROTOCOL+offset)
    def put(self,owner,offset,value):return self.write(owner,PROTOCOL+offset,value)
    def branch(self,condition,yes,ya,no,na):self.line('  branch '+condition+' '+yes+'('+','.join(ya)+') '+no+'('+','.join(na)+')')
    def jump(self,target,arguments):self.line('  jump '+target+'('+','.join(arguments)+')')
    def ret(self,value):self.line('  ret('+value+')')
    def error(self,label,number):self.block(label);self.ret(self.const(number&U64))
    def end(self):self.line('end')

def byte_helpers(h):
    r,at,width=h.function('doe_read','root:mutbuf,at:u64,width:u64','read,trap')
    h.jump('loop',[r,at,width,h.const(0),h.const(0)])
    r,at,width,index,value=h.block('loop','root:mutbuf,at:u64,width:u64,index:u64,value:u64')
    h.branch(h.cmp('lt',index,width),'byte',[r,at,width,index,value],'done',[value])
    r,at,width,index,value=h.block('byte','root:mutbuf,at:u64,width:u64,index:u64,value:u64')
    byte=h.calc('buffer.load',[r,h.cast(h.add(at,index),'usize')],'u8')
    shifted=h.calc('int.shl.checked',[h.cast(byte,'u64'),h.mul(index,8)])
    h.jump('loop',[r,at,width,h.add(index,1),h.calc('bit.or',[value,shifted])])
    value,=h.block('done','value:u64');h.ret(value);h.end()
    r,at,value=h.function('doe_write','root:mutbuf,at:u64,value:u64','write,trap','u32')
    h.jump('loop',[r,at,value,h.const(0)])
    r,at,value,index=h.block('loop','root:mutbuf,at:u64,value:u64,index:u64')
    h.branch(h.cmp('lt',index,8),'byte',[r,at,value,index],'done',[])
    r,at,value,index=h.block('byte','root:mutbuf,at:u64,value:u64,index:u64')
    byte=h.cast(h.calc('int.shr.checked',[value,h.mul(index,8)]),'u8');address=h.cast(h.add(at,index),'usize')
    h.line('  _ = buffer.store('+','.join([r,address,byte])+')');h.jump('loop',[r,at,value,h.add(index,1)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()
    r,at,size=h.function('doe_zero','root:mutbuf,at:u64,size:u64','read,trap','bool')
    h.jump('loop',[r,at,size,h.const(0)])
    r,at,size,index=h.block('loop','root:mutbuf,at:u64,size:u64,index:u64')
    h.branch(h.cmp('lt',index,size),'byte',[r,at,size,index],'good',[])
    r,at,size,index=h.block('byte','root:mutbuf,at:u64,size:u64,index:u64')
    value=h.read(r,h.add(at,index),1)
    h.branch(h.eq(value,0),'loop',[r,at,size,h.add(index,1)],'bad',[])
    h.block('good');h.ret(h.const(True,'bool'));h.block('bad');h.ret(h.const(False,'bool'));h.end()
    r,=h.function('doe_reset_protocol','owner:mutbuf','write,trap','u32')
    h.jump('loop',[r,h.const(0)])
    r,index=h.block('loop','owner:mutbuf,index:u64')
    h.branch(h.cmp('lt',index,PROTOCOL_BYTES),'word',[r,index],'done',[])
    r,index=h.block('word','owner:mutbuf,index:u64')
    h.write(r,h.add(index,PROTOCOL),h.const(0));h.jump('loop',[r,h.add(index,8)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()
    r,=h.function('doe_save_request','owner:mutbuf',result='u32')
    h.jump('loop',[r,h.const(0)])
    r,index=h.block('loop','owner:mutbuf,index:u64')
    h.branch(h.cmp('lt',index,128),'word',[r,index],'done',[])
    r,index=h.block('word','owner:mutbuf,index:u64')
    h.write(r,h.add(index,PROTOCOL+192),h.read(r,index));h.jump('loop',[r,h.add(index,8)])
    h.block('done');h.ret(h.const(0,'u32'));h.end()
    r,=h.function('doe_request_same','owner:mutbuf','read,trap','bool')
    h.jump('loop',[r,h.const(0)])
    r,index=h.block('loop','owner:mutbuf,index:u64')
    h.branch(h.cmp('lt',index,128),'word',[r,index],'good',[])
    r,index=h.block('word','owner:mutbuf,index:u64')
    h.branch(h.eq(h.read(r,index),h.read(r,h.add(index,PROTOCOL+192))),'loop',[r,h.add(index,8)],'bad',[])
    h.block('good');h.ret(h.const(True,'bool'));h.block('bad');h.ret(h.const(False,'bool'));h.end()
    for name,reverse in [('doe_backup',False),('doe_restore',True)]:
        owner,system=h.function(name,'owner:mutbuf,system:mutbuf',result='u32')
        h.jump('loop',[owner,system,h.const(0)])
        owner,system,index=h.block('loop','owner:mutbuf,system:mutbuf,index:u64')
        h.branch(h.cmp('lt',index,AUTHORITY_BYTES),'word',[owner,system,index],'done',[])
        owner,system,index=h.block('word','owner:mutbuf,system:mutbuf,index:u64')
        source,at,target,to=(system,BACKUP,owner,AUTHORITY) if reverse else (owner,AUTHORITY,system,BACKUP)
        h.write(target,h.add(index,to),h.read(source,h.add(index,at)));h.jump('loop',[owner,system,h.add(index,8)])
        h.block('done');h.ret(h.const(0,'u32'));h.end()

def state_helpers(h):
    owner,system=h.function('doe_shape','owner:mutbuf,system:mutbuf','read,trap','bool')
    h.ret(h.all(h.calc('compare.eq',[h.calc('buffer.len',[owner],'usize'),h.const(OWNER_BYTES,'usize')],'bool'),
                h.calc('compare.eq',[h.calc('buffer.len',[system],'usize'),h.const(SYSTEM_BYTES,'usize')],'bool')));h.end()
    owner,=h.function('doe_protocol','owner:mutbuf','read,trap','bool')
    phase=h.field(owner,16)
    h.ret(h.all(h.eq(h.field(owner,0),MAGIC),h.eq(h.field(owner,8),1),h.cmp('gt',h.field(owner,24),0),
        h.cmp('ge',phase,1),h.cmp('le',phase,5),
        h.call('doe_zero',[owner,h.const(PROTOCOL+168),h.const(24)],'bool'),
        h.call('doe_zero',[owner,h.const(PROTOCOL+320),h.const(96)],'bool')));h.end()
    owner,=h.function('doe_lookup','owner:mutbuf','read,trap')
    fd=h.calc('bit.and',[h.read(owner,24),h.const(0xffffffff)])
    h.branch(h.cmp('lt',fd,8),'fd',[owner,fd],'bad',[])
    owner,fd=h.block('fd','owner:mutbuf,fd:u64')
    obj=h.read(owner,h.add(h.mul(fd,32),STATE+8))
    h.branch(h.all(h.cmp('ge',obj,1),h.cmp('le',obj,8)),'good',[obj],'bad',[])
    obj,=h.block('good','object:u64');h.ret(h.calc('int.sub.wrap',[obj,h.const(1)]))
    h.block('bad');h.ret(h.const(U64));h.end()
    owner,index,field=h.function('doe_ofd','owner:mutbuf,index:u64,field:u64','read,trap')
    h.branch(h.cmp('lt',index,8),'valid',[owner,index,field],'bad',[])
    owner,index,field=h.block('valid','owner:mutbuf,index:u64,field:u64')
    h.ret(h.read(owner,h.add(h.add(h.mul(index,48),STATE+384),field)))
    h.block('bad');h.ret(h.const(0));h.end()
    owner,system,cursor,transition=h.function('doe_authority',
        'owner:mutbuf,system:mutbuf,cursor:u64,transition:bool','read,trap','bool')
    original=h.field(owner,40);generation=h.field(owner,64)
    changed=h.all(transition,h.cmp('ne',original,cursor))
    safe=h.any(h.calc('bool.not',[changed],'bool'),h.cmp('lt',generation,U64))
    h.branch(safe,'prepare',[owner,system,cursor,transition,changed,generation],'bad',[])
    owner,system,cursor,transition,changed,generation=h.block('prepare',
        'owner:mutbuf,system:mutbuf,cursor:u64,transition:bool,changed:bool,generation:u64')
    wanted=h.calc('select',[changed,h.add(generation,1),generation]);index=h.field(owner,56)
    h.jump('loop',[owner,system,cursor,transition,wanted,index,h.const(0)])
    owner,system,cursor,transition,generation,index,offset=h.block('loop',
        'owner:mutbuf,system:mutbuf,cursor:u64,transition:bool,generation:u64,index:u64,offset:u64')
    h.branch(h.cmp('lt',offset,AUTHORITY_BYTES),'word',
        [owner,system,cursor,transition,generation,index,offset],'good',[])
    owner,system,cursor,transition,generation,index,offset=h.block('word',
        'owner:mutbuf,system:mutbuf,cursor:u64,transition:bool,generation:u64,index:u64,offset:u64')
    at=h.add(offset,AUTHORITY);canonical=h.add(h.mul(index,48),STATE+384)
    mirror=h.add(h.mul(index,48),MIRROR+384);typed=h.add(h.mul(index,64),ROWS+8)
    gen_word=h.all(transition,h.any(h.eq(at,canonical),h.eq(at,mirror),h.eq(at,typed)))
    pos_word=h.all(transition,h.any(h.eq(at,h.add(canonical,16)),h.eq(at,h.add(mirror,16))))
    value=h.read(system,h.add(offset,BACKUP));value=h.calc('select',[gen_word,generation,value])
    value=h.calc('select',[pos_word,cursor,value])
    h.branch(h.eq(h.read(owner,at),value),'loop',
        [owner,system,cursor,transition,generation,index,h.add(offset,8)],'bad',[])
    h.block('good');h.ret(h.const(True,'bool'));h.block('bad');h.ret(h.const(False,'bool'));h.end()
    image,owner,system=h.function('doe_provider','image:readbuf,owner:mutbuf,system:mutbuf')
    view=h.calc('borrow.mut_range',[system,h.const(OUTPUT,'usize'),h.const(OUTPUT_BYTES,'usize')],'mutbuf')
    result=h.call('native_ext2_dir_fd_dispatch',[image,owner,view])
    h.line('  _ = loan.end('+view+')');h.ret(result);h.end()
    owner,reason=h.function('doe_fatal','owner:mutbuf,reason:u64')
    h.put(owner,128,reason);h.put(owner,120,h.const((-5)&U64));h.put(owner,16,h.const(5))
    h.ret(h.const((-5)&U64));h.end()

def record_helpers(h):
    owner,cursor,size=h.function('doe_first_live','owner:mutbuf,cursor:u64,size:u64','read,trap')
    h.jump('scan',[owner,cursor,size])
    owner,cursor,size=h.block('scan','owner:mutbuf,cursor:u64,size:u64')
    h.branch(h.cmp('lt',cursor,size),'extent',[owner,cursor,size],'bad',[])
    owner,cursor,size=h.block('extent','owner:mutbuf,cursor:u64,size:u64')
    h.branch(h.cmp('le',h.add(cursor,8),size),'record',[owner,cursor,size],'bad',[])
    owner,cursor,size=h.block('record','owner:mutbuf,cursor:u64,size:u64')
    at=h.add(cursor,COORD+128);length=h.read(owner,h.add(at,4),2)
    good=h.all(h.cmp('ge',length,12),h.eq(h.calc('bit.and',[length,h.const(3)]),0),h.cmp('le',h.add(cursor,length),size))
    h.branch(good,'inode',[owner,cursor,size,at,length],'bad',[])
    owner,cursor,size,at,length=h.block('inode','owner:mutbuf,cursor:u64,size:u64,at:u64,length:u64')
    h.branch(h.cmp('ne',h.read(owner,at,4),0),'found',[cursor],'scan',[owner,h.add(cursor,length),size])
    cursor,=h.block('found','cursor:u64');h.ret(cursor);h.block('bad');h.ret(h.const(U64));h.end()
    owner,stage,slot,length=h.function('doe_name','owner:mutbuf,stage:u64,slot:u64,length:u64','read,trap','bool')
    h.jump('loop',[owner,stage,slot,length,h.const(0)])
    owner,stage,slot,length,index=h.block('loop','owner:mutbuf,stage:u64,slot:u64,length:u64,index:u64')
    h.branch(h.cmp('lt',index,length),'byte',[owner,stage,slot,length,index],'nul',[owner,stage,slot,length])
    owner,stage,slot,length,index=h.block('byte','owner:mutbuf,stage:u64,slot:u64,length:u64,index:u64')
    left=h.read(owner,h.add(h.add(stage,19),index),1);right=h.read(owner,h.add(h.add(slot,32),index),1)
    h.branch(h.all(h.eq(left,right),h.cmp('ne',right,47)),'loop',[owner,stage,slot,length,h.add(index,1)],'bad',[])
    owner,stage,slot,length=h.block('nul','owner:mutbuf,stage:u64,slot:u64,length:u64')
    h.ret(h.all(h.eq(h.read(owner,h.add(h.add(stage,19),length),1),0),h.eq(h.read(owner,h.add(h.add(slot,32),length),1),0)))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()
    owner,=h.function('doe_candidate','owner:mutbuf','read,trap','bool')
    index=h.field(owner,56);result=h.field(owner,32);count=h.field(owner,144);first=h.field(owner,152)
    good=h.all(h.cmp('lt',index,8),h.cmp('gt',result,0),h.cmp('le',result,OUTPUT_BYTES),h.cmp('ge',count,1),h.cmp('le',count,64))
    h.branch(good,'owner',[owner,index,result,count,first],'bad',[])
    owner,index,result,count,first=h.block('owner','owner:mutbuf,index:u64,result:u64,count:u64,first:u64')
    row=h.add(h.mul(index,64),ROWS);size=h.read(owner,h.add(row,32))
    generation=h.field(owner,64);changed=h.cmp('ne',h.field(owner,40),h.field(owner,48))
    expected_generation=h.calc('select',[changed,h.add(generation,1),generation])
    good=h.all(h.eq(h.read(owner,row),2),h.cmp('ge',size,1024),h.cmp('le',size,1048576),
        h.eq(h.calc('bit.and',[size,h.const(1023)]),0),h.eq(h.call('doe_lookup',[owner]),index),
        h.eq(h.read(owner,0),217),h.eq(h.read(owner,40),h.field(owner,160)),
        h.cmp('le',result,h.calc('bit.and',[h.field(owner,160),h.const(0xffffffff)])),
        h.eq(count,h.read(owner,COORD+96)),h.cmp('le',count,h.read(owner,COORD+80)),
        h.cmp('le',h.read(owner,COORD+80),64),h.cmp('lt',h.field(owner,40),size),h.cmp('lt',first,size),
        h.eq(h.field(owner,48),h.read(owner,COORD+8)),h.eq(h.field(owner,48),h.read(owner,COORD+104)),
        h.eq(h.field(owner,72),expected_generation),h.any(h.calc('bool.not',[changed],'bool'),h.cmp('lt',generation,U64)))
    h.branch(good,'first',[owner,result,count,first,size],'bad',[])
    owner,result,count,first,size=h.block('first','owner:mutbuf,result:u64,count:u64,first:u64,size:u64')
    actual=h.call('doe_first_live',[owner,h.field(owner,40),size])
    h.branch(h.eq(actual,first),'loop',[owner,result,count,size,h.const(0),h.const(0),first],'bad',[])
    owner,result,count,size,index,used,previous=h.block('loop','owner:mutbuf,result:u64,count:u64,size:u64,index:u64,used:u64,previous:u64')
    h.branch(h.cmp('lt',index,count),'slot',[owner,result,count,size,index,used,previous],'complete',[owner,result,used,previous])
    owner,result,count,size,index,used,previous=h.block('slot','owner:mutbuf,result:u64,count:u64,size:u64,index:u64,used:u64,previous:u64')
    slot=h.add(h.mul(index,4128),SLOTS);length=h.read(owner,h.add(slot,16),4)
    reclen=h.calc('bit.and',[h.add(length,27),h.const(U64^7)]);end=h.add(used,reclen);cookie=h.read(owner,h.add(slot,8))
    good=h.all(h.cmp('ge',length,1),h.cmp('le',length,255),h.cmp('le',end,result),h.cmp('gt',cookie,previous),h.cmp('le',cookie,size),h.eq(h.read(owner,h.add(slot,24)),0))
    h.branch(good,'record',[owner,result,count,size,index,used,slot,length,reclen,end,cookie],'bad',[])
    owner,result,count,size,index,used,slot,length,reclen,end,cookie=h.block('record','owner:mutbuf,result:u64,count:u64,size:u64,index:u64,used:u64,slot:u64,length:u64,reclen:u64,end:u64,cookie:u64')
    stage=h.add(used,STAGE);inode=h.read(owner,slot)
    good=h.all(h.cmp('gt',inode,0),h.cmp('le',inode,0xffffffff),h.eq(h.read(owner,stage),inode),
        h.eq(h.read(owner,h.add(stage,8)),cookie),h.eq(h.read(owner,h.add(stage,16),2),reclen),
        h.cmp('le',h.read(owner,h.add(slot,20),4),15),h.eq(h.read(owner,h.add(stage,18),1),h.read(owner,h.add(slot,20),4)))
    h.branch(good,'name',[owner,result,count,size,index,stage,slot,length,end,cookie],'bad',[])
    owner,result,count,size,index,stage,slot,length,end,cookie=h.block('name','owner:mutbuf,result:u64,count:u64,size:u64,index:u64,stage:u64,slot:u64,length:u64,end:u64,cookie:u64')
    h.branch(h.call('doe_name',[owner,stage,slot,length],'bool'),'loop',[owner,result,count,size,h.add(index,1),end,cookie],'bad',[])
    owner,result,used,previous=h.block('complete','owner:mutbuf,result:u64,used:u64,previous:u64')
    h.ret(h.all(h.eq(result,used),h.eq(previous,h.field(owner,48))))
    h.block('bad');h.ret(h.const(False,'bool'));h.end()
    owner,=h.function('doe_prefix','owner:mutbuf','read,trap')
    wanted=h.field(owner,80);fault=h.field(owner,88);candidate=h.field(owner,32)
    valid=h.any(h.all(h.eq(fault,0),h.eq(wanted,candidate)),h.all(h.eq(fault,1),h.cmp('lt',wanted,candidate)))
    h.branch(valid,'loop',[owner,wanted,h.const(0),h.const(0),h.field(owner,152)],'bad',[])
    owner,wanted,index,used,cursor=h.block('loop','owner:mutbuf,wanted:u64,index:u64,used:u64,cursor:u64')
    h.branch(h.eq(wanted,used),'found',[cursor],'more',[owner,wanted,index,used])
    owner,wanted,index,used=h.block('more','owner:mutbuf,wanted:u64,index:u64,used:u64')
    h.branch(h.cmp('lt',index,h.field(owner,144)),'record',[owner,wanted,index,used],'bad',[])
    owner,wanted,index,used=h.block('record','owner:mutbuf,wanted:u64,index:u64,used:u64')
    slot=h.add(h.mul(index,4128),SLOTS);length=h.read(owner,h.add(slot,16),4)
    reclen=h.calc('bit.and',[h.add(length,27),h.const(U64^7)])
    h.jump('loop',[owner,wanted,h.add(index,1),h.add(used,reclen),h.read(owner,h.add(slot,8))])
    cursor,=h.block('found','cursor:u64');h.ret(cursor);h.block('bad');h.ret(h.const(U64));h.end()

def entries(h):
    image,owner,system=h.function(EXPORTS[0],'image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.call('doe_shape',[owner,system],'bool'),'protocol',[image,owner,system],'invalid',[])
    image,owner,system=h.block('protocol','image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.call('doe_zero',[owner,h.const(PROTOCOL),h.const(PROTOCOL_BYTES)],'bool'),'request',[image,owner,system,h.const(0)],'header',[image,owner,system])
    image,owner,system=h.block('header','image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.call('doe_protocol',[owner],'bool'),'phase',[image,owner,system],'invalid',[])
    image,owner,system=h.block('phase','image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.eq(h.field(owner,16),4),'sequence',[image,owner,system],'busy',[])
    image,owner,system=h.block('sequence','image:readbuf,owner:mutbuf,system:mutbuf')
    sequence=h.field(owner,24)
    h.branch(h.cmp('lt',sequence,U64),'request',[image,owner,system,sequence],'overflow',[])
    image,owner,system,sequence=h.block('request','image:readbuf,owner:mutbuf,system:mutbuf,sequence:u64')
    h.branch(h.eq(h.read(owner,0),217),'admit',[image,owner,system,sequence],'invalid',[])
    image,owner,system,sequence=h.block('admit','image:readbuf,owner:mutbuf,system:mutbuf,sequence:u64')
    index=h.call('doe_lookup',[owner]);cursor=h.call('doe_ofd',[owner,index,h.const(16)])
    generation=h.call('doe_ofd',[owner,index,h.const(0)]);count=h.read(owner,40)
    h.call('doe_reset_protocol',[owner],'u32')
    for offset,value in [(0,h.const(MAGIC)),(8,h.const(1)),(16,h.const(2)),(24,h.add(sequence,1)),(40,cursor),(56,index),(64,generation),(160,count),(136,h.cast(h.calc('buffer.len',[image],'usize'),'u64'))]:h.put(owner,offset,value)
    h.call('doe_save_request',[owner],'u32');h.call('doe_backup',[owner,system],'u32')
    result=h.call('doe_provider',[image,owner,system])
    h.put(owner,32,result);h.put(owner,48,h.call('doe_ofd',[owner,index,h.const(16)]));h.put(owner,72,h.call('doe_ofd',[owner,index,h.const(0)]))
    h.branch(h.call('doe_request_same',[owner],'bool'),'result',[owner,system,result],'fatal_request',[owner,system])
    owner,system,result=h.block('result','owner:mutbuf,system:mutbuf,result:u64')
    h.branch(h.all(h.cmp('gt',result,0),h.cmp('lt',result,1<<63)),'positive',[owner,system],'done',[owner,result])
    owner,result=h.block('done','owner:mutbuf,result:u64')
    h.put(owner,120,result);h.put(owner,16,h.const(4));h.ret(h.const(0))
    owner,system=h.block('positive','owner:mutbuf,system:mutbuf')
    index=h.field(owner,56)
    h.branch(h.cmp('lt',index,8),'candidate',[owner,system,index],'fatal_candidate',[owner,system])
    owner,system,index=h.block('candidate','owner:mutbuf,system:mutbuf,index:u64')
    size=h.read(owner,h.add(h.mul(index,64),ROWS+32))
    h.branch(h.all(h.cmp('le',size,1048576),h.cmp('lt',h.field(owner,40),size)),'snapshot',[owner,system,size],'fatal_candidate',[owner,system])
    owner,system,size=h.block('snapshot','owner:mutbuf,system:mutbuf,size:u64')
    h.put(owner,144,h.read(owner,COORD+96));h.put(owner,152,h.call('doe_first_live',[owner,h.field(owner,40),size]))
    good=h.all(h.call('doe_candidate',[owner],'bool'),h.call('doe_authority',[owner,system,h.field(owner,48),h.const(True,'bool')],'bool'))
    h.branch(good,'ready',[owner,system],'fatal_candidate',[owner,system])
    owner,system=h.block('ready','owner:mutbuf,system:mutbuf')
    h.call('doe_restore',[owner,system],'u32');h.put(owner,16,h.const(1));h.ret(h.const(1))
    owner,system=h.block('fatal_request','owner:mutbuf,system:mutbuf')
    h.call('doe_restore',[owner,system],'u32');h.ret(h.call('doe_fatal',[owner,h.const(1)]))
    owner,system=h.block('fatal_candidate','owner:mutbuf,system:mutbuf')
    h.call('doe_restore',[owner,system],'u32');h.ret(h.call('doe_fatal',[owner,h.const(2)]))
    h.error('invalid',-22);h.error('busy',-16);h.error('overflow',-75);h.end()
    image,owner,system=h.function(EXPORTS[1],'image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.call('doe_shape',[owner,system],'bool'),'protocol',[image,owner,system],'invalid',[])
    image,owner,system=h.block('protocol','image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.call('doe_protocol',[owner],'bool'),'phase',[image,owner,system],'invalid',[])
    image,owner,system=h.block('phase','image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.eq(h.field(owner,16),1),'request',[image,owner,system],'busy',[])
    image,owner,system=h.block('request','image:readbuf,owner:mutbuf,system:mutbuf')
    good=h.all(h.call('doe_request_same',[owner],'bool'),h.eq(h.read(owner,0),217),h.eq(h.read(owner,40),h.field(owner,160)),h.eq(h.cast(h.calc('buffer.len',[image],'usize'),'u64'),h.field(owner,136)))
    h.branch(good,'authority',[image,owner,system],'invalid',[])
    image,owner,system=h.block('authority','image:readbuf,owner:mutbuf,system:mutbuf')
    same=h.call('doe_authority',[owner,system,h.const(0),h.const(False,'bool')],'bool')
    h.branch(same,'original',[image,owner,system],'drift',[])
    image,owner,system=h.block('original','image:readbuf,owner:mutbuf,system:mutbuf')
    index=h.field(owner,56)
    good=h.all(h.eq(h.call('doe_lookup',[owner]),index),h.eq(h.call('doe_ofd',[owner,index,h.const(16)]),h.field(owner,40)),h.eq(h.call('doe_ofd',[owner,index,h.const(0)]),h.field(owner,64)),h.eq(h.field(owner,96),0),h.eq(h.field(owner,104),0),h.eq(h.field(owner,112),0),h.eq(h.field(owner,120),0),h.eq(h.field(owner,128),0))
    h.branch(good,'candidate',[image,owner,system],'invalid',[])
    image,owner,system=h.block('candidate','image:readbuf,owner:mutbuf,system:mutbuf')
    h.branch(h.call('doe_candidate',[owner],'bool'),'prefix',[image,owner,system],'invalid',[])
    image,owner,system=h.block('prefix','image:readbuf,owner:mutbuf,system:mutbuf')
    cursor=h.call('doe_prefix',[owner])
    h.branch(h.cmp('ne',cursor,U64),'replay',[image,owner,system,cursor],'invalid',[])
    image,owner,system,cursor=h.block('replay','image:readbuf,owner:mutbuf,system:mutbuf,cursor:u64')
    completed=h.field(owner,80);original_count=h.field(owner,160)
    count=h.calc('select',[h.eq(h.field(owner,88),0),original_count,completed])
    h.put(owner,96,cursor);h.put(owner,16,h.const(3));h.write(owner,40,count)
    result=h.call('doe_provider',[image,owner,system]);h.write(owner,40,original_count)
    actual_cursor=h.call('doe_ofd',[owner,h.field(owner,56),h.const(16)])
    h.put(owner,104,result);h.put(owner,112,actual_cursor)
    h.branch(h.call('doe_request_same',[owner],'bool'),'observed',[owner,system,cursor,completed,result,actual_cursor],'fatal_request',[owner])
    owner,system,cursor,completed,result,actual_cursor=h.block('observed','owner:mutbuf,system:mutbuf,cursor:u64,completed:u64,result:u64,actual_cursor:u64')
    expected=h.calc('select',[h.eq(completed,0),h.const((-22)&U64),completed])
    h.branch(h.all(h.eq(result,expected),h.eq(actual_cursor,cursor)),'committed',[owner,system,cursor,completed],'fatal_result',[owner])
    owner,system,cursor,completed=h.block('committed','owner:mutbuf,system:mutbuf,cursor:u64,completed:u64')
    h.branch(h.call('doe_authority',[owner,system,cursor,h.const(True,'bool')],'bool'),'done',[owner,completed],'fatal_authority',[owner])
    owner,completed=h.block('done','owner:mutbuf,completed:u64')
    result=h.calc('select',[h.eq(completed,0),h.const((-14)&U64),completed])
    h.put(owner,120,result);h.put(owner,16,h.const(4));h.ret(h.const(0))
    for label,reason in [('fatal_request',3),('fatal_result',4),('fatal_authority',5)]:
        owner,=h.block(label,'owner:mutbuf');h.ret(h.call('doe_fatal',[owner,h.const(reason)]))
    h.error('invalid',-22);h.error('busy',-16);h.error('drift',-5);h.end()

def author(root=ROOT):
    inputs={}
    for name,(size,digest) in PINS.items():
        data=(root/name).read_bytes()
        if len(data)!=size or hashlib.sha256(data).hexdigest()!=digest:raise ValueError('Original provider or contract changed: '+name)
        inputs[name]=dict(bytes=size,sha256=digest)
    h=HIA();h.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    h.line('exports('+','.join(EXPORTS)+')')
    h.line('import native_ext2_dir_fd_dispatch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    entries(h);state_helpers(h);record_helpers(h);byte_helpers(h)
    raw=('\n'.join(h.lines)+'\n').encode();definitions=re.findall(rb'^fn ([A-Za-z0-9_]+)\(',raw,re.M)
    imports={b'native_ext2_dir_fd_dispatch'};calls=set(re.findall(rb'"function":"([A-Za-z0-9_]+)"',raw))
    if len(definitions)!=len(set(definitions)) or not calls<=set(definitions)|imports:raise ValueError('Incomplete authored function closure')
    if len(definitions)>128 or len(raw)>1048576:raise ValueError('Authored source exceeds released profile')
    return raw,dict(schema='heptakernel.ext2-dir-owned-enumeration-authorship.v1',original_inputs=inputs,
        functions=len(definitions),source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),exports=EXPORTS,
        imports=['native_ext2_dir_fd_dispatch'],source_call_sites=1,authority_backup_bytes=AUTHORITY_BYTES,
        protocol_bytes=PROTOCOL_BYTES,original_providers_modified=False,native_compilations=0,native_calls=0,
        guest_executions=0,usercopy_implemented=False,default_runtime_integrated=False)

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--write',action='store_true');parser.add_argument('--manifest',type=Path)
    options=parser.parse_args();raw,report=author()
    if options.write:TARGET.write_bytes(raw)
    elif not TARGET.is_file() or TARGET.read_bytes()!=raw:raise SystemExit('Enumeration source differs from exact authored bytes')
    report['source_exact']=TARGET.read_bytes()==raw
    if options.manifest:
        options.manifest.parent.mkdir(parents=True,exist_ok=True);options.manifest.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))

if __name__=='__main__':main()
