# SPDX-License-Identifier: GPL-2.0-only
"""Byte-oriented field schedule; no HIA parser or native calls."""
from __future__ import annotations
import struct
MASK=(1<<64)-1
MAGIC=int.from_bytes(b'DIRFLD01','little')
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,*values):struct.pack_into('<'+'Q'*len(values),raw,at,*(v&MASK for v in values))

def oracle(stage,slots,plan):
    if (len(stage),len(slots),len(plan))!=(4096,264192,320):return -22&MASK,plan
    selected,total,count,first,base,*reserved=struct.unpack_from('<8Q',plan)
    if not(0<=selected<count<=64 and 0<total<=4096 and first<1048576) or any(reserved):return -22&MASK,plan
    records=[];position=0;current=first
    for index in range(count):
        if position+24>total:return -5&MASK,plan
        inode,cookie,length,flags,reserved=struct.unpack_from('<QQIIQ',slots,index*4128)
        reclen=(length+27)//8*8
        if not(1<=length<=255 and 1<=inode<=0xffffffff and current<cookie<=1048576 and flags<=15 and not reserved and position+reclen<=total):return -5&MASK,plan
        name=slots[index*4128+32:index*4128+32+length]
        if b'/' in name or slots[index*4128+32+length] or stage[position+19+length]:return -5&MASK,plan
        if struct.unpack_from('<QQHB',stage,position)!=(inode,cookie,reclen,flags) or stage[position+19:position+19+length]!=name:return -5&MASK,plan
        records.append((position,reclen,length,current));position+=reclen;current=cookie
    if position!=total:return -5&MASK,plan
    position,reclen,length,current=records[selected];previous=records[selected-1][0] if selected else 0
    if not(0<=base<1<<47 and base+position+reclen<=1<<47):return -14&MASK,plan
    output=bytearray(plan);put(output,64,position,reclen,length,previous,current,base+previous,position+reclen-previous,MAGIC)
    descriptors=[(base+previous+8,8,0,current),(base+position,8,1,position),(base+position+16,2,1,position+16),
        (base+position+18,1,1,position+18),(base+position+19+length,1,0,0),(base+position+19,length,1,position+19)]
    for i,row in enumerate(descriptors):put(output,128+i*32,*row)
    return 0,bytes(output)

def fixture(names=(b'a',b'b\0c',b'last'),selected=0,base=0x70000000,first=12):
    slots=bytearray(b'\xa7'*264192);stage=bytearray(b'\xd3'*4096);plan=bytearray(b'\xe9'*320);position=0;cookie=first
    for i,name in enumerate(names):
        cookie+=1024 if i%2 else 20
        assert cookie<=1048576 and 0<len(name)<=255
        inode=0xffffff00+i;dtype=(0,1,2,4,6,8,10,12,15)[i%9];reclen=(len(name)+27)//8*8
        assert position+reclen<=4096
        struct.pack_into('<QQIIQ',slots,i*4128,inode,cookie,len(name),dtype,0)
        slots[i*4128+32:i*4128+33+len(name)]=name+b'\0'
        struct.pack_into('<QQHB',stage,position,inode,cookie,reclen,dtype)
        stage[position+19:position+20+len(name)]=name+b'\0';position+=reclen
    put(plan,0,selected,position,len(names),first,base,0,0,0)
    return bytes(stage),bytes(slots),bytes(plan)

def cases():
    for length in range(1,256):
        name=bytes((97+(i%23)) if i%17 else 0 for i in range(length))
        for selected in (0,1,2):yield 'name-%d-record-%d'%(length,selected),fixture((name,b'second',b'\xff\xfe'),selected)
    for selected in range(64):yield 'record64-'+str(selected),fixture(tuple(b'x' for _ in range(64)),selected)
    valid=fixture();s,t,p=valid
    for root,length in ((0,0),(0,4095),(0,4097),(1,0),(1,264191),(1,264193),(2,0),(2,319),(2,321)):
        args=list(valid);args[root]=(args[root]+b'\xa5')[:length];yield 'shape-%d-%d'%(root,length),tuple(args)
    for at,value in [(0,3),(0,MASK),(8,0),(8,4097),(8,23),(8,word(p,8)-1),(8,word(p,8)+1),(16,0),(16,65),(24,1048576),(24,MASK),(40,1),(48,MASK),(56,1)]:
        q=bytearray(p);put(q,at,value);yield 'request-%d-%d'%(at,value),(s,t,bytes(q))
    for selected in (0,1,2):
        a,b,c=fixture(selected=selected);_,out=oracle(a,b,c);end=word(out,64)+word(out,72)
        for base in (0,1,(1<<47)-end,(1<<47)-end+1,(1<<47)-1,1<<47,1<<63,MASK):
            q=bytearray(c);put(q,32,base);yield 'address-%d-%d'%(selected,base),(a,b,bytes(q))
    for root,offsets in [(0,(0,7,8,15,16,17,18,19,20,24,32,40,43,44)),(1,(0,7,8,15,16,19,20,24,31,32,33,4128,4144,4160,4163))]:
        for at in offsets:
            args=list(valid);raw=bytearray(args[root]);raw[at]^=1;args[root]=bytes(raw);yield 'corruption-%d-%d'%(root,at),tuple(args)
    for name in (b'/',b'a/b',b'a\0/b'):yield 'slash-'+name.hex(),fixture((name,b'later'),0)
    for index in (0,1,2):
        for high in (16,1<<31,0xfffffff0):
            raw=bytearray(t);at=index*4128+20;flags=struct.unpack_from('<I',raw,at)[0]
            struct.pack_into('<I',raw,at,flags|high)
            yield 'snapshot-type-high-%d-%d'%(index,high),(s,bytes(raw),p)
    for root,at,value in ((1,16,0),(1,16,256),(1,16,0xffffffff),(1,8,12),(1,8,1048577),(1,0,0),(1,0,1<<32)):
        args=list(valid);raw=bytearray(args[root]);struct.pack_into('<I' if at==16 else '<Q',raw,at,value);args[root]=bytes(raw);yield 'bound-%d-%d-%d'%(root,at,value),tuple(args)
    for at in (21,22,23,word(p,8),4095):
        raw=bytearray(s);raw[at]^=0xff;yield 'padding-or-suffix-'+str(at),(bytes(raw),t,p)
