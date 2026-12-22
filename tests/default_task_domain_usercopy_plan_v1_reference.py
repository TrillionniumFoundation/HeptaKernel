#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent allocated-buffer model; recorded physical numbers are data only."""
from __future__ import annotations
import struct
import default_task_domain_owner_oracle as owner
import default_task_domain_paging_oracle as paging
MASK=(1<<64)-1
PAGE=4096
CONFIG_BYTES,CONTEXT_BYTES,PREFIX_BYTES=64,122880,65600
CACHE_AT=57344
REQUEST_MAGIC=int.from_bytes(b'HKUCQ001','little')
PLAN_MAGIC=int.from_bytes(b'HKDCP001','little')
VM_CONFIG_MAGIC=int.from_bytes(b'HKDVMC01','little')
VM_STATE_MAGIC=int.from_bytes(b'HKDVMS01','little')
INITIAL_FIRST,INITIAL_END=0x40000000,0x40008000
ANON_FIRST,ANON_END=0x40200000,0x40240000
SIZES={'plan':(64,65600,192),'bind':(64,65600)}
EXPORTS={'plan':'native_disk_init_usercopy_plan','bind':'native_default_task_domain_usercopy_bind_v1'}
word=owner.u64
words=owner.words
put64=owner.put64
def configuration(slot):
    return words(1,0x100000,0x5de000,0x409000+slot*0x7000,
        0x2c0000+slot*0x3000,0x2c2000+slot*0x3000,0x280000+slot*0x20000,slot)
def request(address,count,direction=0):
    return words(REQUEST_MAGIC,1,direction,address,count,0,0,0)
def header(config,domain):
    _,first,last,image,copy,guard,context,slot=struct.unpack('<8Q',config)
    return words(VM_CONFIG_MAGIC,1,first,last,image,image+4096,image+8192,image+16384,
        context,40960,context+32768,context+36864,ANON_FIRST,64,
        word(domain,24),word(domain,32),context+40960,16384,context+4096,4640,
        4096,544,4096,word(domain,16),copy,guard,24704,122880,
        word(domain,40),word(domain,48),word(domain,64),0)
def initial_vm(config,context):
    """Expected original VM initialization, after independently admitted paging."""
    assert len(config)==64 and len(context)==CONTEXT_BYTES
    domain=context[40960:57344]
    assert paging._configuration(config) is not None and word(config,56)==word(domain,16)
    code,after,_=owner.predict('domain_check',(domain,context[4096:8736]))
    assert code==0 and after==(domain,context[4096:8736])
    assert not any(context[:4096]) and not any(context[8736:40960])
    result=bytearray(context)
    result[12288:16928]=context[4096:8736]
    result[:256]=header(config,domain)
    result[256:384]=words(VM_STATE_MAGIC,1,1,0,word(domain,40),word(domain,48),
        0,word(domain,64),0,0,0,0,0,0,0,0)
    return bytes(result)
def _state_valid(domain,context):
    state=struct.unpack_from('<16Q',context,256)
    magic,version,generation,bank,used,arenas,owned,free,last_result,last_nr,index,count,commits,z0,z1,z2=state
    book=struct.unpack_from('<68Q',context,8192)
    occupied=sum(value!=0 for value in book[4:])
    if not (magic==VM_STATE_MAGIC and version==1 and generation>=1
            and bank in (0,1) and generation==book[2]
            and used==word(domain,40) and arenas==word(domain,48)
            and owned<=word(domain,64) and free==word(domain,64)-owned
            and commits==generation-1 and bank==(commits&1)
            and (z0,z1,z2)==(0,0,0) and owned==occupied):
        return False
    if generation==1:
        return (owned,last_result,last_nr,index,count)==(0,0,0,0,0)
    if last_nr not in (9,10,11) or index>=64 or not 1<=count<=64-index:
        return False
    wanted=ANON_FIRST+index*PAGE if last_nr==9 else 0
    return last_result==wanted or (last_nr==10 and last_result==((-12)&MASK))
def _table_valid(context):
    bank=word(context,280)
    slots=struct.unpack_from('<64Q',context,8224)
    table=struct.unpack_from('<512Q',context,32768+4096*bank)
    for i,pte in enumerate(table):
        frame=slots[i] if i<64 else 0
        if not frame:
            if pte:return False
        else:
            # P/W/A/D are the only selected permission/history bits.
            if pte&(~99&MASK)!=(frame|(1<<63)|4) or (pte&3)==2:
                return False
    return True
def admission(config,context):
    if len(config)!=64 or len(context)<57344 or paging._configuration(config) is None:
        return -22&MASK,'config'
    domain=context[40960:57344]
    current=context[4096:8736]
    code,after,detail=owner.predict('domain_check',(domain,current))
    assert after==(domain,current)
    if code:return code,'owner/'+detail['stage']
    if word(config,56)!=word(domain,16) or context[:256]!=header(config,domain):
        return -22&MASK,'header'
    if not _state_valid(domain,context):return -5&MASK,'state'
    if not _table_valid(context):return -5&MASK,'active-table'
    return 0,'admitted'
def _page(context,address,direction):
    page=address&~4095
    roles={INITIAL_FIRST:0,INITIAL_FIRST+8192:1,
           **{INITIAL_FIRST+16384+4096*i:i+2 for i in range(4)}}
    if page in roles:
        role=roles[page]
        if direction==1 and role==0:return 0
        frame=word(context,41088+8*role)
        return frame|(5 if role==0 else (1<<63)|7)
    if ANON_FIRST<=page<ANON_END:
        bank=word(context,280);index=(page-ANON_FIRST)//PAGE
        pte=word(context,32768+bank*4096+index*8)&(~96&MASK)
        return pte if pte&1 and (direction==0 or pte&2) else 0
    return 0
def publish(context,address,count,direction):
    segments=[]
    left=count;cursor=address;stage=0
    while left and len(segments)<2:
        pte=_page(context,cursor,direction)
        if not pte:break
        page=cursor&~4095;offset=cursor&4095;length=min(left,PAGE-offset)
        anonymous=ANON_FIRST<=page<ANON_END
        role=(page-ANON_FIRST)//PAGE if anonymous else ({INITIAL_FIRST:0,INITIAL_FIRST+8192:1}.get(page,2+(page-INITIAL_FIRST-16384)//PAGE))
        segments.append((page,pte&0x000ffffffffff000,offset,length,stage,int(anonymous),role,pte))
        left-=length;cursor+=length;stage+=length
    result=bytearray(192)
    result[:64]=words(PLAN_MAGIC,1,direction,address,count,stage,len(segments),word(context,272))
    for i,row in enumerate(segments):result[64+64*i:128+64*i]=words(*row)
    return bytes(result)
def predict(entry,bodies,lengths=None):
    if entry not in SIZES:raise ValueError('unknown entry')
    before=tuple(bytes(x) for x in bodies);sizes=SIZES[entry]
    declared=tuple(sizes if lengths is None else lengths)
    if len(before)!=len(sizes) or len(declared)!=len(sizes) or any(
            not isinstance(n,int) or n<0 or n>MASK or len(b)<max(s,n)
            for b,s,n in zip(before,sizes,declared,strict=True)):
        raise ValueError('complete allocated roots required')
    detail=dict(stage='shape',physical_addresses_are_data=True,physical_access_qualified=False)
    if declared!=sizes:return -22&MASK,before,detail
    if entry=='bind':
        config,context=before[0][:64],before[1]
        code,stage=admission(config,context);detail['stage']=stage
        if code:return code,before,detail
        if any(context[CACHE_AT:CACHE_AT+64]):
            detail['stage']='cache-busy';return -16&MASK,before,detail
        after=bytearray(context);after[CACHE_AT:CACHE_AT+64]=config
        detail['stage']='bound'
        return 0,(before[0],bytes(after)),detail
    request_,context,plan=before
    magic,version,direction,address,count,z0,z1,z2=struct.unpack_from('<8Q',request_)
    if magic!=REQUEST_MAGIC or version!=1 or direction>1 or count>4096 or (z0,z1,z2)!=(0,0,0):
        detail['stage']='request';return -22&MASK,before,detail
    code,stage=admission(context[CACHE_AT:CACHE_AT+64],context)
    if code:
        detail['stage']='broken-owner/'+stage;return -5&MASK,before,detail
    if count and not (address<=0x7ffffffff000 and count<=0x7ffffffff000-address
                     and (INITIAL_FIRST<=address<INITIAL_END or ANON_FIRST<=address<ANON_END)):
        detail['stage']='address';return -14&MASK,before,detail
    expected=publish(context,address,count,direction)
    detail.update(stage='published',prefix=word(expected,40),segments=word(expected,48))
    return 0,(before[0],before[1],expected+plan[192:]),detail
