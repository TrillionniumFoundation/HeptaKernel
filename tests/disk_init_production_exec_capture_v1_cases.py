#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure specification and inputs for owned argv/envp capture.

Capture layout and pointer traversal are implemented in Python independently of
the new HIA source. The existing planner's Python interval oracle is reused for
that provider only; no native output is consulted to construct expectations.
"""
from __future__ import annotations
import hashlib,struct
import test_disk_init_usercopy_plan as ownership
PAGE=4096;MASK=(1<<64)-1
INITIAL=0x40000000;ANON=0x40200000;DATA=INITIAL+4*PAGE;STACK=INITIAL+2*PAGE
RAW_BYTES=160;OWNER_BYTES=65600;OUTPUT_BYTES=8768
RAW_AT=128;WINDOW_AT=320;REQUEST_AT=4416;PLAN_AT=4480;STAGE_AT=4672
CAPTURE_BASE=0x600000;READY=int.from_bytes(b'HKXAC001','little')
words=lambda *values:struct.pack('<'+'Q'*len(values),*(v&MASK for v in values))
get=lambda raw,at:struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def pattern(n,seed):return hashlib.shake_256(('exec-capture-v1:'+str(seed)).encode()).digest(n)
def raw_frame(argv=DATA+64,envp=DATA+128,nr=59,seed=0):
    out=bytearray(pattern(RAW_BYTES,seed))
    for at,value in ((72,DATA+512),(80,argv),(88,envp),(112,nr),(120,INITIAL+256),
                     (128,0x43),(136,0x202),(144,STACK+4032),(152,0x3b)):
        put(out,at,value)
    return bytes(out)

def memory_for(owners,fill=0xa5):
    model=ownership.owner_model(owners);assert model is not None
    pages={INITIAL+slot*PAGE:bytes([fill])*PAGE for slot in (0,2,4,5,6,7)}
    for index,physical in enumerate(model['anonymous']):
        if physical and model['table'][index]&1:
            pages[ANON+index*PAGE]=bytes([fill])*PAGE
    return pages

def write(pages,address,data):
    left=bytes(data);current=address
    while left:
        base=current//PAGE*PAGE;offset=current-base;amount=min(len(left),PAGE-offset)
        assert base in pages,(hex(address),len(data),hex(base))
        page=bytearray(pages[base]);page[offset:offset+amount]=left[:amount]
        pages[base]=bytes(page);left=left[amount:];current+=amount

def read(pages,address,count):
    result=bytearray()
    while len(result)<count:
        current=address+len(result);base=current//PAGE*PAGE;offset=current-base
        assert base in pages,('oracle source missing',hex(current),count)
        amount=min(count-len(result),PAGE-offset);result.extend(pages[base][offset:offset+amount])
    return bytes(result)

def oracle(raw,owners,before,pages,*,mode=0,trigger=0):
    events=[];work=bytearray(before)
    def result(value):
        return dict(status=value&MASK,signed_status=value if value<0 else
                    (value-(1<<64) if value>>63 else value),output=bytes(work),
                    transport_trace=b''.join(events),transfer_calls=len(events))
    if (len(raw),len(owners),len(before))!=(RAW_BYTES,OWNER_BYTES,OUTPUT_BYTES):
        return result(-22)
    if get(raw,112)&0xffffffff!=59:
        return result(-22)
    work[:]=bytes(OUTPUT_BYTES);work[RAW_AT:RAW_AT+RAW_BYTES]=raw
    put(work,80,PAGE);put(work,112,get(owners,272))
    class Refusal(Exception):
        def __init__(self,value):self.value=value
    def copy(address,count):
        request=ownership.request(address,count,0)
        work[REQUEST_AT:REQUEST_AT+64]=request
        planned=ownership.model(request,owners,bytes(work[PLAN_AT:PLAN_AT+192]))
        work[PLAN_AT:PLAN_AT+192]=planned['output']
        if planned['signed_status']:
            raise Refusal(planned['signed_status'])
        plan=planned['output'];prefix=planned['prefix'];generation=get(owners,272)
        if prefix>count or get(plan,56)!=get(work,112) or generation!=get(work,112):
            raise Refusal(-5)
        index=len(events)+1;put(work,104,index)
        applied=mode if index==trigger else 0
        returned=prefix
        if applied==1:returned=-16
        elif applied==2:returned=prefix+1
        elif applied==4:returned=-5
        else:
            captured=read(pages,address,prefix) if prefix else b''
            work[STAGE_AT:STAGE_AT+prefix]=captured
            if applied==3:returned=prefix-1 if prefix else 1
            elif applied==5 and prefix:
                work[STAGE_AT]^=1
        events.append(words(index,applied,address,count,prefix,returned,generation,get(plan,48))+plan)
        if returned<0:raise Refusal(returned)
        if returned!=prefix or get(owners,272)!=get(work,112):raise Refusal(-5)
        return prefix
    try:
        copy(0,0)
        for which,original in enumerate((get(raw,80),get(raw,88))):
            if not original:continue
            put(work,32+which*8,CAPTURE_BASE+get(work,72))
            pointer=original
            while True:
                if copy(pointer,8)!=8:raise Refusal(-14)
                string=get(work,STAGE_AT);front=get(work,72);tail=get(work,80)
                if front+8>tail:raise Refusal(-7)
                if not string:
                    put(work,WINDOW_AT+front,0);put(work,72,front+8);break
                if front+16>=tail:raise Refusal(-7)
                capacity=tail-front-16;copied=copy(string,capacity)
                saved=bytes(work[STAGE_AT:STAGE_AT+copied])
                nul=saved.find(b'\0')
                if nul<0:raise Refusal(-14 if copied<capacity else -7)
                captured=saved[:nul+1];begin=tail-len(captured)
                work[WINDOW_AT+begin:WINDOW_AT+tail]=captured
                put(work,WINDOW_AT+front,CAPTURE_BASE+begin)
                put(work,72,front+8);put(work,80,begin)
                put(work,64,get(work,64)+len(captured))
                put(work,48+which*8,get(work,48+which*8)+1)
                if pointer+8>MASK:raise Refusal(-14)
                pointer+=8
        for at,value in ((8,1),(16,RAW_BYTES),(24,OUTPUT_BYTES),(88,59),(96,WINDOW_AT),(120,3)):
            put(work,at,value)
        put(work,0,READY)
        return result(0)
    except Refusal as error:
        assert get(work,0)==0
        return result(error.value)

def source_vectors(pages,argv,envp):
    def vector(pointer):
        if pointer==0:return []
        result=[]
        for _ in range(513):
            address=get(read(pages,pointer,8),0)
            if not address:return result
            string=bytearray()
            for i in range(PAGE):
                value=read(pages,address+i,1);string.extend(value)
                if value==b'\0':break
            else:raise ValueError('unterminated')
            result.append(bytes(string));pointer+=8
        raise ValueError('unterminated vector')
    return vector(argv),vector(envp)

def captured_vectors(output):
    assert get(output,0)==READY
    window=output[WINDOW_AT:WINDOW_AT+PAGE]
    virtual={CAPTURE_BASE:window}
    return source_vectors(virtual,get(output,32),get(output,40))

def cases():
    base=ownership.fixture(fragmented=True,seed=61)
    dense=ownership.transition(base,ownership.policy.admit(length=8*PAGE))
    ro=ownership.transition(dense,ownership.policy.admit(10,ANON+PAGE,PAGE,prot=1))
    none=ownership.transition(dense,ownership.policy.admit(10,ANON+PAGE,PAGE,prot=0))
    hole=ownership.transition(dense,ownership.policy.admit(11,ANON+PAGE,PAGE))
    rows=[]
    def add(name,owners=base,pages=None,argv=DATA+64,envp=DATA+128,nr=59,mode=0,trigger=0,extent=None):
        pages=memory_for(owners) if pages is None else dict(pages)
        raw=raw_frame(argv,envp,nr,len(rows));before=pattern(OUTPUT_BYTES,7000+len(rows))
        if extent:
            index,size=extent;roots=[raw,owners,before];roots[index]=(roots[index]+b'\x76'*max(0,size-len(roots[index])))[:size]
            raw,owners,before=roots
        row=dict(name=name,raw=raw,owners=owners,before=before,pages=pages,mode=mode,trigger=trigger)
        assert name not in {r['name'] for r in rows};rows.append(row);return row
    def standard(owners=base):
        p=memory_for(owners)
        write(p,DATA+64,words(DATA+512,DATA+520,0))
        write(p,DATA+128,words(DATA+544,0))
        write(p,DATA+512,b'init\0');write(p,DATA+520,b'-s\0');write(p,DATA+544,b'A=B\0')
        return p
    regular=standard()
    add('null-vectors',argv=0,envp=0)
    empty=memory_for(base);write(empty,DATA+64,words(0));write(empty,DATA+128,words(0))
    add('nonnull-empty-vectors',pages=empty)
    add('ordinary-two-arguments-one-environment',pages=regular)
    for high in (1,0x80000000,0xffffffff):
        add('syscall-high-word-'+str(high),pages=regular,nr=(high<<32)|59)
    for nr in (0,58,60,0x4000003b,0x8000003b,MASK):
        add('different-low-syscall-'+str(nr),pages=regular,nr=nr)
    for index,length in enumerate((RAW_BYTES,OWNER_BYTES,OUTPUT_BYTES)):
        for size in (0,1,length-1,length+1):
            add(f'root-extent-{index}-{size}',pages=regular,extent=(index,size))
    for label,owners in (('dense',dense),('readonly',ro),('none',none),('hole',hole)):
        p=memory_for(owners);write(p,ANON+64,words(ANON+PAGE-3,0));write(p,ANON+PAGE-3,b'ab\0')
        write(p,DATA+128,words(0));add(label+'-nul-before-boundary',owners,p,ANON+64,DATA+128)
        p=memory_for(owners);write(p,ANON+64,words(ANON+PAGE-3,0));write(p,ANON+PAGE-3,b'abc')
        if ANON+PAGE in p:write(p,ANON+PAGE,b'd\0')
        add(label+'-string-cross-page',owners,p,ANON+64,0)
    for prefix in range(1,8):
        p=memory_for(hole);write(p,ANON+PAGE-prefix,words(DATA+512)[:prefix])
        add('vector-short-prefix-'+str(prefix),hole,p,ANON+PAGE-prefix,0)
    for offset in range(1,8):
        p=memory_for(ro);write(p,ANON+PAGE-offset,words(DATA+512,0));write(p,DATA+512,b'ok\0')
        add('vector-cross-page-'+str(offset),ro,p,ANON+PAGE-offset,0)
    for pointer in (1,INITIAL-1,INITIAL+PAGE,INITIAL+8*PAGE,ANON+64*PAGE,0x600000,
                    (1<<32)+DATA+64,0x7ffffffff000,1<<47,MASK-7,MASK):
        add('full-width-argv-'+hex(pointer),pages=regular,argv=pointer,envp=0)
        add('full-width-envp-'+hex(pointer),pages=regular,argv=0,envp=pointer)
    for pointer in (INITIAL+PAGE,0x600000,(1<<32)+DATA+512,1<<47,MASK):
        p=dict(regular);write(p,DATA+64,words(pointer,0))
        add('full-width-string-'+hex(pointer),pages=p,envp=0)
    p=memory_for(base);write(p,DATA+64,words(INITIAL+PAGE-3,0));write(p,INITIAL+PAGE-3,b'ro\0')
    add('readonly-code-string',pages=p,envp=0)
    p=memory_for(base);write(p,DATA+64,words(STACK+PAGE-2,0));write(p,STACK+PAGE-2,b'x\0')
    add('stack-end-string',pages=p,envp=0)
    p=memory_for(base);write(p,DATA+64,words(DATA+512,DATA+512,DATA+513,0));write(p,DATA+512,b'ab\0')
    write(p,DATA+128,words(DATA+512,0));add('repeated-and-overlapping-strings',pages=p)
    p=memory_for(base);write(p,DATA+64,words(DATA+512,0));write(p,DATA+512,b'shared\0')
    add('same-argv-envp-vector',pages=p,envp=DATA+64)
    for count in (1,2,31,127,454,455):
        p=memory_for(base);write(p,DATA,words(*([DATA+4095]*count+[0])));write(p,DATA+4095,b'\0')
        add('repeated-empty-argument-count-'+str(count),pages=p,argv=DATA,envp=0)
    for length in (1,2,31,255,4079,4080,4081):
        p=memory_for(base,fill=0x61);write(p,DATA,words(DATA+PAGE,0))
        if length<=4081:write(p,DATA+PAGE,b'x'*(length-1)+b'\0')
        add('string-capacity-'+str(length),pages=p,argv=DATA,envp=0)
    p=memory_for(base,fill=0x61);write(p,DATA,words(DATA+PAGE,0))
    add('unterminated-through-capacity',pages=p,argv=DATA,envp=0)
    for offset in (0,8,16,32,64,272,280,4096,8208,53312,53440):
        bad=ownership.edited(base,offset,get(base,offset)^1)
        add('owner-corruption-'+str(offset),bad,regular)
    for mode in (1,2,3,4):
        for trigger in (1,2,3,4,5,6,7,8,9):
            add(f'transport-control-{mode}-{trigger}',pages=regular,mode=mode,trigger=trigger)
    return rows
