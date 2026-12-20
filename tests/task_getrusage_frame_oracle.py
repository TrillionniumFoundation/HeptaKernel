#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-only captured-frame model; no hardware frames execute."""
from __future__ import annotations
import json, random, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__: raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import task_getrusage_mapped_copyout_oracle as mapped
MASK=(1<<64)-1
INVALID,INTERNAL,UNSUPPORTED=(1<<64)-22,(1<<64)-5,(1<<64)-38
RAW=('r15','r14','r13','r12','r11','r10','r9','r8','rbp','rdi','rsi','rdx','rcx','rbx','rax','rip','cs','flags','rsp','ss')
SAVED=('rax','rbx','rbp','rdi','rsi','rdx','r8','r9','r10','r12','r13','r14','r15','rcx','r11','rsp')
SEED=0x202612202d97f


def frame(*,number=98,which=0,destination=mapped.BASE+256,seed=0):
    rng=random.Random(seed)
    values={name:rng.getrandbits(64) for name in RAW}
    values.update(rax=number,rdi=which,rsi=destination,rip=0x400234,rsp=0x602000,
        cs=0x43,ss=0x3b,flags=0x202,rcx=0x400234,r11=0x202)
    return struct.pack('<20Q',*(values[name] for name in RAW))


def changed(raw,name,value):
    result=bytearray(raw);struct.pack_into('<Q',result,RAW.index(name)*8,value&MASK)
    return bytes(result)


def context(values,*,base=mapped.BASE,version=1,seed=0):
    assert len(values)==264
    return struct.pack('<2Q',version,base)+values+bytes((i*29+seed+3)&255 for i in range(728))


def expected(raw,owned,page,*,control=None):
    assert all(type(item) is bytes for item in (raw,owned,page)) and control in (None,'mapper-high')
    if (len(raw),len(owned),len(page))!=(160,1008,4096):return INVALID,raw,owned,page
    version,base=struct.unpack_from('<2Q',owned)
    if version!=1:return INVALID,raw,owned,page
    result=bytearray(owned);result[864:880]=bytes(16)
    regs=dict(zip(RAW,struct.unpack('<20Q',raw),strict=True));flags=regs['flags']
    valid=((regs['cs'],regs['ss'])==(0x43,0x3b)
        and all(4096<=regs[name]<(1<<47) for name in ('rip','rsp'))
        and flags&~0x250fd7==0 and flags&0x202==0x202
        and regs['rcx']==regs['rip'] and regs['r11']==flags)
    if not valid:return INTERNAL,raw,bytes(result),page
    result[880:1008]=struct.pack('<16Q',*(regs[name] for name in SAVED))
    if regs['rax']&0xffffffff!=98:return UNSUPPORTED,raw,bytes(result),page
    request=mapped.request(regs['rdi'],owned[16:280],destination=regs['rsi'],base=base)
    result[280:576]=request
    code,same,work,after_page=mapped.expected(request,owned[576:864],page)
    assert same==request
    result[576:864]=work
    if control:code=1<<32
    ordinary=code in (0,mapped.FAULT)
    invalid_selector=code==mapped.INVALID and regs['rdi']&0xffffffff not in mapped.SELECTORS
    if not (ordinary or invalid_selector):return INTERNAL,raw,bytes(result),after_page
    result[864:880]=struct.pack('<2Q',1,code)
    published=changed(raw,'rax',code)
    assert published[:112]==raw[:112] and published[120:]==raw[120:]
    return 0,published,bytes(result),after_page


def campaign():
    rows=[]
    values=bytes.fromhex(mapped.retained.campaign()['rows'][0]['values_hex'])
    def add(label,raw,*,owned=None,page=None,repeat=1,operation='production'):
        if owned is None:owned=context(values,seed=len(rows))
        if page is None:page=bytes((i*61+len(rows)+17)&255 for i in range(4096))
        rows.append(dict(label=label,raw_hex=raw.hex(),context_hex=owned.hex(),page_hex=page.hex(),
            repeat=repeat,operation=operation))
    for upper in (0,1,0xffffffff):
        for which in mapped.SELECTORS:
            for offset in (0,1,3952):
                add(f'normal:{upper}:{which}:{offset}',frame(number=(upper<<32)|98,
                    which=(upper<<32)|which,destination=mapped.BASE+offset,seed=len(rows)),
                    repeat=2 if upper==0 and offset==3952 else 1)
    for which in mapped.SELECTORS:
        for destination in (0,mapped.BASE-1,mapped.BASE+3953,MASK,(1<<63)|mapped.BASE):
            add(f'address:{which}:{destination}',frame(which=which,destination=destination,seed=len(rows)))
    rng=random.Random(SEED)
    for seed in range(16):
        add(f'registers:{seed}',frame(which=(0,0xffffffff,1)[seed%3],
            destination=mapped.BASE+rng.randrange(3953),seed=seed+10000))
    for name,want in (('cs',0x43),('ss',0x3b)):
        for value in (0,8,want^0x1000,MASK):
            add(f'selector:{name}:{value}',changed(frame(seed=len(rows)),name,value))
    for name in ('rip','rsp'):
        for value in (0,4095,4096,(1<<47)-1,1<<47,MASK):
            raw=changed(frame(seed=len(rows)),name,value)
            if name=='rip':raw=changed(raw,'rcx',value)
            add(f'geometry:{name}:{value}',raw)
    for bit in range(64):
        flags=0x202^(1<<bit)
        add(f'flags:{bit}',changed(changed(frame(seed=len(rows)),'flags',flags),'r11',flags))
    for name in ('rcx','r11'):
        for value in (0,1,MASK):add(f'binding:{name}:{value}',changed(frame(seed=len(rows)),name,value))
    for which,offset in mapped.SELECTORS.items():
        for field,bad in ((0,0),(0,2),(1,9),(1,64)):
            altered=bytearray(values);struct.pack_into('<Q',altered,offset+8*field,bad)
            add(f'selected-component-error:{which}:{field}:{bad}',frame(which=which,destination=0),
                owned=context(bytes(altered),seed=len(rows)))
        altered=bytearray(values)
        for other in (0,88,176):
            if other!=offset:altered[other:other+8]=bytes(8)
        add(f'unselected-record:{which}',frame(which=which),owned=context(bytes(altered)))
        for base in (0,mapped.BASE+1,1<<47):
            add(f'component-base-error:{which}:{base}',frame(which=which,destination=base),
                owned=context(values,base=base))
    for upper in (0,0xabcddcba):
        for lower in (2,0xfffffffe,0x80000000,0x7fffffff,0xfffffffd):
            for destination in (0,mapped.BASE+256):
                add(f'linux-einval:{upper}:{lower}:{destination}',
                    frame(which=(upper<<32)|lower,destination=destination,seed=len(rows)))
    # Unsupported selector dominates both malformed supplied values and base.
    for which in (2,0xfffffffe,0x80000000):
        add(f'linux-einval-before-component:{which}',frame(which=which,destination=0),
            owned=context(bytes(264),base=0))
    for number in (0,1,39,186,0x40000062,MASK):
        add(f'unsupported-number:{number}',frame(number=number,seed=len(rows)))
    for version in (0,2,MASK):
        add(f'context-version:{version}',frame(),owned=context(values,version=version))
    raw=frame();owned=context(values)
    for size in (0,1,159,161,320):add(f'raw-shape:{size}',(raw*2)[:size])
    for size in (0,1,279,280,1007,1009,2016):add(f'context-shape:{size}',raw,owned=(owned*2)[:size])
    for size in (0,4095,4097):add(f'page-shape:{size}',raw,page=bytes([0x93])*size)
    for which in mapped.SELECTORS:
        for destination in (mapped.BASE,mapped.BASE+3952,0):
            add(f'mapper-high:{which}:{destination}',frame(which=which,destination=destination),operation='mapper-high')
    counts={name:sum(row['repeat'] for row in rows if row['operation']==name)
            for name in ('production','mapper-high')}
    return dict(schema='heptakernel.task-getrusage-frame-cases.v1',seed=SEED,rows=rows,
        totals=dict(cases=len(rows),entries=sum(counts.values()),by_operation=counts),native_entries_executed=0)


if __name__=='__main__':
    plan=campaign()
    for row in plan['rows']:
        raw,owned,page=(bytes.fromhex(row[name+'_hex']) for name in ('raw','context','page'))
        control=None if row['operation']=='production' else row['operation']
        for unused in range(row['repeat']):
            code,after_raw,after_owned,after_page=expected(raw,owned,page,control=control)
            assert after_owned[:min(280,len(owned))]==owned[:min(280,len(owned))]
            assert code==0 or after_raw==raw
            raw,owned,page=after_raw,after_owned,after_page
    print(json.dumps(dict(status='PASS_PURE_DATA_ONLY',**plan['totals'],native_entries_executed=0),sort_keys=True))
