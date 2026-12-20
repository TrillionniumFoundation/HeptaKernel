#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model of staged task-pair resource collection.

This module never loads native code, reads live hardware, or runs a guest.
The original pure wait/resource models retain their own argument semantics.
"""
from __future__ import annotations
import collections,hashlib,struct,sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import task_pair_normal_oracle as original
import task_wait4_rusage_step_oracle as resource_step
import task_rusage_values_oracle as usage
import test_task_wait4_plan as raw_wait
import test_task_terminal_wait as terminal
MASK=(1<<64)-1
INVALID=(-22)&MASK;BAD=(-5)&MASK;SCOPE=(-95)&MASK
LIVE=1488;AUTHORITY=8632;STAGE=3048;PAGE=4536;STEP_LIVE=1488;WORK=1824
PENDING=int.from_bytes(b'TPRWAIT1','little')
word,put,words=original.word,original.put,original.words
SIZES={'init':(304,320,8632),'pit':(160,8632),'syscall':(160,8632,4096)}
CONTROL_NAMES=('planner-high','terminal-high','consume-high','merge-high','snapshot-high',
               'step-high','plan-mismatch','defer-no-marker','defer-high')

def config_valid(config):
    c=struct.unpack('<16Q',config)
    return (c[:2]==(0x3130435054414948,1) and 1<=c[2]<=0x7fffffff and 1<=c[4]<=0x7fffffff
        and c[2]!=c[4] and c[3]!=0 and c[5]!=0 and c[6]!=c[7]
        and all(4096<=x<0x400000 and x%4096==0 for x in c[6:8])
        and c[8:10]==(0x602000,0x603000) and c[12:]==(0x600000,0x600100,0x400000,0x600000)
        and all(0x400000<=x<0x600000 for x in c[10:12]))

def frame_valid(frame,top,syscall=False):
    w=struct.unpack('<20Q',frame)
    return (w[16]==0x33 and w[19]==0x3b and 0x400000<=w[15]<0x600000
        and top-4096<=w[18]<=top and w[18]%16==0 and w[17]&514==514 and w[17]&68311==w[17]
        and (not syscall or (w[13]==w[15] and w[4]==w[17])))

def authority_valid(a):
    h=struct.unpack('<8Q',a[:64]);c=struct.unpack('<16Q',a[64:192])
    parent=struct.unpack('<8Q',a[192:256]);child=struct.unpack('<8Q',a[256:320])
    ledger=struct.unpack('<16Q',a[640:768]);ps,cs=parent[5],child[5]
    livep,livec=ps in (1,2),cs in (1,2)
    records=(parent[:5]==(c[2],c[3],c[2],0,0) and parent[6:]==(c[6],320)
        and child[:5]==(c[4],c[5],c[4],c[2],c[3]) and child[6:]==(c[7],480))
    fixed_ledger=(ledger[:2]==(original.LEDGER_MAGIC,1) and ledger[3:10]==(c[2],c[3],c[2],c[4],c[5],c[2],c[3])
        and ledger[14]==c[4])
    live_ledger=(livec and ledger[2]==1 and ledger[10:14]==(1,0,0,0) and ledger[15]==0)
    exit_status=(ledger[11]&~0xff00)==0 and ledger[15] in (60,231)
    zombie=(cs==4 and ledger[2]==2 and ledger[10]==2 and exit_status and ledger[12:14]==(2,0))
    reaped=(cs==5 and ledger[2]==3 and ledger[10]==3 and exit_status and ledger[12:14]==(2,3))
    armed=(ps==3 and h[5]==1 and h[6] in (0,c[13]) and h[6]==word(a,392))
    unarmed=(livep and h[5:7]==(0,0))
    current=(h[3]==0 and ps==1) or (h[3]==1 and cs==1)
    return (h[:2]==(original.AUTHORITY_MAGIC,1) and 1<=h[2]<MASK and config_valid(a[64:192])
        and frame_valid(a[320:480],c[8]) and frame_valid(a[480:640],c[9])
        and ((ps==1)!=(cs==1)) and current and h[4]==(int(livep)|2*int(livec)) and h[7]==h[3]
        and (armed or unarmed) and (live_ledger or zombie or reaped) and records and fixed_ledger)

def refusal(status):
    status&=MASK
    return status if status>=1<<63 else BAD

def return_value(a,value):
    slot=word(a,24);put(a,432+160*slot,value);put(a,56,slot);return slot

def event_valid(a):
    state=word(a,720);binding=tuple(word(a,at) for at in range(1456,1488,8))
    if state==1:return binding==(0,0,0,0)
    return state in (2,3) and binding==(1,word(a,256),word(a,264),word(a,736)) and binding[3]==2

def check_values(a,control,imports):
    for at in (1280,1368):
        imports['resource_snapshot']+=1
        try:
            snapshot=usage.snapshot_raw(bytes(a[at:at+88]));status=0
            a[WORK+1080:WORK+1224]=snapshot
        except usage.InvalidRecord:status=INVALID
        if control=='snapshot-high':status=1<<32
        if status:return refusal(status)
    return 0 if word(a,1288)==word(a,1376) else INVALID

def apply_wait(a,page,waking,control,imports):
    q=words(1,word(a,656),word(a,192),word(a,200),word(a,384),word(a,416),0,0)
    a[768:832]=q;imports['raw_wait']+=1
    status,planned,detail=raw_wait.prediction('wrapper',(q,bytes(a[640:768]),bytes(a[832:1184])),(64,128,352))
    imports['terminal_plan']+=int(detail['provider_admitted']);a[832:1184]=planned[2]
    if control=='planner-high':status=1<<32
    if status:return refusal(status) if waking else return_value(a,refusal(status))
    pointer=word(a,392);resource_pointer=word(a,360)
    if pointer not in (0,0x600100) or resource_pointer not in (0,0x600200):
        return SCOPE if waking else return_value(a,SCOPE)
    disposition=word(a,936)
    if disposition==0:
        if waking or word(a,296)!=2:return BAD
        put(a,232,3);put(a,40,1);put(a,48,pointer);return original.selected(a,1)
    a[WORK:WORK+32]=words(0 if control=='defer-no-marker' else PENDING,disposition,int(waking),pointer)
    return 1<<32 if control=='defer-high' else 3

def dispatch(a,page,control,imports):
    current=word(a,24);number=word(a,432+160*current)
    if number in (60,231):
        if current==0:
            if word(a,296)!=5:return return_value(a,SCOPE)
            for at,value in ((232,6),(24,2),(32,0),(56,2)):put(a,at,value)
            return 2
        put(a,296,7);put(a,32,word(a,32)&1)
        q=words(1,number,word(a,656),word(a,256),word(a,264),word(a,192),word(a,200),word(a,544))
        a[1184:1248]=q;imports['terminal_publish']+=1
        status,after,_=terminal.prediction('publish',(q,bytes(a[640:768]),bytes(a[1248:1280])),(64,128,32))
        a[640:768]=after[1];a[1248:1280]=after[2]
        if control=='terminal-high':status=1<<32
        if status:return refusal(status)
        a[1456:1488]=words(1,word(a,256),word(a,264),word(a,736));put(a,296,4)
        return apply_wait(a,page,True,control,imports) if word(a,40)==1 else original.selected(a,0)
    if number==61:return apply_wait(a,page,False,control,imports) if current==0 else return_value(a,SCOPE)
    if number==24:
        return_value(a,0);other=current^1
        return original.selected(a,other if word(a,232+64*other)==2 else current)
    if number in (39,186):return return_value(a,word(a,192+64*current))
    if number==110:return return_value(a,word(a,216+64*current))
    return return_value(a,-38)

def resume(a,page,control,imports):
    marker,disposition,waking,pointer=struct.unpack('<4Q',a[WORK:WORK+32])
    valid=(marker==PENDING and 1<=disposition<=3 and disposition==word(a,936)
        and pointer==word(a,392) and waking==word(a,40) and word(a,432)==61
        and word(a,896)==original.READY)
    if waking==0:valid=valid and word(a,24)==0 and word(a,232)==1
    else:valid=valid and waking==1 and word(a,24)==1 and word(a,232)==3 and word(a,296)==4 and word(a,592) in (60,231)
    if not valid:return BAD
    a[STEP_LIVE:STEP_LIVE+336]=bytes(a[640:768])+bytes(a[1280:1368])+bytes(a[1456:1488])+bytes(a[1368:1456])
    imports['wait4_rusage_step']+=1;imports['raw_wait']+=1;imports['terminal_plan']+=1
    nested=control if control in ('consume-high','merge-high') else None
    status,after,detail=resource_step.prediction((bytes(a[768:832]),bytes(a[STEP_LIVE:STEP_LIVE+336]),
        bytes(a[WORK:WORK+1224])),control=nested)
    a[STEP_LIVE:STEP_LIVE+336]=after[1];a[WORK:WORK+1224]=after[2]
    imports['resource_merge']+=int(detail['resource_merge_completed'])
    imports['resource_snapshot']+=int(detail['resource_snapshot_completed'])
    if not (nested=='merge-high' and detail['resource_merge_completed']):imports['terminal_consume']+=1
    if control=='step-high':status=1<<32
    if status:return refusal(status)
    if control=='plan-mismatch':put(a,832,0)
    if bytes(a[832:1184])!=bytes(a[WORK+608:WORK+960]):return BAD
    a[640:768]=a[STEP_LIVE:STEP_LIVE+128]
    a[1280:1368]=a[STEP_LIVE+128:STEP_LIVE+216]
    a[1248:1280]=a[WORK+960:WORK+992]
    if disposition==3:put(a,296,5)
    if word(a,1272)==1 and pointer:struct.pack_into('<I',page,256,word(a,1264)&0xffffffff)
    if word(a,WORK+112)==1 and word(a,360)==0x600200:page[512:656]=a[WORK+128:WORK+272]
    put(a,432,word(a,1256));put(a,40,0);put(a,48,0)
    if waking:put(a,232,2)
    return original.selected(a,0)

def prediction(operation,before,lengths=None,control=None):
    assert operation in SIZES and control in (None,*CONTROL_NAMES)
    expected=SIZES[operation];lengths=expected if lengths is None else tuple(lengths)
    assert len(before)==len(expected)==len(lengths)
    assert all(len(raw)>=max(size,length) and length>=0 for raw,size,length in zip(before,expected,lengths,strict=True))
    imports=collections.Counter();info=dict(operation=operation,committed=False,imports={},terminal_collected=False)
    if lengths!=expected:return INVALID,tuple(before),dict(info,shape_refusal=True)
    authority_index=2 if operation=='init' else 1
    authority=bytearray(before[authority_index]);live_before=bytes(authority[:LIVE])
    def done(status,stage=None,page=None):
        admitted=status in ((0,) if operation=='init' else (0,1) if operation=='pit' else (0,1,2))
        after=list(before)
        if admitted:
            assert stage is not None
            authority[:LIVE]=stage[:LIVE]
            if operation=='syscall':after[2]=bytes(page)+before[2][4096:]
        after[authority_index]=bytes(authority)
        collected=word(live_before,720)!=3 and word(authority,720)==3
        info.update(committed=admitted,imports={name:count for name,count in sorted(imports.items()) if count},
            terminal_collected=collected,live_prefix_preserved=bytes(authority[:LIVE])==live_before,
            external_page_preserved=operation!='syscall' or after[2]==before[2])
        return status&MASK,tuple(after),info
    if operation=='init' and any(authority[:LIVE]):return done(INVALID)
    authority[LIVE:LIVE+LIVE]=authority[:LIVE]
    stage=memoryview(authority)[LIVE:LIVE+STAGE]
    if operation=='init':
        config=before[0][:128];frames=before[1][:320]
        valid=(config_valid(config) and not any(stage[:1280])
            and frame_valid(frames[:160],word(config,64)) and frame_valid(frames[160:],word(config,72))
            and word(frames,120)==word(config,80) and word(frames,280)==word(config,88)
            and word(frames,144)==word(config,64) and word(frames,304)==word(config,72))
        if not valid:return done(BAD)
        stage[:1280]=original.initial_authority(config,frames);stage[1280:1456]=before[0][128:304]
        status=check_values(stage,control,imports)
        return done(status,stage)
    page=None
    if operation=='syscall':
        authority[PAGE:PAGE+4096]=before[2][:4096]
        page=memoryview(authority)[PAGE:PAGE+4096]
    if not event_valid(stage):return done(INVALID)
    status=check_values(stage,control,imports)
    if status:return done(status)
    if operation=='syscall':stage[WORK:WORK+32]=bytes(32)
    if not authority_valid(stage):return done(BAD)
    current=word(stage,24);raw=before[0][:160]
    if not frame_valid(raw,word(stage,128+8*current),operation=='syscall'):return done(BAD)
    put(stage,16,word(stage,16)+1);stage[320+160*current:480+160*current]=raw
    if operation=='pit':
        other=current^1;status=original.selected(stage,other if word(stage,232+64*other)==2 else current)
    else:
        status=dispatch(stage,page,control,imports)
        if status==3:status=resume(stage,page,control,imports)
        elif status not in (0,1,2):status=refusal(status)
    return done(status,stage,page)

def initial_authority(config,frames):
    assert len(config)==304 and len(frames)==320
    status,after,_=prediction('init',(config,frames,bytes(AUTHORITY)))
    assert status==0
    return after[2]

def transition(kind,raw,authority,page):
    assert kind in (0,1) and len(raw)==160 and len(authority)==AUTHORITY and len(page)==4096
    operation='pit' if kind else 'syscall'
    before=(raw,authority) if kind else (raw,authority,page)
    status,after,detail=prediction(operation,before)
    return status,after[1],page if kind else after[2],detail['imports']
