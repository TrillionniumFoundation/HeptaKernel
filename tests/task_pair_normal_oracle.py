#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent normal-data oracle for the isolated task-pair guest.

This module never loads or calls native code. Its small user-instruction
interpreter only explains the immutable, source-bound fixture program.
Hardware observations are supplied by the separate read-only guest driver.
"""
from __future__ import annotations
import collections, json, re, struct, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_disk_init_boot_stack as decode_engine
MASK=(1<<64)-1
LEDGER_MAGIC=0x3130304c54414948
AUTHORITY_MAGIC=0x3130415054414948
READY=0x3130505754414948
REGISTERS=('r15','r14','r13','r12','r11','r10','r9','r8',
           'rdi','rsi','rbp','rbx','rdx','rcx','rax','rip','cs','rflags','rsp','ss')
TRACE_BYTES=11136
TRACE_LIMIT=16
def word(raw,at):return struct.unpack_from('<Q',raw,at)[0]
def put(raw,at,value):struct.pack_into('<Q',raw,at,value&MASK)
def words(*values):return struct.pack('<'+'Q'*len(values),*(x&MASK for x in values))
def initial_authority(config,frames):
    assert len(config)==128 and len(frames)==320
    c=struct.unpack('<16Q',config)
    assert c[:2]==(0x3130435054414948,1)
    a=bytearray(1280)
    a[:64]=words(AUTHORITY_MAGIC,1,1,0,3,0,0,0)
    a[64:192]=config
    a[192:256]=words(c[2],c[3],c[2],0,0,1,c[6],320)
    a[256:320]=words(c[4],c[5],c[4],c[2],c[3],2,c[7],480)
    a[320:640]=frames
    a[640:768]=words(LEDGER_MAGIC,1,1,c[2],c[3],c[2],
        c[4],c[5],c[2],c[3],1,0,0,0,c[4],0)
    return bytes(a)
def initial_pages():
    parent=bytearray(12288);child=bytearray(12288)
    struct.pack_into('<I',parent,256,0xdeadbeef)
    put(parent,0x1ff8,0x41414141);put(child,0x2ff8,0x42424242)
    return parent,child
def canonical_wait(q,ledger):
    version,epoch,parent,inc,pid,options,z0,z1=struct.unpack('<8Q',q)
    assert version==1 and z0==z1==0
    options&=0xffffffff;low=pid&0xffffffff
    assert options&~0xe000000b==0 and low!=0x80000000
    assert options in (0,1)
    selected=low if low<0x80000000 else low-(1<<32)
    assert selected==-1 or selected>0
    assert (epoch,parent,inc)==tuple(word(ledger,at) for at in (16,24,32))
    return words(1,epoch,parent,inc,0 if selected==-1 else 1,
                 0 if selected==-1 else selected,options,0)
def planned(canonical,ledger):
    state=word(ledger,80)
    if state in (0,3) or (word(canonical,32)==1 and word(canonical,40)!=word(ledger,48)):
        disposition,result,status=2,-10,0
    elif state==2:
        disposition,result,status=3,word(ledger,48),word(ledger,88)
    else:
        assert state==1
        disposition,result,status=(1 if word(canonical,48) else 0),0,0
    return words(READY,1,64,128,288,disposition,result,status)+canonical+ledger+words(
        disposition==3,disposition!=0,disposition==3,0)
def selected(a,next_slot):
    current=word(a,24);assert current in (0,1) and next_slot in (0,1)
    if current!=next_slot and word(a,232+64*current)==1:put(a,232+64*current,2)
    put(a,232+64*next_slot,1);put(a,24,next_slot);put(a,56,next_slot)
    put(a,32,sum((1<<i) for i in (0,1) if word(a,232+64*i) in (1,2)))
    return next_slot
def apply_wait(a,page,*,waking):
    ledger=bytes(a[640:768])
    q=words(1,word(ledger,16),word(a,192),word(a,200),word(a,384),word(a,416),0,0)
    canonical=canonical_wait(q,ledger);plan=planned(canonical,ledger)
    a[768:832]=q;a[832:1184]=canonical+plan
    pointer=word(a,392)
    assert pointer in (0,0x600100) and word(a,360)==0
    disposition=word(plan,40)
    if disposition==0:
        assert not waking and word(a,296)==2
        put(a,232,3);put(a,40,1);put(a,48,pointer)
        return selected(a,1),dict(raw_wait=1,terminal_plan=1)
    if disposition==3:
        epoch=word(ledger,16)+1
        for at,value in ((744,epoch),(720,3),(656,epoch),(296,5)):put(a,at,value)
    reply=words(disposition,word(plan,48),word(plan,56),word(plan,272))
    a[1248:1280]=reply
    if word(reply,24) and pointer:struct.pack_into('<I',page,256,word(reply,16)&0xffffffff)
    put(a,432,word(reply,8));put(a,40,0);put(a,48,0)
    if waking:put(a,232,2)
    return selected(a,0),dict(raw_wait=1,terminal_plan=1,terminal_consume=1)
def transition(kind,raw,authority,page):
    """Model one admitted, normal entry; no native calls and no physical claim."""
    assert kind in (0,1) and len(raw)==160 and len(authority)==1280 and len(page)==4096
    a=bytearray(authority);p=bytearray(page);current=word(a,24);assert current in (0,1)
    assert word(a,232+64*current)==1
    put(a,16,word(a,16)+1);a[320+160*current:480+160*current]=raw
    imports={}
    if kind==1:
        other=current^1
        action=selected(a,other if word(a,232+64*other)==2 else current)
    else:
        number=word(raw,112)
        if number==61:
            assert current==0
            action,imports=apply_wait(a,p,waking=False)
        elif number==24:
            put(a,432+160*current,0);put(a,56,current);other=current^1
            action=selected(a,other if word(a,232+64*other)==2 else current)
        elif number in (60,231) and current==1:
            assert word(a,720)==1
            q=words(1,number,word(a,656),word(a,256),word(a,264),
                    word(a,192),word(a,200),word(raw,64))
            a[1184:1248]=q;epoch=word(a,656)+1;status=(word(raw,64)&255)<<8
            for at,value in ((296,7),(32,word(a,32)&1),(728,status),(736,epoch),
                             (744,0),(760,number),(720,2),(656,epoch)):put(a,at,value)
            a[1248:1280]=words(word(a,256),status,epoch,number);put(a,296,4)
            imports={'terminal_publish':1}
            if word(a,40):
                action,more=apply_wait(a,p,waking=True)
                imports.update(more)
            else:action=selected(a,0)
        elif number in (60,231) and current==0:
            assert word(a,296)==5
            for at,value in ((232,6),(24,2),(32,0),(56,2)):put(a,at,value)
            action=2
        else:raise AssertionError(('unplanned normal syscall',number,current))
    return action,bytes(a),bytes(p),imports
def event_names(case):
    names=['nohang','irq']
    if case['wait_before_exit']:names+=['yield','wait','child_exit','repeat','parent_exit']
    else:names+=['child_exit','wait','repeat','parent_exit']
    return names
