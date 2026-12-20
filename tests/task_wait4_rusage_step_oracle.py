#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte oracle composing the unchanged wait and resource models."""
from __future__ import annotations
import hashlib, random, struct, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import test_task_wait4_plan as raw_wait
import test_task_terminal_wait as owner
import task_rusage_values_oracle as usage
MASK=(1<<64)-1
SIZES=(64,336,1224)
READY=int.from_bytes(b'HIAW4R01','little')
word=owner.word
words=owner.words


def pattern(seed,name,length):
    return hashlib.shake_256(seed+name.encode()).digest(length)


def state(ledger, parent=None, child=None):
    if parent is None:parent=usage.Values(12,utime_ns=1000000001,minflt=5,maxrss_pages=7).bytes()
    if child is None:child=usage.Values(12,utime_ns=2345678910,stime_ns=987654321,maxrss_pages=9,minflt=3).bytes()
    return ledger+parent+words(1,word(ledger,48),word(ledger,56),word(ledger,96))+child


def prediction(before, lengths=SIZES, control=None):
    assert len(before)==3 and len(lengths)==3
    assert all(len(raw)>=max(size,length) and length>=0 for raw,size,length in zip(before,SIZES,lengths,strict=True))
    info=dict(committed=False,live_event_consumed=False,parent_total_updated=False,private_event_consumed=False,
              resource_merge_completed=False,resource_snapshot_completed=False,disposition=None)
    if tuple(lengths)!=SIZES:return (1<<64)-22,tuple(before),info
    raw,live,original_work=before
    work=bytearray(original_work)
    status,planned,_=raw_wait.prediction('wrapper',(raw[:64],live[:128],bytes(work[608:960])),(64,128,352))
    work[608:960]=planned[2]
    if control=='planner-high':status=1<<32
    def refused(status):return status&MASK,(raw,live,bytes(work)),info
    if status:return refused(status)
    work[272:608]=live[:336]
    plan=bytes(work[672:960]);disposition=word(plan,40);info['disposition']=disposition
    if disposition==3:
        if word(live,216)!=1:return refused(-22)
        if tuple(word(live,at) for at in (224,232,240))!=tuple(word(live,at) for at in (48,56,96)):
            return refused(-11)
        try:merged=usage.merge_raw(bytes(work[400:488]),bytes(work[520:608]))
        except usage.InvalidRecord:return refused(-22)
        work[992:1080]=merged;info['resource_merge_completed']=True
        if control=='merge-high':return refused(1<<32)
        try:snapshot=usage.snapshot_raw(bytes(work[520:608]))
        except usage.InvalidRecord:return refused(-22)
        work[1080:1224]=snapshot;info['resource_snapshot_completed']=True
        if control=='snapshot-high':return refused(1<<32)
        work[400:488]=merged
    else:work[1080:1224]=bytes(144)
    if control=='consume-original-refusal':
        work[288:296]=bytes(8)
    status,consumed,detail=owner.prediction('consume',(plan,bytes(work[272:400]),bytes(work[960:992])),(288,128,32))
    work[272:400]=consumed[1];work[960:992]=consumed[2]
    info['private_event_consumed']=detail['logical_event_consumed']
    if control=='consume-high':status=1<<32
    if status:return refused(status)
    reply=bytes(work[960:992]);normal=disposition==3
    header=words(READY,1,272,word(reply,0),word(plan,264),word(reply,8),word(reply,24),word(reply,16),
                 word(reply,8) if normal else 0,word(plan,256),word(work,288),
                 word(work,368) if normal else 0,int(normal),word(work,328) if normal else 0,int(normal),0)
    work[:128]=header;work[128:272]=work[1080:1224]
    next_live=bytes(work[272:608])+live[336:]
    info.update(committed=True,live_event_consumed=normal,parent_total_updated=normal)
    return 0,(raw,next_live,bytes(work)),info


def make_case(seed,name,raw,live,*,work=None,lengths=SIZES,category='ordinary',control=None,root_ids=None):
    assert len(raw)==64 and len(live)==336
    if work is None:
        work=bytearray(pattern(seed,name+'/initial-work',1224));work[:8]=words(READY);work=bytes(work)
    assert len(work)==1224
    bodies=[]
    for index,(body,size,length) in enumerate(zip((raw,live,work),SIZES,lengths,strict=True)):
        extent=max(size,length)+16
        bodies.append(body+pattern(seed,name+f'/tail-{index}',extent-size))
    return dict(name=name,before=tuple(bodies),lengths=tuple(lengths),category=category,control=control,
                root_ids=root_ids or [name+f'/root-{i}' for i in range(3)])


def campaign(seed):
    rows=[]
    inherited=raw_wait.ordinary_cases(seed)
    for old in inherited:
        assert old['entry']=='wrapper'
        lens=tuple(new if n==old_size else n if n in (0,1) else new+n-old_size
                   for n,old_size,new in zip(old['lengths'],(64,128,352),SIZES,strict=True))
        work=bytearray(pattern(seed,old['name']+'/composed-work',1224));work[:8]=words(READY)
        work[608:960]=old['before'][2][:352]
        rows.append(make_case(seed,'inherited/'+old['name'],old['before'][0][:64],state(old['before'][1][:128]),
            work=bytes(work),lengths=lens,category='inherited/'+old['category']))
    live=state(owner.ledger(2));raw=raw_wait.raw_request(live[:128])
    for at in (224,232,240):
        for bit in range(64):
            bad=owner.changed(live,at,word(live,at)^(1<<bit))
            rows.append(make_case(seed,f'binding/{at}/{bit}',raw,bad,category='complete-event-binding'))
    for version in (0,2,1<<32,(1<<32)+1,MASK):
        rows.append(make_case(seed,f'binding/version-{version}',raw,owner.changed(live,216,version),category='binding-version'))
    for base in (128,248):
        for at,values in ((0,(0,2,(1<<32)+1,MASK)),(8,(0,9,64,MASK,0x10000000c))):
            for value in values:
                rows.append(make_case(seed,f'resource-invalid/{base}/{at}/{value}',raw,owner.changed(live,base+at,value),
                                      category='original-resource-refusal'))
    rows.append(make_case(seed,'resource-page-mismatch',raw,owner.changed(live,256,13),category='original-resource-refusal'))
    for state_value in (0,1,3):
        ledger=owner.ledger(state_value)
        for option in (0,1):
            invalid=ledger+pattern(seed,f'ignored-accounting/{state_value}/{option}',208)
            rows.append(make_case(seed,f'ignored/{state_value}/{option}',raw_wait.raw_request(ledger,options=option),invalid,
                                  category='non-child-does-not-validate-resource-data'))
    times=(0,999,1000,999999999,1000000000,1000000001,(1<<63)-1,1<<63,MASK-1,MASK)
    for page in (10,12,16,63):
        for user in times:
            for system in times:
                parent=usage.Values(page,utime_ns=MASK,stime_ns=7,maxrss_pages=MASK,minflt=MASK).bytes()
                child=usage.Values(page,utime_ns=user,stime_ns=system,maxrss_pages=17,minflt=1).bytes()
                rows.append(make_case(seed,f'numeric/{page}/{user}/{system}',raw,state(live[:128],parent,child),category='numeric-boundaries'))
    for field in usage.VALUE_FIELDS:
        parent=usage.Values(12,**{field:MASK}).bytes();child=usage.Values(12,**{field:1}).bytes()
        rows.append(make_case(seed,'wrap-or-peak/'+field,raw,state(live[:128],parent,child),category='original-wrap-and-maximum'))
    rng=random.Random(int.from_bytes(seed,'big'))
    for index in range(64):
        parent=usage.Values(12,**{name:rng.getrandbits(64) for name in usage.VALUE_FIELDS}).bytes()
        child=usage.Values(12,**{name:rng.getrandbits(64) for name in usage.VALUE_FIELDS}).bytes()
        rows.append(make_case(seed,f'random/{index}',raw,state(live[:128],parent,child),category='mixed-counter-bits'))
    for history in range(16):
        ledger=owner.ledger(2,epoch=0x100000010+history,parent_inc=0x8000000000000010+history)
        initial=state(ledger);original=raw_wait.raw_request(ledger);previous=None
        for step in range(5):
            current=initial if previous is None else previous[1][:336]
            request=original if step in (1,2) else raw_wait.raw_request(current[:128])
            if step==0:request=owner.changed(request,8,word(request,8)+(1<<32))
            name=f'history/{history}/{step}';prefix=f'history/{history}'
            row=make_case(seed,name,request,current,category='one-consumption-and-parent-merge',
                root_ids=[name+'/raw',prefix+'/live',prefix+'/work'])
            if previous is not None:row['before']=(row['before'][0],previous[1],previous[2])
            status,previous,detail=prediction(row['before'],row['lengths'])
            assert (status==0)==(step in (1,3,4))
            assert detail['parent_total_updated']==(step==1)
            rows.append(row)
    controls=('planner-high','consume-high','merge-high','snapshot-high','consume-original-refusal')
    for control in controls:
        for index in range(4):
            ledger=owner.ledger(2,epoch=100+index,child_inc=0x8000000000000100+index,status=(index*73)<<8)
            initial=state(ledger,usage.Values(12,minflt=MASK).bytes(),usage.Values(12,minflt=index+1).bytes())
            original=raw_wait.raw_request(ledger);previous=None
            for step in range(4):
                current=initial if previous is None else previous[1][:336]
                request=raw_wait.raw_request(current[:128]) if step==3 else original
                name=f'control-reuse/{control}/{index}/{step}';prefix=f'control-reuse/{control}/{index}'
                active=control if step==0 else None
                row=make_case(seed,name,request,current,control=active,category='provider-refusal-then-production-reuse',
                    root_ids=[name+'/raw',prefix+'/live',prefix+'/work'])
                if previous is not None:row['before']=(row['before'][0],previous[1],previous[2])
                status,previous,detail=prediction(row['before'],row['lengths'],active)
                if step==0:
                    assert status==((-5)&MASK if control=='consume-original-refusal' else 1<<32)
                    assert previous[1]==row['before'][1] and previous[2][:272]==row['before'][2][:272]
                assert detail['parent_total_updated']==(step==1)
                rows.append(row)
    for control in ('planner-high','consume-high'):
        for state_value in (0,1,3):
            for option in (0,1):
                ledger=owner.ledger(state_value);live=state(ledger);request=raw_wait.raw_request(ledger,options=option)
                name=f'non-child-control/{control}/{state_value}/{option}'
                rows.append(make_case(seed,name,request,live,control=control,category='non-child-full-u64-refusal'))
    assert len({row['name'] for row in rows})==len(rows)
    return rows
