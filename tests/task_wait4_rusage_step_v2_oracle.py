#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent v2 planner composition with the retained resource and consume byte model."""
from __future__ import annotations
import hashlib, random, struct, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import task_wait4_plan_v2_cases as raw_wait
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
    status,planned=raw_wait.predict((raw[:64],live[:128],bytes(work[608:960])),(64,128,352))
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
