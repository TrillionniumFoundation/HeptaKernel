#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Standalone replay of saved real FIFO events; no fresh native or host calls."""
import collections
import gzip
import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parents[1]
v=root/'validation/native-linux-pipe-owner-v1-20261224'
r=json.loads((v/'receipt.json').read_bytes())
raw=gzip.decompress((v/'live-owner-transcript.json.gz').read_bytes())
assert hashlib.sha256(raw).hexdigest()==r['live_transcript_sha256']
for key,file in [('owner_hia_sha256','src/linux_pipe_owner_v1.hepta'),('poll_hia_sha256','src/linux_pipe_poll_snapshot_v1.hepta'),
                 ('abi_contract_sha256','compatibility/native-linux-pipe-owner-v1-abi.json'),
                 ('source_lock_sha256','compatibility/native-linux-pipe-owner-v1-source-lock.json')]:
    assert hashlib.sha256((root/file).read_bytes()).hexdigest()==r[key]
events=json.loads(raw);assert len(events)==r['real_fifo_events']==424
slots={};queue=collections.deque();head=tail=0;w_counter=1
mask32=(1<<32)-1;mask64=(1<<64)-1
counts=collections.Counter();payloads=0
for event in events:
    op=event['operation'];counts[op]+=1
    readers=sum(bool(mode&1) for mode,f_pipe in slots.values())
    writers=sum(bool(mode&2) for mode,f_pipe in slots.values())
    if op=='open':
        fd=event['slot'];mode=event['mode'];assert fd not in slots
        if mode==2 and readers==0:assert event['status']==(-6)&mask64;continue
        assert event['status']==0
        f_pipe=w_counter if mode==1 and writers==0 else 0
        if mode&2:w_counter=(w_counter+1)&mask32
        slots[fd]=(mode,f_pipe)
    elif op=='close':
        del slots[event['slot']]
        if not slots:
            queue.clear();head=tail=0;w_counter=1
    elif op=='write_page':
        mode,_=slots[event['slot']];assert mode&2
        want=(-32)&mask64 if readers==0 else (-11)&mask64 if len(queue)==4 else 0
        assert event['status']==want
        if want:assert event['bytes'] is None
        else:
            assert event['bytes']==4096
            queue.append(event['payload_sha256']);head=(head+1)&mask32;payloads+=1
    elif op=='read_page':
        mode,_=slots[event['slot']];assert mode&1
        if queue:
            assert event['status']==0 and event['bytes']==4096 and event['payload_sha256']==queue.popleft()
            tail=(tail+1)&mask32;payloads+=1
        elif writers:assert event['status']==(-11)&mask64
        else:assert event['status']==0 and event['bytes']==0 and event['payload_sha256']==hashlib.sha256(b'').hexdigest()
    elif op=='poll':
        mode,f_pipe=slots[event['fd']]
        snapshot=[head,tail,4,readers,writers,w_counter,f_pipe,mode]
        assert event['snapshot']==snapshot
        occupancy=(head-tail)&mask32;assert occupancy==len(queue)
        mask=0
        if mode&1:
            if occupancy:mask|=0x41
            if not writers and f_pipe!=w_counter:mask|=0x10
        if mode&2:
            if occupancy<4:mask|=0x104
            if not readers:mask|=0x08
        assert event['mask']==mask
    else:raise AssertionError(op)
assert not slots and not queue and payloads==r['real_fifo_page_payload_checks']==104
assert counts['poll']==r['real_fifo_poll_checks']==208
print(json.dumps({'status':'PASS','saved_events':len(events),'saved_page_transfers':payloads,
                  'event_counts':dict(counts),'new_native_or_host_calls':0},sort_keys=True))
