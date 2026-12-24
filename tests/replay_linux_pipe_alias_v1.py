#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved real host alias transcript replay, no native/host calls."""
import collections,gzip,hashlib,json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
v=root/'validation/native-linux-pipe-alias-v1-20261224'
receipt=json.loads((v/'receipt.json').read_bytes())
raw=gzip.decompress((v/'live-alias-transcript.json.gz').read_bytes())
assert hashlib.sha256(raw).hexdigest()==receipt['live_transcript_sha256']
for key,file in [('alias_hia_sha256','src/linux_pipe_alias_v1.hepta'),('owner_hia_sha256','src/linux_pipe_owner_v1.hepta'),
                 ('poll_hia_sha256','src/linux_pipe_poll_snapshot_v1.hepta'),('abi_contract_sha256','compatibility/native-linux-pipe-alias-v1-abi.json'),
                 ('source_lock_sha256','compatibility/native-linux-pipe-alias-v1-source-lock.json')]:
    assert hashlib.sha256((root/file).read_bytes()).hexdigest()==receipt[key]
events=json.loads(raw);assert len(events)==receipt['live_fifo_events']==256
fds={};ofds={};queue=collections.deque();head=tail=0;wcounter=1;payloads=0
m32=(1<<32)-1;m64=(1<<64)-1;counts=collections.Counter()
def drop(fd):
    global head,tail,wcounter
    token=fds.pop(fd)
    if token not in fds.values():del ofds[token]
    if not ofds:
        head=tail=0;wcounter=1;queue.clear()
for e in events:
    op=e['op'];fd=e['slot'];counts[op]+=1
    readers=sum(bool(mode&1) for mode,f_pipe in ofds.values())
    writers=sum(bool(mode&2) for mode,f_pipe in ofds.values())
    if op=='open':
        mode=e['mode'];assert fd not in fds
        if mode==2 and readers==0:assert e['status']==(-6)&m64;continue
        assert e['status']==0
        token=next(i for i in range(8) if i not in ofds)
        f_pipe=wcounter if mode==1 and writers==0 else 0
        if mode&2:wcounter=(wcounter+1)&m32
        ofds[token]=(mode,f_pipe);fds[fd]=token
    elif op in ('dup','dup2'):
        target=e['target'];source=fds[fd]
        if op=='dup':assert target==next(i for i in range(8) if i not in fds)
        if target!=fd:
            if target in fds:drop(target)
            fds[target]=source
    elif op=='close':drop(fd)
    elif op=='write':
        mode,_=ofds[fds[fd]];assert mode&2
        want=(-32)&m64 if not readers else (-11)&m64 if len(queue)==4 else 0
        assert e['status']==want
        if not want:
            assert e['bytes']==4096;queue.append(e['payload_sha256']);head=(head+1)&m32;payloads+=1
        else:assert e['bytes'] is None
    elif op=='read':
        mode,_=ofds[fds[fd]];assert mode&1
        if queue:
            assert e['status']==0 and e['bytes']==4096 and e['payload_sha256']==queue.popleft()
            tail=(tail+1)&m32;payloads+=1
        elif writers:assert e['status']==(-11)&m64
        else:assert e['status']==0 and e['bytes']==0
    elif op=='poll':
        mode,f_pipe=ofds[fds[fd]];snap=[head,tail,4,readers,writers,wcounter,f_pipe,mode]
        assert e['snapshot']==snap
        occupancy=(head-tail)&m32;assert occupancy==len(queue)
        mask=0
        if mode&1:
            if occupancy:mask|=0x41
            if not writers and f_pipe!=wcounter:mask|=0x10
        if mode&2:
            if occupancy<4:mask|=0x104
            if not readers:mask|=8
        assert e['mask']==mask
    else:raise AssertionError(op)
assert not fds and not ofds and not queue
assert payloads==receipt['live_fifo_page_transfers']==24 and counts['poll']==receipt['live_fifo_poll_checks']==80
print(json.dumps({'status':'PASS','saved_events':len(events),'page_transfers':payloads,'counts':dict(counts),
                  'new_native_or_host_calls':0},sort_keys=True))
