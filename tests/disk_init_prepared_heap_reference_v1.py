#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent heap bytes, CPL3 witnesses and scalar copy expectations.

Only authored fixture bytes and the independent allocator model are inputs.
Observed native addresses, return values and memory never define expectations.
"""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_prepared_shared_vm_guest_reference_v1 as base
import test_x86_vfs_read_stage as read_model
import test_x86_vfs_write_commit as write_model
support,shared,fs_model=base.support,base.shared,base.fs_model
words=base.words
word=base.word
HEAP,PAGE,MAX=base.HEAP,base.PAGE,base.MAX
WITNESS_OFFSET=8192
WITNESS_BYTES=64
PATTERN_STEP=0x9e3779b97f4a7c15
CHECK_SEED=0xcbf29ce484222325
CHECK_MULTIPLIER=0x100000001b3
WITNESS_TAG=0x48504c4453543031
SCHEMA='heptakernel.prepared-heap-reference.v1'

def definitions():
    rows=[
        dict(label='load-store',operation=None,pages=2),
        dict(label='release-reuse',operation=None,pages=2,reuse=True),
    ]
    for operation in ('read','write'):
        for suffix,pages,offset,count in (
            ('interior',1,73,41),
            ('cross-page',2,PAGE-13,41),
            ('prefix',1,PAGE-13,41),
            ('unmapped',1,PAGE,41),
            ('zero-count',1,PAGE,0),
            ('bad-fd',1,73,41),
            ('oversized',2,73,PAGE+1),
        ):
            rows.append(dict(label=operation+'-'+suffix,operation=operation,
                pages=pages,offset=offset,count=count,fd=8 if suffix=='bad-fd' else 0))
    rows.append(dict(label='write-full-page',operation='write',pages=2,offset=73,count=PAGE,fd=0))
    assert len(rows)==17 and len({r['label'] for r in rows})==17
    return rows

def stimulus(case):
    spec=next(r for r in definitions() if r['label']==case['scenario'])
    calls=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0):
        calls.append(dict(label=label,nr=nr&MAX,rdi=rdi&MAX,rsi=rsi&MAX,
            rdx=rdx&MAX,r10=r10&MAX,fill=0x41+len(calls)))
    pages=spec['pages']
    # An unaligned break deliberately tests all bytes of its rounded mapping.
    add('bootstrap-umask',95,0o022)
    add('grow-heap',12,HEAP+pages*PAGE-17)
    seed=0x517cc1b727220a95 if case['variant']=='a' else 0x6eed0e9da4d94a4f
    events=[dict(counter=2,kind='zero-fill',pages=pages,seed=seed)]
    if spec.get('reuse'):
        add('observe-first-allocation',39)
        events.append(dict(counter=3,kind='observe',pages=pages,seed=seed))
        add('release-all-heap',12,HEAP)
        add('regrow-heap',12,HEAP+pages*PAGE-17)
        events.append(dict(counter=5,kind='zero-fill',pages=pages,seed=seed^0x5555aaaa5555aaaa))
        add('observe-regrown-heap',39)
        events.append(dict(counter=6,kind='observe',pages=pages,seed=seed^0x5555aaaa5555aaaa))
        add('final-identity',39)
    elif spec['operation'] is None:
        add('observe-new-heap',39)
        events.append(dict(counter=3,kind='observe',pages=pages,seed=seed))
        add('final-identity',39)
    else:
        add('open-alpha-rdwr',2,support.COPY+32,2)
        add('heap-'+spec['operation'],0 if spec['operation']=='read' else 1,
            spec['fd'],HEAP+spec['offset'],spec['count'])
        events.append(dict(counter=4,kind='observe',pages=pages,seed=seed))
        add('final-identity',39)
    assert len(calls)<=8 and WITNESS_OFFSET+len(events)*WITNESS_BYTES<support.SCRATCH_OFFSET
    return calls,events

def pattern(size,seed):
    assert size%8==0
    return b''.join(words((seed+i*PATTERN_STEP)&MAX) for i in range(size//8))

def checksum(raw):
    assert len(raw)%8==0
    result=CHECK_SEED
    for (value,) in struct.iter_unpack('<Q',raw):
        result=((result^value)*CHECK_MULTIPLIER)&MAX
    return result

def heap_bytes(vm,pages):
    state=shared.owner_model(vm.owners)
    selected=state['heap'][:pages]
    assert len(selected)==pages and all(selected)
    return selected,b''.join(vm.physical[pa] for pa in selected)

def event_expected(vm,event):
    frames,raw=heap_bytes(vm,event['pages'])
    if event['kind']=='zero-fill':
        # OR is zero iff every bit of every byte loaded by CPL3 is zero.
        assert not any(raw),'allocator must zero each newly mapped or reused frame'
        filled=pattern(len(raw),event['seed'])
        for i,pa in enumerate(frames):vm.physical[pa]=filled[i*PAGE:(i+1)*PAGE]
        return words(event['counter'],1,len(raw),0,checksum(filled),
            int.from_bytes(filled[:8],'little'),int.from_bytes(filled[-8:],'little'),WITNESS_TAG)
    assert event['kind']=='observe'
    return words(event['counter'],2,len(raw),checksum(raw),
        int.from_bytes(raw[:8],'little'),int.from_bytes(raw[-8:],'little'),0,WITNESS_TAG)

def owned_scalar(saved,arena,state,vm,plan_request,copy_plan):
    """Byte graph admission, ownership interval plan and prefix-only commit."""
    assert len(saved)==128 and len(arena)==4192 and len(state)==9024
    q=saved+bytes(8)
    nr=shared.get(q,0)&0xffffffff
    assert nr in (0,1)
    stage=arena[96:]
    if nr==0:
        amount,q,stage,state=read_model.expected('stage',q,stage,state)
    else:
        amount=write_model.admission.expected(q,state)&MAX
    if 0<amount<=PAGE:
        address=shared.get(q,32)
        plan_request=words(shared.REQUEST_MAGIC,1,int(nr==0),address,amount,0,0,0)
        planned=shared.model(plan_request,vm.owners,copy_plan)
        if planned['status']:
            result=planned['status']
        else:
            copy_plan=planned['output'];prefix=planned['prefix']
            staged=bytearray(stage)
            for page,pa,offset,count,at,kind,index,flags in planned['segments']:
                assert kind==2 and page==HEAP+index*PAGE and pa in vm.physical
                current=bytearray(vm.physical[pa])
                if nr==0:
                    current[offset:offset+count]=stage[at:at+count]
                    vm.physical[pa]=bytes(current)
                else:staged[at:at+count]=current[offset:offset+count]
            stage=bytes(staged);q=saved+words(prefix)
            if nr==0:result,q,stage,state=read_model.expected('commit',q,stage,state)
            else:result,q,stage,state=write_model.expected(q,stage,state)
    else:result=amount
    return result,arena[:96]+stage,state,q,plan_request,copy_plan

def expected(fixture,symbols,initial,claimed):
    program=fixture['program'];case=program['heap_probe']['case']
    calls,events=stimulus(case)
    assert calls==program['plan'] and events==program['heap_probe']['events']
    assert program['actual_syscall_goal']==len(calls)
    image=Path(program['path']).read_bytes()
    assert support.sha(image)==program['sha256'] and len(image)==program['bytes']
    payloads=[]
    for name in ('/vfs/alpha.bin','/vfs/beta.bin'):
        row=fixture['files'][name];value=Path(row['payload_path']).read_bytes()
        assert len(value)==row['size'] and support.sha(value)==row['sha256'];payloads.append(value)
    vm=base.Model(base.cold(symbols,image,initial,claimed));initial_owners=vm.owners
    vfs=support.host.imported_model(*payloads);state=support.host.canonical(vfs)
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private,plan_request,copy_plan=bytes(136),bytes(64),bytes(192)
    rows=[];history=fs_model.fs_sequence(calls);witnesses=[];owned_seen=False
    for i,(call,fs) in enumerate(zip(calls,history,strict=True)):
        for event in events:
            if event['counter']==i:witnesses.append(event_expected(vm,event))
        regs=dict(support.raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],
            rdx=call['rdx'],r10=call['r10'],rcx=program['symbols']['user_return'],
            r11=0x202,rsp=support.USER_RSP)
        raw=words(*(regs[n] for n in support.raw.RAW_ORDER),
            program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(regs[n] for n in support.raw.SAVED_ORDER))
        user=bytearray(words(support.call_fill_word(call))*512)
        user[32:40],user[64:72]=b'alpha\0\0\0',b'beta\0\0\0\0'
        nr=call['nr']&0xffffffff;before=vm.owners
        args=tuple(regs[n] for n in ('rdi','rsi','rdx','r10','r8','r9'))
        if fs['selected']:
            value=fs['result'];private=saved+bytes(8);adapter=bytes(16);route='umask'
        elif nr==12:
            transition=vm.brk(args[0],number=call['nr'],rsi=args[1],rdx=args[2],
                r10=args[3],r8=args[4],r9=args[5])
            value=transition['result'];route='brk-'+transition['route'];adapter=words(1,value)
        elif nr in base.safe_frame.IDENTITIES:
            value=base.safe_frame.IDENTITIES[nr];route='identity';adapter=words(1,value)
        elif nr in (0,1) and not support.COPY<=args[1]<support.COPY+PAGE:
            value,arena,state,private,plan_request,copy_plan=owned_scalar(
                saved,arena,state,vm,plan_request,copy_plan)
            adapter=words(1,value);route='heap-scalar-usercopy';owned_seen=True
        else:
            assert not owned_seen,'each fixture has one scalar I/O and no later legacy VFS operation'
            value,packet,arena,state=support.unified.model_result(vfs,saved+namespace,
                bytes(user)+arena[4096:],state)
            user[:]=arena[:4096];route='VFS';adapter=words(1,value)
        after=dict(regs,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        rows.append(dict(index=i,cycle=0,label=call['label'],number=nr,full_number=call['nr'],
            result=value,signed_result=support.host.signed(value),saved=saved,
            raw_after=raw[:112]+words(value)+raw[120:],user_registers=returned,user=bytes(user),
            packet=packet,arena=arena,state=state,adapter_request=adapter,fs=fs,
            private_request=private,route=route,owners_before=before,owners_after=vm.owners))
    assert len(witnesses)==len(events)
    result=base.completed(fixture,rows,vm,initial_owners,private)
    data=bytearray(result['data']);witness=b''.join(witnesses)
    assert not any(data[WITNESS_OFFSET:WITNESS_OFFSET+len(witness)])
    data[WITNESS_OFFSET:WITNESS_OFFSET+len(witness)]=witness
    result.update(data=bytes(data),heap_witness=witness,heap_events=events,
        copy_plan_request=plan_request,copy_plan=copy_plan,heap_scalar_usercopy=owned_seen)
    return result
