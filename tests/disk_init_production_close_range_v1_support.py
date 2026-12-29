#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Default101 close_range, descriptor aliasing and currently unsupported execve."""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_owned_stat_runtime_support as stat
PAGE,MASK=4096,(1<<64)-1
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
PATH_REQUEST,PATH_PLAN=stat.PATH_REQUEST,stat.PATH_PLAN
ROOT,words,sha=support.ROOT,support.words,support.sha

def plan(variant):
    assert variant in 'abcd'
    spans=((0,1,4),(1,0xffffffff,4),((1<<63),0x1234567800000001,(1<<32)|4),(0,0xffffffff,4))
    first,last,flags=spans['abcd'.index(variant)]
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0):
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,fill_count=0,snapshot_count=0,
            snapshot_slot=0,guard_bytes=16,action=0))
    def query(label,fd):add(label,72,fd,1)
    add('open-alpha',2,support.COPY+32,0)
    add('first-alias',32,0)
    add('second-alias',32,0)
    add('open-beta',2,support.COPY+64,0)
    add('seed-shared-cursor',8,2,37)
    add('seed-beta-cloexec',72,3,2,1)
    add('mark-range',0xffffffff000001b4 if variant=='c' else 436,first,last,flags)
    for fd in range(4):query('marked-flags-'+str(fd),fd)
    add('mark-range-again',436,first,last,flags)
    query('repeat-target-flags',0);query('repeat-alias-flags',1)
    add('execve-legacy-path-invalid-argv',59,support.COPY+32,0x5fffff,0)
    for fd in range(4):query('after-failed-exec-flags-'+str(fd),fd)
    add('cursor-after-failed-exec',8,0,0,1)
    add('read-through-surviving-alias',0,2,support.COPY+128,3)
    add('shared-cursor-after-read',8,1,0,1)
    add('execve-owned-path-invalid-vectors',0xffffffff0000003b,support.DATA+8192,1<<63,MASK)
    query('after-second-exec-target-flags',0);query('after-second-exec-alias-flags',1)
    add('unknown-range-flags',436,0,7,8)
    add('reversed-range',436,7,0,4)
    query('after-invalid-range-target-flags',0);query('after-invalid-range-alias-flags',1)
    add('close-selected-range',436,0,1,0)
    query('closed-target',0);query('closed-alias',1)
    add('surviving-shared-cursor',8,2,0,1)
    add('reopen-reused-slot',2,support.COPY+64,0)
    query('reopened-flags',0);query('survivor-flags',2)
    add('empty-mark-range',436,8,0xffffffff,4)
    add('close-all',436,0,0xffffffff,0)
    query('closed-reopened',0);query('closed-survivor',2)
    add('final-full-width-getpid',0x1234567800000027)
    assert len(rows)==41 and support.RESULT_OFFSET+160*len(rows)<8192
    return rows

def user_program(output,frozen,variant):
    return stat.user_program(output,frozen,variant,rows=plan(variant),rdx_output_numbers=(16,262))

def descriptor_flags(state,fd):
    if fd>=8 or struct.unpack_from('<Q',state,32*fd+8)[0]==0:return -9
    return struct.unpack_from('<Q',state,264+16*fd)[0]

def expected(fixture,initial,claimed):
    program=fixture['program'];memory=stat.Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([(0x31+index)&255])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0';memory.legacy[30:32]=b'//'
        nr=call['nr']&0xffffffff;output=call['rsi']
        registers=dict(support.raw.SEEDS,**{key:call[key] for key in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[name] for name in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[name] for name in support.raw.SAVED_ORDER))
        before_state=state;before_stage=arena[96:];before_packet=packet;legacy_before=bytes(memory.legacy[:PAGE])
        if nr==39:value=1
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        value &= MASK
        returned=words(*(dict(registers,rax=value)[name] for name in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=nr,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=b'',
            snapshot_slot=0,snapshot_address=(output-16)&MASK,output_address=output,
            range_call=nr==436,execve_call=nr==59,
            descriptor_flags_before=[descriptor_flags(before_state,fd) for fd in range(8)],
            descriptor_flags_after=[descriptor_flags(state,fd) for fd in range(8)],
            metadata=False,owned_stat=False,metadata_result=None,planner_result=None,
            admitted=None,copied=None,segments=[],copy_hash=digest,state_before=before_state,state_after=state,
            stage_before=before_stage,stage_after=arena[96:],plan_before=retained_plan,plan_after=retained_plan,
            stat_record=None,private_request=private_request,packet_before=before_packet,packet_after=packet,
            legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE]),path_owned=False,path_address=0,
            path_copied=None,path_segments=[],path_request=bytes(64),path_plan_before=bytes(192),path_plan_after=bytes(192)))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={row['label']:row for row in rows};number='abcd'.index(program['variant'])
    wanted=((1,1,0,1),(0,1,1,1),(1,1,0,1),(1,1,1,1))[number]
    assert tuple(by_label['marked-flags-'+str(fd)]['result'] for fd in range(4))==wanted
    assert tuple(by_label['after-failed-exec-flags-'+str(fd)]['result'] for fd in range(4))==wanted
    assert by_label['cursor-after-failed-exec']['result']==37
    assert by_label['shared-cursor-after-read']['result']==by_label['surviving-shared-cursor']['result']==40
    assert by_label['reopened-flags']['result']==0 and by_label['survivor-flags']['result']==wanted[2]
    assert all(row['signed_result']==-38 and row['state_before']==row['state_after'] for row in rows if row['execve_call'])
    assert all(by_label[label]['signed_result']==-22 for label in ('unknown-range-flags','reversed-range'))
    assert all(by_label[label]['signed_result']==-9 for label in ('closed-target','closed-alias','closed-reopened','closed-survivor'))
    assert all(row['state_before']==row['state_after'] for row in rows if row['label'] in
        ('mark-range-again','unknown-range-flags','reversed-range','empty-mark-range'))
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,
        path_request=bytes(64),path_plan=bytes(192),anonymous=memory.vm.official())
