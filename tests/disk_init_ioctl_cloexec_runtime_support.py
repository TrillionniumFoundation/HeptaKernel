#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded descriptor-ioctl history and complete memory predictions."""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_owned_stat_runtime_support as stat
import disk_init_owned_fionread_runtime_support as readable
PAGE,ANON,MASK,HIGH=rw.PAGE,rw.ANON,rw.MASK,rw.HIGH
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
PATH_REQUEST,PATH_PLAN=stat.PATH_REQUEST,stat.PATH_PLAN
ROOT,words,sha=support.ROOT,support.words,support.sha
SET,CLEAR=0x5451,0x5450


def plan(variant):
    assert variant in 'abcd'
    number='abcd'.index(variant);target=number>>1;alias=number&1
    mode=(0,1,2,2|1024)[number]
    sequence=[SET,SET,CLEAR] if number%2==0 else [CLEAR,CLEAR,SET]
    rows=[];slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0):
        nonlocal slot
        assert 0<=fill<=192 and 0<=snapshot<=192
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,fill_count=fill,snapshot_count=snapshot,
            snapshot_slot=slot if snapshot else 0,guard_bytes=16,
            action=fill|(snapshot<<16)|((slot if snapshot else 0)<<24)))
        if snapshot:slot+=1
    def ioctl(label,cmd,pointer,*,fd=0,nr=16,fill=0,snapshot=0):
        add(label,nr,fd,cmd,pointer,0x1827364554637281,0xfedcba9876543210,0x89abcdef01234567,fill=fill,snapshot=snapshot)
    def flags(label,fd):add(label,72,fd,1)
    initial=support.DATA+8192+32
    add('open-target',2,support.COPY+32,mode);add('duplicate-alias',32,0)
    add('seed-target-cloexec',72,0,2,target);add('seed-alias-cloexec',72,1,2,alias)
    flags('initial-target-flags',0);flags('initial-alias-flags',1)
    add('set-shared-cursor',8,1,37,0)
    add('map-ignored-pointer',9,0,PAGE,3,0x22,MASK)
    add('protect-ignored-pointer',10,ANON,PAGE,0)
    ioctl('sequence-first-independent-high-fd',sequence[0],ANON+128,fd=1<<63)
    flags('first-target-flags',0);flags('first-alias-flags',1)
    ioctl('sequence-repeat-independent-high-command',(1<<32)|sequence[1],1<<63)
    flags('repeat-target-flags',0);flags('repeat-alias-flags',1)
    ioctl('sequence-final-independent-high-number',sequence[2],MASK,nr=0xffffffff00000010)
    flags('final-target-flags',0);flags('final-alias-flags',1)
    add('ofd-flags-after-sequence',72,1,3);add('shared-cursor-after-sequence',8,0,0,1)
    add('unmap-ignored-pointer',11,ANON,PAGE)
    ioctl('legacy-argument-guard',SET,support.COPY+128,fill=20,snapshot=20)
    flags('legacy-target-flags',0);flags('legacy-alias-flags',1)
    ioctl('change-only-alias',CLEAR if alias else SET,initial,fd=1,fill=20,snapshot=20)
    flags('target-after-alias-change',0);flags('alias-after-own-change',1)
    ioctl('unknown-owned-argument',0,initial,fill=20,snapshot=20)
    ioctl('unknown-null-argument',0x1234,0)
    ioctl('unknown-noncanonical-argument',0xffffffff,1<<63)
    ioctl('invalid-fd-known-command',SET,MASK,fd=7)
    ioctl('invalid-high-fd-before-command',HIGH|0x1234,MASK,fd=(1<<63)|8)
    add('close-target',3,0)
    ioctl('closed-fd-known-command',CLEAR,1<<63,fd=(1<<32))
    flags('surviving-alias-flags',1)
    add('reopen-reused-slot',2,support.COPY+32,mode)
    flags('reopened-flags-start-clear',0)
    ioctl('set-reopened-generation',SET,initial,fill=20,snapshot=20)
    flags('reopened-target-flags',0);flags('alias-after-reopen',1)
    add('close-reopened',3,0);add('close-alias',3,1)
    add('last-full-width-identity',HIGH|39)
    assert slot*stat.SNAPSHOT_BYTES<3744 and support.RESULT_OFFSET+len(rows)*160<8192
    return rows


def user_program(output,frozen,variant):
    return stat.user_program(output,frozen,variant,rows=plan(variant),rdx_output_numbers=(16,262))


def descriptor_flags(state,fd):
    fd &= 0xffffffff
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
        nr=call['nr']&0xffffffff;output=call['rdx'] if nr==16 else call['rsi']
        if call['fill_count']:memory.write(output-16,rw.patterned(call['fill_count'],index))
        registers=dict(support.raw.SEEDS,**{key:call[key] for key in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[name] for name in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[name] for name in support.raw.SAVED_ORDER))
        before_state=state;before_plan=retained_plan;before_stage=arena[96:];before_packet=packet
        legacy_before=bytes(memory.legacy[:PAGE]);owner_result=None;cloexec=False
        command=call['rsi']&0xffffffff
        if nr in (9,10,11):value=memory.vm.call(call)
        elif nr==39:value=1
        elif nr==16:
            private_request=saved+bytes(8);stage=arena[96:]
            cloexec=command in (SET,CLEAR)
            if cloexec:
                fd=call['rdi']&0xffffffff
                value=-9 if descriptor_flags(state,fd)==-9 else 0
                owner_result=0
                if value==0:
                    updated=bytearray(state);struct.pack_into('<Q',updated,264+16*fd,int(command==SET));state=bytes(updated)
                stage=words(value)+bytes(88)+stage[96:]
            else:
                owner_result,metadata=readable.remaining(saved,state)
                assert metadata is None and owner_result in (-9,-95)
                value=readable.ioctl_result(owner_result)
            value &= MASK;arena=arena[:96]+stage
            assert packet==before_packet and private_request==saved+bytes(8)
            assert retained_plan==before_plan and planner_request==bytes(64)
            assert bytes(memory.legacy[:PAGE])==legacy_before
            assert stage[96:]==before_stage[96:]
            if not cloexec:assert stage==before_stage and state==before_state
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        returned=words(*(dict(registers,rax=value)[name] for name in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned);memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(output-16,call['snapshot_count']);memory.write(support.STACK+call['snapshot_slot']*stat.SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest));memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=nr,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            snapshot_slot=call['snapshot_slot'],snapshot_address=(output-16)&MASK,output_address=output,
            ioctl=nr==16,cloexec=cloexec,command=command,owner_result=owner_result,
            descriptor_flags_before=[descriptor_flags(before_state,fd) for fd in range(8)],
            descriptor_flags_after=[descriptor_flags(state,fd) for fd in range(8)],
            metadata=False,owned_stat=False,metadata_result=owner_result,planner_result=None,
            admitted=None,copied=None,segments=[],copy_hash=digest,state_before=before_state,state_after=state,
            stage_before=before_stage,stage_after=arena[96:],plan_before=before_plan,plan_after=retained_plan,
            stat_record=None,private_request=private_request,packet_before=before_packet,packet_after=packet,
            legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE]),path_owned=False,path_address=0,
            path_copied=None,path_segments=[],path_request=bytes(64),path_plan_before=bytes(192),path_plan_after=bytes(192)))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={row['label']:row for row in rows};number='abcd'.index(program['variant'])
    assert by_label['initial-target-flags']['result']==number>>1
    assert by_label['initial-alias-flags']['result']==number&1
    assert by_label['shared-cursor-after-sequence']['result']==37
    assert by_label['ofd-flags-after-sequence']['result']==(32768|(0,1,2,1026)[number])
    assert by_label['reopened-flags-start-clear']['result']==0 and by_label['reopened-target-flags']['result']==1
    assert by_label['target-after-alias-change']['result']==1
    assert by_label['alias-after-own-change']['result']==1-(number&1)
    assert by_label['alias-after-reopen']['result']==by_label['surviving-alias-flags']['result']==1-(number&1)
    assert all(row['signed_result']==-9 for row in rows if row['label'] in (
        'invalid-fd-known-command','invalid-high-fd-before-command','closed-fd-known-command'))
    assert all(row['signed_result']==-25 for row in rows if row['label'].startswith('unknown-'))
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,
        path_request=bytes(64),path_plan=bytes(192),anonymous=memory.vm.official())
