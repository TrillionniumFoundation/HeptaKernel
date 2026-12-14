#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent regular-file NONBLOCK/O_APPEND disk workloads and byte oracle.

Only mapped owned user buffers and normal syscall returns are used. Expected
flags and lifetimes derive from request history and the retained independent
canonical file model, never from native replies or observed guest allocations.
"""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_owned_stat_runtime_support as paths
import disk_init_owned_open_runtime_support as opening_reference

PAGE,ANON,MASK,HIGH=rw.PAGE,rw.ANON,rw.MASK,rw.HIGH
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
PATH_REQUEST,PATH_PLAN,PATH_BYTES=paths.PATH_REQUEST,paths.PATH_PLAN,paths.PATH_BYTES
ROOT,words,sha=support.ROOT,support.words,support.sha
Memory,owned_path_start=paths.Memory,paths.owned_path_start
STAT_BYTES,GUARD,SNAPSHOT_BYTES=paths.STAT_BYTES,paths.GUARD,paths.SNAPSHOT_BYTES
NONBLOCK,APPEND,CLOEXEC=2048,1024,524288
APPEND_RETAIN_BYTES=2399
SIDECAR,SIDECAR_BYTES,CONTEXT_BYTES=119040,160,122880
expected_open=opening_reference.expected_open


def plan(variant):
    rows=[];snapshot_slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0,path=None,wanted=None):
        nonlocal snapshot_slot
        assert 0<=fill<=SNAPSHOT_BYTES and 0<=snapshot<=SNAPSHOT_BYTES
        slot=snapshot_slot if snapshot else 0
        if snapshot:snapshot_slot+=1
        row=dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=fill|(snapshot<<16)|(slot<<24),
            fill_count=fill,snapshot_count=snapshot,snapshot_slot=slot,guard_bytes=GUARD)
        if path is not None:row['path_hex']=path.hex()
        if wanted is not None:row['expected_result']=wanted
        rows.append(row)
    def opening(label,nr,address,flags,*,path=None,wanted=0,high=False):
        if nr==2:
            add(label,nr|(HIGH if high else 0),address,flags,0x1166223388554477,0x9abcde00aa55bb66,
                path=path,wanted=wanted)
        else:
            assert nr==257
            add(label,nr|(HIGH if high else 0),(HIGH|0xffffff9c) if high else -100,address,flags,
                0x1166223388554477,path=path,wanted=wanted)
    def flags(label,fd,command,arg=0,*,wanted=None):
        add(label,72,fd,command,arg,wanted=wanted)
    def seek(label,fd,offset=0,whence=0,*,wanted=None):
        add(label,8,fd,offset,whence,wanted=wanted)
    def io(label,nr,fd,address,count,*,offset=0,wanted=None):
        add(label,nr,fd,address,count,offset,fill=96,snapshot=96,wanted=wanted)
    owned=support.DATA+12800;buffer=support.DATA+9000
    if variant=='a':
        opening('open-alpha-nonblock-cloexec',2,owned,HIGH|2|NONBLOCK|CLOEXEC,
                path=b'alpha\0',high=True)
        add('dup-alpha',32,0,wanted=1)
        flags('get-original-nonblock',0,3,wanted=32770|NONBLOCK)
        flags('get-alias-nonblock',1,3,wanted=32770|NONBLOCK)
        flags('get-original-cloexec',0,1,wanted=1)
        flags('get-alias-cloexec',1,1,wanted=0)
        seek('seek-shared-seven',0,7,wanted=7)
        io('nonblock-write-is-not-append',1,1,buffer,11,wanted=11)
        seek('shared-cursor-after-inplace-write',0,0,1,wanted=18)
        io('read-inplace-prefix',17,0,support.COPY+128,31,offset=0,wanted=31)
        flags('set-shared-append-and-nonblock',HIGH|1,HIGH|4,HIGH|APPEND|NONBLOCK,wanted=0)
        flags('get-shared-append-and-nonblock',0,3,wanted=32770|APPEND|NONBLOCK)
        seek('setter-preserves-cursor',0,0,1,wanted=18)
        # The real fixture starts alpha at its complete 4096-byte capacity.
        # Keep every existing call and make append headroom through a real syscall.
        add('truncate-alpha-for-append',77,0,APPEND_RETAIN_BYTES,wanted=0)
        io('append-write',1,0,buffer+256,13,wanted=13)
        seek('alias-cursor-after-append',1,0,1)
        flags('set-alias-cloexec',1,2,1,wanted=0)
        flags('original-cloexec-independent',0,1,wanted=1)
        flags('alias-cloexec-independent',1,1,wanted=1)
        flags('clear-both-status-flags',0,4,0,wanted=0)
        flags('alias-observes-clear',1,3,wanted=32770)
        seek('seek-before-owned-read',1,0,wanted=0)
        io('owned-read-after-writes',0,0,buffer+512,32,wanted=32)
        add('close-original-keep-alias',3,0,wanted=0)
        flags('surviving-alias-status',1,3,wanted=32770)
        opening('independent-alpha-open',2,owned,2,wanted=0)
        flags('set-surviving-alias-nonblock',1,4,NONBLOCK,wanted=0)
        flags('independent-open-stays-blocking',0,3,wanted=32770)
        flags('shared-open-stays-nonblock',1,3,wanted=32770|NONBLOCK)
        add('dup2-replaces-independent-ofd',33,1,0,wanted=0)
        flags('dup2-alias-status',0,3,wanted=32770|NONBLOCK)
        add('close-remaining-old-alias',3,1,wanted=0)
        add('last-close-clears-nonblock',3,0,wanted=0)
        opening('reopen-released-row',2,owned,2,wanted=0)
        flags('reused-row-has-no-nonblock',0,3,wanted=32770)
        add('close-reused-row',3,0,wanted=0)
        add('final-getpid',39,wanted=1)
    else:
        assert variant=='b'
        opening('openat-beta-readonly-nonblock',257,owned,HIGH|NONBLOCK|CLOEXEC,
                path=b'beta\0',high=True)
        flags('duplicate-cloexec-at-three',0,1030,3,wanted=3)
        flags('readonly-original-cloexec',0,1,wanted=1)
        flags('readonly-alias-cloexec',3,1,wanted=1)
        flags('readonly-alias-nonblock',3,3,wanted=32768|NONBLOCK)
        io('readonly-owned-read',0,3,buffer,19,wanted=19)
        io('readonly-write-ebadf',1,0,buffer+256,7,wanted=-9)
        flags('readonly-set-shared-status',3,4,APPEND|NONBLOCK,wanted=0)
        flags('readonly-original-sees-status',0,3,wanted=32768|APPEND|NONBLOCK)
        flags('invalid-fd-setfl-ebadf',MASK,4,0,wanted=-9)
        flags('failed-setter-preserves-status',3,3,wanted=32768|APPEND|NONBLOCK)
        flags('clear-one-descriptor-cloexec',0,2,0,wanted=0)
        flags('one-descriptor-cloexec-cleared',0,1,wanted=0)
        flags('other-descriptor-cloexec-retained',3,1,wanted=1)
        add('dup3-shared-status',292,3,1,0,wanted=1)
        flags('dup3-observes-status',1,3,wanted=32768|APPEND|NONBLOCK)
        add('close-range-mark-cloexec',436,0,1,4,wanted=0)
        flags('range-original-cloexec',0,1,wanted=1)
        flags('range-dup3-cloexec',1,1,wanted=1)
        add('close-range-preserves-outside-alias',436,0,1,0,wanted=0)
        flags('outside-alias-status',3,3,wanted=32768|APPEND|NONBLOCK)
        opening('openat-independent-beta',257,owned,2,wanted=0)
        flags('independent-beta-no-status-flags',0,3,wanted=32770)
        seek('position-independent-beta',0,3,wanted=3)
        io('independent-beta-write',1,0,buffer+512,9,wanted=9)
        seek('independent-write-not-append',0,0,1,wanted=12)
        add('last-close-old-beta-ofd',3,3,wanted=0)
        add('close-independent-beta',3,0,wanted=0)
        opening('legacy-reopen-beta',2,support.COPY+64,2,wanted=0)
        flags('legacy-reused-row-clean',0,3,wanted=32770)
        flags('legacy-set-nonblock',0,4,NONBLOCK,wanted=0)
        flags('legacy-get-nonblock',0,3,wanted=32770|NONBLOCK)
        seek('legacy-position-start',0,0,wanted=0)
        io('legacy-read-updated-beta',0,0,support.COPY+128,23,wanted=23)
        add('close-legacy-beta',3,0,wanted=0)
        flags('closed-descriptor-getfl-ebadf',0,3,wanted=-9)
        add('final-getpid',39,wanted=1)
    assert len(rows)==37
    assert snapshot_slot*SNAPSHOT_BYTES<3500
    assert support.RESULT_OFFSET+len(rows)*160<8192
    assert support.HASH_OFFSET+len(rows)*8<=support.DATA_BYTES
    return rows


def user_program(output,frozen,variant):
    return paths.user_program(output,frozen,variant,rows=plan(variant))


def projected_registers(number,registers):
    result=dict(registers);field=None
    if number==2:field='rsi'
    elif number==257 or (number==72 and registers['rsi']&0xffffffff==4):field='rdx'
    if field is not None:result[field]&=MASK^NONBLOCK
    return result,field


def status_lifecycle(before_state,after_state,previous,number,registers,value):
    """Shared flags are separate from canonical APPEND and mutable generations."""
    before,after=rw.decode_file_state(before_state),rw.decode_file_state(after_state)
    flags=[old if before.ofds[i][5] and after.ofds[i][5] else 0 for i,old in enumerate(previous)]
    value&=MASK
    if number in (2,257) and value<8:
        obj=after.fds[value][1]
        assert obj is not None and not before.ofds[obj][5] and after.ofds[obj][5]
        flags[obj]=registers['rsi' if number==2 else 'rdx']&NONBLOCK
    elif number==72:
        fd,command=registers['rdi']&0xffffffff,registers['rsi']&0xffffffff
        if (command==4 and value==0) or (command==3 and value<1<<63):
            assert fd<8
            obj=after.fds[fd][1]
            assert obj is not None and obj==before.fds[fd][1] and before.ofds[obj][5] and after.ofds[obj][5]
            if command==4:flags[obj]=registers['rdx']&NONBLOCK
            else:
                access,append=after.ofds[obj][3:5]
                assert 1<=access<=3 and append in (0,APPEND)
                assert value==(32768|(access-1)|append)
                value|=flags[obj]
    assert all(value in (0,NONBLOCK) for value in flags)
    return value,flags

def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    assert tuple(map(len,payloads))==(4096,3073), 'prepare and real disk payload sizes must agree'
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192)
    path_request,path_plan=bytes(64),bytes(192);rows=[];nonblock=[0]*8
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0';memory.legacy[30:32]=b'//'
        number=call['nr']&0xffffffff;output=call['rsi'];pathname=call['rsi'] if number==257 else call['rdi']
        if call['fill_count']:memory.write(output-GUARD,rw.patterned(call['fill_count'],index))
        if call.get('path_hex'):memory.write(pathname,bytes.fromhex(call['path_hex']))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        original_saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
        projected,projected_field=projected_registers(number,registers)
        saved=words(*(projected[n] for n in support.raw.SAVED_ORDER))
        before_nonblock=list(nonblock)
        before_state=state;before_plan=retained_plan;before_stage=arena[96:];before_packet=packet
        legacy_before=bytes(memory.legacy[:PAGE]);admitted=copied=planner_result=None;segments=[]
        path_copied=None;path_segments=[];path_before=path_plan;open_result=None
        opening=number in (2,257);path_owned=opening and owned_path_start(pathname)
        owned_io=number in (0,1) and not support.COPY<=output<support.COPY+PAGE
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif path_owned:
            private_request=saved+bytes(8);packet=saved+namespace;stage=legacy_before
            path_request=words(int.from_bytes(b'HKUCQ001','little'),1,0,pathname,PATH_BYTES,0,0,0)
            path_copied,new_path_plan,path_segments=memory.copy_plan(0,pathname,PATH_BYTES)
            assert path_copied>=0;path_plan=new_path_plan
            captured=memory.read(pathname,path_copied,access=False);stage=captured+stage[path_copied:]
            reference=bytearray(packet);struct.pack_into('<Q',reference,0,number)
            if len(captured)==PATH_BYTES or b'\0' in captured:
                struct.pack_into('<Q',reference,24 if number==2 else 32,support.COPY)
            prediction=expected_open(reference,stage,state);value=prediction['status'];open_result=prediction['signed_status']
            assert prediction['after'][:2]==(bytes(reference),stage)
            state=prediction['after'][2];arena=arena[:96]+stage
            assert packet==saved+namespace and private_request==saved+bytes(8) and bytes(memory.legacy[:PAGE])==legacy_before
        elif owned_io:
            private_request=saved+bytes(8);stage=arena[96:]
            if number:admitted=rw.write_reference.admission.expected(private_request,state)
            else:
                result=rw.read_reference.expected('stage',private_request,stage,state)
                admitted,stage=support.host.signed(result[0]),result[2]
                assert result[1]==private_request and result[3]==state
            value=admitted&MASK
            if admitted>0:
                direction=int(number==0)
                planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,direction,output,admitted,0,0,0)
                copied,new_plan,segments=memory.copy_plan(direction,output,admitted)
                planner_result=-14 if copied<0 else 0
                if copied<0:value=copied&MASK
                else:
                    retained_plan=new_plan
                    if copied:
                        if number:stage=memory.read(output,copied,access=False)+stage[copied:]
                        else:memory.write(output,stage[:copied],access=False)
                    private_request=saved+words(copied)
                    result=(rw.write_reference.expected(private_request,stage,state) if number else
                        rw.read_reference.expected('commit',private_request,stage,state))
                    value,unchanged,stage,state=result;assert unchanged==private_request
            arena=arena[:96]+stage
        elif opening:
            packet=support.unified.canonical(saved+namespace)
            prediction=expected_open(packet,legacy_before,state);value=prediction['status'];open_result=prediction['signed_status']
            state=prediction['after'][2];arena=legacy_before+arena[PAGE:]
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        provider_value=value&MASK
        value,nonblock=status_lifecycle(before_state,state,nonblock,number,registers,provider_value)
        if projected_field is not None:
            saved=original_saved
            field_offset=32 if projected_field=='rsi' else 40
            restored=bytearray(packet);struct.pack_into('<Q',restored,field_offset,registers[projected_field]);packet=bytes(restored)
            if path_owned:
                restored=bytearray(private_request);struct.pack_into('<Q',restored,field_offset,registers[projected_field]);private_request=bytes(restored)
        if number==72 and registers['rsi']&0xffffffff==3 and provider_value<1<<63:
            arena=arena[:4096]+words(value)+arena[4104:]
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned);memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(output-GUARD,call['snapshot_count'])
        memory.write(support.STACK+call['snapshot_slot']*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest));memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        row=dict(index=index,label=call['label'],number=number,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,snapshot_slot=call['snapshot_slot'],
            snapshot_address=(output-GUARD)&MASK,output_address=output,metadata=False,owned_stat=False,metadata_result=None,
            planner_result=planner_result,admitted=admitted,copied=copied,segments=segments,copy_hash=digest,
            state_before=before_state,state_after=state,stage_before=before_stage,stage_after=arena[96:],
            plan_before=before_plan,plan_after=retained_plan,stat_record=None,private_request=private_request,
            packet_before=before_packet,packet_after=packet,legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE]),
            path_owned=path_owned,path_address=pathname,path_copied=path_copied,path_segments=path_segments,
            path_request=path_request,path_plan_before=path_before,path_plan_after=path_plan,
            opening=opening,owned_io=owned_io,open_result=open_result,provider_result=provider_value,
            nonblock_before=before_nonblock,nonblock_after=list(nonblock),projected_field=projected_field,
            original_argument=None if projected_field is None else registers[projected_field],
            projected_argument=None if projected_field is None else projected[projected_field])
        if 'expected_result' in call:assert row['signed_result']==call['expected_result'],(row['label'],row['signed_result'],call['expected_result'])
        if opening and row['signed_result']<0:assert state==before_state
        rows.append(row)
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    assert all(row[1] is None for row in rw.decode_file_state(state).fds)
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    assert nonblock==[0]*8
    by_label={r['label']:r for r in rows}
    if program['variant']=='a':
        assert by_label['shared-cursor-after-inplace-write']['signed_result']==18
        shortened=by_label['truncate-alpha-for-append']
        assert shortened['signed_result']==0 and shortened['number']==77
        assert shortened['nonblock_before']==shortened['nonblock_after']
        assert struct.unpack_from('<Q',shortened['state_after'],776)[0]==APPEND_RETAIN_BYTES
        assert by_label['alias-cursor-after-append']['signed_result']==APPEND_RETAIN_BYTES+13
    else:
        assert by_label['independent-write-not-append']['signed_result']==12
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,private_request=private_request,
        planner_request=planner_request,plan=retained_plan,path_request=path_request,path_plan=path_plan,anonymous=memory.vm.official(),
        nonblock=words(*nonblock)+bytes(96),nonblock_tail=bytes(CONTEXT_BYTES-81920),
        no_deliberate_memory_faults=True)
