#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit legacy-capture observer for initial-task identity runtime109."""
from __future__ import annotations
from disk_init_usercopy_runtime_support import *


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        if call['fill_count']:memory.write(call['rsi'],patterned(call['fill_count'],index))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER));number=call['nr']&0xffffffff
        before_state=state;admitted=copied=None;segments=[]
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif number in (0,1) and not support.COPY<=call['rsi']<support.COPY+PAGE:
            private_request=saved+bytes(8);stage=arena[96:]
            if number:admitted=write_reference.admission.expected(private_request,state)
            else:
                result=read_reference.expected('stage',private_request,stage,state)
                admitted,stage=support.host.signed(result[0]),result[2]
                assert result[1]==private_request and result[3]==state
            value=admitted&MASK
            if admitted>0:
                direction=int(number==0)
                planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,direction,call['rsi'],admitted,0,0,0)
                copied,new_plan,segments=memory.copy_plan(direction,call['rsi'],admitted)
                if copied<0:value=copied&MASK
                else:
                    retained_plan=new_plan
                    if copied:
                        if number:stage=memory.read(call['rsi'],copied,access=False)+stage[copied:]
                        else:memory.write(call['rsi'],stage[:copied],access=False)
                    private_request=saved+words(copied)
                    result=(write_reference.expected(private_request,stage,state) if number else
                        read_reference.expected('commit',private_request,stage,state))
                    value,unchanged,stage,state=result;assert unchanged==private_request
            arena=arena[:96]+stage
        else:
            model=decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,bytes(memory.legacy[:PAGE])+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(call['rsi'],call['snapshot_count'])
        memory.write(support.STACK+index*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            admitted=admitted,copied=copied,segments=segments,copy_hash=digest,state_before=before_state,state_after=state))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];legacy=next(row for row in reversed(rows) if row['number'] not in (39,110,186));context=namespace+packet+arena+state+legacy['saved']+words(1,legacy['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    if program['variant']=='a':
        for label in ('read-noncontiguous-pair','write-noncontiguous-pair'):
            seg=by_label[label]['segments'];assert len(seg)==2 and seg[1][1]!=seg[0][1]+PAGE
        assert by_label['read-stops-before-readonly']['copied']==7
        assert by_label['bad-fd-before-unmapped']['signed_result']==-9
        assert by_label['eof-before-unmapped']['result']==0
    else:
        assert by_label['read-full-unaligned-anonymous']['copied']==PAGE
        assert by_label['read-prefix-before-hole']['copied']==17
        assert by_label['write-prefix-before-hole']['copied']==17
        assert by_label['capacity-before-unmapped']['signed_result']==-28
        failed=by_label['sparse-zero-prefix-write']
        assert failed['signed_result']==-14 and failed['copied']==0 and failed['state_after']!=failed['state_before']
        assert struct.unpack_from('<Q',failed['state_after'],776)[0]==64
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,anonymous=memory.vm.official(),legacy_capture=legacy)


def source_binding():
    import author_disk_init_initial_task_identity_retained_v1 as author
    return author.adapter_binding('usercopy_model')
