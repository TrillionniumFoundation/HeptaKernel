#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent FIONREAD graph/arithmetic and owned-output observations.

No native owner, Linux observation or guest PTE supplies expected output bytes.
The canonical graph validator is the existing independent Python reference.
"""
from __future__ import annotations
import struct
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_owned_stat_runtime_support as stat
import test_x86_vfs_truncate_syscalls as graph
PAGE,ANON,MASK,HIGH=rw.PAGE,rw.ANON,rw.MASK,rw.HIGH
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
PATH_REQUEST,PATH_PLAN=stat.PATH_REQUEST,stat.PATH_PLAN
ROOT,words,sha=support.ROOT,support.words,support.sha
COMMAND,OUTPUT_BYTES=21531,4


def remaining(request,state):
    """Owner admission and explicit little-endian signed32 remaining count.

    The private syscall number/pointer are normalized by the adapter. Access
    mode and the execution-pin tail are intentionally not added as restrictions.
    """
    assert len(request)==128 and len(state) in (8992,9024)
    fd=struct.unpack_from('<Q',request,24)[0]&0xffffffff
    if fd>=8:return -9,None
    if not graph.fd_valid(state,fd):return -5,None
    object_id=struct.unpack_from('<Q',state,fd*32+8)[0]
    if not object_id:return -9,None
    if not graph.graph_valid(state):return -5,None
    if struct.unpack_from('<Q',request,32)[0]&0xffffffff!=COMMAND:return -95,None
    inode,cursor=struct.unpack_from('<2Q',state,384+48*(object_id-1)+8)
    size=struct.unpack_from('<Q',state,768+4112*(inode-1)+8)[0]
    return 0,struct.pack('<I',(size-cursor)&0xffffffff)


def ioctl_result(owner_result):
    """Translate only this retained owner's private unsupported sentinel."""
    return -25 if owner_result==-95 else owner_result


def plan(variant):
    rows=[];slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0):
        nonlocal slot
        assert 0<=fill<=192 and 0<=snapshot<=192
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,fill_count=fill,snapshot_count=snapshot,
            snapshot_slot=slot if snapshot else 0,guard_bytes=16,action=fill|(snapshot<<16)|((slot if snapshot else 0)<<24)))
        if snapshot:slot+=1
    def io(label,address,*,fd=0,cmd=COMMAND,nr=HIGH|16,fill=0,snapshot=0):
        add(label,nr,fd,cmd,address,0x1827364554637281,0xfedcba9876543210,0x89abcdef01234567,fill=fill,snapshot=snapshot)
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,start,count):add(label,11,ANON+start*PAGE,count*PAGE)
    def protect(label,start,count,rights):add(label,10,ANON+start*PAGE,count*PAGE,rights)
    def seek(label,offset,fd=0,whence=0):add(label,8,fd,offset,whence)
    initial=support.DATA+8192+32
    if variant=='a':
        add('open-alpha-readonly',2,support.COPY+32,0);add('duplicate-shared-ofd',32,0)
        io('readonly-fd-initial',initial,fill=20,snapshot=20)
        io('stack-output',support.STACK+3744,fill=20,snapshot=20)
        io('initial-cross-page',support.DATA+3*PAGE-3,fill=20,snapshot=20)
        mmap('map-three',3);unmap('release-middle-owner',1,1);mmap('map-noncontiguous-pair',2)
        for prefix in (1,2,3):io(f'noncontiguous-full-{prefix}',ANON+4*PAGE-prefix,fill=20,snapshot=20)
        seek('set-shared-cursor',37,fd=1)
        io('shared-alias-full-width',ANON+4*PAGE-2,fd=HIGH|1,cmd=HIGH|COMMAND,fill=20,snapshot=20)
        add('get-flags-after-owned',72,0,3)
        io('legacy-last-complete',support.COPY+PAGE-4,snapshot=20)
        for prefix in (1,2,3):io(f'legacy-incomplete-{prefix}',support.COPY+PAGE-prefix,snapshot=16+prefix)
        seek('cursor-after-output',0,fd=1,whence=1)
        io('unsupported-before-null',0,cmd=0);io('bad-fd-before-unsupported',0,fd=7,cmd=0)
        for cmd in (0x1234,0xffffffff,HIGH|0x1234):
            io(f'unknown-writable-{cmd:x}',initial,cmd=cmd,snapshot=20)
            io(f'unknown-null-{cmd:x}',0,cmd=cmd)
            io(f'unknown-closed-fd-{cmd:x}',1<<63,fd=7,cmd=cmd)
        io('unknown-zero-writable',initial,cmd=0,snapshot=20)
        add('close-alias',3,1);add('close-original',3,0);unmap('release-anonymous',0,5)
    elif variant=='b':
        add('open-alpha-writeonly',2,support.COPY+32,1);add('duplicate-writeonly',32,0)
        mmap('map-pair',2);io('writeonly-fd-full-output',ANON+PAGE-2,fill=20,snapshot=20)
        protect('second-readonly',1,1,1)
        for prefix in (1,2,3):io(f'readonly-second-prefix-{prefix}',ANON+PAGE-prefix,fill=16+prefix,snapshot=20)
        io('readonly-first-byte',ANON+PAGE+64,snapshot=20)
        protect('both-readonly',0,1,1);io('readonly-both-pages',ANON+PAGE-2,snapshot=20)
        protect('both-inaccessible',0,2,0);io('none-first-byte',ANON+64)
        io('unsupported-before-none',ANON+64,cmd=0);io('bad-fd-before-none',ANON+64,fd=7)
        for cmd in (0x1234,0xffffffff,HIGH|0x1234):
            io(f'unknown-protected-{cmd:x}',ANON+64,cmd=cmd)
            io(f'unknown-noncanonical-{cmd:x}',1<<63,cmd=cmd)
        io('unknown-invalid-high-fd',1<<63,fd=(1<<63)|8,cmd=HIGH|0x1234)
        protect('restore-pair',0,2,3);io('restored-complete',ANON+PAGE-1,fill=20,snapshot=20)
        unmap('unmap-second',1,1)
        for prefix in (1,2,3):io(f'unmapped-second-prefix-{prefix}',ANON+PAGE-prefix,fill=16+prefix,snapshot=16+prefix)
        io('unmapped-first-byte',ANON+PAGE+64)
        add('flags-after-faults',72,1,3);seek('cursor-after-faults',0,fd=1,whence=1)
        unmap('release-first',0,1);add('close-alias',3,1);add('close-original',3,0)
    elif variant=='c':
        add('open-alpha-append',2,support.COPY+32,2|1024);add('shorten-to-eight',77,0,8)
        for cursor in ((1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<63)-1,8,9,0):
            seek(f'seek-{cursor}',cursor);io(f'signed32-{cursor}',initial,fill=20,snapshot=20)
        add('append-flags-unchanged',72,0,3)
        for label,address in (('high-legacy-alias',0x100600080),('high-owned-alias',0x140200080),
            ('null-pointer',0),('below-legacy-window',support.COPY-1),('above-legacy-window',support.COPY+PAGE),
            ('noncanonical-pointer',1<<63)):
            io(label,address)
        io('high-fd-command-number-alias',initial,fd=HIGH,cmd=HIGH|COMMAND,fill=20,snapshot=20)
        io('unknown-low-command',initial,cmd=HIGH|0x541a,snapshot=20)
        io('independent-high-fd',initial,fd=(1<<63),nr=16,fill=20,snapshot=20)
        io('independent-high-command',initial,cmd=(1<<63)|COMMAND,nr=16,fill=20,snapshot=20)
        io('independent-high-number',initial,nr=(1<<63)|16,fill=20,snapshot=20)
        for cmd in (0,0x1234,0xffffffff,HIGH|0x1234):
            io(f'unknown-initial-{cmd:x}',initial,cmd=cmd,snapshot=20)
        for cmd in (0x1234,0xffffffff,HIGH|0x1234):
            io(f'unknown-high-pointer-{cmd:x}',0x140200080,cmd=cmd)
        seek('cursor-after-signed-boundaries',0,whence=1);add('close-original',3,0)
    elif variant=='d':
        add('open-beta-rw',2,support.COPY+64,2);add('duplicate-beta',32,0);mmap('map-entire-window',64)
        io('anonymous-last-complete',ANON+64*PAGE-4,fill=20,snapshot=20)
        for prefix in (1,2,3):io(f'anonymous-end-prefix-{prefix}',ANON+64*PAGE-prefix,fill=16+prefix,snapshot=16+prefix)
        io('code-readonly-output',support.CODE+192,snapshot=20)
        io('initial-unmapped-hole',support.CODE+PAGE+64)
        for prefix in (1,2,3):io(f'stack-end-prefix-{prefix}',support.STACK+PAGE-prefix,fill=16+prefix,snapshot=16+prefix)
        for prefix in (1,2,3):io(f'initial-envelope-prefix-{prefix}',support.DATA+4*PAGE-prefix,fill=16+prefix,snapshot=16+prefix)
        io('closed-fd-before-code-output',support.CODE+192,fd=7,snapshot=20)
        io('unsupported-before-code-output',support.CODE+192,cmd=0,snapshot=20)
        for cmd in (0x1234,0xffffffff):io(f'unknown-readonly-code-{cmd:x}',support.CODE+192,cmd=cmd,snapshot=20)
        seek('beta-cursor-unchanged',0,fd=1,whence=1);add('beta-flags-unchanged',72,1,3)
        unmap('release-entire-window',0,64);add('close-alias',3,1);add('close-original',3,0)
        io('closed-alias-unknown-after-close',1<<63,fd=1,cmd=0x1234)
        io('high-closed-alias-unknown-after-close',0,fd=(1<<63)|1,cmd=HIGH|0xffffffff)
    else:raise ValueError(variant)
    add('last-full-width-identity',HIGH|39)
    assert slot*stat.SNAPSHOT_BYTES<3744 and support.RESULT_OFFSET+len(rows)*160<8192
    return rows


def user_program(output,frozen,variant):
    return stat.user_program(output,frozen,variant,rows=plan(variant),rdx_output_numbers=(16,262))


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=stat.Memory(initial,claimed,program)
    from pathlib import Path
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([(0x31+index)&255])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0';memory.legacy[30:32]=b'//'
        nr=call['nr']&0xffffffff;output=call['rdx'] if nr==16 else call['rsi']
        if call['fill_count']:memory.write(output-16,rw.patterned(call['fill_count'],index))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
        before_state=state;before_plan=retained_plan;before_stage=arena[96:];before_packet=packet
        legacy_before=bytes(memory.legacy[:PAGE]);admitted=copied=planner_result=owner_result=outer_owner_result=permitted=None;segments=[];value_bytes=None
        if nr in (9,10,11):value=memory.vm.call(call)
        elif nr==39:value=1
        elif nr==16:
            private_request=saved+bytes(8);owner_result,value_bytes=remaining(saved,state)
            outer_owner_result=ioctl_result(owner_result);value=outer_owner_result&MASK;stage=arena[96:]
            if owner_result==0:
                admitted=4;stage=value_bytes+stage[4:];copied=0
                if support.COPY<=output<support.COPY+PAGE:
                    if output<=support.COPY+PAGE-4:memory.write(output,value_bytes,access=False);copied=4;value=0
                    else:value=(-14)&MASK
                else:
                    planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,output,4,0,0,0)
                    permitted,new_plan,segments=memory.copy_plan(1,output,4);planner_result=-14 if permitted<0 else 0
                    if permitted<0:value=(-14)&MASK
                    else:
                        retained_plan=new_plan
                        if permitted==4:memory.write(output,value_bytes,access=False);copied=4;value=0
                        else:value=(-14)&MASK
            arena=arena[:96]+stage
            assert state==before_state and packet==before_packet and private_request==saved+bytes(8)
            assert stage[4:]==before_stage[4:]
            if owner_result:
                assert retained_plan==before_plan and stage==before_stage and segments==[] and copied is None
            if value:assert bytes(memory.legacy[:PAGE])==legacy_before
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        returned=words(*(dict(registers,rax=value)[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned);memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(output-16,call['snapshot_count']);memory.write(support.STACK+call['snapshot_slot']*stat.SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest));memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=nr,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            snapshot_slot=call['snapshot_slot'],snapshot_address=(output-16)&MASK,output_address=output,
            fionread=nr==16,owner_result=owner_result,outer_owner_result=outer_owner_result,remaining=value_bytes,permitted_prefix=permitted,
            metadata=False,owned_stat=False,metadata_result=owner_result,planner_result=planner_result,
            admitted=admitted,copied=copied,segments=segments,copy_hash=digest,state_before=before_state,state_after=state,
            stage_before=before_stage,stage_after=arena[96:],plan_before=before_plan,plan_after=retained_plan,
            stat_record=None,private_request=private_request,packet_before=before_packet,packet_after=packet,
            legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE]),path_owned=False,path_address=0,
            path_copied=None,path_segments=[],path_request=bytes(64),path_plan_before=bytes(192),path_plan_after=bytes(192)))
        if nr==16:
            assert state==before_state
            if value==0 and snapshot:assert snapshot[16:20]==value_bytes
            if 0<(permitted or 0)<4:assert copied==0 and support.host.signed(value)==-14
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    if program['variant']=='a':
        for prefix in (1,2,3):
            segments=by_label[f'noncontiguous-full-{prefix}']['segments']
            assert len(segments)==2 and segments[1][1]!=segments[0][1]+PAGE
        assert by_label['cursor-after-output']['result']==37
    elif program['variant']=='b':assert by_label['cursor-after-faults']['result']==0
    elif program['variant']=='c':
        assert by_label['append-flags-unchanged']['result']==32768|1026
        assert by_label['cursor-after-signed-boundaries']['result']==0
        for cursor in ((1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<63)-1,8,9,0):
            assert by_label[f'signed32-{cursor}']['remaining']==struct.pack('<I',(8-cursor)&0xffffffff)
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,
        path_request=bytes(64),path_plan=bytes(192),anonymous=memory.vm.official())
