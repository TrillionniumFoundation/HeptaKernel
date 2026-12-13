#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded open/openat model and normal owned-memory disk inputs.

Expected descriptor graphs use the retained Python object model. Path capture,
namespace and ordering are specified as byte-array operations; no native output
or observed allocation result constructs an expectation.
"""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_owned_stat_runtime_support as paths
import test_x86_vfs_path_stat as path_reference
import test_x86_vfs_open_syscalls as open_reference
PAGE,ANON,MASK,HIGH=rw.PAGE,rw.ANON,rw.MASK,rw.HIGH
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
PATH_REQUEST,PATH_PLAN,PATH_BYTES=paths.PATH_REQUEST,paths.PATH_PLAN,paths.PATH_BYTES
ROOT,words,sha=support.ROOT,support.words,support.sha
Memory,owned_path_start=paths.Memory,paths.owned_path_start
STAT_BYTES,GUARD,SNAPSHOT_BYTES=paths.STAT_BYTES,paths.GUARD,paths.SNAPSHOT_BYTES


def expected_open(q,user,state):
    """Existing resident namespace contract, including allocation precedence."""
    q,user,state=bytes(q),bytes(user),bytes(state)
    def result(value,after=state,phase='refusal'):
        return dict(status=value&MASK,signed_status=value,after=(q,user,after),phase=phase)
    if (len(q),len(user),len(state))!=(224,PAGE,9024):return result(-5,phase='shape')
    nr=struct.unpack_from('<Q',q)[0]
    if nr not in (2,257):return result(-38,phase='number')
    pointer=struct.unpack_from('<Q',q,24 if nr==2 else 32)[0]
    flags=struct.unpack_from('<Q',q,32 if nr==2 else 40)[0]&0xffffffff
    directory=(-100)&0xffffffff if nr==2 else struct.unpack_from('<Q',q,24)[0]&0xffffffff
    captured,name=path_reference.capture_name(user,pointer)
    if not path_reference.graph_valid(state):return result(-5,phase='canonical-graph')
    model=rw.decode_file_state(state)
    fd=next((i for i,row in enumerate(model.fds) if row[1] is None),None)
    obj=next((i for i,row in enumerate(model.ofds) if row[1] is None),None)
    if fd is None or obj is None:return result(-24,phase='descriptor-capacity')
    if model.fds[fd][0]==MASK or model.ofds[obj][0]==MASK:return result(-75,phase='descriptor-generation')
    if captured:return result(captured,phase='capture')
    catalog=path_reference.namespace_rows(q[128:])
    if catalog is None:return result(-5,phase='namespace')
    if flags&3==3:return result(-22,phase='access-flags')
    if flags&~525827:return result(-95,phase='unsupported-flags')
    absolute=name.startswith(b'/')
    if not absolute and directory!=((-100)&0xffffffff):return result(-95,phase='directory')
    component=name[1:] if absolute else name
    if not component or b'/' in component or component in (b'.',b'..'):
        return result(-95,phase='component')
    inode=next((inode for inode,label in catalog if label==component),None)
    if inode is None:return result(-2,phase='lookup')
    if not path_reference.pin_valid(state) or path_reference.active_writer(state):return result(-5,phase='execution-pin')
    active=struct.unpack_from('<Q',state,9008)[0]
    code=open_reference.expected_open(model,inode,flags,active)
    return result(code,model.encode()+state[8992:],phase='publish' if code>=0 else 'open-gate')


def plan(variant):
    rows=[];snapshot_slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0,path=None,wanted=None):
        nonlocal snapshot_slot
        assert 0<=fill<=SNAPSHOT_BYTES and 0<=snapshot<=SNAPSHOT_BYTES
        slot=snapshot_slot if snapshot else 0
        if snapshot:snapshot_slot+=1
        row=dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,r10=r10&MASK,
            r8=r8&MASK,r9=r9&MASK,action=fill|(snapshot<<16)|(slot<<24),fill_count=fill,
            snapshot_count=snapshot,snapshot_slot=slot,guard_bytes=GUARD)
        if path is not None:row['path_hex']=path.hex()
        if wanted is not None:row['expected_result']=wanted
        rows.append(row)
    def opening(label,nr,address,flags=2,*,directory=-100,path=None,wanted=None,high=False):
        if nr==2:add(label,nr|(HIGH if high else 0),address,flags,0x1166223388554477,0x9abcde00aa55bb66,
            path=path,wanted=wanted)
        else:add(label,nr|(HIGH if high else 0),directory,address,flags,0x1166223388554477,
            path=path,wanted=wanted)
    def seek(label,fd,offset=0,whence=0,wanted=None):add(label,8,fd,offset,whence,wanted=wanted)
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE,wanted=0)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights,wanted=0)
    if variant=='a':
        opening('open-owned-initial-alpha',2,support.DATA+12800,HIGH|2|524288,path=b'alpha\0',wanted=0,high=True)
        add('read-opened-alpha',0,0,support.DATA+9000,64,fill=96,snapshot=96,wanted=64)
        seek('seek-before-owned-write',0,wanted=0)
        add('write-opened-alpha',HIGH|1,HIGH,support.DATA+9000,47,fill=96,snapshot=96,wanted=47)
        seek('seek-after-owned-write',0,wanted=0)
        add('read-back-owned-write',0,0,support.DATA+9000,64,fill=96,snapshot=96,wanted=64)
        mmap('map-three',3);unmap('release-middle-owner',1,1);mmap('map-noncontiguous-pair',2)
        cross=ANON+4*PAGE-3
        opening('openat-noncontiguous-beta-truncate',257,cross,HIGH|2|512|524288,path=b'beta\0',wanted=1,high=True)
        add('write-opened-beta',1,1,ANON+3*PAGE+128,37,fill=96,snapshot=96,wanted=37)
        seek('seek-beta-to-start',1,wanted=0)
        add('read-back-beta',0,1,ANON+3*PAGE+256,64,fill=96,snapshot=96,wanted=37)
        protect('readonly-second-path-page',4,1,1)
        opening('open-readonly-path-beta-append',2,cross,2|1024,wanted=2)
        add('append-through-new-description',1,2,ANON+3*PAGE+128,11,fill=64,snapshot=64,wanted=11)
        seek('original-beta-cursor',1,0,1,wanted=37);seek('append-description-cursor',2,0,1,wanted=48)
        add('close-append-description',3,2,wanted=0)
        opening('openat-invalid-flags',257,cross,3,wanted=-22)
        protect('none-first-path-page',3,1,0)
        opening('openat-none-first-byte',257,cross,wanted=-14)
        add('close-beta',3,1,wanted=0)
        unmap('release-all-anonymous',0,5)
        opening('full-width-path-not-truncated',257,(1<<32)|(support.DATA+12800),wanted=-14)
        add('close-alpha',3,0,wanted=0)
        opening('legacy-open-retained',2,support.COPY+32,wanted=0)
        add('close-legacy-alpha',3,0,wanted=0)
        add('final-getpid',39,wanted=1)
    else:
        assert variant=='b';mmap('map-two',2);edge=ANON+2*PAGE-5;normal=ANON+PAGE+100
        opening('open-prefix-nul-at-owned-edge',2,edge,path=b'beta\0',wanted=0)
        opening('short-prefix-before-flags',257,edge,3,path=b'alpha',wanted=-14,high=True)
        opening('full64-before-flags',2,normal,3,path=b'x'*64,wanted=-36)
        opening('empty-before-flags',257,normal,3,path=b'\0',wanted=-2)
        opening('missing-owned-name',257,normal,path=b'missing\0',wanted=-2)
        opening('relative-unsupported-dirfd',257,normal,directory=7,path=b'alpha\0',wanted=-95)
        opening('absolute-ignores-dirfd',257,normal,0,directory=7,path=b'/alpha\0',wanted=1)
        opening('unsupported-flags-before-lookup',257,normal,64,path=b'missing\0',wanted=-95)
        for fd in range(2,8):opening('fill-descriptor-'+str(fd),2 if fd%2 else 257,normal,
            path=b'alpha\0' if fd%2 else b'beta\0',wanted=fd,high=bool(fd%2))
        opening('capacity-before-unmapped-path',2,ANON+4*PAGE,wanted=-24)
        opening('capacity-before-short-unterminated',257,edge,3,path=b'alpha',wanted=-24)
        add('free-one-descriptor',3,7,wanted=0)
        opening('unmapped-after-capacity-freed',257,ANON+4*PAGE,wanted=-14)
        opening('reuse-lowest-fd-with-short-path',257,edge,path=b'beta\0',wanted=7)
        add('close-all-descriptors',436,0,7,0,wanted=0)
        opening('initial-envelope-last-six-bytes',2,support.DATA+4*PAGE-6,path=b'alpha\0',wanted=0)
        add('read-initial-boundary-open',0,0,support.DATA+9000,19,fill=64,snapshot=64,wanted=19)
        add('close-initial-boundary-open',3,0,wanted=0)
        opening('full-width-number-and-flags',257,normal,HIGH|3,path=b'alpha\0',wanted=-22,high=True)
        unmap('release-two',0,2);add('final-getpid',39,wanted=1)
    assert len(rows)<=42 and snapshot_slot*SNAPSHOT_BYTES<3500
    assert support.RESULT_OFFSET+len(rows)*160<8192
    return rows


def user_program(output,frozen,variant):
    return paths.user_program(output,frozen,variant,rows=plan(variant))


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192)
    path_request,path_plan=bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0';memory.legacy[30:32]=b'//'
        number=call['nr']&0xffffffff;output=call['rsi'];pathname=call['rsi'] if number==257 else call['rdi']
        if call['fill_count']:memory.write(output-GUARD,rw.patterned(call['fill_count'],index))
        if call.get('path_hex'):memory.write(pathname,bytes.fromhex(call['path_hex']))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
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
            opening=opening,owned_io=owned_io,open_result=open_result)
        if 'expected_result' in call:assert row['signed_result']==call['expected_result'],(row['label'],row['signed_result'],call['expected_result'])
        if opening and row['signed_result']<0:assert state==before_state
        rows.append(row)
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    assert all(row[1] is None for row in rw.decode_file_state(state).fds)
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    if program['variant']=='a':
        for label in ('openat-noncontiguous-beta-truncate','open-readonly-path-beta-append'):
            segments=by_label[label]['path_segments'];assert len(segments)==2 and segments[1][1]!=segments[0][1]+PAGE
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,private_request=private_request,
        planner_request=planner_request,plan=retained_plan,path_request=path_request,path_plan=path_plan,anonymous=memory.vm.official())
