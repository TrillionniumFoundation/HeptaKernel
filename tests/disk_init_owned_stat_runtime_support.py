#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent owned-output metadata oracle for ordinary disk inputs.

Pathname semantics and stat records use the independent existing Python
component specifications. Native code, native replies and observed PTE bytes
never construct expectations.
"""
from __future__ import annotations
import secrets,struct,time
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import test_x86_vfs_path_stat as path_reference
import test_x86_vfs_newfstatat as at_reference
import ext2_fixture_support as fixture_tools
PAGE,ANON,MASK,HIGH=rw.PAGE,rw.ANON,rw.MASK,rw.HIGH
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
PATH_REQUEST,PATH_PLAN,PATH_BYTES=79704,79768,64
ROOT,words,sha=support.ROOT,support.words,support.sha
STAT_BYTES,GUARD,SNAPSHOT_BYTES=144,16,192
STACK_BUFFER=support.STACK+3664


def plan(variant):
    if variant in ('c','d'):return owned_path_plan(variant)
    rows=[];snapshot_slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0):
        nonlocal snapshot_slot
        assert 0<=fill<=SNAPSHOT_BYTES and 0<=snapshot<=SNAPSHOT_BYTES
        slot=snapshot_slot if snapshot else 0
        if snapshot:snapshot_slot+=1
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,
            action=fill|(snapshot<<16)|(slot<<24),fill_count=fill,
            snapshot_count=snapshot,snapshot_slot=slot,guard_bytes=GUARD))
    def metadata(label,nr,path,output,*,fd=-100,flags=0,fill=0,snapshot=0,high=False):
        actual=HIGH|nr if high else nr
        if nr in (4,6):
            add(label,actual,path,output,0x1728394a5b6c7d8e,MASK,
                0xa1b2c3d4e5f60718,0xfedcba9876543210,fill=fill,snapshot=snapshot)
        else:
            assert nr==262
            add(label,actual,fd,path,output,flags,
                0xa1b2c3d4e5f60718,0xfedcba9876543210,fill=fill,snapshot=snapshot)
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights)
    def seek(label,fd,offset,whence=0):add(label,8,fd,offset,whence)
    base=support.COPY;initial=support.DATA+8192+17;pair=ANON+4*PAGE-23
    if variant=='a':
        metadata('stat-before-open',4,base+32,initial,fill=192,snapshot=192)
        metadata('lstat-beta-stack',6,base+64,STACK_BUFFER,fill=192,snapshot=192)
        add('open-alpha-rw',2,base+32,2)
        add('dup-shared-description',32,0)
        seek('set-shared-cursor',0,37)
        metadata('new-high-number-initial-cross',262,base+32,support.DATA+12288-37,
            fd=HIGH|0xffffff9c,flags=HIGH|0x7900,high=True,fill=192,snapshot=192)
        mmap('map-three',3)
        unmap('free-middle-owner',1,1)
        mmap('map-noncontiguous-pair',2)
        metadata('stat-noncontiguous',4,base+32,pair,fill=192,snapshot=192)
        metadata('lstat-noncontiguous-beta',6,base+64,pair,fill=192,snapshot=192,high=True)
        metadata('new-null-fd-all-flags',262,0,pair,fd=HIGH|1,flags=MASK,fill=192,snapshot=192)
        add('truncate-to-eighty-one',77,0,81)
        metadata('new-empty-fd-before-partial',262,base+37,pair,fd=1,flags=0x1000,fill=192,snapshot=192)
        protect('readonly-second-page',4,1,1)
        add('truncate-before-partial',77,0,133)
        metadata('stat-partial-before-readonly',4,base+32,pair,fill=GUARD+23,snapshot=192)
        seek('cursor-after-partial-stat',1,0,1)
        protect('readonly-first-page',3,1,1)
        metadata('new-readonly-first-byte',262,base+32,ANON+3*PAGE+64,snapshot=192)
        protect('none-both-pages',3,2,0)
        metadata('stat-missing-before-output',4,base+33,ANON+3*PAGE+64)
        metadata('new-flags-before-null-and-output',262,0,ANON+3*PAGE+64,flags=1)
        metadata('new-bad-empty-fd-before-flags',262,0,ANON+3*PAGE+64,fd=7,flags=MASK)
        metadata('new-relative-regular-dirfd',262,base+32,ANON+3*PAGE+64,fd=0)
        metadata('lstat-none-first-byte',6,base+64,ANON+3*PAGE+64)
        protect('restore-both-pages',3,2,3)
        metadata('new-absolute-ignores-dirfd',262,base+31,pair,fd=MASK,flags=HIGH|0x100,
            high=True,fill=192,snapshot=192)
        seek('cursor-after-all-stats',1,0,1)
        metadata('legacy-stat-overlap',4,base+32,base+32,snapshot=192)
        metadata('legacy-new-last-record',262,base+64,base+PAGE-STAT_BYTES,snapshot=160)
        add('close-shared-alias',3,1)
        add('close-original',3,0)
        unmap('release-all-anonymous',0,5)
        metadata('final-missing-retains-plan',6,base+33,initial,fill=192,snapshot=192)
        add('last-full-width-identity',HIGH|39)
    elif variant=='b':
        add('open-alpha-readonly',2,base+32,0)
        mmap('map-two',2)
        metadata('stat-code-destination',4,base+32,support.CODE+32,snapshot=192)
        metadata('lstat-initial-hole',6,base+64,support.CODE+PAGE+16)
        metadata('new-stack-prefix-before-hole',262,base+32,support.STACK+PAGE-31,
            fill=GUARD+31,snapshot=GUARD+31)
        metadata('stat-initial-envelope-prefix',4,base+32,support.DATA+4*PAGE-17,
            fill=GUARD+17,snapshot=GUARD+17)
        metadata('lstat-initial-data',6,base+64,initial,fill=192,snapshot=192)
        metadata('new-valid-path-outside-output',262,base+32,0xdead)
        metadata('new-invalid-flags-before-output',262,base+32,0xdead,flags=1)
        metadata('new-null-fd-cross-page',262,0,ANON+PAGE-7,fd=0,flags=MASK,fill=192,snapshot=192)
        unmap('unmap-second-page',1,1)
        metadata('new-empty-fd-prefix-before-hole',262,base+37,ANON+PAGE-7,
            fd=0,flags=0x1000,fill=GUARD+7,snapshot=GUARD+7)
        metadata('stat-anonymous-hole',4,base+32,ANON+PAGE+32)
        mmap('reuse-released-frame',1)
        metadata('lstat-reused-frame-beta',6,base+64,ANON+PAGE+31,fill=192,snapshot=192)
        protect('readonly-reused-page',1,1,1)
        metadata('stat-readonly-retains-beta',4,base+32,ANON+PAGE+31,snapshot=192)
        protect('none-reused-page',1,1,0)
        metadata('new-null-fd-none-output',262,0,ANON+PAGE+31,fd=0,flags=MASK)
        metadata('new-bad-fd-none-output',262,0,ANON+PAGE+31,fd=7,flags=MASK)
        protect('restore-reused-page',1,1,3)
        metadata('new-restored-beta',262,base+64,ANON+PAGE+31,flags=0x7900,fill=192,snapshot=192)
        metadata('new-empty-at-fdcwd',262,base+37,initial,fd=-100,flags=0x1000,fill=192,snapshot=192)
        metadata('new-empty-negative-fd',262,base+37,initial,fd=-1,flags=0x1000)
        metadata('new-relative-invalid-fd',262,base+32,initial,fd=7)
        metadata('new-full-width-path',262,HIGH|(base+32),initial,flags=0x1000)
        metadata('stat-long-path',4,base+128,initial)
        metadata('lstat-path-page-edge',6,base+PAGE-1,initial)
        metadata('new-owned-path-missing-name',262,support.DATA+8192,initial)
        metadata('lstat-null-path',6,0,initial)
        metadata('stat-double-leading-slash',4,base+30,initial,fill=192,snapshot=192)
        metadata('new-absolute-bad-fd-valid',262,base+31,initial,fd=MASK,fill=192,snapshot=192)
        metadata('legacy-lstat-last-record',6,base+64,base+PAGE-STAT_BYTES,snapshot=160)
        add('close-original',3,0)
        metadata('closed-empty-fd-retains-plan',262,0,initial,fd=0,flags=MASK,fill=192,snapshot=192)
        unmap('release-anonymous-pages',0,2)
        add('last-full-width-identity',HIGH|39)
    else:raise ValueError(variant)
    assert len(rows)<=42 and support.RESULT_OFFSET+len(rows)*160<8192
    assert snapshot_slot*SNAPSHOT_BYTES<STACK_BUFFER-support.STACK-GUARD
    return rows


def owned_path_plan(variant):
    """Normal process workloads: bounded strings, independent pages and metadata."""
    rows=[];slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,*,fill=0,snapshot=0,path=b'',expect=None):
        nonlocal slot
        row=dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=0,r9=0,
            action=fill|(snapshot<<16)|(slot<<24),fill_count=fill,
            snapshot_count=snapshot,snapshot_slot=slot if snapshot else 0,guard_bytes=GUARD,
            path_hex=path.hex())
        if snapshot:slot+=1
        if expect is not None:row['expected_errno']=expect
        rows.append(row)
    def meta(label,nr,path,out,*,name=b'',fd=-100,flags=0,expect=0,fill=0,snapshot=0,high=False):
        if expect==0 and not snapshot:snapshot=192
        if nr in (4,6):add(label,(HIGH if high else 0)|nr,path,out,0x1728394a5b6c7d8e,MASK,
            fill=fill,snapshot=snapshot,path=name,expect=expect)
        else:add(label,(HIGH if high else 0)|nr,fd,path,out,flags,
            fill=fill,snapshot=snapshot,path=name,expect=expect)
        rows[-1].update(r8=0xa1b2c3d4e5f60718,r9=0xfedcba9876543210)
    def mmap(n):add('map-'+str(n),9,0,n*PAGE,3,0x22);rows[-1]['r8']=MASK
    def unmap(first,n):add('unmap-'+str(first)+'-'+str(n),11,ANON+first*PAGE,n*PAGE)
    def protect(first,n,rights):add('protect-'+str(first)+'-'+str(rights),10,ANON+first*PAGE,n*PAGE,rights)
    base=support.COPY;out=support.DATA+8192+192;source=support.DATA+12288+96
    add('open-alpha-rw',2,base+32,2)
    add('dup-alpha',32,0)
    add('set-shared-cursor',8,0,37)
    if variant=='c':
        meta('owned-initial-stat',4,source,out,name=b'alpha\0',fill=192)
        meta('owned-stack-lstat-legacy-output',6,STACK_BUFFER,base+256,name=b'beta\0')
        meta('initial-page-cross-newfstatat',262,support.DATA+12288-3,out,name=b'alpha\0',fill=192,high=True)
        meta('absolute-ignores-negative-dirfd',262,source,out,name=b'/alpha\0',fd=-1,flags=0x100,fill=192)
        mmap(3);unmap(1,1);mmap(2)
        edge=ANON+4*PAGE
        meta('owned-path-noncontiguous-output',4,source,edge-23,name=b'alpha\0',fill=192)
        meta('noncontiguous-path-two-frames',4,edge-3,out,name=b'alpha\0',fill=192)
        protect(3,2,1)
        meta('readonly-noncontiguous-path',6,edge-3,out,fill=192)
        meta('owned-path-last-legacy-record',262,edge-3,base+PAGE-STAT_BYTES,snapshot=160)
        meta('owned-path-short-legacy-output',4,edge-3,base+PAGE-143,expect=-14,snapshot=159)
        protect(3,2,3)
        meta('seed-nul-before-page-end',4,edge-6,out,name=b'alpha\0',fill=192)
        protect(4,1,0)
        meta('nul-before-inaccessible-next-page',262,edge-6,out,fill=192)
        meta('owned-path-partial-output',4,source,edge-23,expect=-14,fill=39,snapshot=39)
        meta('unterminated-accessible-prefix',4,edge-5,out,name=b'alpha',expect=-14,fill=192,snapshot=192)
        meta('invalid-flags-before-path-error',262,edge-5,out,flags=1,expect=-22,fill=192,snapshot=192)
        meta('none-source-first-byte',6,edge+16,out,expect=-14,fill=192,snapshot=192)
        protect(4,1,3)
        meta('complete-sixty-four-no-nul',4,source,out,name=b'x'*64,expect=-36,fill=192,snapshot=192)
        meta('missing-owned-name',6,source,out,name=b'missing\0',expect=-2,fill=192,snapshot=192)
        meta('overlapping-owned-path-output',262,source,source,name=b'alpha\0',fill=192)
        add('shared-cursor-unchanged',8,1,0,1,expect=37)
        add('close-alias',3,1);add('close-original',3,0);unmap(0,5)
    elif variant=='d':
        mmap(2)
        meta('owned-empty-path-valid-descriptor',262,ANON+32,out,name=b'\0',fd=1,flags=MASK,fill=192)
        meta('empty-path-without-flag',262,ANON+32,out,fd=1,expect=-2,fill=192,snapshot=192)
        meta('empty-owned-bad-descriptor',262,ANON+32,out,fd=7,flags=MASK,expect=-9,fill=192,snapshot=192)
        meta('empty-owned-fdcwd-root',262,ANON+32,out,flags=0x1000,fill=192,snapshot=192)
        meta('relative-owned-regular-dirfd',262,source,out,name=b'alpha\0',fd=0,expect=-20,fill=192,snapshot=192)
        meta('relative-owned-bad-dirfd',262,source,out,fd=7,expect=-9,fill=192,snapshot=192)
        meta('null-empty-fd-retained',262,0,out,fd=0,flags=MASK,fill=192)
        meta('first-owned-page-hole',4,support.CODE+PAGE+32,out,expect=-14,fill=192,snapshot=192)
        meta('code-path-is-readable',6,support.CODE,out,expect=-2,fill=192,snapshot=192)
        meta('initial-window-last-nul',4,support.DATA+4*PAGE-6,out,name=b'alpha\0',fill=192)
        meta('initial-window-short-prefix',262,support.DATA+4*PAGE-5,out,name=b'alpha',expect=-14,fill=192,snapshot=192)
        meta('path-name-before-invalid-output',4,source,0xdead,name=b'missing\0',expect=-2)
        meta('owned-valid-path-invalid-output',6,source,0xdead,name=b'alpha\0',expect=-14)
        meta('full-width-path-address-refused',262,HIGH|source,out,expect=-14,fill=192,snapshot=192)
        meta('new-high-number-low32-flags',262,source,out,name=b'beta\0',fd=HIGH|0xffffff9c,flags=HIGH|0x7900,high=True,fill=192)
        meta('path-output-independent-plans',4,ANON+PAGE-3,ANON+128,name=b'alpha\0',fill=192)
        protect(0,2,1)
        meta('path-readable-output-readonly',262,ANON+PAGE-3,ANON+128,expect=-14,snapshot=192)
        protect(0,2,3)
        add('shared-cursor-unchanged',8,1,0,1,expect=37)
        add('close-alias',3,1);add('close-original',3,0);unmap(0,2)
    else:raise ValueError(variant)
    add('last-full-width-identity',HIGH|39)
    assert len(rows)<=42 and support.RESULT_OFFSET+len(rows)*160<8192
    assert slot*SNAPSHOT_BYTES<STACK_BUFFER-support.STACK-GUARD
    return rows


class Memory(rw.Memory):
    def read(self,address,count,*,access=True):
        if count and support.COPY<=address and address+count<=support.COPY+PAGE:
            return bytes(self.legacy[address-support.COPY:address-support.COPY+count])
        return super().read(address,count,access=access)

    def write(self,address,data,*,access=True):
        if data and support.COPY<=address and address+len(data)<=support.COPY+PAGE:
            self.legacy[address-support.COPY:address-support.COPY+len(data)]=data
            return
        return super().write(address,data,access=access)


def owned_path_start(address):
    return support.CODE<=address<support.CODE+8*PAGE or ANON<=address<ANON+64*PAGE


def owned_metadata_reference(packet):
    """Mirror the owned caller's documented stat/lstat-to-newfstatat request ABI."""
    assert len(packet)==224
    reference=bytearray(packet);number=struct.unpack_from('<Q',reference,0)[0]&0xffffffff
    assert number in (4,6,262)
    if number in (4,6):
        pathname=struct.unpack_from('<Q',reference,24)[0]
        for offset,value in ((0,262),(24,MASK-99),(32,pathname),(64,0 if number==4 else 0x100)):
            struct.pack_into('<Q',reference,offset,value)
    struct.pack_into('<Q',reference,40,support.COPY)
    return reference


def record_from_prediction(model,prediction):
    """Pack the independently specified record selected by semantic resolution.

    The current-directory and slash-only root have virtual directory metadata.
    Their device/inode/mode/link/block fields come from the component contract,
    never from the predicted output buffer or a native/guest observation.
    """
    if model is at_reference and prediction.get('phase') in ('publish-cwd','publish-root-path'):
        assert prediction['inode']==3 and prediction['size']==96
        return at_reference.cwd_stat_bytes()
    return model.stat_bytes(prediction['inode'],prediction['size'])


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    path_request,path_plan=bytes(64),bytes(192)
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        memory.legacy[30:32]=b'//'
        number=call['nr']&0xffffffff;output=call['rdx'] if number==262 else call['rsi']
        if call['fill_count']:memory.write(output-GUARD,rw.patterned(call['fill_count'],index))
        pathname=call['rsi'] if number==262 else call['rdi']
        if call.get('path_hex'):memory.write(pathname,bytes.fromhex(call['path_hex']))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
        before_state=state;before_plan=retained_plan;before_stage=arena[96:];before_packet=packet
        legacy_before=bytes(memory.legacy[:PAGE])
        metadata_result=planner_result=admitted=copied=None;segments=[];stat_record=None
        path_copied=None;path_segments=[];path_before=path_plan
        metadata=number in (4,6,262)
        path_owned=metadata and owned_path_start(pathname)
        owned=metadata and (path_owned or not support.COPY<=output<support.COPY+PAGE)
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif owned:
            private_request=saved+bytes(8);packet=saved+namespace
            stage=legacy_before
            reference=owned_metadata_reference(packet)
            if path_owned:
                path_request=words(int.from_bytes(b'HKUCQ001','little'),1,0,pathname,PATH_BYTES,0,0,0)
                path_copied,new_path_plan,path_segments=memory.copy_plan(0,pathname,PATH_BYTES)
                assert path_copied>=0
                path_plan=new_path_plan
                captured=memory.read(pathname,path_copied,access=False)
                stage=captured+stage[path_copied:]
                if len(captured)==PATH_BYTES or b'\0' in captured:
                    struct.pack_into('<Q',reference,32,support.COPY)
            model=at_reference
            prediction=model.expected(bytes(reference),stage,state)
            metadata_result=prediction['signed_status'];value=prediction['status'];stage=prediction['after'][1]
            assert prediction['after'][0]==bytes(reference) and prediction['after'][2]==state
            if metadata_result==0:
                admitted=STAT_BYTES;stat_record=record_from_prediction(model,prediction)
                assert stage==stat_record+legacy_before[STAT_BYTES:]
                if support.COPY<=output<support.COPY+PAGE:
                    if output+STAT_BYTES>support.COPY+PAGE:value=(-14)&MASK
                    else:memory.write(output,stage[:STAT_BYTES],access=False);value=0
                else:
                    planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,output,STAT_BYTES,0,0,0)
                    copied,new_plan,segments=memory.copy_plan(1,output,STAT_BYTES)
                    planner_result=-14 if copied<0 else 0
                    if copied<0:value=copied&MASK;copied=None
                    else:
                        retained_plan=new_plan
                        if copied:memory.write(output,stage[:copied],access=False)
                        value=0 if copied==STAT_BYTES else (-14)&MASK
            else:
                assert stage[PATH_BYTES:]==legacy_before[PATH_BYTES:] and retained_plan==before_plan
            arena=arena[:96]+stage
            assert private_request==saved+bytes(8) and packet==saved+namespace and state==before_state
            if not support.COPY<=output<support.COPY+PAGE:assert bytes(memory.legacy[:PAGE])==legacy_before
        elif metadata:
            packet=saved+namespace;model=at_reference if number==262 else path_reference
            prediction=model.expected(packet,legacy_before,state)
            metadata_result=prediction['signed_status'];value=prediction['status']
            memory.legacy[:PAGE]=prediction['after'][1]
            assert prediction['after'][0]==packet and prediction['after'][2]==state
            if not value:stat_record=record_from_prediction(model,prediction)
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(output-GUARD,call['snapshot_count'])
        memory.write(support.STACK+call['snapshot_slot']*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            snapshot_slot=call['snapshot_slot'],snapshot_address=(output-GUARD)&MASK,output_address=output,
            metadata=metadata,owned_stat=owned,metadata_result=metadata_result,planner_result=planner_result,
            admitted=admitted,copied=copied,segments=segments,copy_hash=digest,state_before=before_state,state_after=state,
            stage_before=before_stage,stage_after=arena[96:],plan_before=before_plan,plan_after=retained_plan,
            stat_record=stat_record,private_request=private_request,packet_before=before_packet,packet_after=packet,
            legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE])))
        rows[-1].update(path_owned=path_owned,path_address=pathname,path_copied=path_copied,
            path_segments=path_segments,path_request=path_request,path_plan_before=path_before,path_plan_after=path_plan)
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    for row in rows:
        if row['metadata']:assert row['state_before']==row['state_after']
        if row['metadata'] and row['result']==0:
            assert row['snapshot'][GUARD:GUARD+STAT_BYTES]==row['stat_record']
        if row['owned_stat']:
            assert row['private_request']==row['saved']+bytes(8)
            assert row['packet_after']==row['saved']+namespace
            if not support.COPY<=row['output_address']<support.COPY+PAGE:assert row['legacy_before']==row['legacy_after']
            assert row['stage_after'][STAT_BYTES:]==row['legacy_before'][STAT_BYTES:]
    if program['variant']=='a':
        for label in ('stat-noncontiguous','lstat-noncontiguous-beta','new-null-fd-all-flags'):
            segments=by_label[label]['segments'];assert len(segments)==2 and segments[1][1]!=segments[0][1]+PAGE
        partial=by_label['stat-partial-before-readonly']
        assert partial['copied']==23 and partial['signed_result']==-14
        assert struct.unpack_from('<Q',partial['stat_record'],48)[0]==133
        assert struct.unpack_from('<Q',partial['snapshot'],GUARD+48)[0]==81
        for label in ('cursor-after-partial-stat','cursor-after-all-stats'):assert by_label[label]['result']==37
        for label,value in (('stat-missing-before-output',-2),('new-flags-before-null-and-output',-22),
                           ('new-bad-empty-fd-before-flags',-9),('new-relative-regular-dirfd',-20),
                           ('lstat-none-first-byte',-14),('final-missing-retains-plan',-2)):
            assert by_label[label]['signed_result']==value,label
    elif program['variant']=='b':
        for label,prefix in (('new-stack-prefix-before-hole',31),('stat-initial-envelope-prefix',17),
                             ('new-empty-fd-prefix-before-hole',7)):
            assert by_label[label]['copied']==prefix and by_label[label]['signed_result']==-14
        refusal=by_label['stat-readonly-retains-beta']
        assert refusal['copied']==0 and refusal['signed_result']==-14
        assert struct.unpack_from('<Q',refusal['snapshot'],GUARD+8)[0]==2
        assert struct.unpack_from('<Q',refusal['stat_record'],8)[0]==1
        for label,value in (('new-invalid-flags-before-output',-22),('new-empty-at-fdcwd',0),
            ('new-empty-negative-fd',-9),('new-relative-invalid-fd',-9),('new-full-width-path',-14),
            ('stat-long-path',-36),('lstat-path-page-edge',-14),('new-owned-path-missing-name',-2),
            ('lstat-null-path',-14),('stat-double-leading-slash',0),('closed-empty-fd-retains-plan',-9)):
            assert by_label[label]['signed_result']==value,label
    else:
        for call,row in zip(program['plan'],rows,strict=True):
            if 'expected_errno' in call:assert row['signed_result']==call['expected_errno'],(row['label'],row['signed_result'])
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,
        path_request=path_request,path_plan=path_plan,anonymous=memory.vm.official())


def user_program(output,frozen,variant,*,rows=None,before_path='',rdx_output_numbers=(262,)):
    assert time.monotonic_ns()>frozen
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    rows=plan(variant) if rows is None else [dict(row) for row in rows]
    nonce,token=secrets.randbits(64),secrets.randbits(64)|1;data=secrets.token_bytes(256)
    fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
    assert rdx_output_numbers and all(0<=n<=0xffffffff for n in rdx_output_numbers)
    fill_select=''.join(f'    cmpl ${n},(%rbx)\n    je .Lfill_from_rdx\n' for n in rdx_output_numbers)
    snapshot_select=''.join(f'    cmpl ${n},(%rbx)\n    je .Lsnapshot_from_rdx\n' for n in rdx_output_numbers)
    names=[]
    for row in rows:
        value=bytes.fromhex(row.get('path_hex',''))
        if value:
            assert len(value)<=PATH_BYTES
            if value not in names:names.append(value)
            row['action']|=(len(value)<<40)|(names.index(value)<<48)
    (output/'path-inputs.bin').write_bytes(b''.join(name.ljust(PATH_BYTES,b'\0') for name in names))
    (output/'syscall-plan.bin').write_bytes(b''.join(words(*(row[n] for n in fields)) for row in rows))
    source=f'''/* Independent stat/lstat/newfstatat disk program; observations never control the kernel. */
.set USER_DATA,{support.DATA}
.set USER_RESULTS,{support.DATA+support.RESULT_OFFSET}
.set USER_SCRATCH,{support.DATA+support.SCRATCH_OFFSET}
.set USER_COUNTER,{support.DATA+support.COUNTER_OFFSET}
.set USER_DONE,{support.DATA+support.DONE_OFFSET}
.set USER_HASHES,{support.DATA+support.HASH_OFFSET}
.set USER_SNAPSHOTS,{support.STACK}
.set COPY_BASE,{support.COPY}
.set CALL_COUNT,{len(rows)}
.section .text,"ax",@progbits
.global _start,user_page,user_syscall,user_return,user_pause,user_pause_end
_start:
user_page:
    movabsq ${nonce},%rax
    movl $USER_DATA,%edi
    movl $32,%ecx
.Linitial_hash:
    rolq $7,%rax
    xorq (%rdi),%rax
    addq $8,%rdi
    loop .Linitial_hash
    movq USER_DATA+256,%r8
    movq %r8,USER_DATA+288
    movq %rsp,USER_DATA+264
    movq 104(%rsp),%rsi
    movq %rsi,USER_DATA+272
    movq 40(%rsp),%rdx
    movq %rdx,USER_DATA+280
    xorq %rsi,%rax
    movq %rax,USER_DATA+256
    movabsq ${token},%rax
    movq %rax,USER_DATA+296
    movq (%rsp),%rax
    movq %rax,USER_DATA+304
    movq 8(%rsp),%rsi
    movq %rsi,USER_DATA+312
    movq (%rsi),%rax
    movq %rax,USER_DATA+320
    movzwl 8(%rsi),%eax
    movw %ax,USER_DATA+328
    movw $0x3b,%ax
    movw %ax,%gs
user_loop:
    cld
    movq USER_COUNTER,%rax
    addq $0x31,%rax
    movabsq $0x0101010101010101,%rdx
    imulq %rdx,%rax
    movl $COPY_BASE,%edi
    movl $512,%ecx
    rep stosq
    movabsq $0x0000006168706c61,%rax
    movq %rax,COPY_BASE+32
    movabsq $0x0000000061746562,%rax
    movq %rax,COPY_BASE+64
    movw $0x2f2f,COPY_BASE+30
    movq USER_COUNTER,%rax
    shlq $6,%rax
    leaq user_plan(%rip),%rbx
    addq %rax,%rbx
    movq 56(%rbx),%rcx
    andq $65535,%rcx
    jz .Lfilled
    movq 16(%rbx),%rdi
{fill_select}    jmp .Lfill_output_selected
.Lfill_from_rdx:
    movq 24(%rbx),%rdi
.Lfill_output_selected:
    subq $16,%rdi
    movq USER_COUNTER,%rax
    imulq $17,%rax,%rax
    addq $0x35,%rax
.Lfill:
    movb %al,(%rdi)
    addb $29,%al
    incq %rdi
    loop .Lfill
.Lfilled:
{before_path}
    movq 56(%rbx),%rcx
    shrq $40,%rcx
    andq $255,%rcx
    jz .Lpath_filled
    movq 8(%rbx),%rdi
    cmpl $262,(%rbx)
    je .Lpath_from_rsi
    cmpl $257,(%rbx)
    jne .Lpath_address_selected
.Lpath_from_rsi:
    movq 16(%rbx),%rdi
.Lpath_address_selected:
    movq 56(%rbx),%rax
    shrq $48,%rax
    andq $255,%rax
    shlq $6,%rax
    leaq path_inputs(%rip),%rsi
    addq %rax,%rsi
    rep movsb
.Lpath_filled:
    movq 8(%rbx),%rdi
    movq 16(%rbx),%rsi
    movq 24(%rbx),%rdx
    movq 32(%rbx),%r10
    movq 40(%rbx),%r8
    movq 48(%rbx),%r9
    movq 0(%rbx),%rax
    movabsq $0x1111000010101010,%r15
    movabsq $0x2222000020202020,%r14
    movabsq $0x3333000030303030,%r13
    movabsq $0x4444000040404040,%r12
    movabsq $0x5555000050505050,%r11
    movabsq $0x9999000090909090,%rbp
    movabsq $0xdddd0000d0d0d0d0,%rcx
    movabsq $0xeeee0000e0e0e0e0,%rbx
    pushq $0x202
    popfq
user_syscall:
    syscall
user_return:
'''
    for index,register in enumerate(support.raw.RAW_ORDER):source+=f'    movq %{register},USER_SCRATCH+{index*8}\n'
    source+=f'''    movq %rsp,USER_SCRATCH+120
    pushfq
    popq USER_SCRATCH+128
    xorl %eax,%eax
    movw %cs,%ax
    movq %rax,USER_SCRATCH+136
    movw %ss,%ax
    movq %rax,USER_SCRATCH+144
    movw %gs,%ax
    movq %rax,USER_SCRATCH+152
    movq USER_COUNTER,%rdi
    imulq $160,%rdi,%rdi
    addq $USER_RESULTS,%rdi
    movl $USER_SCRATCH,%esi
    movl $20,%ecx
    cld
    rep movsq
    movq USER_COUNTER,%rax
    shlq $6,%rax
    leaq user_plan(%rip),%rbx
    addq %rax,%rbx
    movq 56(%rbx),%rcx
    shrq $16,%rcx
    andq $255,%rcx
    jz .Lsnapshot_done
    movq 16(%rbx),%rsi
{snapshot_select}    jmp .Lsnapshot_output_selected
.Lsnapshot_from_rdx:
    movq 24(%rbx),%rsi
.Lsnapshot_output_selected:
    subq $16,%rsi
    movq 56(%rbx),%rdi
    shrq $24,%rdi
    andq $255,%rdi
    imulq $192,%rdi,%rdi
    addq $USER_SNAPSHOTS,%rdi
    rep movsb
.Lsnapshot_done:
    movq USER_COUNTER,%rax
    movl $COPY_BASE,%esi
    movl $512,%ecx
.Lcopy_hash:
    rolq $7,%rax
    xorq (%rsi),%rax
    addq $8,%rsi
    loop .Lcopy_hash
    movq USER_COUNTER,%rdi
    movq %rax,USER_HASHES(,%rdi,8)
    incq USER_COUNTER
    cmpq $CALL_COUNT,USER_COUNTER
    jb user_loop
    movabsq ${token},%rax
    movq %rax,USER_DONE
user_pause:
    pause
    jmp user_pause
user_pause_end:
.balign 8
user_plan:
    .incbin "syscall-plan.bin"
user_plan_end:
.if user_plan_end-user_plan != CALL_COUNT*64
.error "owned fstat plan row size"
.endif
path_inputs:
    .incbin "path-inputs.bin"
.section .note.GNU-stack,"",@progbits
'''
    source_path,obj,linked=output/'user.S',output/'user.o',output/'user-linked.elf';source_path.write_text(source);commands=[]
    fixture_tools.command(output,'assemble-user',['as','--64','-I',output,'-o',obj,source_path],commands)
    entry_offset=0x100 if variant in ('a','c') else 0x180;entry=support.CODE+entry_offset
    fixture_tools.command(output,'link-user',['ld','-nostdlib','-z','noexecstack','-Ttext='+hex(entry),'--entry=_start','-o',linked,obj],commands)
    fixture_tools.command(output,'disassemble-user',['objdump','-dr',linked],commands)
    parsed=support.elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    names=('_start','user_page','user_syscall','user_return','user_pause','user_pause_end');symbols={n:parsed['symbols'][n]['value'] for n in names}
    assert entry_offset+len(code)<=PAGE
    assert code[symbols['user_syscall']-entry:symbols['user_return']-entry]==b'\x0f\x05'
    image=bytearray(4352);image[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',image,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',image,64,1,5,0,support.CODE,support.CODE,entry_offset+len(code),PAGE,PAGE)
    struct.pack_into('<IIQQQQQQ',image,120,1,6,PAGE,support.DATA,support.DATA,256,support.DATA_BYTES,PAGE)
    image[entry_offset:entry_offset+len(code)]=code;image[PAGE:]=data
    assert support.disk.elf_oracle.reference(bytes(image))==0
    path=output/'init.elf';path.write_bytes(image);digest=nonce
    for value, in struct.iter_unpack('<Q',data):digest=((digest<<7)|(digest>>57))&MASK;digest^=value
    digest^=entry
    result=dict(path=str(path),bytes=len(image),sha256=sha(bytes(image)),variant=variant,entry=entry,entry_offset=entry_offset,
        symbols=symbols,nonce=nonce,token=token,expected_hash=digest,actual_syscall_goal=len(rows),plan=rows,
        data_sha256=sha(data),code_sha256=sha(code),code_bytes=len(code),code_file_bytes=entry_offset+len(code),
        source=support.identity(source_path),object=support.identity(obj),linked=support.identity(linked),
        syscall_plan=support.identity(output/'syscall-plan.bin'),commands=commands,
        pathname_inputs=support.identity(output/'path-inputs.bin'),
        created_monotonic_ns=time.monotonic_ns(),frozen_monotonic_ns=frozen,bad_magic=False,elf_kind=2,
        initial_rsp=support.USER_RSP,initial_argc=1,initial_argv0='/bin/init',initial_argv0_address=support.STACK+4032,
        snapshot_record_bytes=SNAPSHOT_BYTES,completion='user-owned pause loop; external read-only QMP observation')
    support.write_json(output/'program.json',result);return result
