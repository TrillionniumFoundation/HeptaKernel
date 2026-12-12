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
ROOT,words,sha=support.ROOT,support.words,support.sha
STAT_BYTES,GUARD,SNAPSHOT_BYTES=144,16,192
STACK_BUFFER=support.STACK+3664


def plan(variant):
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
        metadata('new-empty-at-fdcwd',262,base+37,initial,fd=-100,flags=0x1000)
        metadata('new-empty-negative-fd',262,base+37,initial,fd=-1,flags=0x1000)
        metadata('new-relative-invalid-fd',262,base+32,initial,fd=7)
        metadata('new-full-width-path',262,HIGH|(base+32),initial,flags=0x1000)
        metadata('stat-long-path',4,base+128,initial)
        metadata('lstat-path-page-edge',6,base+PAGE-1,initial)
        metadata('new-owned-path-still-unsupported',262,support.DATA+8192,initial)
        metadata('lstat-null-path',6,0,initial)
        metadata('stat-double-leading-slash',4,base+30,initial)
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


class Memory(rw.Memory):
    def read(self,address,count,*,access=True):
        if count and support.COPY<=address and address+count<=support.COPY+PAGE:
            return bytes(self.legacy[address-support.COPY:address-support.COPY+count])
        return super().read(address,count,access=access)


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        memory.legacy[30:32]=b'//'
        number=call['nr']&0xffffffff;output=call['rdx'] if number==262 else call['rsi']
        if call['fill_count']:memory.write(output-GUARD,rw.patterned(call['fill_count'],index))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
        before_state=state;before_plan=retained_plan;before_stage=arena[96:];before_packet=packet
        legacy_before=bytes(memory.legacy[:PAGE])
        metadata_result=planner_result=admitted=copied=None;segments=[];stat_record=None
        metadata=number in (4,6,262);owned=metadata and not support.COPY<=output<support.COPY+PAGE
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif owned:
            private_request=saved+bytes(8);packet=saved+namespace
            stage=legacy_before
            output_at=40 if number==262 else 32
            reference=bytearray(packet);struct.pack_into('<Q',reference,output_at,support.COPY)
            model=at_reference if number==262 else path_reference
            prediction=model.expected(bytes(reference),stage,state)
            metadata_result=prediction['signed_status'];value=prediction['status'];stage=prediction['after'][1]
            assert prediction['after'][0]==bytes(reference) and prediction['after'][2]==state
            if metadata_result==0:
                admitted=STAT_BYTES;stat_record=model.stat_bytes(prediction['inode'],prediction['size'])
                assert stage==stat_record+legacy_before[STAT_BYTES:]
                planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,output,STAT_BYTES,0,0,0)
                copied,new_plan,segments=memory.copy_plan(1,output,STAT_BYTES)
                planner_result=-14 if copied<0 else 0
                if copied<0:value=copied&MASK;copied=None
                else:
                    retained_plan=new_plan
                    if copied:memory.write(output,stage[:copied],access=False)
                    value=0 if copied==STAT_BYTES else (-14)&MASK
            else:
                assert stage==legacy_before and retained_plan==before_plan
            arena=arena[:96]+stage
            assert private_request==saved+bytes(8) and packet==saved+namespace and state==before_state
            assert bytes(memory.legacy[:PAGE])==legacy_before
        elif metadata:
            packet=saved+namespace;model=at_reference if number==262 else path_reference
            prediction=model.expected(packet,legacy_before,state)
            metadata_result=prediction['signed_status'];value=prediction['status']
            memory.legacy[:PAGE]=prediction['after'][1]
            assert prediction['after'][0]==packet and prediction['after'][2]==state
            if not value:stat_record=model.stat_bytes(prediction['inode'],prediction['size'])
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
            assert row['packet_after']==row['saved']+namespace and row['legacy_before']==row['legacy_after']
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
    else:
        for label,prefix in (('new-stack-prefix-before-hole',31),('stat-initial-envelope-prefix',17),
                             ('new-empty-fd-prefix-before-hole',7)):
            assert by_label[label]['copied']==prefix and by_label[label]['signed_result']==-14
        refusal=by_label['stat-readonly-retains-beta']
        assert refusal['copied']==0 and refusal['signed_result']==-14
        assert struct.unpack_from('<Q',refusal['snapshot'],GUARD+8)[0]==2
        assert struct.unpack_from('<Q',refusal['stat_record'],8)[0]==1
        for label,value in (('new-invalid-flags-before-output',-22),('new-empty-at-fdcwd',-95),
            ('new-empty-negative-fd',-9),('new-relative-invalid-fd',-9),('new-full-width-path',-14),
            ('stat-long-path',-36),('lstat-path-page-edge',-14),('new-owned-path-still-unsupported',-14),
            ('lstat-null-path',-14),('stat-double-leading-slash',-95),('closed-empty-fd-retains-plan',-9)):
            assert by_label[label]['signed_result']==value,label
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,anonymous=memory.vm.official())


def user_program(output,frozen,variant):
    assert time.monotonic_ns()>frozen
    output=Path(output);output.mkdir(parents=True,exist_ok=False);rows=plan(variant)
    nonce,token=secrets.randbits(64),secrets.randbits(64)|1;data=secrets.token_bytes(256)
    fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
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
    cmpl $262,(%rbx)
    jne .Lfill_output_selected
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
    cmpl $262,(%rbx)
    jne .Lsnapshot_output_selected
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
.section .note.GNU-stack,"",@progbits
'''
    source_path,obj,linked=output/'user.S',output/'user.o',output/'user-linked.elf';source_path.write_text(source);commands=[]
    fixture_tools.command(output,'assemble-user',['as','--64','-I',output,'-o',obj,source_path],commands)
    entry_offset=0x100 if variant=='a' else 0x180;entry=support.CODE+entry_offset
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
        created_monotonic_ns=time.monotonic_ns(),frozen_monotonic_ns=frozen,bad_magic=False,elf_kind=2,
        initial_rsp=support.USER_RSP,initial_argc=1,initial_argv0='/bin/init',initial_argv0_address=support.STACK+4032,
        snapshot_record_bytes=SNAPSHOT_BYTES,completion='user-owned pause loop; external read-only QMP observation')
    support.write_json(output/'program.json',result);return result
