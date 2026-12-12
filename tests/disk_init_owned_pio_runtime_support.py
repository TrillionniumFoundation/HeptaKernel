#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent owned-page positional I/O oracle for ordinary disk inputs.

Expectations derive from disk bytes and request history, never native replies,
native allocation results, native objects or observed page-table contents.
"""
from __future__ import annotations
import secrets,struct,time
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import test_x86_vfs_pio_preflight as pio_admission
import ext2_fixture_support as fixture_tools
PAGE,ANON,MASK,HIGH=rw.PAGE,rw.ANON,rw.MASK,rw.HIGH
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=rw.PRIVATE_REQUEST,rw.PLANNER_REQUEST,rw.PLAN
SNAPSHOT_BYTES,STACK_BUFFER=rw.SNAPSHOT_BYTES,rw.STACK_BUFFER
ROOT,words,sha=support.ROOT,support.words,support.sha


def plan(variant):
    rows=[];snapshot_slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0):
        nonlocal snapshot_slot
        assert 0<=fill<=PAGE and 0<=snapshot<=SNAPSHOT_BYTES
        slot=snapshot_slot if snapshot else 0
        if snapshot:snapshot_slot+=1
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,
            action=fill|(snapshot<<16)|(slot<<24),fill_count=fill,
            snapshot_count=snapshot,snapshot_slot=slot))
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights)
    def seek(label,fd,offset,whence=0):add(label,8,fd,offset,whence)
    pair=ANON+4*PAGE-7
    if variant=='a':
        add('open-alpha-rw',2,support.COPY+32,2)
        add('dup-shared-description',32,0)
        seek('set-shared-cursor',0,37)
        add('pread-initial-cross',17,0,support.DATA+12287,127,5,snapshot=127)
        add('pwrite-initial-cross',HIGH|18,HIGH|1,support.DATA+8191,127,13,fill=127,snapshot=127)
        seek('cursor-after-initial-pio',1,0,1)
        add('pread-stack',HIGH|17,HIGH,STACK_BUFFER,64,13,snapshot=64)
        mmap('map-three',3)
        unmap('free-middle-owner',1,1)
        mmap('map-noncontiguous-pair',2)
        add('pread-noncontiguous-pair',17,0,pair,127,2,snapshot=127)
        add('pwrite-noncontiguous-pair',18,1,pair,127,17,fill=127,snapshot=127)
        seek('cursor-after-noncontiguous-pio',1,0,1)
        protect('readonly-second-page',4,1,1)
        add('pread-stops-before-readonly',17,0,pair,127,19,snapshot=127)
        add('pwrite-can-read-readonly',18,1,pair,127,29,snapshot=127)
        protect('readonly-first-page',3,1,1)
        add('pread-first-byte-readonly',17,0,ANON+3*PAGE+32,16,0,snapshot=16)
        protect('none-both-pages',3,2,0)
        add('pread-first-byte-none',17,0,ANON+3*PAGE,16,0)
        add('pwrite-first-byte-none',18,0,ANON+3*PAGE,16,0)
        add('zero-pread-unmapped',17,0,ANON+32*PAGE,0,0)
        add('eof-pread-before-unmapped',17,0,ANON+32*PAGE,16,PAGE)
        add('bad-fd-pwrite-before-unmapped',18,7,ANON+32*PAGE,16,0)
        add('negative-pread-offset-before-fd',17,7,0xdead,16,MASK)
        add('negative-pwrite-offset-before-fd',18,7,0xdead,16,MASK)
        add('zero-pwrite-unmapped',18,0,ANON+32*PAGE,0,0)
        add('pread-count-over-limit',17,0,0xdead,PAGE+1,0)
        add('pwrite-full-width-offset',18,0,ANON+3*PAGE,16,1<<32)
        add('pread-full-width-offset',17,0,ANON+3*PAGE,16,1<<32)
        protect('restore-both-pages',3,2,3)
        add('legacy-pread-retains-route',17,0,support.COPY+128,17,3)
        add('legacy-pwrite-retains-route',18,1,support.COPY+128,17,7)
        seek('cursor-after-all-pio',1,0,1)
        add('close-shared-alias',3,1)
        add('close-original',3,0)
        unmap('release-all-anonymous',0,5)
        add('last-full-width-identity',HIGH|39)
    elif variant=='b':
        add('open-alpha-rw-truncate',2,support.COPY+32,2|512)
        add('dup-shared-description',32,0)
        seek('set-shared-cursor',0,73)
        add('pwrite-full-initial-page',18,0,support.DATA+8192,PAGE,0,fill=PAGE,snapshot=128)
        mmap('map-two',2)
        add('pread-full-unaligned-anonymous',HIGH|17,HIGH,ANON+31,PAGE,0,snapshot=128)
        add('pwrite-full-unaligned-anonymous',18,1,ANON+31,PAGE,0,snapshot=128)
        seek('cursor-after-full-page-pio',1,0,1)
        unmap('unmap-second-page',1,1)
        add('pread-prefix-before-hole',17,0,ANON+PAGE-17,64,4000,snapshot=17)
        add('pwrite-prefix-before-hole',18,1,ANON+PAGE-17,64,4000,snapshot=17)
        add('pread-destination-code',17,0,support.CODE+32,16,0,snapshot=16)
        add('pwrite-source-code',18,1,support.CODE+32,16,32,snapshot=16)
        add('truncate-before-sparse-fault',77,0,8)
        add('sparse-zero-prefix-pwrite',18,0,ANON+PAGE,16,64)
        add('pread-sparse-gap-back',17,0,support.DATA+8192,80,0,snapshot=80)
        seek('cursor-after-sparse-pio',1,0,1)
        add('open-beta-append',2,support.COPY+64,2|1024)
        add('pwrite-append-ignores-placement-offset',18,2,support.DATA+8192,16,0,fill=16,snapshot=16)
        add('pread-append-honors-offset',17,2,support.DATA+8192+32,80,0,snapshot=80)
        add('append-still-rejects-offset-overflow',18,2,support.DATA+8192,1,(1<<63)-1)
        add('append-still-rejects-negative-offset',18,2,support.DATA+8192,0,MASK)
        seek('append-cursor-stays-zero',2,0,1)
        add('pwrite-capacity-before-unmapped',18,0,ANON+PAGE,16,PAGE)
        add('zero-pread-noncanonical-address',17,0,MASK,0,0)
        add('pwrite-address-before-capacity',18,0,MASK,1,PAGE)
        add('pwrite-count-over-limit',18,0,0xdead,PAGE+1,0)
        add('pread-positive-offset-overflow',17,0,0xdead,1,(1<<63)-1)
        add('pread-negative-sign-bit-offset',17,0,0xdead,0,1<<63)
        add('open-beta-readonly',2,support.COPY+64,0)
        add('pwrite-readonly-fd-before-address',18,3,0xdead,16,0)
        add('close-readonly-beta',3,3)
        add('close-append-beta',3,2)
        add('close-shared-alias',3,1)
        add('close-original',3,0)
        unmap('release-last-anonymous',0,1)
        add('last-full-width-identity',HIGH|39)
    else:raise ValueError(variant)
    assert len(rows)==(38 if variant=='a' else 37)
    assert support.RESULT_OFFSET+len(rows)*160<8192
    assert snapshot_slot*SNAPSHOT_BYTES<STACK_BUFFER-support.STACK
    return rows


def expected(fixture,initial,claimed):
    """Reference explicit-offset copies and publication without native results."""
    program=fixture['program'];memory=rw.Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        if call['fill_count']:memory.write(call['rsi'],rw.patterned(call['fill_count'],index))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER));number=call['nr']&0xffffffff
        before_state=state;before_stage=arena[96:];before_plan=retained_plan
        admitted=copied=None;segments=[]
        positional=number in (17,18);owned=positional and not support.COPY<=call['rsi']<support.COPY+PAGE
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif owned:
            private_request=saved+bytes(8);stage=arena[96:]
            admitted=pio_admission.expected(private_request,state);value=admitted&MASK
            if admitted>0:
                fd=call['rdi']&0xffffffff;ofd=struct.unpack_from('<Q',state,fd*32+8)[0]-1
                ob=384+ofd*48;inode=struct.unpack_from('<Q',state,ob+8)[0]-1;ib=768+inode*4112
                generation,size=struct.unpack_from('<QQ',state,ib)
                append=struct.unpack_from('<Q',state,ob+32)[0]
                direction=int(number==17);position=call['r10'] if direction or not append else size
                if direction:stage=state[ib+16+position:ib+16+position+admitted]+stage[admitted:]
                planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,direction,call['rsi'],admitted,0,0,0)
                copied,new_plan,segments=memory.copy_plan(direction,call['rsi'],admitted)
                if copied<0:value=copied&MASK;copied=None
                else:
                    retained_plan=new_plan
                    if copied:
                        if direction:memory.write(call['rsi'],stage[:copied],access=False)
                        else:stage=memory.read(call['rsi'],copied,access=False)+stage[copied:]
                    private_request=saved+words(copied)
                    value=(copied if copied else -14)&MASK
                    if not direction:
                        after=bytearray(state)
                        if position>size:after[ib+16+size:ib+16+position]=bytes(position-size)
                        if copied:after[ib+16+position:ib+16+position+copied]=stage[:copied]
                        if copied or position>size:
                            struct.pack_into('<QQ',after,ib,generation+1,max(size,position+copied))
                        state=bytes(after)
            arena=arena[:96]+stage
            assert private_request[:128]==saved
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,bytes(memory.legacy[:PAGE])+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        if positional:
            assert state[:768]==before_state[:768] and state[8992:]==before_state[8992:]
            if number==17:assert state==before_state
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(call['rsi'],call['snapshot_count'])
        memory.write(support.STACK+call['snapshot_slot']*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,full_number=call['nr'],
            result=value,signed_result=support.host.signed(value),positional=positional,owned_pio=owned,
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            snapshot_slot=call['snapshot_slot'],offset=call['r10'],admitted=admitted,copied=copied,
            segments=segments,copy_hash=digest,state_before=before_state,state_after=state,
            stage_before=before_stage,stage_after=arena[96:],plan_before=before_plan,plan_after=retained_plan,
            private_request=private_request))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    if program['variant']=='a':
        for label in ('pread-noncontiguous-pair','pwrite-noncontiguous-pair'):
            segments=by_label[label]['segments'];assert len(segments)==2 and segments[1][1]!=segments[0][1]+PAGE
        assert by_label['pread-stops-before-readonly']['copied']==7
        for label in ('cursor-after-initial-pio','cursor-after-noncontiguous-pio','cursor-after-all-pio'):
            assert by_label[label]['result']==37
        assert by_label['bad-fd-pwrite-before-unmapped']['signed_result']==-9
        for label in ('negative-pread-offset-before-fd','negative-pwrite-offset-before-fd','pread-count-over-limit'):
            assert by_label[label]['signed_result']==-22
        for label in ('eof-pread-before-unmapped','zero-pread-unmapped','zero-pwrite-unmapped','pread-full-width-offset'):
            assert by_label[label]['result']==0
        assert by_label['pwrite-full-width-offset']['signed_result']==-28
    else:
        for label in ('pwrite-full-initial-page','pread-full-unaligned-anonymous','pwrite-full-unaligned-anonymous'):
            assert by_label[label]['copied']==PAGE
        for label in ('pread-prefix-before-hole','pwrite-prefix-before-hole'):
            assert by_label[label]['copied']==17
        for label in ('cursor-after-full-page-pio','cursor-after-sparse-pio'):
            assert by_label[label]['result']==73
        assert by_label['append-cursor-stays-zero']['result']==0
        failed=by_label['sparse-zero-prefix-pwrite']
        assert failed['signed_result']==-14 and failed['copied']==0
        assert struct.unpack_from('<Q',failed['state_after'],776)[0]==64
        assert failed['state_before'][:768]==failed['state_after'][:768]
        assert failed['state_after'][784+8:784+64]==bytes(56)
        appended=by_label['pwrite-append-ignores-placement-offset'];ib=768+4112
        size=struct.unpack_from('<Q',appended['state_before'],ib+8)[0]
        assert struct.unpack_from('<Q',appended['state_after'],ib+8)[0]==size+16
        assert appended['state_after'][ib+16:ib+16+size]==appended['state_before'][ib+16:ib+16+size]
        assert by_label['pwrite-readonly-fd-before-address']['signed_result']==-9
        for label in ('append-still-rejects-offset-overflow','append-still-rejects-negative-offset',
                      'pwrite-count-over-limit','pread-positive-offset-overflow','pread-negative-sign-bit-offset'):
            assert by_label[label]['signed_result']==-22
        for label in ('zero-pread-noncanonical-address','pwrite-address-before-capacity'):
            assert by_label[label]['signed_result']==-14
        assert by_label['pwrite-capacity-before-unmapped']['signed_result']==-28
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,anonymous=memory.vm.official())


def user_program(output,frozen,variant):
    assert time.monotonic_ns()>frozen
    output=Path(output);output.mkdir(parents=True,exist_ok=False);rows=plan(variant)
    nonce,token=secrets.randbits(64),secrets.randbits(64)|1;data=secrets.token_bytes(256)
    fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
    (output/'syscall-plan.bin').write_bytes(b''.join(words(*(row[n] for n in fields)) for row in rows))
    source=f'''/* Independent positional-I/O disk program; observations never control the kernel. */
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
    movq USER_COUNTER,%rax
    shlq $6,%rax
    leaq user_plan(%rip),%rbx
    addq %rax,%rbx
    movq 56(%rbx),%rcx
    andq $65535,%rcx
    jz .Lfilled
    movq 16(%rbx),%rdi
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
    movq 56(%rbx),%rdi
    shrq $24,%rdi
    shlq $7,%rdi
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
.error "usercopy plan row size"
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

