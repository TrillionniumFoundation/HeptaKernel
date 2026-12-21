#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the separate 77-object owned-getcwd candidate using normal disk inputs.

Expected owners and bytes come from the independent allocator and syscall model.
QMP only observes, stops, resumes and quits; it never supplies guest results.
"""
from __future__ import annotations
import argparse, collections, inspect, json, re, secrets, struct, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owned getcwd guest qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as rw
import disk_init_pmm_observer as pmm_observer
import disk_init_getcwd_owned_link_support as link
import author_disk_init_getcwd_owned_boot as boot_author
import archive_qualified_qemu as qualified_qemu
import check_disk_init_boot_stack as stack_proof
import check_disk_init_syscall_exit_stack as syscall_stack_proof
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

SCHEMA='heptakernel.disk-init-getcwd-owned-guest.v1'
PAGE=4096; ANON=0x40200000; MASK=(1<<64)-1; HIGH=0x13579bdf00000000
SNAPSHOT_BYTES=128
PRIVATE_REQUEST=79312; PLANNER_REQUEST=79448; PLAN=79512; CONTEXT_BYTES=122880
words,sha,compare=support.words,support.sha,support.compare


def plan(variant):
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0):
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,
            action=0,fill_count=0,snapshot_count=0))
    def cwd(label,address,size,nr=79):add(label,nr,address,size)
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights)
    if variant=='a':
        add('open-alpha-bypass',2,support.COPY+32,0)
        add('legacy-read-bypass',0,0,support.COPY+128,7)
        cwd('owned-initial',support.DATA+8199,2)
        cwd('high-number-large-size',support.DATA+8256,MASK,HIGH|79)
        cwd('initial-cross-page',support.DATA+3*PAGE-1,2)
        cwd('owned-stack',support.STACK+3072,PAGE)
        cwd('zero-size-before-null',0,0)
        cwd('one-size-before-overflow',MASK,1)
        cwd('readonly-code',support.CODE+32,2)
        cwd('initial-unmapped',support.CODE+PAGE+32,2)
        cwd('initial-prefix-is-not-written',support.DATA+4*PAGE-1,2)
        cwd('full-width-address',HIGH|support.DATA,2)
        cwd('overflow-address',MASK,2)
        mmap('map-four',4)
        protect('readonly-second',1,1,1)
        cwd('readonly-prefix-is-not-written',ANON+PAGE-1,2)
        cwd('readonly-first',ANON+PAGE+32,2)
        protect('none-third',2,1,0)
        cwd('none-first',ANON+2*PAGE+32,2)
        protect('restore-second',1,1,3)
        unmap('unmap-third',2,1)
        cwd('hole-prefix-is-not-written',ANON+2*PAGE-1,2)
        cwd('owned-anonymous',ANON+3*PAGE+32,2)
        unmap('release-all',0,4)
        add('cursor-bypass',8,0,0,1)
        add('close-bypass',3,0)
        add('identity-bypass',HIGH|39)
        cwd('legacy-exact-end',support.COPY+PAGE-2,MASK)
    elif variant=='b':
        add('open-beta-bypass',2,support.COPY+64,0)
        mmap('map-three',3)
        unmap('release-middle',1,1)
        mmap('map-noncontiguous-pair',2)
        cwd('noncontiguous-cross-page',ANON+4*PAGE-1,2)
        cwd('huge-capacity-still-two-bytes',ANON+3*PAGE+32,MASK)
        cwd('owned-anonymous-first',ANON,2)
        protect('readonly-second',4,1,1)
        cwd('readonly-prefix-is-not-written',ANON+4*PAGE-1,2)
        protect('none-second',4,1,0)
        cwd('none-first',ANON+4*PAGE,2)
        protect('restore-second',4,1,3)
        cwd('outside-owned-window',ANON+64*PAGE,2)
        cwd('kernel-address',0x100000,2)
        cwd('size-full-width',support.DATA+8424,1<<32)
        cwd('legacy-one-byte-capacity',support.COPY+128,1)
        cwd('legacy-incomplete-span',support.COPY+PAGE-1,2)
        cwd('high-syscall-number',support.DATA+8464,2,HIGH|79)
        unmap('release-all',0,5)
        add('cursor-bypass',8,0,0,1)
        add('close-bypass',3,0)
        add('identity-bypass',39)
        cwd('last-owned-result',support.DATA+8448,2)
    else:raise ValueError(variant)
    assert len(rows)==(28 if variant=='a' else 23)
    assert support.RESULT_OFFSET+len(rows)*160<8191
    return rows


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=rw.Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    link._same(program['plan'],plan(program['variant']),'user syscall plan differs')
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER));number=call['nr']&0xffffffff
        before_state=state;planned=None;copied=0;segments=[];route='bypass'
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif number==79:
            private_request=saved+bytes(8);address,size=call['rdi'],call['rsi']
            if size<2:value=-34;route='short-capacity'
            elif support.COPY<=address<support.COPY+PAGE:
                route='legacy'
                if address<=support.COPY+PAGE-2:
                    memory.legacy[address-support.COPY:address-support.COPY+2]=b'/\0';value=2;copied=2
                else:value=-14
            else:
                route='owned';arena=arena[:96]+b'/\0'+arena[98:]
                planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,address,2,0,0,0)
                planned,new_plan,segments=memory.copy_plan(1,address,2)
                if planned>=0:retained_plan=new_plan
                if planned==2:
                    memory.write(address,b'/\0',access=False);value=2;copied=2
                else:value=-14
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,bytes(memory.legacy[:PAGE])+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        value&=MASK
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],route=route,
            planned=planned,copied=copied,segments=segments,copy_hash=digest,state_before=before_state,state_after=state))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    if program['variant']=='a':
        for label in ('initial-prefix-is-not-written','readonly-prefix-is-not-written','hole-prefix-is-not-written'):
            row=by_label[label];assert row['planned']==1 and row['copied']==0 and row['signed_result']==-14
        assert by_label['cursor-bypass']['result']==7
    else:
        row=by_label['noncontiguous-cross-page'];seg=row['segments']
        assert row['copied']==2 and len(seg)==2 and seg[1][1]!=seg[0][1]+PAGE
        assert by_label['cursor-bypass']['result']==0
    assert all(r['state_before']==r['state_after'] for r in rows if r['number']==79)
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,anonymous=memory.vm.official())


def user_program(output,frozen,variant):
    assert time.monotonic_ns()>frozen
    output=Path(output);output.mkdir(parents=True,exist_ok=False);rows=plan(variant)
    nonce,token=secrets.randbits(64),secrets.randbits(64)|1;data=secrets.token_bytes(256)
    fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
    (output/'syscall-plan.bin').write_bytes(b''.join(words(*(row[n] for n in fields)) for row in rows))
    source=f'''/* Independent disk program; observations never control the kernel. */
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
    movq USER_COUNTER,%rdi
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


def memory_reader(machine,symbols):
    row=machine['dumps']['kernel-memory'];data=Path(row['file']['path']).read_bytes()
    assert row['address']==symbols['__kernel_start'] and len(data)==row['bytes'] and sha(data)==row['file']['sha256']
    def at(address,size):
        offset=address-row['address'];assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    def get(name,size):return at(symbols[name],size)
    return at,get


def predictions(machine,symbols,fixture):
    _,get=memory_reader(machine,symbols)
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    return loader,initial,claimed,expected(fixture,initial,claimed)


def frame_dumper(fixture):
    def dump(monitor,machine,symbols,output):
        loader,initial,claimed,expected=predictions(machine,symbols,fixture)
        # Capture before asserting final allocator state, preserving failure evidence.
        for name,physical in zip(support.USER_FRAME_NAMES,claimed['physical_pages'],strict=True):
            label='allocated-user-'+name
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['user_memory_dump_prediction']=dict(physical_pages=claimed['physical_pages'],bytes=24576,
            from_actual_loader_records_and_independent_allocator=True,from_native_claim_receipt=False)
        pages=sorted(expected['vm'].contents)
        for physical in pages:
            label=f'getcwd-anonymous-{physical:08x}'
            machine['dumps'][label]=monitor.dump(physical,4096,Path(output)/(label+'.bin'))
        machine['getcwd_page_prediction']=dict(initial_frames=claimed['physical_pages'],anonymous_frames=pages,
            actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],original_metadata_sha256=sha(initial['metadata']),
            from_requests_and_independent_allocator=True,from_native_reply_or_page_tables=False,includes_freed_pages_with_retained_contents=True)
    return dump


def descriptor_geometry(symbols):
    # Bound to the complete retained f0974c2 observer, including its 48-byte
    # file_stat slot that was later removed from the default bootstrap.
    assert symbols['descriptor_state']==symbols['user_context']+1248
    assert 'descriptor_state_reserved' not in symbols


def observe_descriptors(get,symbols,entered):
    targets=[symbols['native_disk_init_irq_user'] if i==32 else symbols['trap_'+str(i)] for i in range(256)]
    request=words(2,symbols['__kernel_start'],symbols['__kernel_end'],symbols['gdt'],
                  symbols['idt'],symbols['tss'],symbols['fault_stack'],symbols['fault_top'],
                  symbols['irq_stack'],symbols['irq_top'],*targets)
    compare(get('descriptor_request',2128),request,'complete immutable native descriptor request')
    compare(get('descriptor_state',16),words(1,0),'native descriptor invocation and status')
    # The pinned f0974c2 bootstrap predates the native descriptor-start wrapper.
    descriptor_geometry(symbols)
    tss=bytearray(104);struct.pack_into('<Q',tss,4,symbols['irq_top']);struct.pack_into('<Q',tss,36,symbols['fault_top']);struct.pack_into('<H',tss,102,104)
    compare(get('tss',104),tss,'complete TSS')
    gdt=[0,0x00af9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff,0,0,0,0x00cff2000000ffff,0x00affa000000ffff]
    base=symbols['tss'];gdt[4]=103|(base&0xffffff)<<16|0x8b<<40|((base>>24)&255)<<56;gdt[5]=base>>32
    observed=list(struct.unpack('<9Q',get('gdt',72)))
    for i in ((1,2,3,7,8) if entered else (1,2,3)):observed[i]&=~(1<<40)
    compare(words(*observed),words(*gdt),'GDT, hardware accessed bits masked; busy TSS descriptor exact')
    idt=bytearray()
    for index in range(256):
        address=targets[index]
        idt+=struct.pack('<HHBBHII',address&65535,0x18,0 if index==32 else 1,0x8e,(address>>16)&65535,address>>32,0)
    compare(get('idt',4096),idt,'all kernel-only IDT gates')
    compare(get('fault_record',256),bytes(256),'no CPU trap record')
    return dict(all256_gates_checked=True,no_user_completion_gate=True,tss_and_gdt_checked=True,
                native_calls=1,native_status=0,request_bytes_compared=2128,
                irq_vector=32,irq_gate_ist=0,irq_gate_direct_native_target=targets[32],
                tss_rsp0=symbols['irq_top'],fault_gates_ist=1,tss_ist1=symbols['fault_top'],
                request_sha256=sha(request),complete_table_bytes_compared=4272,
                descriptor_observation_bytes_compared=16,
                descriptor_observation_address_relocated=False,
                layout_authority=boot_author.COMMIT)


def observe(output,built,fixture,machine,module=None,*,write_outputs=True):
    output=Path(output);symbols=built['physical_binding']['symbols'];at,get=memory_reader(machine,symbols)
    def emit(name,value):
        path=output/name
        if write_outputs:support.write_json(path,value)
        else:link._same(json.loads(path.read_bytes()),value,'saved observation differs: '+name)
    for row in machine['dumps'].values():
        raw=Path(row['file']['path']).read_bytes();assert len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    loader,initial,claimed,expected=predictions(machine,symbols,fixture)
    memory,vm,rows=expected['memory'],expected['vm'],expected['rows'];last=rows[-1]
    compare=support.compare;program=fixture['program']
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True);assert pmm['physical_pages']==claimed['physical_pages']
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],loader_alias_retired=True,
        anonymous_initialized=True,anonymous_expected=expected['anonymous'])
    assert paging['anonymous_memory']['live_pages']==0
    allocated=support.observe_allocated_user_memory(machine,pmm,expected_stack=bytes(memory.initial[support.STACK]),
        expected_code=bytes(memory.initial[support.CODE]),expected_data=memory.data())
    anonymous_records=[]
    for physical,wanted in sorted(vm.contents.items()):
        row=machine['dumps'][f'getcwd-anonymous-{physical:08x}'];assert row['address']==physical and row['bytes']==4096
        actual=Path(row['file']['path']).read_bytes();compare(actual,wanted,f'whole independently predicted anonymous page {physical:#x}')
        anonymous_records.append(dict(physical=physical,bytes=4096,sha256=sha(actual),final_owner_released=True,complete_contents_compared=True))
    compare(get('frame_bridge_context',13712),expected['context'],'complete original VFS frame context and staging')
    compare(get('state',9024),expected['state'],'complete canonical descriptor/OFD/inode state')
    compare(get('user_first',4096),bytes(memory.legacy[:4096]),'complete legacy copy window')
    compare(get('user_second',4096),bytes(4096),'legacy neighbour untouched')
    context=get('system_context',CONTEXT_BYTES)
    compare(context[PRIVATE_REQUEST:PRIVATE_REQUEST+136],expected['private_request'],'immutable private request and copied-prefix result')
    compare(context[PLANNER_REQUEST:PLANNER_REQUEST+64],expected['planner_request'],'last complete ordinary planner request')
    compare(context[PLAN:PLAN+192],expected['plan'],'last complete owner-derived copy plan')
    compare(context[PLAN+192:],bytes(CONTEXT_BYTES-PLAN-192),'unused composite-context tail retained')
    compare(get('saved',128),last['saved'],'full original saved syscall registers')
    compare(get('adapter_request',16),words(1,last['result']),'full-width return request')
    compare(get('process_state',32),bytes(32),'original live process ownership')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'captured frame owner')
    compare(at(symbols['syscall_top']-160,160),last['frame'],'complete raw return frame')
    diagnostic=[0]*32;diagnostic[0]=int.from_bytes(b'HDKINIT1','little');diagnostic[1]=1;diagnostic[2]=11
    diagnostic[4]=diagnostic[5]=len(rows);diagnostic[6]=diagnostic[7]=1;diagnostic[8]=2;diagnostic[9]=1
    diagnostic[10]=diagnostic[11]=5;diagnostic[12]=diagnostic[13]=1;diagnostic[14]=last['result'];diagnostic[16]=diagnostic[18]=1
    diagnostic[20]=program['bytes'];diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224;diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160
    diagnostic[26]=5;diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime diagnostics')
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu']);support.observe_stop_report(get,False)
    user_context=support.observe_user_context(get,symbols,program,True)
    descriptors=observe_descriptors(get,symbols,True);activation=support.observe_activation(get,symbols,machine['cpu'])
    boot=Path(built['executable']['image']['path']).read_bytes();immutable=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable runtime text and readonly data');immutable+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes();snapshot_row=machine['dumps']['snapshot-reservation']
    snapshot=Path(snapshot_row['file']['path']).read_bytes();disk_at=support.IMAGE-snapshot_row['address']
    compare(snapshot[disk_at:disk_at+len(disk)],disk,'complete unchanged disk snapshot')
    if module is not None:
        assert len(loader['modules'])==1
        compare(Path(machine['dumps']['module-0']['file']['path']).read_bytes(),Path(module).read_bytes(),'complete loader module retained')
    else:assert not loader['modules']
    cpu=machine['cpu'];assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20 and not cpu['cr4']&0x211000
    assert cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    hardware=(output/'hardware.log').read_text()
    assert not re.findall(r'^\s*\d+: v=0e e=[0-9a-f]+ i=\d+ cpl=\d+ ',hardware,re.I|re.M),'bounded copies must not enter a page-fault handler'
    summaries=[dict(index=r['index'],label=r['label'],number=r['number'],result=r['signed_result'],route=r['route'],
        planned=r['planned'],copied=r['copied'],segments=r['segments'],registers_hex=r['registers'].hex(),
        copy_window_hash=r['copy_hash'],state_before_sha256=sha(r['state_before']),state_after_sha256=sha(r['state_after'])) for r in rows]
    emit('expected-calls.json',summaries)
    emit('expected-memory.json',dict(actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],anonymous_frames=anonymous_records,transactions=vm.history,
        final_state=expected['anonymous']['state'],final_book=expected['anonymous']['book'],final_tables=expected['anonymous']['tables']))
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        getcwd_syscalls=sum(r['number']==79 for r in rows),owned_positive_transfers=sum(r['route']=='owned' and r['copied']==2 for r in rows),
        native_owned_bytes=sum(r['copied'] for r in rows if r['route']=='owned'),
        incomplete_plan_refusals=sum(r['planned']==1 and r['copied']==0 for r in rows),
        two_segment_transfers=sum(len(r['segments'])==2 and r['copied']==2 for r in rows),
        noncontiguous_two_segment_transfers=sum(len(r['segments'])==2 and r['copied']==2 and r['segments'][1][1]!=r['segments'][0][1]+PAGE for r in rows),
        errno_returns=sum(r['signed_result']<0 for r in rows),
        errno_counts=dict(collections.Counter(str(r['signed_result']) for r in rows if r['signed_result']<0)),
        complete_return_register_bytes_compared=160*len(rows),per_call_kernel_state_observed=False,
        complete_initial_user_frame_bytes_compared=24576,complete_anonymous_physical_bytes_compared=PAGE*len(vm.contents),
        complete_vfs_context_bytes_compared=13712,complete_private_request_bytes_compared=136,complete_plan_bytes_compared=192,
        whole_vm_publication_bytes_compared=128+544+8192+4096,immutable_runtime_bytes_compared=immutable,whole_disk_snapshot_bytes_compared=len(disk),
        original_integer_registers_preserved=True,legacy_copy_window_retained=True,expected_physical_addresses_from_loader_and_requests=True,
        native_allocation_results_or_pte_bytes_used_as_expected=False,all_anonymous_pages_released=True,initial_six_frames_retained=True,
        all_transferred_physical_pages_observed_in_full=True,actual_supervisor_page_faults=0,permission_failures_checked_before_data_access=True,
        fault_recovery_qualified=False,general_usercopy_or_linux_compatibility_qualified=False,default_runtime_integrated=False,
        native_pmm=pmm,native_user_paging=paging,physical_mapping=mapping,allocated_user_memory=allocated,native_loader_alias_retire=retirement,
        native_user_context=user_context,descriptor_tables=descriptors,native_descriptor_activation=activation,native_timer=timer,full_linux_acceptance='HOLD')
    emit('observations.json',result);return result


def observer_bytes_binding(report):
    """Bind all allocated observer bytes, including every resolved relocation."""
    original=link.original_owner.object_elf(link._read_receipt(report['observer']))
    allocated={row['index']:row for row in original['sections'].values() if row['flags']&2 and row['size']}
    observations=[]
    for key in ('linked','image'):
        raw=link._read_receipt(report[key]);final=support.elf(raw);bases={};destinations={}
        for index,section in allocated.items():
            anchors={name:row for name,row in original['symbols'].items() if row['section']==index}
            assert all(name in final['symbols'] for name in anchors)
            if anchors:
                placements={final['symbols'][name]['value']-row['value'] for name,row in anchors.items()}
                assert len(placements)==1,('observer section anchors disagree',section['name'])
                base=placements.pop()
            else:
                assert section['name']=='.multiboot' and section['size']==12
                header=final['sections']['.multiboot']
                assert header['address']==0x100000 and header['size']==section['size']
                base=header['address']
            bases[index]=base
            owners=[s for s in final['sections'].values() if s['flags']&2 and s['address']<=base and base+section['size']<=s['address']+s['size']]
            assert len(owners)==1 and owners[0]['flags']==section['flags'] and owners[0]['type']==section['type']
            assert all(final['symbols'][name]['section']==owners[0]['index'] for name in anchors)
            assert base%max(1,section['alignment'])==0
            destinations[index]=owners[0]
        spans=sorted((bases[i],bases[i]+s['size']) for i,s in allocated.items())
        assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
        expected={i:bytearray(s['data'] if s['type']!=8 else bytes(s['size'])) for i,s in allocated.items()}
        changed={i:set() for i in allocated};relocations=[]
        for section in original['sections'].values():
            if section['type']!=4:continue
            index=section['info'];assert index in allocated
            assert section['stride']==24 and section['size']%24==0
            for at in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                symbol=original['records'][info>>32];kind=info&0xffffffff
                if symbol['section']==0:
                    assert symbol['name'] in final['symbols']
                    value=final['symbols'][symbol['name']]['value']
                elif symbol['section']==0xfff1:value=symbol['value']
                else:
                    assert symbol['section'] in bases
                    value=bases[symbol['section']]+symbol['value']
                if kind==1:width,fmt,wanted=8,'<Q',value+addend
                elif kind in (2,4):width,fmt,wanted=4,'<i',value+addend-bases[index]-offset
                elif kind==10:width,fmt,wanted=4,'<I',value+addend
                elif kind==11:width,fmt,wanted=4,'<i',value+addend
                else:raise AssertionError(('unmodeled observer relocation',kind))
                assert 0<=offset and offset+width<=len(expected[index])
                touched=set(range(offset,offset+width));assert not changed[index]&touched;changed[index]|=touched
                expected[index][offset:offset+width]=struct.pack(fmt,wanted)
                relocations.append(dict(section=allocated[index]['name'],offset=offset,kind=kind,target=symbol['name'],value=wanted))
        sections=[]
        for index,wanted in expected.items():
            base=bases[index];section=allocated[index]
            loads=[s for s in final['segments'] if s['type']==1 and s['physical']<=base and base+len(wanted)<=s['physical']+s['memory_bytes']]
            assert len(loads)==1;load=loads[0]
            assert load['address']==load['physical'] and load['flags']==(6 if section['flags']&1 else 5)
            payload=raw[load['offset']:load['offset']+load['file_bytes']]+bytes(load['memory_bytes']-load['file_bytes'])
            offset=base-load['physical'];assert payload[offset:offset+len(wanted)]==wanted,('complete observer section',section['name'])
            sections.append(dict(name=section['name'],address=base,bytes=len(wanted),sha256=sha(wanted),flags=section['flags'],type=section['type']))
        observations.append(dict(bits=final['bits'],sections=sections,relocations=relocations))
    assert observations[0]['sections']==observations[1]['sections']
    assert observations[0]['relocations']==observations[1]['relocations']
    return dict(images=observations,complete_allocated_observer_bytes_bound=True,
        complete_observer_relocations_bound=True,observer_source=boot_author.check(),guest_executions=0)



def image_symbols(images):
    """Bind all symbols, with the one pinned ELF32 absolute-alias truncation."""
    assert [image['bits'] for image in images]==[64,32]
    left,right=images[0]['symbols'],images[1]['symbols']
    assert set(left)==set(right)
    for name,row in left.items():
        if name=='HIGH_ALIAS':
            wanted=dict(name='HIGH_ALIAS',info=0,other=0,section=0xfff1,
                value=0xffff800000000000,size=0)
            link._same(row,wanted,'ELF64 absolute alias differs')
            link._same(right[name],dict(wanted,value=0),'ELF32 absolute alias differs')
        else:
            link._same(row,right[name],'ELF32 resident symbol differs: '+name)
    return {name:row['value'] for name,row in left.items()}


def candidate_layout(report):
    link.verify(report);source=boot_author.check()
    assert report['linker']==source['linker']
    images=[support.elf(link._read_receipt(report[k])) for k in ('linked','image')]
    names=image_symbols(images)
    start,end=names['__kernel_start'],names['__kernel_end']
    assert start==0x100000 and end%PAGE==0 and end<0x5df000
    assert names['__writable_start']>=0x400000
    for stem,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        assert names[stem+'_top']-names[stem+'_stack']==size and names[stem+'_stack']%16==0
    assert names['system_context_end']-names['system_context']==CONTEXT_BYTES
    assert names['frame_bridge_context']-names['system_context']==65600
    assert names['frame_bridge_context_end']-names['frame_bridge_context']==13712
    assert names['user_second']==names['user_first']+PAGE
    assert names['initial_frame']==names['user_context']+32
    descriptor_geometry(names)
    roots=[dict(name='raw-frame',start=names['syscall_top']-160,end=names['syscall_top']),
        dict(name='user-copy',start=names['user_first'],end=names['user_first']+PAGE),
        dict(name='context',start=names['system_context'],end=names['system_context']+CONTEXT_BYTES)]
    ordered=sorted(roots,key=lambda r:r['start']);assert all(a['end']<=b['start'] for a,b in zip(ordered,ordered[1:]))
    writable=[s for s in images[0]['segments'] if s['type']==1 and s['flags']==6]
    assert len(writable)==1
    assert all(writable[0]['physical']<=r['start']<r['end']<=writable[0]['physical']+writable[0]['memory_bytes'] for r in roots)
    ranges=[dict(name='kernel-image',start=start,end=end),dict(name='loader-extra-metadata',start=end,end=0x5df000)]
    ranges += [dict(name=n,start=a,end=b) for n,a,b in support.runtime.RESERVATIONS[1:]]
    return dict(physical_binding=dict(symbols=names,ownership_reservations=ranges,resident_roots=roots),
        executable={k:report[k] for k in ('linked','image','executable_binding')},
        observer_complete_binding=observer_bytes_binding(report),default_runtime_integrated=False)


def stack_binding(built):
    executable_image=built['executable'];symbols=built['physical_binding']['symbols']
    boot=stack_proof.prove(executable_image,symbols)
    parsed=support.elf(link._read_receipt(executable_image['linked']));text=parsed['sections']['.text']
    start=symbols['long64'];offset=start-text['address'];assert 0<=offset<len(text['data'])
    decoder=Path(executable('objdump'));before=support.identity(decoder)
    instructions=stack_proof.decode(text['data'][offset:],start,decoder)
    capture=syscall_stack_proof.capture_entry(instructions,symbols)
    native=executable_image['executable_binding']['images'][0]['native']
    spans=sorted((row['text_base'],row['text_base']+row['text_bytes']) for row in native)
    analyzer=stack_proof.Analyzer(instructions,spans,symbols,-1,262144)
    root=analyzer.function(symbols['native_disk_init_getcwd_owned_frame'])
    # Native raw frame 160 + callback return 8 + six saved words 48 +
    # callback alignment 8 + owned-entry return address 8.
    assert capture['captured_frame_bytes']==160 and capture['callback_entry_debt']==168
    outer=capture['callback_entry_debt']+48+8+8;maximum=outer+root['bytes'];required=3*maximum+4096
    assert required<=262144,'owned getcwd syscall stack lacks the existing 3x + 4096 margin'
    assert support.identity(decoder)==before
    return dict(status='PASS',boot=boot,syscall=dict(capture=capture,native_maximum_bytes=root['bytes'],outer_bytes=outer,
        maximum_bytes=maximum,required_bytes=required,capacity_bytes=262144,minimum_capacity_multiple=3,
        additional_reserve_bytes=4096,root=root,reachable_functions=len(analyzer.functions),
        reachable_instructions=len(analyzer.decoded_reachable),decoder=before,
        scope='synchronous owned-entry call graph on the original separate syscall stack'),
        irq_or_fault_stack_requalified=False,full_linux_acceptance='HOLD')


def source_paths():
    paths={Path(__file__).resolve(),boot_author.SOURCE,boot_author.LINKER,stack_proof.POLICY}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    return sorted(paths)


def verify_inputs(report):
    link._same(support.identity(report['link_report']['path']),report['link_report'],'link report changed')
    linked=link.selection_owner._read_json(link._read_receipt(report['link_report']));link.verify(linked)
    for name,row in report['source_inputs'].items():
        assert support.identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in report['tools'].values():assert support.identity(row['path'])==row
    assert report['tools']['qemu_binary']['sha256']==QEMU_SHA256
    link._same(qemu_binding(report['tools']['qemu']['path'],report['tools']['qemu_binary']['path']),
        report['qemu_binding'],'qualified QEMU wrapper/runtime changed')
    assert link._read_receipt(report['reassembled_observer'])==link._read_receipt(linked['observer'])
    assert inspect.getsource(user_program)==inspect.getsource(rw.user_program)
    return linked


def qemu_binding(wrapper,binary):
    """Reread the captured launcher, manifest, loader, libraries and binary."""
    wrapper,binary=Path(wrapper).resolve(),Path(binary).resolve();root=wrapper.parent
    assert wrapper.read_bytes()==qualified_qemu.WRAPPER.encode()
    manifest_path=root/'manifest.json';raw=manifest_path.read_bytes()
    manifest=link.selection_owner._read_json(raw)
    assert manifest['schema']=='heptakernel.qualified-qemu-runtime.v1' and manifest['status']=='CAPTURED'
    assert manifest['qemu_sha256']==qualified_qemu.QEMU_SHA256==QEMU_SHA256
    assert manifest['wrapper_sha256']==sha(wrapper.read_bytes())
    def member(name):
        relative=Path(name);assert not relative.is_absolute() and all(p not in ('.','..') for p in relative.parts)
        path=root/relative;assert path.resolve().is_relative_to(root) and not path.is_symlink()
        return path
    assert member(manifest['binary'])==binary and sha(binary.read_bytes())==QEMU_SHA256
    files={}
    for row in manifest['files']:
        path=member(row['path']);assert row['path'] not in files
        data=path.read_bytes();assert type(row['bytes']) is int and len(data)==row['bytes'] and sha(data)==row['sha256']
        files[row['path']]=support.identity(path)
    assert manifest['binary'] in files and manifest['loader'] in files
    for name in (*manifest['library_directories'],*manifest['firmware_directories'],manifest['module_directory']):
        assert member(name).is_dir() and any(n.startswith(name+'/') for n in files)
    assert manifest_path.read_bytes()==raw
    return dict(wrapper=support.identity(wrapper),binary=support.identity(binary),manifest=support.identity(manifest_path),
        runtime_files=files,wrapper_matches_reviewed_launcher=True,wrapper_binary_and_manifest_bound=True,
        pinned_qemu_sha256=QEMU_SHA256)


def launch_binding(output,case,machine,wrapper,image,fixture,module=None):
    """Bind the actual QEMU argv, allowing only its recorded inherited QMP fd."""
    output=Path(output);argv=machine['command']
    qmp=[value for value in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+',value)]
    assert len(qmp)==1 and int(qmp[0].rsplit('=',1)[1])>=3
    bus='pci.0' if case['board']=='pc' else 'pcie.0'
    expected=[str(wrapper),'-machine',case['board'],'-accel','tcg','-cpu','qemu64','-smp','1','-m',str(case['ram_mib'])+'M',
        '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot','-kernel',image['path'],
        '-blockdev',json.dumps(dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':False,'auto-read-only':False})),
        '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':False,'auto-read-only':False})),
        '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
        '-chardev','file,id=debug,path='+str(output/'debug.log'),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev',qmp[0],'-mon','chardev=qmp,mode=control','-d','int','-D',str(output/'hardware.log')]
    if module is not None:expected+=['-initrd',str(module)]
    link._same(argv,expected,'actual QEMU command differs from bound wrapper/image/disk/case')
    link._same(machine['image'],image,'actual machine image receipt differs')
    assert machine['readonly_media'] is False
    return dict(status='PASS',complete_actual_argv_bound=True,wrapper=str(wrapper),kernel=image,
        disk=fixture['image'],board=case['board'],ram_mib=case['ram_mib'],module=str(module) if module else None,
        argv_sha256=sha(json.dumps(argv,separators=(',',':')).encode()),only_dynamic_argument='inherited read-only QMP descriptor')


def observe_journal(output,machine):
    """Reread the read-only QMP vocabulary and its independently saved CPU text."""
    output=Path(output);requests=[]
    records=[json.loads(line) for line in (output/'qmp.jsonl').read_text().splitlines()]
    assert records and records[0]['kind']=='greeting'
    for row in records:
        if row['kind']!='request':continue
        request=row['value'];execute=request['execute'];requests.append(request)
        assert execute in ('qmp_capabilities','human-monitor-command','stop','cont','query-status','quit')
        if execute=='human-monitor-command':
            assert set(request['arguments'])=={'command-line'}
            text=request['arguments']['command-line']
            assert text in ('info registers','info pic') or re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+',text) or re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"',text),text
        else:assert 'arguments' not in request
    assert requests[0]['execute']=='qmp_capabilities' and requests[-1]['execute']=='quit'
    assert [row['id'] for row in requests]==list(range(1,len(requests)+1))
    for row in requests:
        replies=[entry['value'] for entry in records if entry['kind']=='response' and entry['value'].get('id')==row['id']]
        assert len(replies)==1 and 'return' in replies[0] and 'error' not in replies[0]
    cpu=link._read_receipt(machine['cpu_registers_snapshot']).decode()
    link._same(support.cpu_registers(cpu),machine['cpu'],'saved CPU register types/values differ')
    assert any(row['kind']=='response' and row['value'].get('return')==cpu for row in records)
    assert machine['returncode']==0 and machine['stopped_reason']=='user-owned-pause-loop'
    return dict(status='PASS',requests=len(requests),guest_memory_or_register_writes=0,
        qmp_log=support.identity(output/'qmp.jsonl'),cpu_text=machine['cpu_registers_snapshot'])


def run_case(output,case,args,built,frozen):
    output=Path(output);output.mkdir();result=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',result)
    try:
        program=user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        result.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_input_freeze=program['created_monotonic_ns']>frozen)
        save()
        result['guest_launch_attempted']=True;save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,
            fixture,module=module,timeout=300,frame_dumper=frame_dumper(fixture))
        result['machine']=machine;save()
        launch=launch_binding(output,case,machine,args.qemu,built['executable']['image'],fixture,module)
        journal=observe_journal(output,machine)
        observations=observe(output,built,fixture,machine,module)
        assert Path(fixture['image']).read_bytes()==before
        assert support.identity(program['path'])=={k:program[k] for k in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan'):assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==result['module']
        result.update(status='PASS',observations=observations,journal=journal,launch_binding=launch,disk_unchanged=True,
            backing_disk_bytes_compared=len(before),disk_after_sha256=sha(before),external_qmp_quit=True,
            guest_memory_or_register_mutation=False)
    except BaseException as error:
        if (output/'machine.json').is_file():result['machine_receipt']=support.identity(output/'machine.json')
        result['error']=repr(error);raise
    finally:save()
    return result


def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),link_report=support.identity(args.link_report),
        runtime_qualified=False,bounded_owned_getcwd_qualified=False,default_runtime_integrated=False,
        unified_mixed_profile_gate_claimed=False,full_linux_acceptance='HOLD',guest_executions=0,guest_launch_attempts=0,
        privileged_host_executions=0,development_filtered=args.smoke,results=[],commands=[],source_inputs={},tools={},
        user_program_is_normal_disk_input=True,external_readonly_qmp_observation=True)
    def save():support.write_json(output/'report.json',report)
    try:
        linked=link.selection_owner._read_json(link._read_receipt(report['link_report']))
        link.verify(linked);boot_author.check()
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        report['tools']=tools
        report['qemu_binding']=qemu_binding(args.qemu,args.qemu_binary)
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=sources;save()
        observer=output/'observer-reassembled.o'
        command(output,'reassemble-observer',[tools['as']['path'],'--64','-o',observer,boot_author.SOURCE],report['commands'])
        assert observer.read_bytes()==link._read_receipt(linked['observer'])
        report['reassembled_observer']=support.identity(observer)
        built=candidate_layout(linked);report['candidate_layout']=built
        report['stack_binding']=stack_binding(built)
        version=command(output,'qemu-version',[args.qemu,'--version'],report['commands']).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();report['all_inputs_frozen_monotonic_ns']=frozen
        verify_inputs(report);save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,
            ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
            module_bytes=0 if variant=='a' else 1024)
            for board in ('pc','q35') for variant in ('a','b')]
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['guest_launch_attempts']+=1;save()
            try:result=run_case(output/case['name'],case,args,built,frozen)
            except BaseException:
                report['failed_case']=support.identity(output/case['name']/'report.json');raise
            report['results'].append(result);report['guest_executions']=len(report['results']);save()
        verify_inputs(report)
        observed=[r['observations'] for r in report['results']]
        totals={name:sum(r[name] for r in observed) for name in ('actual_syscalls','completed_returns','getcwd_syscalls',
            'owned_positive_transfers','native_owned_bytes','incomplete_plan_refusals','two_segment_transfers',
            'noncontiguous_two_segment_transfers','errno_returns','complete_return_register_bytes_compared')}
        if not args.smoke:
            assert len(observed)==4 and totals['actual_syscalls']==102 and totals['completed_returns']==102
            assert totals['noncontiguous_two_segment_transfers']==2 and totals['incomplete_plan_refusals']==8
            assert totals['owned_positive_transfers']==22 and totals['native_owned_bytes']==44
        assert len({r['runtime_image']['sha256'] for r in report['results']})==1
        report.update(status='PASS',bounded_owned_getcwd_qualified=not args.smoke,boots=len(observed),
            **totals,all_inputs_reread=True,artifact_manifest=artifact_manifest(output))
        verify_inputs(report)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def verify_saved(path):
    """Recompute all observations from retained files; start no guest or compiler.

    The existing objdump-based stack proof is rerun as a host read-only decoder.
    No report, observation, disk, source, tool or manifest is rewritten.
    """
    path=Path(path).resolve();before=path.read_bytes();report=link.selection_owner._read_json(before)
    assert report['schema']==SCHEMA and report['status']=='PASS'
    output=Path(report['output']);assert path==output/'report.json'
    assert report['runtime_qualified'] is False and report['default_runtime_integrated'] is False
    assert report['unified_mixed_profile_gate_claimed'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['privileged_host_executions']==0 and type(report['privileged_host_executions']) is int
    assert type(report['development_filtered']) is bool
    assert report['bounded_owned_getcwd_qualified'] is (not report['development_filtered'])
    linked=verify_inputs(report);built=candidate_layout(linked)
    link._same(built,report['candidate_layout'],'saved complete physical/observer binding differs')
    link._same(stack_binding(built),report['stack_binding'],'saved stack bound differs')
    manifest=report['artifact_manifest'];manifest_path=Path(manifest['path'])
    assert manifest_path==output/'artifact-manifest.json' and sha(manifest_path.read_bytes())==manifest['sha256']
    contents=link.selection_owner._read_json(manifest_path.read_bytes());actual={}
    for file in sorted(output.rglob('*')):
        assert not file.is_symlink()
        if file.is_file() and file.name not in ('report.json','artifact-manifest.json'):
            raw=file.read_bytes();actual[str(file.relative_to(output))]=dict(bytes=len(raw),sha256=sha(raw))
    link._same(contents,actual,'saved artifact inventory/bytes differ')
    assert type(manifest['files']) is int and manifest['files']==len(actual) and manifest['all_artifacts_reread'] is True
    cases=[dict(name=board+'-'+variant,board=board,variant=variant,
        ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
        module_bytes=0 if variant=='a' else 1024)
        for board in ('pc','q35') for variant in ('a','b')]
    if report['development_filtered']:cases=cases[:1]
    assert len(report['results'])==len(cases)
    observed=[]
    for result,case in zip(report['results'],cases,strict=True):
        directory=output/case['name']
        link._same(result['case'],case,'saved case differs')
        link._same(link.selection_owner._read_json((directory/'report.json').read_bytes()),result,'saved case report differs')
        assert result['status']=='PASS' and result['guest_memory_or_register_mutation'] is False
        assert result['guest_launch_attempted'] is True and result['external_qmp_quit'] is True
        assert result['runtime_image']==built['executable']['image']
        fixture=result['fixture'];program=result['program'];machine=result['machine']
        link._same(link.selection_owner._read_json((directory/'program/program.json').read_bytes()),program,'saved user program differs')
        link._same(link.selection_owner._read_json((directory/'disk/runtime-fixture.json').read_bytes()),fixture,'saved disk fixture differs')
        link._same(fixture['program'],program,'fixture program differs')
        link._same(link.selection_owner._read_json((directory/'machine.json').read_bytes()),machine,'saved machine differs')
        assert program['frozen_monotonic_ns']==report['all_inputs_frozen_monotonic_ns']<program['created_monotonic_ns']
        link._same(program['plan'],plan(case['variant']),'saved syscall plan differs')
        assert type(program['actual_syscall_goal']) is int and program['actual_syscall_goal']==len(program['plan'])
        assert support.identity(program['path'])=={k:program[k] for k in ('path','bytes','sha256')}
        for name in ('source','object','linked','syscall_plan'):link._read_receipt(program[name])
        fields=('nr','rdi','rsi','rdx','r10','r8','r9','action')
        assert link._read_receipt(program['syscall_plan'])==b''.join(words(*(row[n] for n in fields)) for row in plan(case['variant']))
        for row in fixture['files'].values():
            raw=Path(row['payload_path']).read_bytes();assert len(raw)==row['size'] and sha(raw)==row['sha256']
        disk=Path(fixture['image']).read_bytes()
        assert sha(disk)==fixture['image_sha256']==result['disk_before_sha256']==result['disk_after_sha256']
        assert len(disk)==result['backing_disk_bytes_compared'] and result['disk_unchanged'] is True
        module=None
        if result['module'] is not None:
            module=Path(result['module']['path']);assert len(link._read_receipt(result['module']))==case['module_bytes']
        else:assert case['module_bytes']==0
        link._same(launch_binding(directory,case,machine,report['tools']['qemu']['path'],built['executable']['image'],fixture,module),
            result['launch_binding'],'saved actual launch binding differs')
        link._same(observe_journal(directory,machine),result['journal'],'saved QMP journal differs')
        observation=observe(directory,built,fixture,machine,module,write_outputs=False)
        link._same(observation,result['observations'],'saved guest observation differs');observed.append(observation)
    for name in ('actual_syscalls','completed_returns','getcwd_syscalls','owned_positive_transfers','native_owned_bytes',
                 'incomplete_plan_refusals','two_segment_transfers','noncontiguous_two_segment_transfers',
                 'errno_returns','complete_return_register_bytes_compared'):
        assert type(report[name]) is int and report[name]==sum(r[name] for r in observed),name
    for name in ('guest_executions','guest_launch_attempts','boots'):
        assert type(report[name]) is int and report[name]==len(cases),name
    assert path.read_bytes()==before
    return dict(status='PASS',schema=SCHEMA,report=support.identity(path),saved_guest_executions=len(cases),
        fresh_guest_executions=0,fresh_compiler_invocations=0,observations_recomputed=True,artifacts_rewritten=False,
        bounded_owned_getcwd_qualified=report['bounded_owned_getcwd_qualified'],full_linux_acceptance='HOLD')


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('link-report','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path)
    parser.add_argument('--verify-report',type=Path,help='Read retained observations; start no guest or compiler')
    parser.add_argument('--smoke',action='store_true',help='Development-only first PC workload; no qualification claim')
    args=parser.parse_args(argv)
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    if args.verify_report is not None:
        if args.smoke or any(getattr(args,name) is not None for name in ('link_report','qemu','qemu_binary','output')):
            parser.error('--verify-report cannot be combined with run options')
        print(json.dumps(verify_saved(args.verify_report),sort_keys=True));return
    if any(getattr(args,name) is None for name in ('link_report','qemu','qemu_binary','output')):
        parser.error('link-report, qemu, qemu-binary and output are required for a guest run')
    report=run(args)
    print(json.dumps({name:report[name] for name in ('status','bounded_owned_getcwd_qualified','guest_executions','actual_syscalls','full_linux_acceptance')}))


if __name__=='__main__':main()
