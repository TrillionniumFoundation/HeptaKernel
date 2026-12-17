#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent user memory, VM history and TLS model for real GET syscalls."""
from __future__ import annotations
import secrets,struct,time
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_usercopy_runtime_support as original_memory
import ext2_fixture_support as fixture_tools
PAGE,ANON,MASK=4096,0x40200000,(1<<64)-1
HIGH=0x13579bdf00000000
SET_GS,SET_FS,GET_FS,GET_GS=4097,4098,4099,4100
LIMIT=0x7ffffffff000
SNAPSHOT_BYTES,TLS_OFFSET,TLS_BYTES=64,8192,32
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=79312,79448,79512
FS_DATA,GS_DATA,FS_NULL,GS_NULL,READ_FS,READ_GS=1,2,4,8,16,32
BOTH=READ_FS|READ_GS
ROOT,words,sha=support.ROOT,support.words,support.sha

def plan(variant):
    assert variant in ('a','b')
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,snapshot=0,tls=0):
        assert 0<=snapshot<=SNAPSHOT_BYTES and 0<=tls<64
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,
            action=(snapshot<<16)|(tls<<24),fill_count=0,snapshot_count=snapshot,tls_actions=tls))
    def get(label,option,destination,*,snapshot=0,tls=0,high=False):
        add(label,(HIGH if high else 0)|158,(HIGH if high else 0)|option,destination,snapshot=snapshot,tls=tls)
    def setting(label,option,value,tls=0):add(label,158,option,value,tls=tls)
    def query(label,tls=0):add(label,72,0,1,tls=tls)
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK,0)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights)
    data,copy=support.DATA,support.COPY
    query('initial-fcntl')
    setting('set-fs-high',SET_FS,0x123400008000)
    if variant=='a':
        setting('set-gs-mapped',SET_GS,data+24,READ_GS)
        get('initial-cross-page',GET_FS,data+12284,snapshot=8,tls=READ_GS)
        get('initial-aligned',GET_GS,data+12296,snapshot=16,tls=READ_GS)
        get('legacy-cross-page',GET_FS,copy+4092,snapshot=8,tls=READ_GS)
        get('legacy-last-eight',GET_GS,copy+8192-8,snapshot=8,tls=READ_GS)
        get('legacy-last-seven-refused',GET_FS,copy+8192-7,snapshot=7,tls=READ_GS)
        get('legacy-exclusive-end-refused',GET_GS,copy+8192,tls=READ_GS)
        get('before-legacy-window-refused',GET_FS,copy-1,tls=READ_GS)
        get('initial-last-eight',GET_FS,data+16384-8,snapshot=8,tls=READ_GS)
        get('initial-last-seven-refused',GET_GS,data+16384-7,snapshot=7,tls=READ_GS)
        get('readonly-code-refused',GET_FS,support.CODE+4092,snapshot=4,tls=READ_GS)
        get('null-refused',GET_GS,0,tls=READ_GS)
        get('full-u64-refused',GET_FS,MASK,tls=READ_GS)
        get('kernel-address-refused',GET_GS,0xffff800000000000,tls=READ_GS)
        setting('set-fs-mapped',SET_FS,data+16,BOTH)
        get('mapped-base-copy',GET_FS,data+12280,snapshot=8,tls=BOTH)
        get('full-option-and-number',GET_GS,data+12272,snapshot=8,tls=BOTH,high=True)
        get('legacy-full-word',GET_FS,copy+64,snapshot=16,tls=BOTH)
        get('legacy-last-four-refused',GET_GS,copy+8188,snapshot=4,tls=BOTH)
        query('load-user-fs-selector',FS_DATA|READ_GS)
        get('get-refreshed-fs-selector',GET_FS,data+12264,snapshot=8,tls=READ_GS)
        get('get-refreshed-gs-selector',GET_GS,data+12256,snapshot=8,tls=GS_DATA)
        setting('set-fs-last-admitted-byte',SET_FS,LIMIT-1)
        get('copy-last-admitted-base',GET_FS,data+12248,snapshot=8)
        setting('set-gs-high',SET_GS,0x234567800000)
        get('copy-full64-gs-base',GET_GS,data+12240,snapshot=8)
        setting('restore-fs-mapped',SET_FS,data+16,READ_FS)
        setting('restore-gs-mapped',SET_GS,data+24,BOTH)
        get('get-after-user-fs-null',GET_FS,data+12232,snapshot=8,tls=FS_NULL|READ_GS)
        get('get-after-user-gs-null',GET_GS,data+12224,snapshot=8,tls=GS_NULL)
        query('interleaved-fcntl')
        get('full-destination-not-truncated',GET_FS,HIGH|(copy+100))
        query('final-fcntl')
    else:
        setting('set-gs-high',SET_GS,0x234567800000)
        mmap('map-three',3)
        unmap('free-middle-owner',1,1)
        mmap('map-noncontiguous-pair',2)
        get('anonymous-noncontiguous-cross',GET_FS,ANON+4*PAGE-4,snapshot=8)
        get('anonymous-single-page',GET_GS,ANON+3*PAGE+64,snapshot=16)
        protect('readonly-second-page',4,1,1)
        get('readonly-second-prefix-seven-refused',GET_FS,ANON+4*PAGE-7,snapshot=8)
        get('readonly-first-byte-refused',GET_GS,ANON+4*PAGE+32,snapshot=8)
        get('still-writable-first-page',GET_FS,ANON+3*PAGE+32,snapshot=8)
        protect('none-first-page',3,1,0)
        get('none-first-byte-refused',GET_GS,ANON+3*PAGE+32)
        protect('restore-first-page',3,1,3)
        protect('restore-second-page',4,1,3)
        unmap('unmap-second-page',4,1)
        get('hole-prefix-seven-refused',GET_FS,ANON+4*PAGE-7,snapshot=7)
        mmap('reuse-middle-owner',1)
        get('fresh-owner-copy',GET_GS,ANON+PAGE+48,snapshot=8)
        unmap('release-first-cycle',0,5)
        get('released-owner-refused',GET_FS,ANON+3*PAGE+48)
        mmap('map-second-cycle-pair',2)
        get('second-cycle-cross-page',GET_GS,ANON+PAGE-3,snapshot=8)
        protect('none-second-page',1,1,0)
        get('none-prefix-seven-refused',GET_FS,ANON+PAGE-7,snapshot=7)
        protect('restore-second-cycle',1,1,3)
        get('restored-cross-page',GET_FS,ANON+PAGE-7,snapshot=8)
        unmap('release-all-anonymous',0,2)
        get('anonymous-last-eight-unmapped',GET_GS,ANON+64*PAGE-8)
        get('anonymous-exclusive-end-refused',GET_FS,ANON+64*PAGE)
        get('full-option-after-release',GET_GS,data+16384-8,snapshot=8,high=True)
        setting('final-fs-mapped',SET_FS,data+16,READ_FS)
        setting('final-gs-mapped',SET_GS,data+24,BOTH)
        query('final-fcntl',BOTH)
    assert len(rows)==35 and len({r['label'] for r in rows})==35
    assert support.RESULT_OFFSET+len(rows)*160<TLS_OFFSET
    assert TLS_OFFSET+len(rows)*TLS_BYTES<=12224 and len(rows)*SNAPSHOT_BYTES<3776
    return rows

class Memory(original_memory.Memory):
    def read(self,address,count,*,access=True):
        if support.COPY<=address<support.COPY+8192:
            offset=address-support.COPY;assert 0<=count<=8192-offset
            return bytes(self.legacy[offset:offset+count])
        return super().read(address,count,access=access)

    def write(self,address,data,*,access=True):
        if support.COPY<=address<support.COPY+8192:
            offset=address-support.COPY;assert len(data)<=8192-offset
            self.legacy[offset:offset+len(data)]=data;return
        super().write(address,data,access=access)

class TLS:
    def __init__(self,active_gs):
        self.active_gs=active_gs;self.root=bytearray(1024)
        self.hardware=[0,0,0x3b,0x3b];self.generation=0;self.calls=0

    def put(self,at,*values):self.root[at:at+8*len(values)]=words(*values)

    def enter(self,call):
        for bit,index,selector in ((FS_DATA,0,0x3b),(GS_DATA,1,0x3b),(FS_NULL,0,0),(GS_NULL,1,0)):
            if call['tls_actions']&bit:self.hardware[index],self.hardware[index+2]=0,selector
        before=list(self.hardware);self.put(80,*before)
        if self.calls==0:
            self.put(0,1,1,1,0,1,0,self.active_gs,0)
            self.put(272,1,0,1,1,0,1,0,self.active_gs,*before)
        else:self.put(336,*before)
        self.calls+=1;self.put(928,0)
        return before

    def request(self,call):
        option=call['rdi']&0xffffffff;value=call['rsi'];before=list(self.hardware)
        self.put(64,call['rdi'],value)
        if option in (GET_FS,GET_GS):
            selected=0 if option==GET_FS else 1
            self.put(112,1,option,3+selected,0,call['rdi'],value,*before,*before,
                     value,before[selected],8,0,0,1)
            return before[selected]
        selected=0 if option==SET_FS else 1;after=list(before);invalid=value>=LIMIT
        if not invalid:after[selected],after[selected+2]=value,0
        msr=0 if invalid else 0xc0000100+2*selected
        self.put(112,1,option,selected+1,MASK if invalid else 0,call['rdi'],value,
                 *before,*after,0,0,0,msr,int(not invalid),0)
        if invalid:result=MASK
        else:
            self.generation+=1;self.put(40,self.generation)
            frozen=bytes(self.root[64:272])
            self.put(272,1,2,1,1,0,1,self.generation,self.active_gs,*after)
            self.root[368:576]=frozen;self.put(576,0,0)
            self.put(592,1,2,option,msr,value,*before,self.active_gs,*after,self.active_gs,0)
            self.root[720:784]=self.root[:64];self.root[784:912]=self.root[592:720]
            self.put(912,0);self.hardware=after;result=0
        self.put(920,result)
        return result

def expected(fixture,initial,claimed,active_gs):
    program=fixture['program'];assert program['plan']==plan(program['variant'])
    memory=Memory(initial,claimed,program);tls=TLS(active_gs)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    planner_request,retained_plan=bytes(64),bytes(192);rows=[]
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        before_tls=tls.enter(call)
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
        number,option=call['nr']&0xffffffff,call['rdi']&0xffffffff
        before_state=state;copied=None;segments=[];mode=None;get_value=None
        is_get=number==158 and option in (GET_FS,GET_GS)
        is_set=number==158 and option in (SET_FS,SET_GS)
        if is_get:
            retained_owner=bytes(tls.root[272:928]);get_value=tls.request(call)
            address=call['rsi'];mode='legacy' if support.COPY<=address<support.COPY+8192 else 'owned'
            if mode=='legacy':
                copied=8 if address<=support.COPY+8192-8 else 0
                if copied==8:memory.write(address,words(get_value),access=False)
            else:
                planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,address,8,0,0,0)
                copied,new_plan,segments=memory.copy_plan(1,address,8)
                if copied>=0:retained_plan=new_plan
                if copied==8:
                    arena=arena[:96]+words(get_value)+arena[104:]
                    memory.write(address,words(get_value),access=False)
            value=0 if copied==8 else (-14)&MASK
            assert tls.root[272:928]==retained_owner
        elif is_set:value=tls.request(call)
        elif number in (9,10,11):value=memory.vm.call(call)
        else:
            assert number==72
            model=original_memory.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,bytes(memory.legacy[:PAGE])+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
            assert support.host.signed(value)==-9
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,tls.hardware[3])
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        observations=[tls.hardware[2],tls.hardware[3],0,0]
        for bit,which in ((READ_FS,0),(READ_GS,1)):
            if call['tls_actions']&bit:observations[2+which]=int.from_bytes(memory.read(tls.hardware[which],8),'little')
        memory.write(support.DATA+TLS_OFFSET+index*TLS_BYTES,words(*observations))
        snapshot=memory.read(call['rsi'],call['snapshot_count']) if call['snapshot_count'] else b''
        memory.write(support.STACK+index*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,option=option,result=value,
            signed_result=support.host.signed(value),saved=saved,registers=returned,
            frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,copied=copied,
            segments=segments,copy_hash=digest,state_before=before_state,state_after=state,
            is_get=is_get,is_set=is_set,mode=mode,get_value=get_value,bridge_called=not(is_get or is_set),
            before_tls=before_tls,after_tls=list(tls.hardware),tls_observation=words(*observations),
            tls_generation=tls.generation,tls_root=bytes(tls.root)))
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    assert tls.root[928:]==bytes(96) and tls.root[336:368]==words(*tls.hardware)
    last=rows[-1];assert last['number']==72 and last['bridge_called']
    context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    if program['variant']=='b':
        seg=by_label['anonymous-noncontiguous-cross']['segments']
        assert len(seg)==2 and seg[1][1]!=seg[0][1]+PAGE
        for label in ('readonly-second-prefix-seven-refused','hole-prefix-seven-refused','none-prefix-seven-refused'):
            assert by_label[label]['copied']==7 and by_label[label]['signed_result']==-14
    else:
        for label in ('initial-last-seven-refused','legacy-last-seven-refused','full-destination-not-truncated'):
            assert by_label[label]['signed_result']==-14
        assert by_label['initial-cross-page']['copied']==by_label['legacy-cross-page']['copied']==8
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=bytes(136),planner_request=planner_request,plan=retained_plan,
        anonymous=memory.vm.official(),tls_root=bytes(tls.root),hardware=list(tls.hardware),
        tls_generation=tls.generation,segment_reads=sum(bool(row['tls_actions']&bit) for row in program['plan'] for bit in (READ_FS,READ_GS)))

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
.set USER_TLS_RECORDS,{support.DATA+TLS_OFFSET}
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
    movw %ax,%fs
    movw %ax,%gs
user_loop:
    movq USER_COUNTER,%rax
    shlq $6,%rax
    leaq user_plan(%rip),%rdx
    movq 56(%rdx,%rax),%r11
    shrq $24,%r11
    testq $1,%r11
    jz .Ltls_selector_1
    movw $0x3b,%ax
    movw %ax,%fs
.Ltls_selector_1:
    testq $2,%r11
    jz .Ltls_selector_2
    movw $0x3b,%ax
    movw %ax,%gs
.Ltls_selector_2:
    testq $4,%r11
    jz .Ltls_selector_4
    movw $0x3b,%ax
    movw %ax,%fs
    xorl %eax,%eax
    movw %ax,%fs
.Ltls_selector_4:
    testq $8,%r11
    jz .Ltls_selector_8
    movw $0x3b,%ax
    movw %ax,%gs
    xorl %eax,%eax
    movw %ax,%gs
.Ltls_selector_8:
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
    leaq user_plan(%rip),%rdx
    movq 56(%rdx,%rax),%r11
    shrq $24,%r11
    movq USER_COUNTER,%rdi
    shlq $5,%rdi
    addq $USER_TLS_RECORDS,%rdi
    xorl %eax,%eax
    movw %fs,%ax
    movq %rax,0(%rdi)
    xorl %eax,%eax
    movw %gs,%ax
    movq %rax,8(%rdi)
    movq $0,16(%rdi)
    movq $0,24(%rdi)
    testq $16,%r11
    jz .Ltls_skip_read_fs
    movq %fs:0,%rax
    movq %rax,16(%rdi)
.Ltls_skip_read_fs:
    testq $32,%r11
    jz .Ltls_skip_read_gs
    movq %gs:0,%rax
    movq %rax,24(%rdi)
.Ltls_skip_read_gs:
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
    shlq $6,%rdi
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
.error "TLS GET plan row size"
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
        snapshot_record_bytes=SNAPSHOT_BYTES,tls_records_offset=TLS_OFFSET,tls_record_bytes=TLS_BYTES,completion='user-owned pause loop; external read-only QMP observation')
    support.write_json(output/'program.json',result);return result

