#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte, ownership and file-state oracle for ordinary disk inputs.

Expected bytes come from disk inputs and syscall history. Native HIA entries,
native allocation replies and guest PTE bytes never construct expectations.
"""
from __future__ import annotations
import secrets, struct, time
from pathlib import Path
import disk_init_runtime_support as support
import test_disk_init_mprotect_runtime as vm_reference
import test_x86_vfs_read_stage as read_reference
import test_x86_vfs_write_commit as write_reference
import ext2_fixture_support as fixture_tools
PAGE=4096; ANON=0x40200000; MASK=(1<<64)-1; HIGH=0x13579bdf00000000
SNAPSHOT_BYTES=128; STACK_BUFFER=support.STACK+3776
PRIVATE_REQUEST=79312; PLANNER_REQUEST=79448; PLAN=79512
ROOT,words,sha=support.ROOT,support.words,support.sha


def plan(variant):
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,fill=0,snapshot=0):
        assert 0<=fill<=PAGE and 0<=snapshot<=SNAPSHOT_BYTES
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,
            action=fill|(snapshot<<16),fill_count=fill,snapshot_count=snapshot))
    def mmap(label,count):add(label,9,0,count*PAGE,3,0x22,MASK)
    def unmap(label,first,count):add(label,11,ANON+first*PAGE,count*PAGE)
    def protect(label,first,count,rights):add(label,10,ANON+first*PAGE,count*PAGE,rights)
    def seek(label,offset):add(label,8,0,offset)
    if variant=='a':
        add('open-alpha-rw',2,support.COPY+32,2)
        add('dup-shared-description',32,0)
        add('read-initial-cross',0,0,support.DATA+12287,64,snapshot=64)
        seek('seek-before-initial-write',0)
        add('write-initial-cross',HIGH|1,HIGH,support.DATA+8191,127,fill=127,snapshot=127)
        seek('seek-before-stack-read',0)
        add('read-stack',HIGH,1,STACK_BUFFER,64,snapshot=64)
        mmap('map-three',3)
        unmap('free-middle-owner',1,1)
        mmap('map-noncontiguous-pair',2)
        add('read-noncontiguous-pair',0,0,ANON+4*PAGE-7,127,snapshot=127)
        seek('seek-before-anonymous-write',0)
        add('write-noncontiguous-pair',1,1,ANON+4*PAGE-7,127,fill=127,snapshot=127)
        protect('readonly-second-page',4,1,1)
        add('read-stops-before-readonly',0,0,ANON+4*PAGE-7,127,snapshot=127)
        add('write-can-read-readonly',1,1,ANON+4*PAGE-7,127,snapshot=127)
        protect('readonly-first-page',3,1,1)
        add('read-first-byte-readonly',0,0,ANON+3*PAGE+32,16,snapshot=16)
        add('legacy-write-retains-route',1,0,support.COPY+128,16)
        protect('none-both-pages',3,2,0)
        add('read-first-byte-none',0,0,ANON+3*PAGE,16)
        add('write-first-byte-none',1,0,ANON+3*PAGE,16)
        add('zero-read-unmapped',0,0,ANON+32*PAGE,0)
        add('bad-fd-before-unmapped',0,7,ANON+32*PAGE,16)
        seek('seek-to-eof',PAGE)
        add('eof-before-unmapped',0,0,ANON+32*PAGE,16)
        add('close-shared-alias',3,1)
        add('close-original',3,0)
        unmap('release-all-anonymous',0,5)
    elif variant=='b':
        add('open-alpha-rw-truncate',2,support.COPY+32,2|512)
        add('write-full-initial-page',1,0,support.DATA+8192,PAGE,fill=PAGE,snapshot=128)
        seek('seek-before-full-read',0)
        mmap('map-two',2)
        add('read-full-unaligned-anonymous',HIGH,HIGH,ANON+31,PAGE,snapshot=128)
        seek('seek-before-full-write',0)
        add('write-full-unaligned-anonymous',1,0,ANON+31,PAGE,snapshot=128)
        seek('seek-before-hole-read',4000)
        unmap('unmap-second-page',1,1)
        add('read-prefix-before-hole',0,0,ANON+PAGE-17,64,snapshot=17)
        seek('seek-before-hole-write',4000)
        add('write-prefix-before-hole',1,0,ANON+PAGE-17,64,snapshot=17)
        seek('seek-before-initial-hole',0)
        add('legacy-read-retains-route',0,0,support.COPY+128,17)
        add('write-source-code',1,0,support.CODE+32,16,snapshot=16)
        add('read-destination-code',0,0,support.CODE+32,16,snapshot=16)
        seek('seek-to-capacity',PAGE)
        add('capacity-before-unmapped',1,0,ANON+PAGE,16)
        add('truncate-before-sparse-fault',77,0,8)
        seek('seek-beyond-short-file',64)
        add('sparse-zero-prefix-write',1,0,ANON+PAGE,16)
        add('cursor-after-zero-prefix',8,0,0,1)
        seek('seek-before-sparse-readback',0)
        add('read-sparse-gap-back',0,0,support.DATA+8192,80,snapshot=64)
        add('zero-write-unmapped',1,0,ANON+63*PAGE,0)
        add('bad-fd-write-before-address',1,7,0xdead,8)
        unmap('release-last-anonymous',0,1)
        add('close-original',3,0)
        add('last-full-width-identity',HIGH|39)
    else:raise ValueError(variant)
    assert len(rows)==29 and support.RESULT_OFFSET+len(rows)*160<8191
    assert len(rows)*SNAPSHOT_BYTES<STACK_BUFFER-support.STACK
    return rows


def patterned(count,index):return bytes((0x35+17*index+29*i)&255 for i in range(count))


def decode_file_state(state):
    """Reconstruct the independent object graph from canonical bytes."""
    model=support.unified.Model();model.fds=[]
    for i in range(8):
        generation,reference,_,reserved=struct.unpack_from('<4Q',state,i*32)
        flag_generation,cloexec=struct.unpack_from('<2Q',state,256+i*16)
        assert not reserved and flag_generation==generation
        model.fds.append([generation,reference-1 if reference else None,bool(cloexec)])
    model.ofds=[]
    for i in range(8):
        fields=list(struct.unpack_from('<6Q',state,384+i*48))
        fields[1]=fields[1]-1 if fields[1] else None;model.ofds.append(fields)
    model.inodes=[]
    for i in range(2):
        at=768+i*4112;generation,size=struct.unpack_from('<2Q',state,at)
        model.inodes.append([generation,size,bytearray(state[at+16:at+4112])])
    assert model.encode()==state[:8992]
    return model


class Memory:
    def __init__(self,initial,claimed,program):
        self.vm=vm_reference.VirtualMemory(initial,claimed)
        image=Path(program['path']).read_bytes()
        stack=bytearray(support.expected_stack(program['entry']))
        data=bytearray(support.DATA_BYTES);data[:256]=image[PAGE:PAGE+256]
        data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],support.CODE+64,0,program['token'])
        data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
        self.initial={support.CODE:bytearray(image[:PAGE]),support.STACK:stack}
        self.initial.update({support.DATA+i*PAGE:data[i*PAGE:(i+1)*PAGE] for i in range(4)})
        self.legacy=bytearray(PAGE*2);self.claimed=claimed

    def page(self,address,*,writing=False,access=False):
        base=address//PAGE*PAGE
        if base in self.initial:
            if writing and base==support.CODE:return None
            index={support.CODE:1,support.STACK:0,**{support.DATA+i*PAGE:2+i for i in range(4)}}[base]
            flags=5 if base==support.CODE else support.NX|7
            return self.initial[base],self.claimed['physical_pages'][index],0,index,flags
        if ANON<=base<ANON+64*PAGE:
            index=(base-ANON)//PAGE;physical=self.vm.frames[index];pte=self.vm.tables[self.vm.active][index]
            if not physical or not pte&1 or writing and not pte&2:return None
            if access:self.vm.tables[self.vm.active][index]|=0x60 if writing else 0x20
            return self.vm.contents[physical],physical,1,index,pte&~(physical|0x60)
        return None

    def read(self,address,count,*,access=True):
        out=bytearray()
        while len(out)<count:
            current=address+len(out);row=self.page(current,access=access)
            assert row is not None,('test program inaccessible read',hex(current),count)
            offset=current%PAGE;amount=min(count-len(out),PAGE-offset)
            out.extend(row[0][offset:offset+amount])
        return bytes(out)

    def write(self,address,data,*,access=True):
        done=0
        while done<len(data):
            current=address+done;row=self.page(current,writing=True,access=access)
            assert row is not None,('test program inaccessible write',hex(current))
            page,physical,kind,_,_=row;page=bytearray(page)
            offset=current%PAGE;amount=min(len(data)-done,PAGE-offset)
            page[offset:offset+amount]=data[done:done+amount]
            if kind:self.vm.contents[physical]=bytes(page)
            else:self.initial[current//PAGE*PAGE]=page
            done+=amount

    def copy_plan(self,direction,address,amount):
        assert 0<amount<=PAGE
        if not (support.CODE<=address<support.CODE+8*PAGE or ANON<=address<ANON+64*PAGE):return -14,None,[]
        segments=[];copied=0
        while copied<amount:
            current=address+copied;row=self.page(current,writing=bool(direction))
            if row is None:break
            _,physical,kind,index,flags=row;offset=current%PAGE;count=min(amount-copied,PAGE-offset)
            segments.append((current-offset,physical,offset,count,copied,kind,index,physical|flags));copied+=count
        assert len(segments)<=2
        encoded=words(int.from_bytes(b'HKUCP001','little'),1,direction,address,amount,copied,len(segments),self.vm.generation)
        encoded+=b''.join(words(*segment) for segment in segments);encoded+=bytes(192-len(encoded))
        return copied,encoded,segments

    def data(self):return b''.join(self.initial[support.DATA+i*PAGE] for i in range(4))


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
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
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
