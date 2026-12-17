#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify bounded NX mprotect with normal default-runtime user programs.

Four normal disk boots use independently authored /bin/init programs. The user
program reads every qword of each checked anonymous page, retains complete
return-register records, and finishes with no anonymous owners. QMP only
observes, stops and quits; it never changes guest memory or registers.
Expected physical ownership comes from actual loader records and independent
PMM/initial-claim references, never from native allocation replies or PTEs.
"""
from __future__ import annotations
import argparse,collections,json,secrets,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Anonymous guest qualification requires Python assertions')
import disk_init_runtime_support as support
import disk_init_pmm_observer as pmm_observer
import test_disk_init_runtime as ordinary
import test_pmm_multi_arena as allocator_reference
import ext2_fixture_support as fixture_tools
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha,words=support.ROOT,support.sha,support.words
MASK=(1<<64)-1
PAGE,VA,WINDOW=4096,0x40200000,64*4096
OBSERVATIONS_AT,OBSERVATION_BYTES=8192,40
PATTERN_MULTIPLIER=0x9e3779b97f4a7c15
MAGIC=lambda name:int.from_bytes(name.encode(),'little')


def action(kind,first,count,seed):
    assert kind in (1,2,3) and 0<=first<64 and 1<=count<=64-first and 1<=seed<=255
    return kind|(first<<8)|(count<<16)|(seed<<24)


def plan(variant):
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,check=0):
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=check,
            fill=0x31+len(rows)))
    def mmap(label,count,seed,*,nr=9):
        add(label,nr,0,count*PAGE,3,0x22,MASK,0,action(1,0,count,seed))
    def protect(label,first,count,prot,*,nr=10,length=None,check=0):
        add(label,nr,VA+first*PAGE,count*PAGE if length is None else length,prot,check=check)
    def unmap(label,first,count,*,nr=11,check=0):
        add(label,nr,VA+first*PAGE,count*PAGE,check=check)
    high=0x13579bdf00000000
    if variant=='a':
        add('getpid-before',39)
        mmap('map-six',6,17,nr=high|9)
        protect('read-only-six-high',0,6,1,nr=high|10,check=action(2,0,6,17))
        add('getpid-while-read-only',high|39,check=action(2,0,6,17))
        protect('none-middle-three',1,3,0)
        protect('restore-middle-rw',1,3,3,check=action(2,1,3,17))
        protect('write-only-normalizes-to-rw',1,3,2,check=action(3,1,3,33))
        protect('restore-first-rw',0,1,3,check=action(3,0,1,41))
        protect('zero-length-protect',0,0,1)
        protect('unsupported-executable-protect',0,1,7)
        protect('unsupported-protect-even-empty',0,0,7)
        add('unaligned-protect',10,VA+1,PAGE,1)
        protect('below-window-protect',-1,1,1)
        protect('rounded-length-overflow',0,1,1,length=MASK)
        unmap('make-single-hole',2,1,check=action(2,1,1,33))
        protect('partial-read-only-before-hole',1,4,1,check=action(2,1,1,33))
        protect('zero-prefix-hole',2,1,0)
        add('refill-single-hole',9,0,PAGE,3,0x22,MASK,0,action(1,2,1,49))
        protect('none-refilled-middle',1,4,0)
        protect('restore-refilled-middle',1,4,3,check=action(2,2,1,49))
        add('open-alpha',2,support.COPY+32)
        add('read-alpha',0,0,support.COPY+128,37,check=action(2,4,1,17))
        add('close-alpha',3,0)
        unmap('release-six',0,6)
        mmap('full-window-zero',64,81)
        protect('retain-final-read-only-quarter',0,16,1,check=action(2,0,16,81))
        protect('retain-final-none-quarter',16,16,0)
        protect('retain-final-write-quarter',32,16,2,check=action(3,32,16,97))
        protect('idempotent-final-rw-quarter',48,16,3,check=action(2,48,16,81))
        add('full-window-enomem',9,0,PAGE,3,0x22,MASK,0,action(2,63,1,81))
        protect('above-window-protect',64,1,1)
        protect('address-plus-rounded-length-overflow',0,1,1,length=MASK-(PAGE-1))
        unmap('final-release-mixed-permissions',0,64,nr=high|11)
        add('getpid-final',high|39)
    elif variant=='b':
        mmap('map-eight',8,9)
        protect('read-only-eight',0,8,1,check=action(2,0,8,9))
        protect('none-eight',0,8,0)
        add('getpid-while-none',high|39)
        protect('restore-eight-rw',0,8,3,check=action(3,0,8,17))
        unmap('create-six-slot-hole',1,6,check=action(2,0,1,17))
        protect('partial-none-before-hole',0,8,0)
        add('getpid-retained-after-hole',39,check=action(2,7,1,17))
        protect('partial-read-before-hole',0,8,1,check=action(2,0,1,17))
        protect('restore-first-rw',0,1,3,check=action(3,0,1,25))
        add('refill-six-slot-hole',9,0,6*PAGE,3,0x22,MASK,0,action(1,1,6,33))
        protect('none-four-refilled',2,4,0)
        protect('restore-four-refilled',2,4,3,check=action(2,2,4,33))
        protect('read-only-six-refilled',1,6,1,check=action(2,1,6,33))
        protect('idempotent-read-only',1,6,1,check=action(2,1,6,33))
        protect('zero-length-outside-window',-1,0,1)
        add('unaligned-empty-protect',10,VA+1,0,1)
        protect('unsupported-read-execute',0,1,5)
        protect('above-window-protect',64,1,0)
        add('open-beta',2,support.COPY+64)
        add('read-beta',0,0,support.COPY+256,29,check=action(2,7,1,17))
        add('close-beta',3,0)
        unmap('release-fragments',0,8)
        mmap('fill-window-first',64,41)
        unmap('release-full-window-first',0,64)
        mmap('reuse-full-window',64,49,nr=high|9)
        protect('partial-end-read-only',63,2,1,nr=high|10,check=action(2,63,1,49))
        protect('partial-end-rw',63,2,3,check=action(3,63,1,57))
        unmap('make-final-interior-hole',20,4)
        protect('partial-none-final-hole',16,16,0)
        protect('partial-read-final-hole',16,16,1,check=action(2,16,4,49))
        protect('empty-prefix-final-hole',20,1,1)
        protect('retain-final-none-tail',56,8,0)
        protect('retain-final-write-only-quarter',4,4,2,check=action(3,4,4,65))
        add('getpid-after-partial-errors',39,check=action(2,24,8,49))
        unmap('final-release-with-hole',0,64,nr=high|11)
    else:raise AssertionError(variant)
    assert len(rows)<=36 and support.RESULT_OFFSET+160*len(rows)<=OBSERVATIONS_AT
    assert OBSERVATIONS_AT+OBSERVATION_BYTES*len(rows)<support.SCRATCH_OFFSET
    return rows


class VirtualMemory:
    """Independent page-set, permission and access-history model.

    Permission expectations come only from syscall requests. Accessed/dirty
    bits on a later nonpresent owner are carried from the normal full-page
    reads/writes performed by the authored user program, never guest PTEs.
    """
    def __init__(self,initial,claimed):
        self.initial,self.claimed=initial,claimed
        self.regions=list(initial['regions']);self.used=initial['used_metadata_bytes']
        self.decoded=allocator_reference.decode(initial['packed_state'])
        assert self.decoded is not None
        self.all_pages=[base+i*PAGE for base,count in self.regions for i in range(count)]
        self.initial_owners=set(claimed['physical_pages'])
        assert len(self.initial_owners)==6 and self.initial_owners<=set(self.all_pages)
        self.frames=[0]*64;self.tables=[[0]*512,[0]*512]
        self.generation=1;self.active=0;self.last=(0,0,0,0)
        self.contents={};self.history=[];self.allocations=self.frees=0
        self.rezeroed_dirty_pages=0;self.protect_calls=self.protect_transactions=0
        self.protected_pages=self.committed_prefix_errors=self.early_protect_errors=0
        self.empty_protect_successes=0
        assert self.metadata()==claimed['metadata']

    def metadata(self):
        owned=self.initial_owners|{pa for pa in self.frames if pa}
        data=bytearray(self.initial['metadata'])
        for row in self.decoded:
            occupied=[i for i in range(row['pages']) if row['base']+i*PAGE in owned]
            struct.pack_into('<Q',data,row['start']+32,row['pages']-len(occupied))
            for i in occupied:data[row['start']+64+i//8]|=1<<(i%8)
        return bytes(data)

    def official(self):
        live=sum(bool(pa) for pa in self.frames)
        state=[MAGIC('HKVMR001'),1,self.generation,self.active,self.used,len(self.regions),
            live,self.claimed['free_after']-live,*self.last,self.generation-1,0,0,0]
        book=[MAGIC('HKVM0001'),1,self.generation,64,*self.frames]
        assert len(state)==16 and len(book)==68
        return dict(state=state,book=book,tables=[t.copy() for t in self.tables],metadata=self.metadata())

    def call(self,row):
        number=row['nr']&0xffffffff;address=row['rdi'];length=row['rsi']
        old=self.official();old_frames=self.frames.copy();old_contents=dict(self.contents)
        candidate=self.tables[self.active].copy();first=count=0;changed=[];commit=False;value=0
        if number==9:
            if row['rdx']!=3 or row['r10']!=0x22:value=-95
            elif not length or row['r9']%PAGE:value=-22
            elif address or row['r9']:value=-95
            elif length>WINDOW:value=-12
            else:
                count=(length+PAGE-1)//PAGE
                first=next((i for i in range(65-count) if not any(self.frames[i:i+count])),None)
                if first is None:value=-12
                else:
                    free=[pa for pa in self.all_pages if pa not in self.initial_owners and pa not in self.frames]
                    if len(free)<count:value=-12
                    else:
                        changed=free[:count]
                        for offset,pa in enumerate(changed):
                            self.rezeroed_dirty_pages+=int(any(self.contents.get(pa,b'')))
                            self.contents[pa]=bytes(PAGE);self.frames[first+offset]=pa
                            candidate[first+offset]=pa|support.NX|7
                        self.allocations+=count;value=VA+first*PAGE;commit=True
        elif number==11:
            if address%PAGE or not length or length>MASK-PAGE+1:value=-22
            elif not VA<=address<VA+WINDOW or length>VA+WINDOW-address:value=-95
            else:
                first=(address-VA)//PAGE;count=(length+PAGE-1)//PAGE
                changed=[pa for pa in self.frames[first:first+count] if pa]
                if changed:
                    self.frames[first:first+count]=[0]*count
                    candidate[first:first+count]=[0]*count
                    self.frees+=len(changed);commit=True
        elif number==10:
            self.protect_calls+=1
            if row['rdx'] not in (0,1,2,3):value=-95
            elif address%PAGE:value=-22
            elif not length:self.empty_protect_successes+=1
            elif not VA<=address<VA+WINDOW:value=-95
            elif length>MASK-(PAGE-1):value=-12
            elif ((length+PAGE-1)//PAGE)*PAGE>MASK-address:value=-12
            else:
                first=(address-VA)//PAGE;requested=(length+PAGE-1)//PAGE
                while count<requested and first+count<64 and self.frames[first+count]:count+=1
                value=0 if count==requested else -12
                if count:
                    permissions=0 if row['rdx']==0 else 1 if row['rdx']==1 else 3
                    for index in range(first,first+count):
                        candidate[index]=(candidate[index]&~3)|support.NX|permissions
                    commit=True;self.protect_transactions+=1;self.protected_pages+=count
                    self.committed_prefix_errors+=int(value==-12)
            self.early_protect_errors+=int(value<0 and not commit)
        else:raise AssertionError(number)
        if commit:
            self.generation+=1;self.active^=1;self.tables[self.active]=candidate
            self.last=(value&MASK,number,first,count)
        else:assert self.official()==old,'early errno/no-op changes no official VM state'
        after=self.official()
        if number==10:
            assert self.frames==old_frames and self.contents==old_contents
            assert after['metadata']==old['metadata'] and after['state'][6:8]==old['state'][6:8]
        assert set(pa for pa in self.frames if pa).isdisjoint(self.initial_owners)
        self.history.append(dict(label=row['label'],number=number,result=value,
            generation=self.generation,active=self.active,live=after['state'][6],
            changed_physical_pages=changed,official_changed=commit,
            protected_prefix=count if number==10 and commit else 0,
            requested_protection=row['rdx'] if number==10 else None,
            committed_partial_protect_errno=number==10 and commit and value==-12,
            protection_preserves_all_metadata_owners_contents=number==10,
            active_permissions=[None if not pa else self.tables[self.active][i]&3
                for i,pa in enumerate(self.frames)],
            official_metadata_sha256=sha(after['metadata'])))
        return value&MASK

    def inspect(self,encoded):
        if encoded==0:return [0]*5
        kind=encoded&255;first=(encoded>>8)&255;count=(encoded>>16)&255;seed=(encoded>>24)&255
        assert kind in (1,2,3) and count and first+count<=64 and not encoded>>32
        pages=self.frames[first:first+count];assert all(pages)
        for index in range(first,first+count):
            flags=self.tables[self.active][index]&3
            assert flags&1,'normal program never reads an inaccessible page'
            if kind in (1,3):assert flags==3,'normal program only writes writable pages'
        zero_words=write_words=0
        if kind in (1,3):
            if kind==1:
                assert all(self.contents[pa]==bytes(PAGE) for pa in pages)
                zero_words=count*512
            write_words=count*512
            for i,pa in enumerate(pages):
                base=VA+(first+i)*PAGE;pattern=(seed*PATTERN_MULTIPLIER)&MASK
                self.contents[pa]=words(*(pattern^(base+j*8) for j in range(512)))
                self.tables[self.active][first+i]|=0x60
        for i,pa in enumerate(pages):
            base=VA+(first+i)*PAGE;pattern=(seed*PATTERN_MULTIPLIER)&MASK
            assert self.contents[pa]==words(*(pattern^(base+j*8) for j in range(512)))
            self.tables[self.active][first+i]|=0x20
        return [0,0,zero_words,write_words,count*512]


def user_program(output,frozen,variant):
    assert time.monotonic_ns()>frozen
    output=Path(output);output.mkdir()
    rows=plan(variant);nonce=secrets.randbits(64);token=secrets.randbits(64)|1
    data=secrets.token_bytes(256)
    packed=b''.join(words(*(row[name] for name in
        ('nr','rdi','rsi','rdx','r10','r8','r9','action'))) for row in rows)
    (output/'syscall-plan.bin').write_bytes(packed)
    source=f'''/* Independent disk input; no runtime completion service. */
.set USER_DATA,{support.DATA}
.set USER_RESULTS,{support.DATA+support.RESULT_OFFSET}
.set USER_SCRATCH,{support.DATA+support.SCRATCH_OFFSET}
.set USER_COUNTER,{support.DATA+support.COUNTER_OFFSET}
.set USER_DONE,{support.DATA+support.DONE_OFFSET}
.set USER_CHECKS,{support.DATA+OBSERVATIONS_AT}
.set USER_HASHES,{support.DATA+support.HASH_OFFSET}
.set COPY_BASE,{support.COPY}
.set ANON_BASE,{VA}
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
    leaq user_plan(%rip),%rcx
    addq %rax,%rcx
    movq 8(%rcx),%rdi
    movq 16(%rcx),%rsi
    movq 24(%rcx),%rdx
    movq 32(%rcx),%r10
    movq 40(%rcx),%r8
    movq 48(%rcx),%r9
    movq 0(%rcx),%rax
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
    movq %r15,USER_SCRATCH+0
    movq %r14,USER_SCRATCH+8
    movq %r13,USER_SCRATCH+16
    movq %r12,USER_SCRATCH+24
    movq %r11,USER_SCRATCH+32
    movq %r10,USER_SCRATCH+40
    movq %r9,USER_SCRATCH+48
    movq %r8,USER_SCRATCH+56
    movq %rbp,USER_SCRATCH+64
    movq %rdi,USER_SCRATCH+72
    movq %rsi,USER_SCRATCH+80
    movq %rdx,USER_SCRATCH+88
    movq %rcx,USER_SCRATCH+96
    movq %rbx,USER_SCRATCH+104
    movq %rax,USER_SCRATCH+112
    movq %rsp,USER_SCRATCH+120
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
    movl $COPY_BASE,%esi
    movl $512,%ecx
.Lcopy_hash:
    rolq $7,%rax
    xorq (%rsi),%rax
    addq $8,%rsi
    loop .Lcopy_hash
    movq USER_COUNTER,%rdi
    movq %rax,USER_HASHES(,%rdi,8)
    movq %rdi,%rax
    shlq $6,%rax
    leaq user_plan(%rip),%rdx
    movq 56(%rdx,%rax),%rbx
    testq %rbx,%rbx
    jz .Lchecked
    imulq $40,%rdi,%r15
    addq $USER_CHECKS,%r15
    movq %rbx,%r13
    shrq $8,%r13
    andq $255,%r13
    shlq $12,%r13
    addq $ANON_BASE,%r13
    movq %rbx,%r14
    shrq $16,%r14
    andq $255,%r14
    shlq $9,%r14
    movq %rbx,%r12
    shrq $24,%r12
    andq $255,%r12
    movabsq ${PATTERN_MULTIPLIER},%rax
    imulq %rax,%r12
    andl $255,%ebx
    cmpl $3,%ebx
    je .Lwrite_prepare
    cmpl $1,%ebx
    jne .Lpattern_read
    movq %r13,%rsi
    movq %r14,%rcx
    xorq %r8,%r8
    xorq %r9,%r9
.Lzero_read:
    orq (%rsi),%r8
    addq $8,%rsi
    incq %r9
    loop .Lzero_read
    movq %r8,0(%r15)
    movq %r9,16(%r15)
.Lwrite_prepare:
    movq %r13,%rsi
    movq %r14,%rcx
    xorq %r9,%r9
.Lpattern_write:
    movq %r12,%rax
    xorq %rsi,%rax
    movq %rax,(%rsi)
    addq $8,%rsi
    incq %r9
    loop .Lpattern_write
    movq %r9,24(%r15)
.Lpattern_read:
    movq %r13,%rsi
    movq %r14,%rcx
    xorq %r8,%r8
    xorq %r9,%r9
.Lpattern_compare:
    movq %r12,%rax
    xorq %rsi,%rax
    xorq (%rsi),%rax
    orq %rax,%r8
    addq $8,%rsi
    incq %r9
    loop .Lpattern_compare
    movq %r8,8(%r15)
    movq %r9,32(%r15)
.Lchecked:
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
.error "anonymous plan row size"
.endif
.section .note.GNU-stack,"",@progbits
'''
    source_path,obj,linked=output/'user.S',output/'user.o',output/'user-linked.elf'
    source_path.write_text(source);commands=[]
    fixture_tools.command(output,'assemble-user',['as','--64','-I',output,'-o',obj,source_path],commands)
    entry_offset=0x100 if variant=='a' else 0x180;entry=support.CODE+entry_offset
    fixture_tools.command(output,'link-user',['ld','-nostdlib','-z','noexecstack',
        '-Ttext='+hex(entry),'--entry=_start','-o',linked,obj],commands)
    fixture_tools.command(output,'disassemble-user',['objdump','-dr',linked],commands)
    parsed=support.elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    names=('_start','user_page','user_syscall','user_return','user_pause','user_pause_end')
    symbols={name:parsed['symbols'][name]['value'] for name in names}
    assert symbols['_start']==symbols['user_page']==entry and entry_offset+len(code)<=PAGE
    assert code[symbols['user_syscall']-entry:symbols['user_return']-entry]==b'\x0f\x05'
    assert code[symbols['user_pause']-entry:symbols['user_pause']-entry+2]==b'\xf3\x90'
    image=bytearray(4352);image[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',image,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',image,64,1,5,0,support.CODE,support.CODE,entry_offset+len(code),PAGE,PAGE)
    struct.pack_into('<IIQQQQQQ',image,120,1,6,PAGE,support.DATA,support.DATA,256,support.DATA_BYTES,PAGE)
    image[entry_offset:entry_offset+len(code)]=code;image[PAGE:]=data
    assert support.disk.elf_oracle.reference(bytes(image))==0
    path=output/'init.elf';path.write_bytes(image)
    digest=nonce
    for value, in struct.iter_unpack('<Q',data):
        digest=((digest<<7)|(digest>>57))&MASK;digest^=value
    digest^=entry
    result=dict(path=str(path),bytes=len(image),sha256=sha(bytes(image)),variant=variant,
        entry=entry,entry_offset=entry_offset,symbols=symbols,nonce=nonce,token=token,
        expected_hash=digest,actual_syscall_goal=len(rows),plan=rows,
        data_sha256=sha(data),code_sha256=sha(code),code_bytes=len(code),code_file_bytes=entry_offset+len(code),
        source=support.identity(source_path),object=support.identity(obj),linked=support.identity(linked),
        syscall_plan=support.identity(output/'syscall-plan.bin'),commands=commands,
        created_monotonic_ns=time.monotonic_ns(),frozen_monotonic_ns=frozen,
        bad_magic=False,elf_kind=2,initial_rsp=support.USER_RSP,initial_argc=1,
        initial_argv0='/bin/init',initial_argv0_address=support.STACK+4032,
        completion='user-owned pause loop; external read-only QMP observation',
        memory_observation_record_bytes=OBSERVATION_BYTES,all_words_per_page=512,
        zero_test='bitwise OR of every qword, not a checksum',
        pattern_test='OR of exact qword mismatches after full-page stores')
    support.write_json(output/'program.json',result);return result


def expected(fixture,initial,claimed):
    program=fixture['program'];vm=VirtualMemory(initial,claimed)
    contents=[Path(fixture['files'][name]['payload_path']).read_bytes()
        for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    vfs=support.host.imported_model(*contents);canonical=support.host.canonical(vfs)
    namespace=support.host.namespace();packet=bytes(224);arena=bytes(4192)
    rip=program['symbols']['user_return'];rows=[]
    for index,call in enumerate(program['plan']):
        registers=dict(support.raw.SEEDS,rax=call['nr'],rdi=call['rdi'],rsi=call['rsi'],
            rdx=call['rdx'],r10=call['r10'],r8=call['r8'],r9=call['r9'],
            rcx=rip,r11=0x202,rsp=support.USER_RSP)
        before=words(*(registers[name] for name in support.raw.RAW_ORDER),
            rip,0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[name] for name in support.raw.SAVED_ORDER))
        copy=bytearray(bytes([call['fill']])*PAGE)
        copy[32:40]=b'alpha\0\0\0';copy[64:72]=b'beta\0\0\0\0'
        number=call['nr']&0xffffffff
        if number in (9,10,11):value=vm.call(call)
        elif number==39:value=1
        else:
            assert number in (0,2,3)
            value,packet,arena,canonical=support.unified.model_result(
                vfs,saved+namespace,bytes(copy)+arena[4096:],canonical)
            copy=bytearray(arena[:4096])
        observed=vm.inspect(call['action'])
        after=dict(registers,rax=value)
        returned=words(*(after[name] for name in support.raw.RAW_ORDER),
            support.USER_RSP,0x202,0x43,0x3b,0x3b)
        rows.append(dict(index=index,label=call['label'],number=number,full_number=call['nr'],
            result=value,signed_result=support.host.signed(value),registers=returned,saved=saved,
            frame=before[:112]+words(value)+before[120:],copy=bytes(copy),checks=observed,
            copy_hash=support.page_digest(bytes(copy),index)))
    assert not any(vm.frames) and vm.allocations==vm.frees and vm.rezeroed_dirty_pages>=6
    assert vm.metadata()==claimed['metadata']
    assert all(row[1] is None for row in vfs.fds+vfs.ofds)
    final=rows[-1]
    context=namespace+packet+arena+canonical+final['saved']+words(1,final['result'])+bytes(32)
    assert len(context)==13712
    return dict(rows=rows,vm=vm,anonymous=vm.official(),context=context,canonical=canonical)


def observe(output,built,fixture,machine,module=None):
    output=Path(output);symbols=built['physical_binding']['symbols'];start=symbols['__kernel_start']
    memory=Path(machine['dumps']['kernel-memory']['file']['path']).read_bytes()
    for row in machine['dumps'].values():
        data=Path(row['file']['path']).read_bytes()
        assert len(data)==row['bytes'] and sha(data)==row['file']['sha256']
    def at(address,size):
        assert start<=address and address+size<=start+len(memory)
        return memory[address-start:address-start+size]
    def get(name,size):return at(symbols[name],size)
    def external(name,address,size):
        row=machine['dumps'][name];data=Path(row['file']['path']).read_bytes();offset=address-row['address']
        assert 0<=offset and offset+size<=len(data)
        return data[offset:offset+size]
    compare=support.compare;program=fixture['program'];image=Path(program['path']).read_bytes()
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    handoff=support.handoff(low,extra,get('boot_request',32),get('boot_work',16384))
    assert handoff['result']==0
    loader=pmm_observer.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm_observer.expected_user_memory(loader,symbols)
    wanted=expected(fixture,initial,claimed);rows=wanted['rows'];last=rows[-1];vm=wanted['vm']
    # The end-empty boundary permits the existing independent six-frame PMM
    # observation to compare all bytes without accepting extra anonymous bits.
    pmm=pmm_observer.observe_pmm(get,symbols,low,extra,True)
    assert pmm['physical_pages']==claimed['physical_pages']
    compare(get('pmm_metadata',4096),wanted['anonymous']['metadata'],'complete final independent PMM image')
    mapping,paging=support.observe_paging(get,symbols,built['physical_binding'],True,machine['cpu'],
        physical_pages=claimed['physical_pages'],claim_receipt=claimed['receipt'],
        loader_alias_retired=True,anonymous_initialized=True,anonymous_expected=wanted['anonymous'])
    anonymous=paging['anonymous_memory']
    assert anonymous['live_pages']==0 and anonymous['generation']==vm.generation
    assert anonymous['published_transitions']==vm.generation-1
    retirement=support.observe_loader_alias_retire(get,symbols,machine['cpu'],calls=1,retired=True)
    diagnostic=[0]*32
    diagnostic[0]=MAGIC('HDKINIT1');diagnostic[1]=1;diagnostic[2]=11
    diagnostic[4]=diagnostic[5]=len(rows);diagnostic[6]=diagnostic[7]=1
    diagnostic[8]=2;diagnostic[9]=1;diagnostic[10]=diagnostic[11]=5
    diagnostic[12]=diagnostic[13]=1;diagnostic[14]=last['result']
    diagnostic[16]=diagnostic[18]=1;diagnostic[20]=len(image)
    diagnostic[21]=program['entry'];diagnostic[22]=support.USER_RSP
    diagnostic[23]=symbols['syscall_top']-224
    diagnostic[24]=diagnostic[25]=symbols['syscall_top']-160;diagnostic[26]=5
    diagnostic[29]=symbols['boot_top'];diagnostic[30]=1
    compare(get('runtime_state',256),words(*diagnostic),'complete runtime diagnostics')
    compare(get('frame_bridge_context',13712),wanted['context'],'complete retained ordinary frame/VFS context')
    compare(get('process_state',32),bytes(32),'active process retained')
    compare(get('saved',128),last['saved'],'last complete saved syscall packet')
    compare(get('adapter_request',16),words(1,last['result']),'last full-width return adapter request')
    compare(get('captured_frame',8),words(symbols['syscall_top']-160),'last captured frame pointer')
    compare(at(symbols['syscall_top']-160,160),last['frame'],'complete last native raw frame')
    compare(get('user_first',4096),last['copy'],'complete final user copy window')
    compare(get('user_second',4096),bytes(4096),'copy neighbour retained')
    data=bytearray(support.DATA_BYTES);data[:256]=image[4096:4352]
    data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],
        support.CODE+64,0,program['token'])
    data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
    for row in rows:
        index=row['index'];begin=support.RESULT_OFFSET+index*160
        data[begin:begin+160]=row['registers']
        begin=OBSERVATIONS_AT+index*OBSERVATION_BYTES
        data[begin:begin+OBSERVATION_BYTES]=words(*row['checks'])
        begin=support.HASH_OFFSET+index*8;data[begin:begin+8]=words(row['copy_hash'])
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=last['registers']
    data[support.COUNTER_OFFSET:support.COUNTER_OFFSET+8]=words(len(rows))
    data[support.DONE_OFFSET:support.DONE_OFFSET+8]=words(program['token'])
    stack=bytearray(support.expected_stack(program['entry']));struct.pack_into('<Q',stack,3896,0x202)
    allocated=support.observe_allocated_user_memory(machine,pmm,
        expected_stack=stack,expected_code=image[:4096],expected_data=data)
    compare(get('load_scratch',64),bytes(64),'native ELF scratch')
    compare(get('plan_status',40),bytes(40),'five native plan results')
    compare(get('fill_status',40),bytes(40),'five native fill results')
    plans=words(0,program['code_file_bytes'],4096,0,0)+b''.join(
        words(4096,256,support.DATA_BYTES,0,i) for i in range(4))
    compare(get('load_plans',200),plans,'complete five native page plans')
    compare(get('load_reply',32),words(program['entry'],64,56,2),'native ELF admission metadata')
    compare(get('fill_receipts',80),(b'\xa5'+bytes(15))*5,'native ELF fill receipts')
    compare(get('elf_envelope',support.ELF_MAX+40),
        plans[-40:]+image+bytes(support.ELF_MAX-len(image)),'whole retained ELF envelope')
    compare(get('file_stat',48),words(*fixture['metadata']['/bin/init']),'disk init stat')
    user_context=support.observe_user_context(get,symbols,program,True)
    elf_pages=support.observe_elf_pages(get,program,True)
    descriptors=support.observe_descriptors(get,symbols,True)
    activation=support.observe_activation(get,symbols,machine['cpu'])
    reload=support.observe_cr3_reload(get,symbols,True,machine['cpu'])
    pic=support.observe_pic_mask(get,symbols,True,machine)
    timer=support.observe_timer(get,symbols,True,cpu=machine['cpu'])
    stop=support.observe_stop_report(get,False)
    boot=Path(built['executable']['image']['path']).read_bytes();readonly=0
    for segment in support.elf(boot)['segments']:
        if segment['type']==1 and segment['flags']==5:
            compare(at(segment['physical'],segment['file_bytes']),
                boot[segment['offset']:segment['offset']+segment['file_bytes']],
                'complete immutable runtime code and readonly data')
            readonly+=segment['file_bytes']
    disk=Path(fixture['image']).read_bytes()
    compare(external('snapshot-reservation',support.IMAGE,support.IMAGE_BYTES),disk,
        'complete retained disk snapshot')
    device=dict(zip(support.disk.block.CONTEXT_FIELDS,
        struct.unpack('<32Q',external('context-reservation',support.CTX,256))))
    assert device['submissions']==device['completions']==8192
    assert device['phase']==1 and device['queue_pfn']==support.DMA>>12
    assert device['failure_code']==0 and device['last_result']==1
    assert device['request_sector']==8191 and device['device_status']==7
    support.disk.block.dma_expected(external('dma-reservation',support.DMA,0x9000),
        dict(ordinal=8192,operation=1,sector=8191,payload=disk[-512:]),[513]*1024, dma_base=support.DMA)
    module_rows=[]
    if module is not None:
        assert len(handoff['modules'])==1
        loaded=Path(machine['dumps']['module-0']['file']['path']).read_bytes()
        compare(loaded,Path(module).read_bytes(),'complete loader module retained')
        module_rows.append(dict(**handoff['modules'][0],sha256=sha(loaded)))
    else:assert not handoff['modules']
    cpu=machine['cpu']
    assert machine['stopped_reason']=='user-owned-pause-loop'
    assert (cpu['cpl'],cpu['cs'],cpu['ss'],cpu['gs'],cpu['rsp'],cpu['hlt'],cpu['efer'])==(
        3,0x43,0x3b,0x3b,support.USER_RSP,0,0xd01)
    assert cpu['cr3']==symbols['pml4'] and cpu['cr2']==0 and not cpu['smm']
    assert cpu['cr0']&0x80010001==0x80010001 and cpu['cr4']&0x20
    assert not cpu['cr4']&0x211000 and cpu['rfl']&0x200 and not cpu['rfl']&0x400
    assert program['symbols']['user_pause']<=cpu['rip']<program['symbols']['user_pause_end']
    assert cpu['rax']==program['token'] and (output/'debug.log').read_bytes()==b''
    summaries=[dict(index=row['index'],label=row['label'],number=row['number'],
        full_number=row['full_number'],result=row['signed_result'],registers_hex=row['registers'].hex(),
        zero_or=row['checks'][0],pattern_mismatch_or=row['checks'][1],
        zero_qwords=row['checks'][2],written_qwords=row['checks'][3],pattern_qwords=row['checks'][4],
        copy_window_digest=row['copy_hash']) for row in rows]
    support.write_json(output/'expected-calls.json',summaries)
    support.write_json(output/'expected-vm.json',dict(
        state=wanted['anonymous']['state'],book=wanted['anonymous']['book'],
        tables=wanted['anonymous']['tables'],metadata_hex=wanted['anonymous']['metadata'].hex(),
        actual_loader_rows=loader['rows'],actual_loader_modules=loader['modules'],
        initial_physical_frames=claimed['physical_pages'],transactions=vm.history))
    result=dict(status='PASS',actual_syscalls=len(rows),completed_returns=len(rows),
        vm_syscalls=sum(row['number'] in (9,10,11) for row in rows),
        mprotect_calls=vm.protect_calls,protection_transactions=vm.protect_transactions,
        protected_pages=vm.protected_pages,committed_prefix_enomem=vm.committed_prefix_errors,
        early_protect_errors=vm.early_protect_errors,empty_protect_successes=vm.empty_protect_successes,
        mmap_calls=sum(row['number']==9 for row in rows),munmap_calls=sum(row['number']==11 for row in rows),
        errno_returns=sum(row['signed_result']<0 for row in rows),
        errno_counts=dict(collections.Counter(str(row['signed_result']) for row in rows if row['signed_result']<0)),
        low32_number_calls=sum(row['full_number']!=row['number'] for row in rows),
        getpid_calls=sum(row['number']==39 for row in rows),
        vfs_calls=sum(row['number'] in (0,2,3) for row in rows),
        published_transitions=vm.generation-1,anonymous_allocations=vm.allocations,
        anonymous_frees=vm.frees,anonymous_final_live_pages=0,
        independently_predicted_dirty_pages_rezeroed=vm.rezeroed_dirty_pages,
        full_pages_zero_checked=sum(row['checks'][2] for row in rows)//512,
        full_pages_pattern_written=sum(row['checks'][3] for row in rows)//512,
        full_pages_pattern_checked=sum(row['checks'][4] for row in rows)//512,
        exact_zero_qwords_read=sum(row['checks'][2] for row in rows),
        exact_pattern_qwords_compared=sum(row['checks'][4] for row in rows),
        non_cancelling_bitwise_or_zero_and_mismatch_checks=True,
        full_return_register_bytes_compared=160*len(rows),
        whole_user_frames_bytes_compared=24576,whole_vm_publication_bytes_compared=128+544+8192+4096,
        complete_runtime_state_bytes_compared=256,whole_vfs_context_bytes_compared=13712,
        immutable_runtime_bytes_compared=readonly,whole_disk_snapshot_bytes_compared=support.IMAGE_BYTES,
        initial_six_frames_retained=True,physical_allocations_from_loader_model=True,
        physical_expectations_from_native_results=False,final_metadata_equals_initial_six_frame_claim=True,
        final_active_anonymous_table_empty=True,both_anonymous_tables_compared=True,
        intermediate_kernel_roots_observed=False,private_vm_scratch_compared=False,
        protection_expectations_from_independent_request_history=True,
        nonpresent_owned_ad_from_normal_access_history=True,
        hardware_permission_faults_executed=0,permission_fault_recovery_qualified=False,
        final_inactive_permission_counts=dict(collections.Counter(
            'empty' if not value else 'none' if value&3==0 else 'read' if value&3==1 else 'read-write'
            for value in wanted['anonymous']['tables'][vm.active^1][:64])),
        memory_admission=handoff,native_pmm=pmm,anonymous=anonymous,physical_mapping=mapping,
        native_user_paging=paging,native_loader_alias_retire=retirement,
        native_user_context=user_context,native_elf_pages=elf_pages,allocated_user_memory=allocated,
        descriptor_tables=descriptors,native_descriptor_activation=activation,
        native_cr3_reload=reload,native_pic_mask=pic,native_timer=timer,native_stop_report=stop,
        modules=module_rows,live_guest_memory_modified=False,full_linux_acceptance='HOLD')
    support.write_json(output/'observations.json',result);return result


def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',report)
    try:
        program=user_program(output/'program',frozen,case['variant'])
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen)
        before=Path(fixture['image']).read_bytes();module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        report.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(before),program_created_after_runtime_and_observer_freeze=True)
        save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,
            fixture,module=module,timeout=300)
        report['machine']=machine;save()
        observations=observe(output,built,fixture,machine,module)
        after=Path(fixture['image']).read_bytes();assert after==before
        image=Path(program['path']).read_bytes()
        assert len(image)==program['bytes'] and sha(image)==program['sha256']
        for name in ('source','object','linked','syscall_plan'):
            assert support.identity(program[name]['path'])==program[name]
        if module is not None:assert support.identity(module)==report['module']
        report.update(status='PASS',observations=observations,disk_unchanged=True,
            disk_after_sha256=sha(after),backing_disk_bytes_compared=len(before),
            external_qmp_quit=True,guest_memory_or_register_mutation=False)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--smoke',action='store_true',help='Development-only PC first workload')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    assert built['native']['linked_object_count']==support.runtime.profile(built).NATIVE_OBJECT_COUNT
    assert built['native']['preserved_vm_runtime_native']['linked_object_count']==64
    assert built['native_anonymous_binding']
    assert built['anonymous_virtual_window']==[VA,VA+WINDOW]
    assert 'native_disk_init_vm_frame' in built['native']['vm_frame']['exports']
    assert built['native']['vm_frame']['binding']['contract']['vm_numbers']==[9,10,11]
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-mprotect-runtime-qualification.v1',status='FAIL',
        output=str(output),runtime_report=support.identity(args.runtime_report),
        runtime_image=built['executable']['image'],runtime_qualified=False,
        bounded_nx_mprotect_lifecycle_qualified=False,development_filtered=args.smoke,
        one_runtime_image_for_all_cases=True,source_inputs={},tools={},results=[],
        user_program_is_normal_disk_input=True,live_guest_memory_modified=False,
        external_readonly_qmp_observation=True,privileged_host_executions=0,
        runtime_test_oracle=False,runtime_syscall_quota=False,
        full_linux_acceptance='HOLD',general_dynamic_vm_qualified=False,
        scheduler_or_smp_qualified=False,brk_or_fork_qualified=False,executable_protection_qualified=False,
        hardware_permission_faults_executed=0,permission_fault_recovery_qualified=False,
        initial_six_frame_release_qualified=False,active_owner_qmp_snapshot_qualified=False)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in ordinary.source_paths()}
        assert str(Path(__file__).resolve().relative_to(ROOT)) in sources
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),
            qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):
            tools[name]=support.identity(fixture_tools.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode()
        assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,
            all_inputs_frozen_monotonic_ns=frozen,program_generation_after_input_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(
            report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],external_native_artifacts_must_accompany_capsule=True))
        save()
        cases=[dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',
            ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
            module_bytes=0 if variant=='a' else 1024)
            for board in ('pc','q35') for variant in ('a','b')]
        if args.smoke:cases=cases[:1]
        for case in cases:
            report['results'].append(run_case(output/case['name'],case,args,built,frozen));save()
        ordinary.verify_inputs(report)
        observations=[row['observations'] for row in report['results']]
        assert len({row['runtime_image']['sha256'] for row in report['results']})==1
        if not args.smoke:
            assert {(row['case']['board'],row['case']['variant']) for row in report['results']}=={
                (board,variant) for board in ('pc','q35') for variant in ('a','b')}
        totals={name:sum(row[name] for row in observations) for name in (
            'actual_syscalls','completed_returns','vm_syscalls','mmap_calls','munmap_calls',
            'mprotect_calls','protection_transactions','protected_pages','committed_prefix_enomem',
            'early_protect_errors','empty_protect_successes',
            'errno_returns','low32_number_calls','getpid_calls','vfs_calls','published_transitions',
            'anonymous_allocations','anonymous_frees','full_pages_zero_checked',
            'full_pages_pattern_written','full_pages_pattern_checked',
            'independently_predicted_dirty_pages_rezeroed','exact_zero_qwords_read',
            'exact_pattern_qwords_compared','full_return_register_bytes_compared',
            'whole_user_frames_bytes_compared','whole_vm_publication_bytes_compared')}
        assert totals['anonymous_allocations']==totals['anonymous_frees']==totals['full_pages_zero_checked']
        report.update(status='PASS',runtime_qualified=not args.smoke,
            bounded_nx_mprotect_lifecycle_qualified=not args.smoke,boots=len(observations),
            **totals,all_anonymous_pages_released=True,initial_six_frames_retained=True,
            both_page_tables_and_complete_publication_roots_compared=True,
            all_sources_tools_runtime_and_disk_inputs_reread=True,
            artifact_manifest=artifact_manifest(output))
        ordinary.verify_inputs(report)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],boots=report.get('boots'),
        actual_syscalls=report.get('actual_syscalls'),anonymous_allocations=report.get('anonymous_allocations'),
        anonymous_frees=report.get('anonymous_frees'),
        qualified=report['bounded_nx_mprotect_lifecycle_qualified'],report=str(output/'report.json'))))


if __name__=='__main__':main()


