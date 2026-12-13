#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary disk programs exercising owned RWF vectors and current-offset mode."""
import copy
from pathlib import Path
import disk_init_owned_piov_runtime_support as prior
import disk_init_owned_iovec_runtime_support as shared
import disk_init_owned_stat_runtime_support as common
import disk_init_runtime_support as support
import disk_init_owned_iovec_model as vectors

PAGE,ANON,MASK,HIGH=shared.PAGE,shared.ANON,shared.MASK,shared.HIGH
ROOT,words,sha=shared.ROOT,shared.words,shared.sha
PRIVATE_REQUEST,PLANNER_REQUEST,PLAN=shared.PRIVATE_REQUEST,shared.PLANNER_REQUEST,shared.PLAN
PATH_REQUEST,PATH_PLAN=shared.PATH_REQUEST,shared.PATH_PLAN
STAT_BYTES,GUARD,SNAPSHOT_BYTES=shared.STAT_BYTES,shared.GUARD,shared.SNAPSHOT_BYTES
layout,Memory,vector_call,expected=shared.layout,shared.Memory,shared.vector_call,shared.expected


def plan(variant):
    rows=[];slot=0
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,snapshot=0,wanted=None,**extra):
        nonlocal slot
        current=slot if snapshot else 0
        if snapshot:slot+=1
        row=dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=(snapshot<<16)|(current<<24),
            fill_count=0,snapshot_count=snapshot,snapshot_slot=current,guard_bytes=GUARD,**extra)
        if wanted is not None:row['expected_result']=wanted
        rows.append(row);return row
    def v(label,nr,table,entries=None,*,offset=0,rwf=0,fd=0,count=None,seed=True,
          high_argument=0xfedcba9876543210,high=False,snapshot=0,wanted=None):
        entries=[] if entries is None else entries
        row=add(label,HIGH|nr if high else nr,fd,table,len(entries) if count is None else count,
            offset,high_argument,rwf,snapshot=snapshot,wanted=wanted)
        if seed:
            assert 1<=len(entries)<=2
            row['seed_vectors']=[list(e) for e in entries]
            flat=[n for entry in entries for n in entry]+[0]*(4-2*len(entries))
            row['seed_record']=[len(entries),*flat]
        return row
    def seek(label,fd,offset=0,whence=0,wanted=None):add(label,8,fd,offset,whence,wanted=wanted)
    def flags(label,fd,wanted):add(label,72,fd,3,wanted=wanted)
    def mmap(n):add('map-'+str(n),9,0,n*PAGE,3,0x22,MASK)
    def unmap(first,n):add('unmap-'+str(first)+'-'+str(n),11,ANON+first*PAGE,n*PAGE,wanted=0)
    def fill(address,count):add('seed-data-'+hex(address),39,0,address,count,wanted=1,seed_fill=count)
    if variant in ('a','c'):
        rows=copy.deepcopy(prior.plan(variant))
        for row in rows:
            if row['nr']&0xffffffff in (295,296):
                row['nr']+=32;row['r9']=(1<<32)|0x100
                row['label']='rwf-'+row['label']
        if variant=='c':
            next(row for row in rows if row['label']=='rwf-preadv-all-1024-zero')['r9']=0x230
        if variant=='a':
            tail=rows[-3:];del rows[-3:]
            table=ANON+3*PAGE+256;data=ANON+3*PAGE+128
            v('current-read-updates-shared-description',327,table,[(data+1024,8)],offset=MASK,rwf=0x107,wanted=8)
            seek('shared-cursor-after-current-read',1,0,1,wanted=45)
            v('current-write-updates-shared-description',328,table,[(data,5)],offset=MASK,rwf=0x20,wanted=5)
            seek('shared-cursor-after-current-write',1,0,1,wanted=50)
            flags('per-call-noappend-does-not-persist',0,32770)
            rows.extend(tail)
        return rows
    add('open-alpha-rw',2,support.COPY+32,2|(512 if variant=='d' else 0),wanted=0)
    if variant=='b':
        mmap(2);table=ANON+128;data=ANON+PAGE+128
        v('negative-full-offset-low-word-positive',327,table,[(data,3)],offset=0xffffffff00000001,rwf=0x200,wanted=-22)
        v('negative-before-fd-count-and-flags',328,MASK,fd=7,count=1025,seed=False,offset=MASK-1,rwf=0x230,wanted=-22)
        v('zero-count-skips-unknown-flags',327,MASK,count=0,seed=False,offset=MASK,rwf=0x230,wanted=0)
        v('zero-total-skips-conflicting-flags',328,table,[(vectors.USER_MAX,0)],offset=vectors.SIGNED_MAX,rwf=0x30,wanted=0)
        v('unknown-before-conflicting-flags',327,table,[(data,3)],offset=0,rwf=0x230,wanted=-95)
        v('conflicting-before-nowait',328,table,count=1,seed=False,rwf=0x38,wanted=-22)
        for bit in (8,64,128):v('unsupported-ram-bit-'+str(bit),327,table,count=1,seed=False,rwf=bit,wanted=-95)
        v('nosignal-and-high-flags',327,table,count=1,seed=False,offset=3,rwf=HIGH|0x100,high=True,wanted=3)
        v('hipri-dsync-sync',328,table,count=1,seed=False,offset=7,rwf=7,wanted=3)
        v('read-eof-still-checks-flags',327,table,count=1,seed=False,offset=PAGE,rwf=0x200,wanted=-95)
        v('full-width-offset-is-eof',327,table,count=1,seed=False,offset=1<<32,wanted=0)
        v('low-word-minus-one-is-explicit',327,table,count=1,seed=False,offset=0xffffffff,wanted=0)
        v('selected-total-overflow-before-flags',328,table,count=1,seed=False,offset=vectors.SIGNED_MAX-1,rwf=0x200,wanted=-22)
        v('table-fault-before-flags',327,MASK,count=1,seed=False,rwf=0x200,wanted=-14)
        v('negative-length-before-flags',327,table,[(0,1<<63)],rwf=0x200,wanted=-22)
        v('multi-original-range-before-flags',327,table,[(data,vectors.SIGNED_MAX),(0,0)],rwf=0x200,wanted=-14)
        v('single-huge-length-clamp',327,table,[(ANON+PAGE,vectors.SIGNED_MAX)],rwf=0x100)
        v('fd-before-zero-and-flags',327,MASK,fd=7,count=0,seed=False,rwf=0x200,wanted=-9)
        add('open-beta-readonly',2,support.COPY+64,0,wanted=1)
        v('mode-before-table-and-flags',328,MASK,fd=1,count=1025,seed=False,rwf=0x30,wanted=-9)
        seek('set-near-limit-cursor',0,vectors.SIGNED_MAX-1,wanted=vectors.SIGNED_MAX-1)
        v('current-overflow-before-flags',327,table,[(data,3)],offset=MASK,rwf=0x200,wanted=-22)
        v('current-zero-skips-flags',327,MASK,count=0,seed=False,offset=MASK,rwf=0x230,wanted=0)
        flags('persistent-status-unchanged',0,32770)
        add('close-all-descriptors',436,0,7,wanted=0);unmap(0,2)
    elif variant=='d':
        add('duplicate-alpha',32,0,wanted=1);seek('set-shared-cursor',0,37,wanted=37)
        mmap(3);table=ANON+128;data=ANON+2*PAGE+128;missing=ANON+5*PAGE
        fill(data,96)
        v('explicit-zero-prefix-sparse',328,table,[(missing,8)],offset=64,wanted=-14)
        seek('shared-cursor-after-zero-prefix',1,0,1,wanted=37)
        v('read-zero-filled-gap',327,table,[(data+128,64)],offset=0,wanted=64)
        v('explicit-positive-prefix-sparse',328,table,[(data,3),(missing,8)],offset=80,wanted=3)
        v('read-sparse-result',327,table,[(data+128,96)],offset=0,wanted=83)
        add('open-alpha-append',2,support.COPY+32,2|1024,wanted=2)
        add('duplicate-append-description',32,2,wanted=3);seek('set-append-cursor',2,7,wanted=7)
        flags('persistent-append-before',2,33794)
        v('noappend-overrides-open-append',328,table,[(data,5),(data+5,7)],fd=2,offset=32,rwf=0x20,wanted=12)
        flags('persistent-append-after-noappend',3,33794)
        seek('explicit-noappend-keeps-cursor',3,0,1,wanted=7)
        v('append-overrides-plain-description',328,table,[(data,3)],offset=2,rwf=0x10,wanted=3)
        v('current-append-updates-shared-cursor',328,table,[(data,5)],fd=2,offset=MASK,rwf=0x10,wanted=5)
        seek('shared-cursor-after-current-append',3,0,1,wanted=91)
        v('explicit-noappend-sparse-first-fault',328,table,[(missing,8)],fd=2,offset=128,rwf=0x20,wanted=-14)
        seek('shared-cursor-after-explicit-fault',3,0,1,wanted=91)
        seek('set-current-sparse-position',2,144,wanted=144)
        v('current-noappend-sparse-first-fault',328,table,count=1,seed=False,fd=2,offset=MASK,rwf=0x20,wanted=-14)
        seek('shared-cursor-after-current-fault',3,0,1,wanted=144)
        v('read-all-sparse-zeroes',327,table,[(data+128,64)],offset=80,wanted=64)
        v('current-noappend-partial-prefix',328,table,[(data,3),(missing,8)],fd=2,offset=MASK,rwf=0x20,wanted=3)
        seek('shared-cursor-after-current-prefix',3,0,1,wanted=147)
        v('append-first-fault-does-not-move-cursor',328,table,[(missing,8)],fd=2,offset=MASK,rwf=0x10,wanted=-14)
        seek('shared-cursor-after-append-fault',3,0,1,wanted=147)
        flags('persistent-append-after-all-overrides',2,33794)
        add('close-all-descriptors',436,0,7,wanted=0);unmap(0,3)
    else:raise ValueError(variant)
    add('final-full-width-getpid',HIGH|39,wanted=1)
    assert len(rows)<=42 and support.RESULT_OFFSET+len(rows)*160<8192
    assert slot*SNAPSHOT_BYTES<3200
    return rows


PREPARE='''    movq 56(%rbx),%rax
    shrq $32,%rax
    testl %eax,%eax
    jz .Lpath_filled
    cmpl $65535,%eax
    je .Lpiov_fill
    decq %rax
    imulq $40,%rax,%rax
    leaq .Lpiov_seeds(%rip),%rsi
    addq %rax,%rsi
    movq 16(%rbx),%rdi
    movq (%rsi),%rcx
    cmpq $2,%rcx
    ja .Lpiov_bulk
    movq 8(%rsi),%rax
    movq %rax,(%rdi)
    movq 16(%rsi),%rax
    movq %rax,8(%rdi)
    cmpq $2,%rcx
    jne .Lpath_filled
    movq 24(%rsi),%rax
    movq %rax,16(%rdi)
    movq 32(%rsi),%rax
    movq %rax,24(%rdi)
    jmp .Lpath_filled
.Lpiov_bulk:
    shlq $1,%rcx
    xorl %eax,%eax
    rep stosq
    movq 8(%rsi),%rax
    movq %rax,-16(%rdi)
    movq 16(%rsi),%rax
    movq %rax,-8(%rdi)
    jmp .Lpath_filled
.Lpiov_fill:
    movq 16(%rbx),%rdi
    movq 24(%rbx),%rcx
    movq USER_COUNTER,%rax
    imulq $17,%rax,%rax
    addq $0x35,%rax
.Lpiov_fill_byte:
    movb %al,(%rdi)
    addb $29,%al
    incq %rdi
    loop .Lpiov_fill_byte
    jmp .Lpath_filled
.p2align 3
.Lpiov_seeds:
'''


def user_program(output,frozen,variant):
    rows=plan(variant);seeds=[]
    for row in rows:
        if row.get('seed_fill'):row['action']|=65535<<32
        elif 'seed_record' in row:
            seeds.append(row['seed_record']);row['action']|=len(seeds)<<32
    literals=''.join('    .quad '+','.join(str(value&MASK) for value in record)+'\n' for record in seeds)
    return common.user_program(output,frozen,variant,rows=rows,before_path=PREPARE+literals)
