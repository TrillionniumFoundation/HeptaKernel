#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary disk programs exercising owned explicit-offset vector requests."""
from pathlib import Path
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
    def v(label,nr,table,entries=None,*,offset=0,fd=0,count=None,seed=True,high=False,
          high_argument=0xfedcba9876543210,snapshot=0,wanted=None):
        entries=[] if entries is None else entries
        row=add(label,HIGH|nr if high else nr,fd,table,len(entries) if count is None else count,
            offset,high_argument,0x1728394a5b6c7d8e,snapshot=snapshot,wanted=wanted)
        if seed:
            assert 1<=len(entries)<=2
            row['seed_vectors']=[list(e) for e in entries]
            flat=[n for entry in entries for n in entry]+[0]*(4-2*len(entries))
            row['seed_record']=[len(entries),*flat]
        return row
    def bulk(label,nr,table,count,last=(0,0),*,offset=0,wanted=None):
        row=add(label,nr,0,table,count,offset,0xabcdef9876543210,0,wanted=wanted)
        row['seed_vectors']=[[0,0]]*(count-1)+[list(last)]
        row['seed_record']=[count,*last,0,0];return row
    def fill(address,count):add('seed-data-'+hex(address),39,0,address,count,wanted=1,seed_fill=count)
    def seek(label,fd,offset=0,whence=0,wanted=None):add(label,8,fd,offset,whence,wanted=wanted)
    def mmap(n):add('map-'+str(n),9,0,n*PAGE,3,0x22,MASK)
    def unmap(first,n):add('unmap-'+str(first)+'-'+str(n),11,ANON+first*PAGE,n*PAGE,wanted=0)
    def protect(first,n,rights):add('protect-'+str(first)+'-'+str(n)+'-'+str(rights),10,ANON+first*PAGE,n*PAGE,rights,wanted=0)
    initial=support.DATA+8192+512;itable=support.DATA+12288+17
    add('open-alpha-rw',2,support.COPY+32,2|(512 if variant=='d' else 0),wanted=0)
    if variant=='a':
        add('duplicate-alpha',32,0,wanted=1);seek('set-shared-cursor',0,37,wanted=37)
        fill(initial,256)
        v('pwritev-mixed-initial-legacy',296,itable,[(initial,13),(support.COPY+128,7)],offset=7,wanted=20,high=True,snapshot=48)
        seek('shared-cursor-after-first-pwritev',1,0,1,wanted=37)
        v('preadv-cross-initial-table',295,support.DATA+12288-7,[(initial+512,3),(support.STACK+3300,17)],offset=7,wanted=20,snapshot=48)
        seek('shared-cursor-after-first-preadv',0,0,1,wanted=37)
        mmap(3);unmap(1,1);mmap(2)
        edge=ANON+4*PAGE;table=ANON+3*PAGE+256;data=ANON+3*PAGE+128
        fill(data,96)
        v('pwritev-noncontiguous-table',296,edge-11,[(initial,17),(data,31)],offset=256,wanted=48,snapshot=48)
        v('preadv-overwrites-imported-table',295,edge-11,[(edge-7,31),(initial+640,9)],offset=111,wanted=40,snapshot=48)
        seek('shared-cursor-after-alias',1,0,1,wanted=37)
        v('seed-cross-page-data',295,table,[(edge-7,31)],offset=37,wanted=31)
        protect(4,1,1)
        v('preadv-prefix-before-readonly',295,table,count=1,seed=False,offset=0,wanted=7)
        v('pwritev-reads-readonly',296,table,count=1,seed=False,offset=64,wanted=31)
        protect(3,1,1)
        v('preadv-first-byte-readonly',295,table,count=1,seed=False,offset=0,wanted=-14)
        v('pwritev-readonly-table-and-data',296,table,count=1,seed=False,offset=96,wanted=31)
        seek('shared-cursor-after-partial-and-fault',1,0,1,wanted=37)
        protect(3,2,3)
        v('pwritev-legacy-table-owned-data',296,support.COPY+512,[(data,7),(support.COPY+800,13)],offset=100,wanted=20)
        add('close-all-descriptors',436,0,7,wanted=0);unmap(0,5)
    elif variant=='b':
        seek('set-shared-cursor',0,37,wanted=37);mmap(2);table=ANON+128;data=ANON+PAGE+128
        v('negative-offset-before-valid-input',295,table,[(data,3)],offset=MASK,wanted=-22)
        v('negative-offset-before-fd-and-count',296,MASK,fd=7,count=1025,seed=False,offset=MASK,wanted=-22)
        v('negative-offset-before-zero-count',295,MASK,count=0,seed=False,offset=1<<63,wanted=-22)
        add('open-beta-readonly',2,support.COPY+64,0,wanted=1)
        v('negative-offset-before-wrong-mode',296,MASK,fd=1,count=1025,seed=False,offset=MASK,wanted=-22)
        v('mode-before-count-and-table',296,MASK,fd=1,count=1025,seed=False,offset=0,wanted=-9)
        v('fd-before-zero-count',295,MASK,fd=7,count=0,seed=False,offset=0,wanted=-9)
        v('oversize-count-before-table',295,MASK,count=1025,seed=False,offset=0,wanted=-22)
        v('high-count-number-and-ignored-high-offset',295,table,[(data,13)],count=HIGH|1,high=True,offset=5,wanted=13)
        v('full-width-preadv-offset',295,table,count=1,seed=False,offset=1<<32,wanted=0)
        v('full-width-pwritev-offset',296,table,count=1,seed=False,offset=1<<32,wanted=-28)
        v('length-before-range-and-position',295,table,[(vectors.USER_MAX,1),(initial,1<<63)],offset=vectors.SIGNED_MAX,wanted=-22)
        v('logical-total-plus-explicit-offset',295,table,[(data,3)],offset=vectors.SIGNED_MAX-1,wanted=-22)
        v('zero-count-at-max-offset',295,MASK,count=0,seed=False,offset=vectors.SIGNED_MAX,wanted=0)
        v('zero-total-at-max-offset',296,table,[(vectors.USER_MAX,0)],offset=vectors.SIGNED_MAX,wanted=0)
        v('bad-range-before-position-plus-count',295,table,[(vectors.USER_MAX,1)],offset=vectors.SIGNED_MAX,wanted=-14)
        # The disk fixture chooses the file length; both independent oracles
        # derive the exact result from its bytes and the mapped destination.
        v('single-huge-length-clamp',295,table,[(ANON+PAGE,vectors.SIGNED_MAX)],offset=0)
        v('multi-original-range-before-clamp',295,table,[(ANON+PAGE,vectors.SIGNED_MAX),(0,0)],offset=0,wanted=-14)
        v('r8-zero-control',295,table,[(data,3)],offset=3,high_argument=0,wanted=3)
        v('r8-max-control',295,table,count=1,seed=False,offset=3,high_argument=MASK,wanted=3)
        seek('huge-cursor-is-independent',0,vectors.SIGNED_MAX,wanted=vectors.SIGNED_MAX)
        v('explicit-offset-ignores-huge-cursor',295,table,count=1,seed=False,offset=3,wanted=3)
        seek('shared-cursor-stays-huge',0,0,1,wanted=vectors.SIGNED_MAX)
        add('close-all-descriptors',436,0,7,wanted=0);unmap(0,2)
    elif variant=='c':
        seek('set-shared-cursor',0,111,wanted=111)
        mmap(3);unmap(1,1);mmap(6)
        table=ANON+3*PAGE+7;data=ANON+8*PAGE+31
        fill(data,64)
        bulk('preadv-all-1024-zero',295,table,1024,offset=vectors.SIGNED_MAX,wanted=0)
        bulk('pwritev-last-of-1024',296,table,1024,(data,13),offset=13,wanted=13)
        bulk('preadv-last-of-1024',295,table,1024,(data,17),offset=13,wanted=17)
        protect(3,5,1)
        v('preadv-readonly-five-page-table',295,table,count=1024,seed=False,offset=21,wanted=17)
        v('pwritev-readonly-five-page-table',296,table,count=1024,seed=False,offset=96,wanted=17)
        seek('shared-cursor-after-full-imports',0,0,1,wanted=111)
        protect(7,1,0)
        v('late-table-page-none',295,table,count=1024,seed=False,offset=0,wanted=-14)
        protect(3,5,3)
        bulk('seed-negative-third-chunk',295,table,768,(0,1<<63),offset=0,wanted=-22)
        protect(7,1,0)
        v('negative-before-later-table-hole',296,table,count=1024,seed=False,offset=0,wanted=-22)
        protect(7,1,3)
        bulk('full-table-output-alias',295,table,1024,(table+16,13),offset=64,wanted=13)
        seek('shared-cursor-after-alias',0,0,1,wanted=111)
        add('close-all-descriptors',436,0,7,wanted=0);unmap(0,9)
    elif variant=='d':
        add('duplicate-alpha',32,0,wanted=1);seek('set-shared-cursor',0,37,wanted=37)
        mmap(3);table=ANON+128;data=ANON+2*PAGE+128
        fill(data,96)
        v('pwritev-zero-prefix-sparse',296,table,[(ANON+5*PAGE,8)],offset=64,wanted=-14)
        seek('shared-cursor-after-zero-prefix',1,0,1,wanted=37)
        v('preadv-read-zero-filled-gap',295,table,[(data+128,64)],offset=0,wanted=64)
        v('pwritev-positive-prefix-sparse',296,table,[(data,3),(ANON+5*PAGE,8)],offset=80,wanted=3)
        v('preadv-read-sparse-result',295,table,[(data+128,96)],offset=0,wanted=83)
        seek('shared-cursor-after-positive-prefix',0,0,1,wanted=37)
        add('open-alpha-append',2,support.COPY+32,2|1024,wanted=2)
        add('duplicate-append-description',32,2,wanted=3);seek('set-append-cursor',2,7,wanted=7)
        v('pwritev-append-two-vectors',296,table,[(data,5),(data+5,7)],fd=2,offset=2,wanted=12)
        seek('shared-append-cursor-after-write',3,0,1,wanted=7)
        v('preadv-ignores-append',295,table,[(data+256,15)],fd=2,offset=80,wanted=15)
        seek('shared-append-cursor-after-read',3,0,1,wanted=7)
        v('pwritev-append-full-width-offset',296,table,[(data,3)],fd=2,offset=1<<32,wanted=3)
        v('append-does-not-bypass-offset-overflow',296,table,[(data,3)],fd=2,offset=vectors.SIGNED_MAX-1,wanted=-22)
        v('append-zero-count-preserves-offset-and-cursor',296,MASK,fd=2,count=0,seed=False,offset=vectors.SIGNED_MAX,wanted=0)
        v('preadv-eof-before-missing-data',295,table,[(ANON+5*PAGE,8)],offset=PAGE,wanted=0)
        v('pwritev-capacity-before-missing-data',296,table,count=1,seed=False,offset=PAGE,wanted=-28)
        v('seed-readonly-destination',295,table,[(ANON+PAGE-5,13)],offset=0,wanted=13)
        protect(1,1,1)
        v('preadv-partial-before-readonly',295,table,count=1,seed=False,offset=2,wanted=5)
        seek('shared-cursor-after-partial-read',1,0,1,wanted=37)
        add('close-all-descriptors',436,0,7,wanted=0);unmap(0,3)
    else:raise ValueError(variant)
    add('final-full-width-getpid',HIGH|39,wanted=1)
    assert len(rows)<=32 and support.RESULT_OFFSET+len(rows)*160<8192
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
