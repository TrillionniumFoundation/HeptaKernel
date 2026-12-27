#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh native owner lifetime on pages reclaimed by the unchanged v7 core."""
from __future__ import annotations
import json,re,struct
from pathlib import Path
import x86_owner_stack_reclaim_v7 as v7
ROOT=Path(__file__).resolve().parents[1]
SOURCE='src/x86_owner_task_generation_v8.hepta'
FIXTURE='tests/fixtures/x86_owner_task_generation_v8.S'
LINKER='tests/fixtures/x86_owner_task_generation_v8.ld'
FRESH=1048576
EPOCH=FRESH+80
TRIAD=FRESH+88
REQUESTED=FRESH+112
DISPATCH=FRESH+128
MAGIC=3544411269800087368
H=v7.H
require=v7.require

def addr(h,offset):return h.add(h.p('base'),offset)
def load(h,offset):return h.call('f7',h.p('base'),h.const(offset))
def old_dead(h):
    return h.all(h.expect(load(h,66104),v7.v6.TOMBSTONE),
        h.expect(h.call('f39',addr(h,66104),h.p('base'),h.const(2)),1),
        h.expect(h.call('f40',h.p('base'),h.const(1)),1))
def result_blocks(h,good=0,bad=1):
    for name,value in [('done',good),('bad',bad),('partial',2)]:
        h.block(name,[]);h.ret(value)
    return h.finish()
def page_loop(h,label,keys,generation,operation,following):
    h.block(label+'_begin',keys);h.env['i']=h.const(0);h.jump(label+'_page',keys+['i'])
    h.block(label+'_page',keys+['i'])
    page=h.op('int.add.wrap',addr(h,v7.POOL_OFFSET),h.op('int.mul.wrap',h.p('i'),h.const(4096)))
    h.branch(h.expect(h.call('f41',page,h.const(generation),h.const(operation)),0),label+'_next',keys+['i'],'partial')
    h.block(label+'_next',keys+['i']);h.env['i']=h.add(h.p('i'),1)
    h.branch(h.expect(h.p('i'),4),label+'_skip',keys+['i'],label+'_bound',keys+['i'])
    h.block(label+'_skip',keys+['i']);h.env['i']=h.add(h.p('i'),1);h.jump(label+'_bound',keys+['i'])
    h.block(label+'_bound',keys+['i'])
    h.branch(h.op('compare.lt',h.p('i'),h.const(9),typ='bool'),label+'_page',keys+['i'],following,keys)

def fresh_initialize():
    keys=['generation','entry0','entry1','irq','callback','sink','ud','base','fs']
    h=H('f45',['generation','config']);h.env['base']=h.op('x86.cr3.read')
    h.env['fs']=h.op('x86.msr.read',h.const(3221225728,'u32'))
    flags=h.op('x86.rflags.read');gs=h.op('x86.msr.read',h.const(3221225729,'u32'))
    h.branch(h.all(h.expect(h.p('generation'),2),h.expect(h.op('bit.and',flags,h.const(512)),0),
        h.expect(h.op('bit.and',h.p('base'),h.const(4095)),0),
        h.op('compare.ge',h.p('base'),h.const(1048576),typ='bool'),
        h.op('compare.le',h.p('base'),h.const(1789952-v7.FS_OFFSET),typ='bool'),
        h.eq(h.p('fs'),addr(h,v7.FS_OFFSET)),h.eq(gs,h.p('fs')),
        h.expect(h.call('f5',h.p('config'),h.const(48)),1),
        h.op('compare.ge',h.p('config'),h.const(1048576),typ='bool'),
        h.op('compare.le',h.add(h.p('config'),48),h.p('base'),typ='bool')),
        'decode',['generation','config','base','fs'])
    h.block('decode',['generation','config','base','fs'])
    for i,name in enumerate(keys[1:7]):h.env[name]=h.call('f7',h.p('config'),h.const(i*8))
    h.jump('code',keys)
    h.block('code',keys)
    checks=[]
    for name in keys[1:7]:
        checks += [h.op('compare.ge',h.p(name),h.const(1048576),typ='bool'),
                   h.op('compare.lt',h.p(name),h.p('base'),typ='bool')]
    h.branch(h.all(*checks),'old',keys)
    h.block('old',keys)
    h.branch(h.all(old_dead(h),h.expect(h.call('f29'),0),
        h.expect(h.call('f44',h.p('fs'),h.const(3)),1)),'fresh_begin',keys)
    h.block('fresh_begin',keys);h.env['i']=h.const(0);h.jump('fresh_word',keys+['i'])
    h.block('fresh_word',keys+['i'])
    off=h.add(h.op('int.mul.wrap',h.p('i'),h.const(8)),FRESH)
    h.branch(h.expect(h.call('f7',h.p('base'),off),0),'fresh_next',keys+['i'])
    h.block('fresh_next',keys+['i']);h.env['i']=h.add(h.p('i'),1)
    h.branch(h.op('compare.lt',h.p('i'),h.const(17),typ='bool'),'fresh_word',keys+['i'],'claim_begin',keys)
    page_loop(h,'claim',keys,2,0,'frame0')
    h.block('frame0',keys)
    h.branch(h.expect(h.call('f46',addr(h,v7.TOP0-160),addr(h,v7.TOP0),h.p('entry0'),h.const(0)),0),
        'frame1',keys,'partial')
    h.block('frame1',keys)
    h.branch(h.expect(h.call('f46',addr(h,v7.TOP1-160),addr(h,v7.TOP1),h.p('entry1'),h.const(1)),0),
        'guards',keys,'partial')
    h.block('guards',keys)
    h.branch(h.all(h.expect(h.call('f8',h.p('base'),h.const(v7.POOL_OFFSET),h.const(0x12345678)),1),
        h.expect(h.call('f8',h.p('base'),h.const(v7.POOL_OFFSET+5*4096),h.const(0x12345678)),1),
        h.expect(load(h,v7.TOP0),0x23456789),h.expect(load(h,v7.TOP1),0x23456789)),
        'parked',keys,'partial')
    h.block('parked',keys)
    h.branch(h.expect(h.call('f8',h.p('base'),h.const(TRIAD+8),addr(h,v7.TOP1-160)),1),'register',keys,'partial')
    h.block('register',keys)
    h.branch(h.expect(h.call('f19',addr(h,FRESH),addr(h,EPOCH),addr(h,TRIAD),addr(h,v7.TOP0),addr(h,v7.TOP1)),2),
        'routes',keys,'partial')
    h.block('routes',keys)
    h.branch(h.expect(h.call('f56',h.p('irq'),h.p('callback'),h.p('sink'),h.p('ud')),0),'post',keys,'partial')
    h.block('post',keys)
    h.branch(h.all(old_dead(h),h.expect(h.call('f48',h.p('fs'),h.const(0)),1),
        h.expect(load(h,EPOCH),2),h.expect(load(h,TRIAD),0),h.eq(load(h,TRIAD+8),addr(h,v7.TOP1-160)),
        h.expect(load(h,TRIAD+16),0)),'done',[],'partial')
    return result_blocks(h)

def frame_construct():
    keys=['frame','top','entry','task'];h=H('f46',keys)
    h.branch(h.all(h.op('compare.le',h.p('task'),h.const(1),typ='bool'),
        h.eq(h.p('frame'),h.op('int.sub.wrap',h.p('top'),h.const(160))),
        h.expect(h.call('f9',h.p('frame'),h.p('top')),1)),'select',keys)
    h.block('select',keys);h.branch(h.expect(h.p('task'),0),'task0',keys,'task1',keys)
    for label,base in [('task0',1048577),('task1',2097153)]:
        h.block(label,keys);h.env['value']=h.const(base);h.env['i']=h.const(0);h.jump('gpr',keys+['value','i'])
    h.block('gpr',keys+['value','i'])
    off=h.op('int.sub.wrap',h.const(112),h.op('int.mul.wrap',h.p('i'),h.const(8)))
    h.branch(h.expect(h.call('f8',h.p('frame'),off,h.p('value')),1),'next',keys+['value','i'],'partial')
    h.block('next',keys+['value','i']);h.env['i']=h.add(h.p('i'),1);h.env['value']=h.add(h.p('value'),273)
    h.branch(h.op('compare.lt',h.p('i'),h.const(15),typ='bool'),'gpr',keys+['value','i'],'rip',keys)
    for label,offset,name,wanted,next_label in [('rip',120,'entry',None,'cs'),('cs',128,None,24,'flags'),
            ('flags',136,None,514,'rsp'),('rsp',144,'top',None,'ss'),('ss',152,None,16,'done')]:
        h.block(label,keys);v=h.p(name) if name else h.const(wanted)
        h.branch(h.expect(h.call('f8',h.p('frame'),h.const(offset),v),1),next_label,keys if next_label!='done' else [],'partial')
    return result_blocks(h)

def irq_handoff():
    keys=['frame','entry0','end0','entry1','end1','count','base','reg','prior','held']
    h=H('f47',keys[:6]);h.env['base']=h.op('x86.cr3.read');h.env['reg']=addr(h,FRESH)
    h.env['prior']=load(h,TRIAD+16);h.env['held']=load(h,EPOCH)
    h.branch(h.all(h.op('compare.lt',h.p('prior'),h.const(8),typ='bool'),
        h.expect(h.op('bit.and',h.op('x86.rflags.read'),h.const(512)),0),
        h.eq(h.op('x86.msr.read',h.const(3221225729,'u32')),addr(h,DISPATCH)),old_dead(h)),
        'epoch',keys)
    h.block('epoch',keys);h.branch(h.expect(h.p('held'),2),'acquire',keys,'held',keys)
    h.block('acquire',keys);h.env['held']=h.call('f21',h.p('reg'),h.const(2),h.const(0));h.jump('held',keys)
    h.block('held',keys);h.branch(h.expect(h.p('held'),3),'which',keys)
    h.block('which',keys);h.branch(h.expect(h.op('bit.and',h.p('prior'),h.const(1)),0),'check0',keys,'check1',keys)
    for task in (0,1):
        h.block('check'+str(task),keys)
        check=h.call('f27',h.p('frame'),addr(h,v7.TOP0 if task==0 else v7.TOP1),h.p('entry'+str(task)),h.p('end'+str(task)),h.const(task))
        h.branch(h.expect(check,1),'switch',keys)
    h.block('switch',keys);h.env['selected']=h.call('f26',h.p('reg'),h.p('prior'),h.p('held'),h.p('frame'))
    h.branch(h.op('compare.ne',h.p('selected'),h.const(0),typ='bool'),'count',keys+['selected'])
    h.block('count',keys+['selected'])
    h.branch(h.expect(h.p('prior'),7),'quiesce',keys+['selected'],'done',['selected'])
    h.block('quiesce',keys+['selected']);h.branch(h.expect(h.call('f31',h.p('count')),0),'request',keys+['selected'])
    h.block('request',keys+['selected'])
    h.branch(h.expect(h.call('f8',h.p('base'),h.const(REQUESTED),h.const(1)),1),'done',['selected'])
    h.block('done',['selected']);h.lines.append('  ret('+h.p('selected')+')')
    h.block('bad',[]);h.ret(0)
    return h.finish()

def ledger():
    keys=['fs','mode','i'];h=H('f48',keys[:2]);h.env['i']=h.const(0)
    h.branch(h.op('compare.le',h.p('mode'),h.const(1),typ='bool'),'word',keys)
    h.block('word',keys)
    h.branch(h.op('compare.ge',h.p('i'),h.const(10),typ='bool'),'free1',keys,'first',keys)
    h.block('first',keys)
    h.branch(h.op('bool.or',h.expect(h.p('i'),4),h.expect(h.p('i'),9),typ='bool'),'owned1',keys,'body',keys)
    h.block('body',keys);h.branch(h.expect(h.p('mode'),0),'owned2',keys,'free3',keys)
    for name,n in [('free1',1024),('owned1',1025),('owned2',2049),('free3',3072)]:
        h.block(name,keys);h.env['wanted']=h.const(n);h.jump('check',keys+['wanted'])
    h.block('check',keys+['wanted'])
    off=h.add(h.op('int.mul.wrap',h.p('i'),h.const(8)),3584)
    h.branch(h.eq(h.call('f7',h.p('fs'),off),h.p('wanted')),'next',keys)
    h.block('next',keys);h.env['i']=h.add(h.p('i'),1)
    h.branch(h.op('compare.lt',h.p('i'),h.const(64),typ='bool'),'word',keys,'done',[])
    h.block('done',[]);h.ret(1);h.block('bad',[]);h.ret(0);return h.finish()

def second_reclaim():
    keys=['sink','scratch','base','fs'];h=H('f49',keys[:2]);h.env['base']=h.op('x86.cr3.read')
    h.env['fs']=h.op('x86.msr.read',h.const(3221225728,'u32'))
    h.branch(h.all(h.eq(h.p('fs'),addr(h,v7.FS_OFFSET)),old_dead(h),
        h.expect(h.call('f48',h.p('fs'),h.const(0)),1)),'retire',keys)
    h.block('retire',keys)
    h.branch(h.expect(h.call('f52',addr(h,FRESH),h.const(4),h.const(8),h.p('sink'),h.p('scratch')),0),'transfer',keys,'partial')
    h.block('transfer',keys);h.effect('x86.msr.write',h.const(3221225729,'u32'),h.p('fs'))
    h.branch(h.eq(h.op('x86.msr.read',h.const(3221225729,'u32')),h.p('fs')),'retire_pages_begin',keys,'partial')
    page_loop(h,'retire_pages',keys,2,1,'recycle_begin');page_loop(h,'recycle',keys,2,2,'post')
    h.block('post',keys)
    h.branch(h.all(old_dead(h),h.expect(load(h,FRESH),v7.v6.TOMBSTONE),h.expect(load(h,EPOCH),v7.v6.EXHAUSTED),
        h.expect(load(h,TRIAD),0),h.expect(load(h,TRIAD+8),0),h.expect(load(h,TRIAD+16),8),
        h.expect(h.call('f48',h.p('fs'),h.const(1)),1)),'done',[],'partial')
    return result_blocks(h)

def fresh_terminal_copies(prior):
    mapping={'f32':'f50','f36':'f51','f38':'f52','f39':'f53','f40':'f54'}
    offsets={66104:FRESH,66200:EPOCH,65880:TRIAD,65888:TRIAD+8,65896:TRIAD+16,66008:DISPATCH}
    result=[]
    for old,new in mapping.items():
        a=prior.index('fn '+old+'(');b=prior.index('\nend\n',a)+5;body=prior[a:b]
        body=body.replace('fn '+old+'(','fn '+new+'(',1)
        for x,y in mapping.items():body=body.replace('"function":"'+x+'"','"function":"'+y+'"')
        for x,y in offsets.items():body=body.replace('{"value":'+str(x)+'}','{"value":'+str(y)+'}')
        result.append(body)
    # f55 is a private duplicate of the quiet predicate, with no weaker contract.
    a=prior.index('fn f29(');b=prior.index('\nend\n',a)+5
    result.append(prior[a:b].replace('fn f29(','fn f55(',1))
    return ''.join(result)

def rearm():
    keys=['irq','callback','sink','ud','base','idt','sinkgate','irqgate','udgate','i'];h=H('f56',keys[:4])
    h.env['base']=h.op('x86.cr3.read');h.env['idt']=addr(h,16384)
    h.env['sinkgate']=h.call('f34',h.p('sink'));h.env['irqgate']=h.call('f34',h.p('irq'))
    h.env['udgate']=h.call('f34',h.p('ud'));h.env['i']=h.const(0)
    h.branch(h.all(h.expect(h.call('f29'),0),
        h.expect(h.call('f37',addr(h,211296)),0),
        h.expect(h.call('f35',h.p('idt'),h.p('sinkgate'),h.p('sinkgate'),h.p('sinkgate'),h.const(2)),1)),
        'descriptor',keys)
    h.block('descriptor',keys)
    h.branch(h.expect(h.call('f8',h.p('base'),h.const(DISPATCH),h.p('callback')),1),'select',keys,'partial')
    h.block('select',keys);h.branch(h.expect(h.p('i'),81),'irq',keys,'not_irq',keys)
    h.block('not_irq',keys);h.branch(h.expect(h.p('i'),6),'ud',keys,'zero',keys)
    for name,v in [('irq','irqgate'),('ud','udgate'),('zero',None)]:
        h.block(name,keys);h.env['wanted']=h.p(v) if v else h.const(0);h.jump('write',keys+['wanted'])
    h.block('write',keys+['wanted'])
    at=h.op('int.add.wrap',h.p('idt'),h.op('int.mul.wrap',h.p('i'),h.const(16)))
    h.branch(h.eq(h.op('x86.atomic.cmpxchg64',at,h.p('sinkgate'),h.p('wanted')),h.p('sinkgate')),'next',keys,'partial')
    h.block('next',keys);h.env['i']=h.add(h.p('i'),1)
    h.branch(h.op('compare.lt',h.p('i'),h.const(256),typ='bool'),'select',keys,'post',keys)
    h.block('post',keys)
    h.branch(h.expect(h.call('f35',h.p('idt'),h.p('irqgate'),h.p('udgate'),h.p('sinkgate'),h.const(0)),1),
        'gs',keys,'partial')
    h.block('gs',keys);h.effect('x86.mmio.write32',h.const(4276093920),h.const(0,'u32'));h.effect('x86.fence.mfence');h.effect('x86.msr.write',h.const(3221225729,'u32'),addr(h,DISPATCH))
    h.branch(h.eq(h.op('x86.msr.read',h.const(3221225729,'u32')),addr(h,DISPATCH)),'done',[],'partial')
    return result_blocks(h)

def generated_source(repository=ROOT):
    prior=(Path(repository)/v7.SOURCE).read_text();header,exports,body=prior.split('\n',2)
    return header+'\n'+exports[:-1]+',f45,f47,f49,f51)\n'+body+fresh_initialize()+frame_construct()+irq_handoff()+ledger()+second_reclaim()+fresh_terminal_copies(prior)+rearm()

def aliases(repository=ROOT):
    return dict(v7.aliases(repository),f45='hia_owner_next_initialize_v8',f46='hia_owner_next_frame_private_v8',
        f47='hia_owner_next_irq_v8',f48='hia_owner_next_ledger_private_v8',f49='hia_owner_next_reclaim_v8',
        f50='hia_owner_next_detach_private_v8',f51='hia_owner_next_detach_v8',f52='hia_owner_next_retire_private_v8',
        f53='hia_owner_next_words_private_v8',f54='hia_owner_next_roots_private_v8',f55='hia_owner_next_quiet_private_v8',
        f56='hia_owner_next_rearm_private_v8')

CASES=('native','wrong-generation','nonzero-fresh-epoch')

def fixture_text(repository=ROOT,case='native'):
    require(case in CASES,'Unknown next-generation case')
    text=(Path(repository)/v7.FIXTURE).read_text()
    marker='owner_v7_scrub_pause_end:\n'
    require(text.count(marker)==1,'v7 scrub-to-reuse boundary changed')
    text=text.replace(marker,marker+'    jmp owner_v8_start\n',1)
    rows=['\n/* A fresh registration and epoch; the exhausted original remains sealed. */',
        '.section .text.owner_v8,"ax",@progbits','.code64','.global owner_v8_start','owner_v8_start:',
        '    leaq owner_v7_control_stack_top(%rip),%rax','    cmpq %rax,%rsp','    jne owner_v8_failure']
    if case=='nonzero-fresh-epoch':rows+=['    movq $2,owner_v8_epoch(%rip)']
    rows += [f'    movq ${1 if case=="wrong-generation" else 2},%rdi',
        '    leaq owner_v8_code_config(%rip),%rsi',
        '.global owner_v8_initialize_call,owner_v8_initialize_return','owner_v8_initialize_call:',
        '    call hia_owner_next_initialize_v8','owner_v8_initialize_return:',
        '    movq %rax,owner_v8_initialize_result(%rip)',f'    cmpq ${0 if case=="native" else 1},%rax',
        '    jne owner_v8_failure']
    if case!='native':rows+=['    jmp owner_v8_refused']
    rows += ['    leaq owner_registration(%rip),%rdi','    movq $2,%rsi','    xorq %rdx,%rdx',
        '.global owner_v8_stale_lease_call,owner_v8_stale_lease_return','owner_v8_stale_lease_call:',
        '    call hia_owner_lease_step','owner_v8_stale_lease_return:',
        '    movq %rax,owner_v8_stale_lease_result(%rip)','    testq %rax,%rax','    jne owner_v8_failure',
        '    leaq owner_registration(%rip),%rdi','    movq $8,%rsi','    movq $3,%rdx',
        '    leaq task0_stack_top-160(%rip),%rcx',
        '.global owner_v8_stale_frame_call,owner_v8_stale_frame_return','owner_v8_stale_frame_call:',
        '    call hia_owner_lease_select_mutate','owner_v8_stale_frame_return:',
        '    movq %rax,owner_v8_stale_frame_result(%rip)','    testq %rax,%rax','    jne owner_v8_failure',
        '    leaq owner_v8_registration(%rip),%rsi','    leaq owner_v8_initialized_record(%rip),%rdi',
        '    movq $17,%rcx','    rep movsq',
        '    leaq task0_stack_top-160(%rip),%rsi','    leaq owner_v8_initialized_frames(%rip),%rdi',
        '    movq $20,%rcx','    rep movsq','    leaq task1_stack_top-160(%rip),%rsi',
        '    movq $20,%rcx','    rep movsq',
        "    movb $'I',%al",'    outb %al,$0xe9',f'    movl ${v7.PAUSE_COUNT},%ecx',
        '.global owner_v8_ready_pause,owner_v8_ready_pause_end','owner_v8_ready_pause:',
        '    pause','    subq $1,%rcx','    jne owner_v8_ready_pause','owner_v8_ready_pause_end:',
        '    movabsq $APIC,%r12','    movq %r12,%rdi','    movq saved_apic_msr(%rip),%rsi',
        '    movl short_native(%rip),%edx','    movl long_native(%rip),%ecx','    movl requested_ticks(%rip),%r8d',
        '.global owner_v8_arm_call,owner_v8_arm_return','owner_v8_arm_call:','    call f3','owner_v8_arm_return:',
        '    movq %rax,owner_v8_arm_result(%rip)','    movl expected_count(%rip),%ecx','    cmpq %rcx,%rax',
        '    jne owner_v8_failure','    leaq task0_stack_top-160(%rip),%rdi',
        '.global owner_v8_first_restore_call,owner_v8_first_restore_return','owner_v8_first_restore_call:',
        '    call hia_restore_frame','owner_v8_first_restore_return:','    jmp owner_v8_failure']
    # Current generation uses distinct executable entries and separate progress.
    for task in (0,1):
        rows += [f'.global owner_v8_task{task}_loop,owner_v8_task{task}_end',f'owner_v8_task{task}_loop:']
        for i,reg in enumerate(('rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15')):
            rows += [f'    cmpq ${(task+1)*1048576+1+273*i},%{reg}','    jne owner_v8_failure']
        rows += [f'    cmpq $task{task}_stack_top,%rsp','    jne owner_v8_failure',
            f'    incq owner_v8_progress{task}(%rip)','    cmpq $0,owner_v8_requested(%rip)',
            '    jne owner_v8_terminal',f'    jmp owner_v8_task{task}_loop',f'owner_v8_task{task}_end:']
    rows += ['.balign 16','.global owner_v8_irq_dispatch','owner_v8_irq_dispatch:',
        '    pushq %rbp','    pushq %r12','    pushq %r13','    movq %rdi,%rbp',
        '    leaq owner_v8_task0_loop(%rip),%rsi','    leaq owner_v8_task0_end(%rip),%rdx',
        '    leaq owner_v8_task1_loop(%rip),%rcx','    leaq owner_v8_task1_end(%rip),%r8',
        '    movl expected_count(%rip),%r9d',
        '.global owner_v8_irq_call,owner_v8_irq_return','owner_v8_irq_call:',
        '    call hia_owner_next_irq_v8','owner_v8_irq_return:','    testq %rax,%rax','    je owner_v8_failure',
        '    movq %rax,%r13','    incq owner_v8_irq_count(%rip)',
        '    movabsq $APIC,%rdi','    movq saved_apic_msr(%rip),%rsi',
        '.global owner_v8_eoi_call,owner_v8_eoi_return','owner_v8_eoi_call:',
        '    call f4','owner_v8_eoi_return:','    testq %rax,%rax','    jne owner_v8_failure',
        '    movq %r13,%rax','    popq %r13','    popq %r12','    popq %rbp','    ret',
        '.global owner_v8_terminal','owner_v8_terminal:','    cli','    cmpq $task0_stack_top,%rsp',
        '    jne owner_v8_failure','    cmpq $8,owner_v8_irq_count(%rip)','    jne owner_v8_failure',
        '    leaq owner_v8_registration(%rip),%rdi','    leaq hia_irq_entry(%rip),%rsi',
        '    leaq frame_ud_handler(%rip),%rdx','    leaq owner_v8_irq_dispatch(%rip),%rcx',
        '    leaq owner_terminal_failure(%rip),%r8','    leaq owner_terminal_v4_idtr_scratch(%rip),%r9',
        '.global owner_v8_detach_call,owner_v8_detach_return','owner_v8_detach_call:',
        '    call hia_owner_next_detach_v8','owner_v8_detach_return:',
        '    movq %rax,owner_v8_detach_result(%rip)','    testq %rax,%rax','    jne owner_v8_failure',
        '    leaq owner_v8_registration(%rip),%rdi','    movq $3,%rsi',
        '.global owner_v8_release_call,owner_v8_release_return','owner_v8_release_call:',
        '    call hia_owner_terminal_release','owner_v8_release_return:',
        '    movq %rax,owner_v8_release_result(%rip)','    cmpq $4,%rax','    jne owner_v8_failure',
        '    leaq owner_v8_return_frame(%rip),%rdi',
        '.global owner_v8_final_restore_call,owner_v8_final_restore_return','owner_v8_final_restore_call:',
        '    call hia_restore_frame','owner_v8_final_restore_return:','    jmp owner_v8_failure',
        '.global owner_v8_control_entry','owner_v8_control_entry:',
        '    movq %rsp,owner_v8_final_rsp(%rip)','    movq %rbp,owner_v8_final_rbp(%rip)',
        '    leaq owner_v7_control_stack_top(%rip),%rax','    cmpq %rax,%rsp','    jne owner_v8_failure',
        '    testq %rbp,%rbp','    jne owner_v8_failure',
        '    leaq owner_v8_registration(%rip),%rsi','    leaq owner_v8_pre_retire_record(%rip),%rdi',
        '    movl $17,%ecx','    rep movsq',
        "    movb $'L',%al",'    outb %al,$0xe9',f'    movl ${v7.PAUSE_COUNT},%ecx',
        '.global owner_v8_completed_pause,owner_v8_completed_pause_end','owner_v8_completed_pause:',
        '    pause','    subq $1,%rcx','    jne owner_v8_completed_pause','owner_v8_completed_pause_end:',
        '    leaq owner_terminal_failure(%rip),%rdi','    leaq owner_terminal_v4_idtr_scratch(%rip),%rsi',
        '.global owner_v8_reclaim_call,owner_v8_reclaim_return','owner_v8_reclaim_call:',
        '    call hia_owner_next_reclaim_v8','owner_v8_reclaim_return:',
        '    movq %rax,owner_v8_reclaim_result(%rip)','    testq %rax,%rax','    jne owner_v8_failure',
        '    jmp owner_v8_done','.global owner_v8_done,owner_v8_halt','owner_v8_done:',
        "    movb $'V',%al",'    outb %al,$0xe9','owner_v8_halt:','    hlt','    jmp owner_v8_halt',
        '.global owner_v8_refused,owner_v8_refused_halt','owner_v8_refused:',
        "    movb $'N',%al",'    outb %al,$0xe9','owner_v8_refused_halt:','    hlt','    jmp owner_v8_refused_halt',
        '.global owner_v8_failure,owner_v8_failure_halt','owner_v8_failure:','    cli',
        "    movb $'F',%al",'    outb %al,$0xe9','owner_v8_failure_halt:','    hlt','    jmp owner_v8_failure_halt',
        '.section .rodata.owner_v8,"a",@progbits','.balign 16','.global owner_v8_code_config',
        'owner_v8_code_config:',
        '    .quad owner_v8_task0_loop,owner_v8_task1_loop,hia_irq_entry,owner_v8_irq_dispatch,owner_terminal_failure,frame_ud_handler',
        '.global owner_v8_return_frame',
        'owner_v8_return_frame:','    .quad '+','.join(['0']*15),
        '    .quad owner_v8_control_entry,24,2,owner_v7_control_stack_top,16',
        '.section .bss.owner_v8,"aw",@nobits','.balign 4096',
        '.global owner_v8_registration,owner_v8_epoch,owner_v8_frame0,owner_v8_frame1,owner_v8_generation,owner_v8_dispatch',
        'owner_v8_registration: .skip 80','owner_v8_epoch: .skip 8','owner_v8_frame0: .skip 8',
        'owner_v8_frame1: .skip 8','owner_v8_generation: .skip 8','owner_v8_requested: .skip 8',
        '    .skip 8','owner_v8_dispatch: .skip 8',
        'owner_v8_initialize_result: .skip 8','owner_v8_stale_lease_result: .skip 8',
        'owner_v8_stale_frame_result: .skip 8','owner_v8_arm_result: .skip 8',
        'owner_v8_irq_count: .skip 8','owner_v8_progress0: .skip 8','owner_v8_progress1: .skip 8',
        'owner_v8_detach_result: .skip 8','owner_v8_release_result: .skip 8','owner_v8_reclaim_result: .skip 8',
        'owner_v8_final_rsp: .skip 8','owner_v8_final_rbp: .skip 8',
        'owner_v8_initialized_record: .skip 136','owner_v8_initialized_frames: .skip 320',
        'owner_v8_pre_retire_record: .skip 136','.global owner_v8_end','owner_v8_end:']
    # Explicit branch boundaries make QEMU's executed TB trace witness every
    # native-call site without reconstructing unseen instruction paths.
    traced=[]
    for row in rows:
        if row.startswith('.global owner_v8_') and '_call,' in row:
            traced.append('    jmp '+row.split()[1].split(',')[0])
        traced.append(row)
    return text+'\n'.join(traced)+'\n'

def linker_text(repository=ROOT):
    prior=(Path(repository)/v7.LINKER).read_text()
    prior=prior.replace('data PT_LOAD FLAGS(6);','data PT_LOAD FLAGS(6); owner PT_LOAD FLAGS(5);',1)
    # The owner provider is renamed to a distinct section before link. Keeping
    # it beyond BSS preserves the recycler's admitted low physical FS arena.
    prior=prior.replace('        *(COMMON)',
        '        . = pml4 + 1048576;\n        *(.bss.owner_v8)\n        *(COMMON)',1)
    prior=prior.replace('    ASSERT(. < 0x400000, "observer overlaps probe page")',
        '    ASSERT(. < 0x300000, "observer overlaps owner code")\n'
        '    . = 0x300000;\n    .owner_code : { *(.owner_code) } :owner\n'
        '    ASSERT(. < 0x400000, "native owner code exceeds mapped test image")',1)
    return prior

if __name__=='__main__':
    (ROOT/SOURCE).write_text(generated_source())
    (ROOT/FIXTURE).write_text(fixture_text())
    (ROOT/LINKER).write_text(linker_text())
