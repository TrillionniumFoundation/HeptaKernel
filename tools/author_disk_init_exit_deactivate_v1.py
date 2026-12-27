#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author terminal user-access revocation without releasing physical owners."""
from pathlib import Path
from x86_owner_stack_reclaim_v7 import H

ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exit_deactivate_v1.hepta'
ORIGINAL=ROOT/'arch/x86_64/disk_init_callback_complete_v1_boot.S'
TARGET=ROOT/'arch/x86_64/disk_init_exit_deactivate_v1_boot.S'
EXPORT='native_disk_init_exit_deactivate_v1'
MAGIC=int.from_bytes(b'HKXIT001','little')
MAX64=(1<<64)-1

ORIGINAL_TERMINAL='process_exit:\n    /* The native completion owner has published the terminal record. */\n    cli\nprocess_halt:'
TERMINAL='''process_exit:
    /* The native completion owner has published the terminal record. */
    cli
exit_deactivate_arguments_site:
    leaq exec_fetch_context(%rip),%rdi
    leaq process_state(%rip),%rsi
    leaq pml4(%rip),%rdx
    leaq exit_deactivate_receipt(%rip),%rcx
    leaq __kernel_start(%rip),%r8
    leaq __kernel_end(%rip),%r9
exit_deactivate_call_site:
    call native_disk_init_exit_deactivate_v1
exit_deactivate_call_return:
    testq %rax,%rax
    jne fatal_status
exit_deactivate_guard_return:
process_halt:'''
STORAGE='''
/* Permanent receipt; no runtime, table, descriptor or stack storage is reused. */
.section .bss,"aw",@nobits
.balign 8
.global exit_deactivate_receipt,exit_deactivate_receipt_end
exit_deactivate_receipt: .skip 64
exit_deactivate_receipt_end:
'''

def caller(original=None):
    text=ORIGINAL.read_text() if original is None else original
    if text.count(ORIGINAL_TERMINAL)!=1:raise ValueError('Original terminal boundary changed')
    return text.replace(ORIGINAL_TERMINAL,TERMINAL,1)+STORAGE

def inspect(raw,original):
    import hashlib
    if isinstance(raw,bytes):raw=raw.decode()
    if isinstance(original,bytes):original=original.decode()
    if raw!=caller(original):raise ValueError('Terminal deactivation caller derivation differs')
    restored=raw.removesuffix(STORAGE).replace(TERMINAL,ORIGINAL_TERMINAL,1)
    if restored!=original:raise ValueError('Whole original caller inverse differs')
    return dict(original_sha256=hashlib.sha256(original.encode()).hexdigest(),
        candidate_sha256=hashlib.sha256(raw.encode()).hexdigest(),whole_original_inverse=True,
        new_resident_roots=[dict(name='exit_deactivate_receipt',bytes=64)],
        original_callback_complete_owner_unchanged=True,physical_pages_released=0)

def done(h,values):
    for label,value in values:
        h.block(label,[]);h.ret(value)
    return h.finish()

def generate():
    pieces=[]
    names=['runtime','process','tables','receipt','low','high']
    h=H('f0',names)
    flags=h.op('x86.rflags.read')
    h.branch(h.expect(h.op('bit.and',flags,h.const(512)),0),'mode',names,'busy')
    h.block('mode',names)
    h.branch(h.expect(h.call('f6'),1),'geometry',names)
    h.block('geometry',names)
    checks=[h.expect(h.p('low'),1048576),h.op('compare.gt',h.p('high'),h.p('low'),typ='bool'),
        h.op('compare.le',h.p('high'),h.const(6156288),typ='bool'),
        h.expect(h.op('bit.and',h.p('high'),h.const(4095)),0)]
    roots=[('runtime',512,7),('process',32,7),('tables',24576,4095),('receipt',64,7)]
    for name,size,mask in roots:
        checks.append(h.expect(h.call('f1',h.p(name),h.const(size),h.p('low'),h.p('high'),h.const(mask)),1))
    h.branch(h.all(*checks),'disjoint',names)
    h.block('disjoint',names);checks=[]
    for i,(left,size,_) in enumerate(roots):
        for right,other,_ in roots[i+1:]:
            checks.append(h.expect(h.call('f2',h.p(left),h.const(size),h.p(right),h.const(other)),1))
    h.branch(h.all(*checks),'terminal',names)
    h.block('terminal',names)
    state=h.call('f3',h.p('process'),h.const(0));status=h.call('f3',h.p('process'),h.const(8))
    number=h.call('f3',h.p('process'),h.const(16));cleanup=h.call('f3',h.p('process'),h.const(24))
    h.branch(h.all(h.expect(state,1),h.op('compare.le',status,h.const(255),typ='bool'),
        h.op('bool.or',h.expect(number,60),h.expect(number,231),typ='bool'),h.expect(cleanup,0),
        h.expect(h.call('f3',h.p('runtime'),h.const(16)),16),
        h.eq(h.call('f3',h.p('runtime'),h.const(216)),status),
        h.eq(h.call('f3',h.p('runtime'),h.const(224)),number)),'fresh',names)
    h.block('fresh',names);h.branch(h.expect(h.call('f7',h.p('receipt')),1),'root',names,'occupied')
    h.block('root',names)
    h.branch(h.eq(h.op('x86.cr3.read'),h.p('tables')),'inventory',names,'stale')
    h.block('inventory',names)
    h.branch(h.expect(h.call('f5',h.p('tables'),h.const(0)),1),'revoke',names,'stale')
    h.block('revoke',names)
    h.env['before']=h.call('f3',h.p('tables'),h.const(0))
    h.env['after']=h.op('bit.and',h.p('before'),h.const(MAX64-4))
    h.call('f4',h.p('tables'),h.const(0),h.p('after'))
    h.effect('x86.fence.mfence');h.effect('x86.cr3.write',h.p('tables'))
    h.branch(h.all(h.eq(h.op('x86.cr3.read'),h.p('tables')),
        h.expect(h.call('f5',h.p('tables'),h.const(1)),1)),'publish',names+['before','after'],'partial')
    h.block('publish',names+['before','after'])
    for offset,key,value in [(8,None,1),(16,'tables',None),(24,'before',None),(32,'after',None),
            (40,'process',None),(48,'runtime',None),(56,'tables',None),(0,None,MAGIC)]:
        h.call('f4',h.p('receipt'),h.const(offset),h.p(key) if key else h.const(value))
    h.jump('done',[])
    pieces.append(done(h,[('done',0),('bad',6),('busy',16),('occupied',17),('stale',9),('partial',2)]))

    h=H('f1',['base','bytes','low','high','mask'])
    h.branch(h.all(h.op('compare.ge',h.p('base'),h.p('low'),typ='bool'),
        h.op('compare.le',h.p('base'),h.p('high'),typ='bool'),
        h.op('compare.le',h.p('bytes'),h.p('high'),typ='bool'),
        h.op('compare.le',h.p('base'),h.op('int.sub.wrap',h.p('high'),h.p('bytes')),typ='bool'),
        h.expect(h.op('bit.and',h.p('base'),h.p('mask')),0)),'done',[])
    pieces.append(done(h,[('done',1),('bad',0)]))
    h=H('f2',['a','an','b','bn']);h.branch(h.op('compare.le',h.p('a'),h.p('b'),typ='bool'),
        'left',['a','an','b','bn'],'right',['a','an','b','bn'])
    h.block('left',['a','an','b','bn']);h.branch(h.op('compare.ge',h.op('int.sub.wrap',h.p('b'),h.p('a')),h.p('an'),typ='bool'),'done',[])
    h.block('right',['a','an','b','bn']);h.branch(h.op('compare.ge',h.op('int.sub.wrap',h.p('a'),h.p('b')),h.p('bn'),typ='bool'),'done',[])
    pieces.append(done(h,[('done',1),('bad',0)]))

    h=H('f3',['base','offset']);at=h.op('int.add.wrap',h.p('base'),h.p('offset'))
    low=h.op('x86.mmio.read32',at,typ='u32');high=h.op('x86.mmio.read32',h.add(at,4),typ='u32')
    low=h.op('int.cast',low,attr={'mode':'wrap'});high=h.op('int.cast',high,attr={'mode':'wrap'})
    value=h.op('bit.or',low,h.op('int.shl.checked',high,h.const(32)));h.lines.append('  ret('+value+')');pieces.append(h.finish())
    h=H('f4',['base','offset','value']);at=h.op('int.add.wrap',h.p('base'),h.p('offset'))
    low=h.op('int.cast',h.p('value'),typ='u32',attr={'mode':'wrap'})
    high=h.op('int.cast',h.op('int.shr.checked',h.p('value'),h.const(32)),typ='u32',attr={'mode':'wrap'})
    h.effect('x86.mmio.write32',at,low);h.effect('x86.mmio.write32',h.add(at,4),high);h.ret(0);pieces.append(h.finish())

    keys=['tables','mode','i'];h=H('f5',keys[:2]);h.env['i']=h.const(0)
    h.branch(h.op('compare.le',h.p('mode'),h.const(1),typ='bool'),'select',keys)
    h.block('select',keys);h.branch(h.expect(h.p('i'),0),'low',keys,'not_low',keys)
    h.block('low',keys);h.branch(h.expect(h.p('mode'),0),'user',keys,'supervisor',keys)
    h.block('not_low',keys);h.branch(h.expect(h.p('i'),256),'supervisor',keys,'empty',keys)
    for label,flags in [('user',7),('supervisor',3),('empty',0)]:
        h.block(label,keys)
        h.env['wanted']=h.op('bit.or',h.add(h.p('tables'),4096),h.const(flags)) if flags else h.const(0)
        h.env['mask']=h.const(MAX64-32 if flags else MAX64);h.jump('read',keys+['wanted','mask'])
    h.block('read',keys+['wanted','mask'])
    value=h.call('f3',h.p('tables'),h.op('int.mul.wrap',h.p('i'),h.const(8)))
    h.branch(h.eq(h.op('bit.and',value,h.p('mask')),h.p('wanted')),'next',keys)
    h.block('next',keys);h.env['i']=h.add(h.p('i'),1)
    h.branch(h.op('compare.lt',h.p('i'),h.const(512),typ='bool'),'select',keys,'done',[])
    pieces.append(done(h,[('done',1),('bad',0)]))

    h=H('f6',[]);cr0=h.op('x86.cr0.read');cr4=h.op('x86.cr4.read')
    efer=h.op('x86.msr.read',h.const(3221225600,'u32'))
    apic=h.op('x86.msr.read',h.const(27,'u32'))
    h.branch(h.all(h.expect(h.op('bit.and',cr0,h.const(2147549185)),2147549185),
        h.expect(h.op('bit.and',apic,h.const(256)),256),
        h.expect(h.op('bit.and',cr4,h.const(135328)),32),
        h.expect(h.op('bit.and',efer,h.const(3328)),3328)),'done',[])
    pieces.append(done(h,[('done',1),('bad',0)]))
    h=H('f7',['receipt']);h.env['i']=h.const(0);h.jump('word',['receipt','i'])
    h.block('word',['receipt','i'])
    h.branch(h.expect(h.call('f3',h.p('receipt'),h.op('int.mul.wrap',h.p('i'),h.const(8))),0),'next',['receipt','i'])
    h.block('next',['receipt','i']);h.env['i']=h.add(h.p('i'),1)
    h.branch(h.op('compare.lt',h.p('i'),h.const(8),typ='bool'),'word',['receipt','i'],'done',[])
    pieces.append(done(h,[('done',1),('bad',0)]))
    return 'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'+''.join(pieces)

if __name__=='__main__':
    SOURCE.write_text(generate());TARGET.write_text(caller());inspect(TARGET.read_bytes(),ORIGINAL.read_bytes())
