#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Disk CPL3 heap probes; completion remains a user-owned pause loop."""
from __future__ import annotations
import struct
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_prepared_heap_reference_v1 as oracle

def probe_assembly(events):
    out=[]
    for index,event in enumerate(events):
        at=support.DATA+oracle.WITNESS_OFFSET+index*oracle.WITNESS_BYTES
        size=event['pages']*oracle.PAGE;words=size//8
        label='.Lheap_'+str(index)
        out += [f'    cmpq ${event["counter"]},USER_COUNTER',
                f'    jne {label}_done',
                f'    movq ${event["counter"]},{at}',
                f'    movq ${1 if event["kind"]=="zero-fill" else 2},{at+8}',
                f'    movq ${size},{at+16}']
        if event['kind']=='zero-fill':
            out += ['    xorq %rax,%rax',f'    movl ${oracle.HEAP},%esi',
                    f'    movl ${words},%ecx',label+'_zero:',
                    '    orq (%rsi),%rax','    addq $8,%rsi',
                    f'    loop {label}_zero',f'    movq %rax,{at+24}',
                    f'    movabsq ${event["seed"]},%rax',
                    f'    movabsq ${oracle.PATTERN_STEP},%r8',
                    f'    movl ${oracle.HEAP},%edi',f'    movl ${words},%ecx',
                    label+'_fill:','    movq %rax,(%rdi)','    addq %r8,%rax',
                    '    addq $8,%rdi',f'    loop {label}_fill']
        out += [f'    movabsq ${oracle.CHECK_SEED},%rax',
                f'    movabsq ${oracle.CHECK_MULTIPLIER},%r8',
                f'    movl ${oracle.HEAP},%esi',f'    movl ${words},%ecx',
                label+'_read:','    xorq (%rsi),%rax','    imulq %r8,%rax',
                '    addq $8,%rsi',f'    loop {label}_read']
        first=at+40 if event['kind']=='zero-fill' else at+32
        digest_at=at+32 if event['kind']=='zero-fill' else at+24
        out += [f'    movq %rax,{digest_at}',f'    movq {oracle.HEAP},%rax',
                f'    movq %rax,{first}',f'    movq {oracle.HEAP+size-8},%rax',
                f'    movq %rax,{first+8}',
                f'    movabsq ${oracle.WITNESS_TAG},%rax',f'    movq %rax,{at+56}',
                label+'_done:']
    return '\n'.join(out)+'\n'

def derive_source(seed,events):
    source=Path(seed['source']['path']).read_text()
    marker='user_loop:\n'
    assert source.count(marker)==1
    return source.replace(marker,marker+probe_assembly(events))

def rebuild_image(seed,code):
    entry_offset=seed['entry_offset']
    assert entry_offset+len(code)<=4096
    image=bytearray(Path(seed['path']).read_bytes())
    image[entry_offset:4096]=bytes(4096-entry_offset)
    image[entry_offset:entry_offset+len(code)]=code
    struct.pack_into('<Q',image,64+32,entry_offset+len(code))
    assert support.disk.elf_oracle.reference(bytes(image))==0
    return bytes(image)

def make(output,frozen,case):
    output=Path(output);output.mkdir()
    calls,events=oracle.stimulus(case)
    seed=support.user_program(output/'seed',frozen,case['variant'],plan=calls)
    target=output/'instrumented';target.mkdir()
    (target/'syscall-plan.bin').write_bytes(support.syscall_plan_bytes(calls))
    source,obj,linked=target/'user.S',target/'user.o',target/'user-linked.elf'
    source.write_text(derive_source(seed,events))
    commands=[]
    support.fixtures.command(target,'assemble-user',['as','--64','-I',target,'-o',obj,source],commands)
    support.fixtures.command(target,'link-user',['ld','-nostdlib','-z','noexecstack',
        '-Ttext='+hex(seed['entry']),'--entry=_start','-o',linked,obj],commands)
    support.fixtures.command(target,'disassemble-user',['objdump','-dr',linked],commands)
    parsed=support.elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    symbols={n:parsed['symbols'][n]['value'] for n in seed['symbols']}
    assert symbols['_start']==symbols['user_page']==seed['entry']
    assert code[symbols['user_syscall']-seed['entry']:symbols['user_return']-seed['entry']]==b'\x0f\x05'
    image=rebuild_image(seed,code);path=target/'init.elf';path.write_bytes(image)
    result=dict(seed,path=str(path),sha256=support.sha(image),symbols=symbols,
        code_sha256=support.sha(code),code_bytes=len(code),code_file_bytes=seed['entry_offset']+len(code),
        source=support.identity(source),object=support.identity(obj),linked=support.identity(linked),
        commands=commands,seed_program=seed,
        heap_probe=dict(schema='heptakernel.prepared-heap-cpl3-program.v1',case=case,
            events=events,witness_offset=oracle.WITNESS_OFFSET,witness_record_bytes=oracle.WITNESS_BYTES,
            actual_user_loads=True,actual_user_stores=True,controller_memory_writes=False))
    support.write_json(output/'program.json',result);verify(result,case);return result

def verify(program,case):
    seed=program['seed_program'];calls,events=oracle.stimulus(case)
    assert program['plan']==seed['plan']==calls
    assert program['actual_syscall_goal']==seed['actual_syscall_goal']==len(calls)
    assert program['heap_probe']==dict(schema='heptakernel.prepared-heap-cpl3-program.v1',case=case,
        events=events,witness_offset=oracle.WITNESS_OFFSET,witness_record_bytes=oracle.WITNESS_BYTES,
        actual_user_loads=True,actual_user_stores=True,controller_memory_writes=False)
    for value in (seed,program):
        for key in ('source','object','linked'):
            row=value[key];assert support.identity(row['path'])==row
        raw=Path(value['path']).read_bytes()
        assert len(raw)==value['bytes'] and support.sha(raw)==value['sha256']
        assert Path(value['source']['path']).parent.joinpath('syscall-plan.bin').read_bytes()==support.syscall_plan_bytes(calls)
        for command in value['commands']:
            assert command['exit']==0
            for stream in ('stdout','stderr'):
                raw=Path(command[stream]).read_bytes()
                assert support.sha(raw)==command[stream+'_sha256']
    assert Path(program['source']['path']).read_text()==derive_source(seed,events)
    parsed=support.elf(Path(program['linked']['path']).read_bytes())
    code=parsed['sections']['.text']['data']
    assert support.sha(code)==program['code_sha256'] and len(code)==program['code_bytes']
    assert Path(program['path']).read_bytes()==rebuild_image(seed,code)
    assert program['symbols']=={n:parsed['symbols'][n]['value'] for n in seed['symbols']}
    return dict(status='PASS',events=len(events),full_program_bytes=program['bytes'],
        exact_assembly_derivation=True,complete_code_and_fixture_compared=True)
