#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind qualified SWAPGS-first capture directly to the bounded canonical VFS."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'tests')]
from build_guest_open import LOCK, OBJECTS, compile_object, run, sha, symbols, text_section
from build_guest_open_iov import SUBJECTS, fixtures as iov_fixtures, input_paths, verify_linked as verify_iov
from native_guest_entry import prepare as prepare_entry
from test_vfs_syscall_capture_native import CONTROLS
from tools.bootstrap_hia_syscall_capture import validate_compiler as validate_capture

PREFIX = 'guest-vfs-sce'
FLAG = 'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE'
CASES = {
    'ok': (),
    'bad-context': ('HEPTAKERNEL_TEST_SCE_BAD_CONTEXT',),
    'bad-rsp': ('HEPTAKERNEL_TEST_SCE_BAD_RSP',),
    'bad-rcx': ('HEPTAKERNEL_TEST_SCE_BAD_RCX',),
    'bad-r11': ('HEPTAKERNEL_TEST_SCE_BAD_R11',),
    'bad-site': ('HEPTAKERNEL_TEST_SCE_BAD_SITE',),
    'wrong-r10': (),
    'wrong-rdi': (),
    'ignore-rsp': ('HEPTAKERNEL_TEST_SCE_BAD_RSP',),
    'ignore-rcx': ('HEPTAKERNEL_TEST_SCE_BAD_RCX',),
    'selected-cs': ('HEPTAKERNEL_TEST_SCE_SELECTED_CS',),
}


def fixtures():
    generated = iov_fixtures()
    path = Path('build/guest-open-iov-user.inc.S')
    data = path.read_text()
    old = 'gopen_user_start:\n'
    new = old + '    movw $0x4b, %ax\n    movw %ax, %gs\n'
    assert data.count(old) == 1
    data = data.replace(old, new)
    old = 'gopen_return_\\phase:\n'
    new = old + '    cmpq $0x602000, %rsp\n    jne gopen_user_bad\n'
    assert data.count(old) == 1
    data = data.replace(old, new)
    # This probe runs after the ordinary complete GPR witness and preserves its
    # final RAX canary value. Actual CPL3 MOV GS precedes every syscall sequence.
    old = '    cmpq %rax, -8(%rsp)\n    jne gopen_user_bad\n'
    new = old + ('    movw %gs, %ax\n    cmpw $0x4b, %ax\n    jne gopen_user_bad\n'
                 '    movabsq $0x735441434b475541, %rax\n'
                 '    cmpq %rax, %gs:0\n    jne gopen_user_bad\n')
    assert data.count(old) == 1
    path.write_text(data.replace(old,new))
    return generated


def verify_linked(elf,image,objects):
    bound=verify_iov(elf,image,objects)
    table=symbols(elf);vma,text=text_section(elf)
    for missing in ('gopen_entry','syscall_kernel_entry64','gopen_native_return','native_restore_user_frame'):
        assert missing not in table,missing
    entry=table['native_syscall_capture']-vma
    assert text[entry:entry+3]==b'\x0f\x01\xf8'
    sizes={'gopen_sce_descriptor':16,'gopen_sce_request':168,'gopen_sce_status':16,
           'gopen_sce_observation':112,'gopen_sce_before':8992,'gopen_sce_user_before':4096,
           'gopen_saved':128,'gopen_native_request':176,'gopen_native_reply':16,
           'gopen_native_frame':160,'gopen_native_context':40,'gopen_state':8992,
           'gopen_state_snapshot':8992,'gopen_user_snapshot':4096,
           'gopen_iov_q':4208,'gopen_iov_plan':8256,'gopen_iov_preview':4096,
           'stack_bottom':table['stack_top']-table['stack_bottom']}
    spans=sorted((table[n],table[n]+size,n) for n,size in sizes.items())
    assert sizes['stack_bottom']==262144
    assert all(0x100000<=start<end<=0x400000 for start,end,_ in spans)
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:])),spans
    assert table['gopen_sce_descriptor']%16==table['gopen_native_frame']%16==table['stack_top']%16==0
    assert table['stack_bottom']<=table['stack_top']-160<table['stack_top']
    bound.update(owned_nonoverlapping_spans=spans,raw_capture_frame=[table['stack_top']-160,table['stack_top']],
                 raw_capture_is_within_owned_stack=True,selected_frame_is_separate_from_stack=True,
                 direct_native_lstar=table['native_syscall_capture']+0xffff800000000000)
    return bound


def main(core,kernel,capture):
    os.chdir(ROOT);core=str(Path(core).resolve());kernel=Path(kernel).resolve();capture=Path(capture).resolve()
    assert sha(Path(core).read_bytes())==LOCK
    Path('build').mkdir(exist_ok=True)
    run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
    generated=fixtures();objects={};records={}
    specifications=(*OBJECTS[:-2],*SUBJECTS,
        ('src/vfs_syscall_capture.hepta','f0','native_vfs_syscall_capture'),
        ('src/x86_user_return_frame.hepta','f0','native_user_return_frame'))
    for path,original,alias in specifications:
        name=alias or Path(path).stem
        obj,record=compile_object(core,name,Path(path).read_bytes(),original,alias,PREFIX)
        record['source']=path;objects[name]=obj;records[name]=record
    extra,metadata,entry=prepare_entry(kernel,compile_object,PREFIX)
    objects.update(extra);records.update(metadata)
    path='src/x86_vfs_syscall_context.hepta';name='native_vfs_syscall_context'
    obj,record=compile_object(str(kernel/'compiler-rebuilt-2'),name,Path(path).read_bytes(),'f0',name,PREFIX)
    record['source']=path;objects[name]=obj;records[name]=record
    identity=validate_capture(capture)
    qualification=json.loads((capture/'report.json').read_text())['syscall_capture']
    path='src/x86_native_syscall_dispatch.hepta';name='native_syscall_capture'
    obj,record=compile_object(str(capture/'compiler-rebuilt-2'),name,Path(path).read_bytes(),'f0',name,PREFIX)
    assert record['native_text_sha256']==qualification['text_sha256']
    assert record['entry_offset']==qualification['lowering_offset']
    record['source']=path;objects[name]=obj;records[name]=record
    variants={};source=Path('src/vfs_syscall_capture.hepta').read_bytes()
    for name,(old,new) in CONTROLS.items():
        assert source.count(old)==1,name
        changed=source.replace(old,new);path=Path('build',PREFIX+'-'+name+'.hepta');path.write_bytes(changed)
        obj,record=compile_object(core,name,changed,'f0','native_vfs_syscall_capture',PREFIX)
        record['source']=str(path);variants[name]=(obj,record)
    report={'status':'BUILT_NOT_EXECUTED','cases':{},'native_initial_entry':entry,
            'capture_compiler':identity,'capture_qualification':qualification,'all_target_code_hia':False,
            'full_linux_acceptance':'HOLD'}
    for case,defines in CASES.items():
        linked,metadata=dict(objects),dict(records)
        if case in variants:linked['native_vfs_syscall_capture'],metadata['native_vfs_syscall_capture']=variants[case]
        flags=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
               'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV',
               'HEPTAKERNEL_NATIVE_USER_RETURN',FLAG,*entry['flags'],*defines]
        boot=Path('build',PREFIX+'-'+case+'-boot.o');elf=Path('build',PREFIX+'-'+case+'.elf')
        image=Path('build',PREFIX+'-'+case+'-multiboot.elf')
        run('cc',*['-D'+f+'=1' for f in flags],'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
        asm=subprocess.check_output(['objdump','-d',boot],text=True)
        privileged={op:len(re.findall(r'\b'+op+r'\s*$',asm,re.M)) for op in ('iretq','sysretq','swapgs','wrmsr')}
        assert privileged=={'iretq':0,'sysretq':0,'swapgs':0,'wrmsr':1},privileged
        run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*linked.values())
        assert not subprocess.check_output(['nm','-u',elf]).strip()
        run('objcopy','-O','elf32-i386',elf,image)
        bound=verify_linked(elf,image,metadata)
        report['cases'][case]={'elf':str(elf),'elf_sha256':sha(elf.read_bytes()),'image':str(image),
            'image_sha256':sha(image.read_bytes()),'objects':metadata,'defines':list(defines),
            'assembly_privileged_instruction_counts':privileged,**bound}
        print(case,bound['native_objects_bound'],'bound objects;',bound['syscall_sites'],'actual SYSCALL sites')
    paths=set(input_paths())|set(generated)|{'build/boot-cases.bin',
        'tests/build_guest_vfs_syscall_capture.py','tests/test_guest_vfs_syscall_capture.py',
        'tests/test_vfs_syscall_capture_native.py','tools/bootstrap_hia_syscall_capture.py',
        'tools/hia_syscall_capture_overlay.py','compatibility/hia-syscall-capture-toolchain-lock.json',
        'tools/vfs_syscall_capture.mk'}
    paths.update(record['source'] for case in report['cases'].values() for record in case['objects'].values())
    report['inputs']={p:sha(Path(p).read_bytes()) for p in sorted(paths)}
    assert validate_capture(capture)==identity
    Path('build',PREFIX+'-build-report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('core');p.add_argument('--kernel-compiler-dir',required=True,type=Path)
    p.add_argument('--capture-compiler-dir',required=True,type=Path)
    args=p.parse_args();main(args.core,args.kernel_compiler_dir,args.capture_compiler_dir)
