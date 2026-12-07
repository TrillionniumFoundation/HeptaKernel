#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind three actual execve publications and reuse of the first backing bank."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build_guest_file_exec as initial
from build_guest_open import LOCK,OBJECTS,compile_object,run,sha,symbols,text_section
from native_guest_entry import prepare,check_boot
from guest_file_exec_scenario import elf_image,encode,Model
from guest_file_reexec_scenario import parent_first,child_calls,parent_final,expected_state

PREFIX='guest-file-reexec'
REFUSALS={'second-materialization':(2,'HEPTAKERNEL_EXEC_REFUSE_MATERIALIZATION'),
          'second-cas':(2,'HEPTAKERNEL_EXEC_REFUSE_CAS'),
          'third-materialization':(3,'HEPTAKERNEL_EXEC_REFUSE_MATERIALIZATION'),
          'third-cas':(3,'HEPTAKERNEL_EXEC_REFUSE_CAS'),
          'third-cloexec':(3,'HEPTAKERNEL_EXEC_REFUSE_CLOEXEC')}
CASES=('ok',*REFUSALS,'stale-executable-pin','stale-exec-generation')
CONTROLS=CASES[-2:]


def programs(refusal=0,full_gprs=False):
    linker=Path('build',PREFIX+'-program.ld')
    linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    images={};tables={}
    for stage in ('child','parent'):
        out=Path('build',PREFIX+'-'+stage)
        flag=['-DHEPTAKERNEL_REEXEC_REFUSE_'+('SECOND' if refusal==2 else 'THIRD')+'=1'] if refusal else []
        if full_gprs:flag.append('-DHEPTAKERNEL_REEXEC_FULL_GPRS=1')
        run('cc',*flag,'-c','-m64','-nostdlib','-fno-pie','tests/guest_file_reexec_'+stage+'.S','-o',out.with_suffix('.o'))
        run('ld','-T',linker,'-o',out.with_suffix('.elf'),out.with_suffix('.o'))
        images[stage]=elf_image(text_section(out.with_suffix('.elf'))[1]);tables[stage]=symbols(out.with_suffix('.elf'))
        out.with_suffix('.bin').write_bytes(images[stage])
        address=tables[stage]['rex_syscall_site'];assert images[stage][address-0x400000:address-0x400000+2]==b'\x0f\x05'
        assert tables[stage]['rex_syscall_return']==address+2
    child_offset=tables['parent']['rex_child']-0x400000
    assert images['parent'][child_offset:child_offset+len(images['child'])]==images['child']
    return images,tables


def mutated(source,case):
    if case=='stale-executable-pin':
        old=b'  published_b:u32 = call(published_s,published_o9008,published_inode) {"function":"put"}\n  published_c:u32 = call(published_s,published_o9016,published_version) {"function":"put"}'
        new=b'''  fault_old_inode:u64 = call(published_s,published_o9008) {"function":"state_at"}
  fault_old_version:u64 = call(published_s,published_o9016) {"function":"state_at"}
  fault_initial:bool = compare.eq(fault_old_inode,published_zero)
  fault_inode:u64 = select(fault_initial,published_inode,fault_old_inode)
  fault_version:u64 = select(fault_initial,published_version,fault_old_version)
  published_b:u32 = call(published_s,published_o9008,fault_inode) {"function":"put"}
  published_c:u32 = call(published_s,published_o9016,fault_version) {"function":"put"}'''
    else:
        old=b'  plan_next:u64 = int.add.wrap(plan_before,plan_one)'
        new=b'  plan_next:u64 = const() {"value":2}'
    assert source.count(old)==1,(case,old)
    return source.replace(old,new)


def verify_linked(elf,image,objects,payloads,tables,old_calls):
    parent=payloads['parent'];sites=[(0,tables['parent']['rex_syscall_site'])]
    bound=initial.verify_linked(elf,image,objects,parent,sites,old_calls)
    start=tables['parent']['rex_child']-0x400000
    assert parent[start:start+len(payloads['child'])]==payloads['child']
    for stage,payload in payloads.items():
        address=tables[stage]['rex_syscall_site'];assert payload[address-0x400000:address-0x400000+2]==b'\x0f\x05'
    bound.update({'static_new_user_syscall_sites':2,'successful_exec_publications':3,
                  'parent_file_bytes':len(parent),'child_file_bytes':len(payloads['child']),
                  'parent_file_sha256':sha(parent),'child_file_sha256':sha(payloads['child'])})
    del bound['new_program_syscalls']
    return bound


def main(compiler,kernel_directory,*,native_return_compiler_dir=None):
    compiler=str(Path(compiler).resolve());kernel_directory=Path(kernel_directory).resolve()
    os.chdir(Path(__file__).resolve().parents[1]);assert sha(Path(compiler).read_bytes())==LOCK
    Path('build').mkdir(exist_ok=True);run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
    objects={};metadata={}
    for src,original,alias in (*OBJECTS[:-2],*initial.SUBJECTS):
        name=alias or Path(src).stem;obj,meta=compile_object(compiler,name,Path(src).read_bytes(),original,alias,PREFIX)
        meta['source']=src;objects[name]=obj;metadata[name]=meta
    native,records,entry=prepare(kernel_directory,compile_object,PREFIX);objects.update(native);metadata.update(records)
    native_return=None
    if native_return_compiler_dir is not None:
        from native_guest_return import prepare as prepare_return
        native,records,native_return=prepare_return(compiler,kernel_directory,
            native_return_compiler_dir,compile_object,PREFIX)
        objects.update(native);metadata.update(records)
    source=Path('src/vfs_exec_image.hepta').read_bytes();kernel=str(kernel_directory/'compiler-rebuilt-2')
    obj,meta=compile_object(kernel,'gexec_image_f0',source,'f0','gexec_image_f0',PREFIX)
    meta['source']='src/vfs_exec_image.hepta';objects['gexec_image_f0']=obj;metadata['gexec_image_f0']=meta
    mutants={}
    for case in CONTROLS:
        changed=mutated(source,case);path=Path('build',PREFIX+'-'+case+'.hepta');path.write_bytes(changed)
        obj,meta=compile_object(kernel,case,changed,'f0','gexec_image_f0',PREFIX);meta['source']=str(path)
        assert meta['native_text_sha256']!=metadata['gexec_image_f0']['native_text_sha256'];mutants[case]=(obj,meta)
    report={'core_compiler_sha256':LOCK,'native_entry':entry,'full_linux_acceptance':'HOLD','cases':{}}
    if native_return is not None:report['native_return']=native_return
    included=set()
    for case in CASES:
        refusal=REFUSALS[case][0] if case in REFUSALS else 0
        payloads,tables=programs(refusal,native_return is not None)
        parent,child=payloads['parent'],payloads['child'];state,trace=expected_state(parent,child,refusal)
        stages=[('parent',len(parent_first(child,refusal==2))),('child',len(child_calls(refusal==3))),('parent',len(parent_final()))]
        returns=[tables[stage]['rex_syscall_return'] for stage,count in stages for _ in range(count)]
        table={'exec_bad':tables['parent']['rex_bad'],'exec_old_code_probe':tables['parent']['rex_bad'],
               **{f'exec_return_{i}':address for i,address in enumerate(returns)}}
        sites=[(i,address-2) for i,address in enumerate(returns)]
        rows,calls=initial.make_calls(parent,table,sites)
        assert calls==len(trace)
        Path('build/guest-file-exec-program.bin').write_bytes(parent)
        Path('build/guest-file-exec-initial-state.bin').write_bytes(encode(Model()))
        Path('build/guest-file-exec-expected-state.bin').write_bytes(state)
        flags=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO',
               'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE','HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
               'HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_REEXEC',*entry['flags']]
        if refusal:flags.extend((REFUSALS[case][1],'HEPTAKERNEL_REEXEC_REFUSE_GENERATION='+str(refusal)))
        if native_return is not None:flags.extend(native_return['flags'])
        boot=Path('build',PREFIX+'-'+case+'-boot.o');elf=Path('build',PREFIX+'-'+case+'.elf');image=Path('build',PREFIX+'-'+case+'-multiboot.elf')
        definitions=['-D'+flag if '=' in flag else '-D'+flag+'=1' for flag in flags]
        run('cc',*definitions,'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
        if native_return is not None:
            from native_guest_return import check_boot as check_return_boot
            check_return_boot(boot)
        else:check_boot(boot)
        dependencies=subprocess.check_output(['cc',*definitions,'-MM','arch/x86_64/boot.S'],text=True)
        for name in dependencies.replace('\\\n',' ').split(':',1)[1].split():
            path=Path(os.path.normpath(name))
            if path.is_absolute():path=path.relative_to(Path.cwd())
            if not str(path).startswith('build/'):included.add(str(path))
        linked=dict(objects);records=dict(metadata)
        if case in mutants:linked['gexec_image_f0'],records['gexec_image_f0']=mutants[case]
        run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*linked.values())
        assert not subprocess.check_output(['nm','-u',elf]).strip();run('objcopy','-O','elf32-i386',elf,image)
        bound=verify_linked(elf,image,records,payloads,tables,len(rows));frozen={}
        for name in ('constants.inc.S','user-calls.inc.S','return-sites.inc.S','initial-state.bin','expected-state.bin'):
            data=Path('build/guest-file-exec-'+name).read_bytes();path=Path('build',PREFIX+'-'+case+'-'+name);path.write_bytes(data);frozen[str(path)]=sha(data)
        for stage,data in payloads.items():
            path=Path('build',PREFIX+'-'+case+'-'+stage+'.bin');path.write_bytes(data);frozen[str(path)]=sha(data)
        report['cases'][case]={'calls':calls,'refusal_generation':refusal,'elf':str(elf),'elf_sha256':sha(elf.read_bytes()),
            'image':str(image),'image_sha256':sha(image.read_bytes()),'objects':records,'fixtures':frozen,'tables':tables,
            'new_program_call_stages':stages,'expected_state_sha256':sha(state),**bound}
        report['cases'][case]['full_register_user_checks']=native_return is not None
        print(case,calls,'syscalls;',len(parent),len(child),'runtime-written ELF bytes')
    paths=set(['tests/build_guest_file_exec.py','tests/guest_file_exec_scenario.py','tests/build_guest_open.py',
        'arch/x86_64/boot.S','arch/x86_64/linker.ld','arch/x86_64/vfs_guest_open.inc.S','arch/x86_64/vfs_guest_file_exec.inc.S',
        'arch/x86_64/vfs_guest_file_exec_user.inc.S','arch/x86_64/vfs_guest_open_pio.inc.S','arch/x86_64/vfs_guest_open_truncate.inc.S',
        'arch/x86_64/vfs_guest_file_reexec_observer.inc.S',
        'tests/build_guest_file_reexec.py','tests/test_guest_file_reexec.py','tests/guest_file_reexec_scenario.py',
        'tests/guest_file_reexec_parent.S','tests/guest_file_reexec_child.S','tests/guest_file_reexec_common.inc.S',
        'tests/native_guest_entry.py','tools/bootstrap_hia_kernel.py','tools/pack_boot_cases.py','tests/boot-cases.json',
        'compatibility/hia-kernel-toolchain-lock.json','compatibility/hia-toolchain-lock.json'])
    for case in report['cases'].values():
        paths.update(meta['source'] for meta in case['objects'].values() if not meta['source'].startswith('build/'))
    paths.update(included)
    if native_return is not None:
        from native_guest_return import INPUTS
        paths.update(INPUTS)
    # Capture the transitive independent-model/build helpers actually imported.
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if not isinstance(name,str) or not name.endswith('.py'):continue
        try:path=Path(name).resolve().relative_to(Path.cwd())
        except ValueError:continue
        if not str(path).startswith('build/'):paths.add(str(path))
    report['inputs']={path:sha(Path(path).read_bytes()) for path in sorted(paths)}
    Path('build',PREFIX+'-build-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('compiler');ap.add_argument('kernel_directory')
    ap.add_argument('--native-return-compiler-dir',type=Path)
    args=ap.parse_args()
    main(args.compiler,args.kernel_directory,native_return_compiler_dir=args.native_return_compiler_dir)
