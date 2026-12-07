#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind real file-backed execve to original Core and kernel-profile objects."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from build_guest_open import LOCK,OBJECTS,SUBJECTS as OPEN_SUBJECTS,compile_object,run,sha,symbols,text_section
from guest_file_exec_scenario import prefix,suffix,expected_state,encode,elf_image,Model,PATH,BETA,MISSING,ARGV,ARG
from native_guest_entry import prepare,check_boot

PREFIX='guest-file-exec'
SUBJECTS=(*OPEN_SUBJECTS,
    ('src/vfs_ram_file_pwrite.hepta','f0','gopen_pram_f0'),
    ('src/x86_guest_pio_admit.hepta','guest_pio_admit','gopen_pio_admit_f0'),
    ('src/vfs_fd_exec_close.hepta','f0','gexec_close_f0'),
    ('src/elf64_load_segments.hepta','f0','gexec_elf_load'),
    ('src/elf64_page_plan.hepta','f0','gexec_page_plan'),
    ('src/elf64_page_fill.hepta','f0','gexec_page_fill'))
REFUSALS={
    'materialization':'HEPTAKERNEL_EXEC_REFUSE_MATERIALIZATION',
    'cas':'HEPTAKERNEL_EXEC_REFUSE_CAS',
    'cloexec-stage':'HEPTAKERNEL_EXEC_REFUSE_CLOEXEC'}
CONTROLS={
    'omit-cloexec-publication':(b'  published_copy:u32 = call(published_r,published_s,published_o64,published_zero,published_size) {"function":"exec_copy_state"}\n',b''),
    'omit-page-validation':(b'  contents_good:bool = call(contents_q,contents_r) {"function":"exec_contents"}',b'  contents_good:bool = const() {"value":true}'),
    'omit-open-textbusy':(b'  decode_busy:bool = bool.and(decode_same,decode_write)',b'  decode_busy:bool = const() {"value":false}'),
    'omit-writer-textbusy':(b'  writers_open:bool = call(writers_s,writers_inode) {"function":"exec_writable"}',b'  writers_open:bool = const() {"value":false}'),
}
CASES=('ok',*REFUSALS,'old-code-fault',*CONTROLS)


def program(old_fault=False, vectors=False):
    out=Path('build',PREFIX+'-program')
    flags=['-DHEPTAKERNEL_EXEC_OLD_CODE_FAULT=1'] if old_fault else []
    if vectors:flags.append('-DHEPTAKERNEL_EXEC_VECTOR_ARGS=1')
    run('cc',*flags,'-c','-m64','-nostdlib','-fno-pie','tests/guest_file_exec_program.S','-o',out.with_suffix('.o'))
    linker=Path('build',PREFIX+'-program.ld')
    linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    run('ld','-T',linker,'-o',out.with_suffix('.elf'),out.with_suffix('.o'))
    _,text=text_section(out.with_suffix('.elf'));image=elf_image(text)
    out.with_suffix('.bin').write_bytes(image)
    table=symbols(out.with_suffix('.elf'))
    sites=sorted((int(n.removeprefix('exec_site_')),a) for n,a in table.items() if n.startswith('exec_site_'))
    for i,a in sites:assert image[a-0x400000:a-0x400000+2]==b'\x0f\x05' and table[f'exec_return_{i}']==a+2
    return image,table,sites


def make_calls(image,table,sites,refusal=False,vectors=False):
    rows=prefix(image)
    argv,envp=ARGV,0
    if vectors:
        from guest_file_exec_vectors_scenario import ARGV as vector_argv,ENVP as vector_envp,input_assembly
        assert len(image)<=vector_argv-0x600000
        argv,envp=vector_argv,vector_envp
    if refusal:rows.append(('exec',59,PATH,argv,envp,0,-5,b''))
    rows.append(('exec',59,PATH,argv,envp,0,0,b''))
    lines=['    gopen_fill 0','    leaq gexec_payload(%rip), %rsi','    movl $0x600000, %edi',f'    movl ${len(image)}, %ecx','    rep movsb',
        f'    movl $0x68706c61, {PATH}',f'    movw $0x61, {PATH+4}',
        f'    movl $0x61746562, {BETA}',f'    movb $0, {BETA+4}',
        f'    movl $0x68706c61, {MISSING}',f'    movw $0x62, {MISSING+4}',
        f'    movl $0x68706c61, {ARG}',f'    movw $0x61, {ARG+4}',
        f'    movq ${ARG}, {ARGV}',f'    movq $0, {ARGV+8}']
    if vectors:lines.extend(input_assembly())
    for i,(kind,nr,a,b,c,d,wanted,payload) in enumerate(rows):
        if kind=='pwrite' and c==1:lines.append(f'    movb ${payload[0]}, 0x600000')
        lines.append(f'    gopen_call {i}, {nr}, {a}, {b}, {c}, {wanted}, {d}')
    # Successful exec is terminal with respect to the old program.
    lines.append('    jmp gopen_user_bad')
    Path('build',PREFIX+'-user-calls.inc.S').write_text('\n'.join(lines)+'\n')
    Path('build',PREFIX+'-return-sites.inc.S').write_text(''.join(f'    .quad {table[f"exec_return_{i}"]}\n' for i,_ in sites))
    calls=len(rows)+len(sites)
    Path('build',PREFIX+'-constants.inc.S').write_text(f'.set GOPEN_CALLS, {calls}\n.set GEXEC_BAD_RIP, {table["exec_bad"]}\n.set GEXEC_PROBE_RIP, {table["exec_old_code_probe"]}\n')
    return rows,calls


def verify_linked(elf,image,objects,program_image,sites,old_calls):
    table=symbols(elf);vma,body=text_section(elf)
    assert text_section(image)==(vma,body)
    for meta in objects.values():
        native=text_section(meta['object'])[1];start=table[meta['symbol']]-meta['entry_offset']-vma
        assert start>=0 and body[start:start+len(native)]==native,meta['symbol']
    a_sites=[n for n in table if n.startswith('gopen_site_')]
    assert len(a_sites)==old_calls
    for name in a_sites:
        off=table[name]-vma;assert body[off:off+2]==b'\x0f\x05'
        assert table['gopen_return_'+name.removeprefix('gopen_site_')]==table[name]+2
    payload=table['gexec_payload']-vma
    assert body[payload:payload+len(program_image)]==program_image
    for _,address in sites:assert program_image[address-0x400000:address-0x400000+2]==b'\x0f\x05'
    assert table['gopen_user_end']-table['gopen_user_start']<=32768
    return {'native_objects_bound':len(objects),'old_program_syscalls':old_calls,'new_program_syscalls':len(sites),
            'old_program_bytes':table['gopen_user_end']-table['gopen_user_start'],
            'old_user_bad_rip':0x400000+table['gopen_user_bad']-table['gopen_user_start'],
            'file_bytes':len(program_image),'file_sha256':sha(program_image)}


def main(compiler,kernel_dir,*,native_return_compiler_dir=None,vectors=False):
    compiler=str(Path(compiler).resolve());kernel_dir=Path(kernel_dir).resolve()
    os.chdir(Path(__file__).resolve().parents[1]);assert sha(Path(compiler).read_bytes())==LOCK
    Path('build').mkdir(exist_ok=True)
    run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
    objects={};metadata={}
    for src,original,alias in (*OBJECTS[:-2],*SUBJECTS):
        name=alias or Path(src).stem
        obj,meta=compile_object(compiler,name,Path(src).read_bytes(),original,alias,PREFIX)
        meta['source']=src;objects[name]=obj;metadata[name]=meta
    native,records,entry=prepare(kernel_dir,compile_object,PREFIX);objects.update(native);metadata.update(records)
    native_return=None
    if native_return_compiler_dir is not None:
        from native_guest_return import prepare as prepare_return
        native,records,native_return=prepare_return(compiler,kernel_dir,
            native_return_compiler_dir,compile_object,PREFIX)
        objects.update(native);metadata.update(records)
    src='src/vfs_exec_image.hepta';source=Path(src).read_bytes();kernel=str(kernel_dir/'compiler-rebuilt-2')
    obj,meta=compile_object(kernel,'gexec_image_f0',source,'f0','gexec_image_f0',PREFIX)
    meta['source']=src;objects['gexec_image_f0']=obj;metadata['gexec_image_f0']=meta
    variants={}
    for case,(old,new) in CONTROLS.items():
        assert source.count(old)==1,case
        changed=source.replace(old,new);name=Path('build',f'{PREFIX}-{case}.hepta');name.write_bytes(changed)
        obj,meta=compile_object(kernel,case,changed,'f0','gexec_image_f0',PREFIX);meta['source']=str(name)
        assert meta['native_text_sha256']!=metadata['gexec_image_f0']['native_text_sha256']
        variants[case]=(obj,meta)
    report={'core_compiler_sha256':LOCK,'native_entry':entry,'full_linux_acceptance':'HOLD','cases':{}}
    if vectors:
        from guest_file_exec_vectors_scenario import metadata as vector_metadata
        report['vector_workload']=vector_metadata()
    if native_return is not None:report['native_return']=native_return
    for case in CASES:
        old_fault=case=='old-code-fault';refusal=case in REFUSALS or case=='omit-page-validation'
        payload,table,sites=program(old_fault,vectors);rows,calls=make_calls(payload,table,sites,refusal,vectors)
        Path('build',PREFIX+'-initial-state.bin').write_bytes(encode(Model()))
        Path('build',PREFIX+'-expected-state.bin').write_bytes(expected_state(payload))
        flags=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO',
            'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE','HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',*entry['flags']]
        if case in REFUSALS:flags.append(REFUSALS[case])
        if case=='omit-page-validation':flags.append(REFUSALS['materialization'])
        if native_return is not None:flags.extend(native_return['flags'])
        boot=Path('build',f'{PREFIX}-{case}-boot.o');elf=Path('build',f'{PREFIX}-{case}.elf');image=Path('build',f'{PREFIX}-{case}-multiboot.elf')
        run('cc',*['-D'+f+'=1' for f in flags],'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
        if native_return is not None:
            from native_guest_return import check_boot as check_return_boot
            check_return_boot(boot)
        else:check_boot(boot)
        linked=dict(objects);records=dict(metadata)
        if case in variants:linked['gexec_image_f0'],records['gexec_image_f0']=variants[case]
        run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*linked.values())
        assert not subprocess.check_output(['nm','-u',elf]).strip()
        run('objcopy','-O','elf32-i386',elf,image)
        bound=verify_linked(elf,image,records,payload,sites,len(rows))
        frozen={}
        for name in ('program.bin','constants.inc.S','user-calls.inc.S','return-sites.inc.S','initial-state.bin','expected-state.bin'):
            data=Path('build',PREFIX+'-'+name).read_bytes();path=Path('build',f'{PREFIX}-{case}-{name}');path.write_bytes(data);frozen[str(path)]=sha(data)
        report['cases'][case]={'image':str(image),'image_sha256':sha(image.read_bytes()),'elf':str(elf),'elf_sha256':sha(elf.read_bytes()),
            'calls':calls,'objects':records,'fixtures':frozen,'new_user_bad_rip':table['exec_bad'],'old_code_probe_rip':table['exec_old_code_probe'],
            'program_sites':sites,**bound}
        print(case, calls, 'syscalls;', len(payload), 'runtime-written ELF bytes;',len(records),'native objects')
    paths=['arch/x86_64/boot.S','arch/x86_64/linker.ld','arch/x86_64/vfs_guest_open.inc.S',
           'arch/x86_64/vfs_guest_file_exec.inc.S','arch/x86_64/vfs_guest_file_exec_user.inc.S',
           'arch/x86_64/vfs_guest_open_pio.inc.S','arch/x86_64/vfs_guest_open_truncate.inc.S','arch/x86_64/vfs_guest_open_otrunc.inc.S',
           'tests/build_guest_file_exec.py','tests/guest_file_exec_program.S','tests/guest_file_exec_scenario.py',
           'tests/test_guest_file_exec.py','tests/test_vfs_exec_image_native.py',
           'tests/build_guest_open.py','tests/native_guest_entry.py','tools/bootstrap_hia_kernel.py','compatibility/hia-kernel-toolchain-lock.json',
           'tests/test_guest_open_native.py','tests/test_guest_open_otrunc_native.py','tests/test_guest_open_replace_native.py',
           'tests/test_guest_open_truncate_native.py','tests/test_guest_open_seek_native.py','tests/test_guest_open_pio_native.py','tests/test_guest_pio_native.py',
           'tests/test_guest_io_native.py','tests/build_guest_pwrite.py','tests/build_guest_fcntl.py','tests/boot-cases.json','tools/pack_boot_cases.py']
    if native_return is not None:
        from native_guest_return import INPUTS
        paths.extend(INPUTS)
    if vectors:paths.append('tests/guest_file_exec_vectors_scenario.py')
    report['inputs']={path:sha(Path(path).read_bytes()) for path in paths}
    Path('build',PREFIX+'-build-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('compiler');ap.add_argument('kernel_dir')
    ap.add_argument('--native-return-compiler-dir',type=Path)
    ap.add_argument('--vectors',action='store_true')
    args=ap.parse_args()
    main(args.compiler,args.kernel_dir,native_return_compiler_dir=args.native_return_compiler_dir,vectors=args.vectors)
