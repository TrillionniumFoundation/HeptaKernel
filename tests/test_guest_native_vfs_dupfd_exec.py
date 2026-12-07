#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real native F_DUPFD/F_DUPFD_CLOEXEC affects real file exec, with the existing capture boundary."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import build_guest_file_exec as builder
import guest_file_exec_scenario as original
import native_guest_entry as entry
import test_guest_native_vfs_dupfd_syscalls as guest
import vfs_dupfd_exec_scenario as scenario
from build_guest_open import compile_object,run,sha,symbols,text_section
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_dupfd_syscall_support import binding

BRIDGE='''gopen_fcntl:
    /* NON-HIA ABI transport only: preserve the existing 120-byte capture,
     * copy it verbatim into an independent 128-byte view with zero padding. */
    leaq gopen_saved(%rip), %rsi
    leaq fcntl_exec_saved(%rip), %rdi
    movl $15, %ecx
    rep movsq
    movq $0, fcntl_exec_saved+120(%rip)
    leaq fcntl_exec_saved(%rip), %rdi
    movl $128, %esi
    leaq fcntl_exec_reply(%rip), %rdx
    movl $96, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call native_vfs_scalar_syscalls
    testl %eax, %eax
    jne gopen_internal
    movq fcntl_exec_reply(%rip), %rax
    jmp gopen_dispatch_return
.pushsection .data.boot,"aw",@progbits
.balign 16
fcntl_exec_saved: .zero 128
fcntl_exec_reply: .zero 96
.popsection
'''


def frozen():
    names=set(guest.frozen())
    names.update(src for src,_,_ in builder.SUBJECTS)
    names.update(('src/vfs_exec_image.hepta','tests/guest_file_exec_program.S',
        'tests/vfs_dupfd_exec_scenario.py','tests/test_guest_native_vfs_dupfd_exec.py'))
    return {name:sha((ROOT/name).read_bytes())for name in sorted(names)}


def derive(out):
    rows=[]
    def change(name,old,new):
        path=ROOT/name;before=path.read_bytes();assert before.count(old)==1,name
        after=before.replace(old,new);path.write_bytes(after)
        saved=out/('original-'+Path(name).name);saved.write_bytes(before)
        derived=out/('derived-'+Path(name).name);derived.write_bytes(after)
        rows.append(dict(path=name,before_sha256=sha(before),after_sha256=sha(after),
            before_text=old.decode(),after_text=new.decode(),original=str(saved),derived=str(derived)))
    name='arch/x86_64/vfs_guest_open.inc.S';whole=(ROOT/name).read_bytes()
    start=whole.index(b'gopen_fcntl:\n');end=whole.index(b'\ngopen_fault:',start)
    change(name,whole[start:end],BRIDGE.encode())
    change('arch/x86_64/vfs_guest_file_exec.inc.S',b'gexec_observe:\n',
        b'gexec_observe:\n    /* Independent raw final-state output; no state mutation. */\n    leaq gopen_state(%rip), %rdi\n    call fcntl_final_state\n')
    name='tests/guest_file_exec_program.S';whole=(ROOT/name).read_bytes()
    change(name,whole,scenario.program_source(whole.decode()).encode())
    return rows


def compile_base(args):
    objects={};core=args.compiler.resolve();kernel=args.kernel_compiler_dir/'compiler-rebuilt-2'
    assert sha(core.read_bytes())==builder.LOCK
    for src,original_symbol,alias in (*builder.OBJECTS[:-2],*builder.SUBJECTS):
        if alias=='gopen_flags_f0':continue
        name=alias or Path(src).stem
        _,meta=compile_object(str(core),name,(ROOT/src).read_bytes(),original_symbol,alias,'dupfd-exec')
        meta.update(source=src,compiler_sha256=sha(core.read_bytes()));objects[name]=meta
    _,records,config=entry.prepare(args.kernel_compiler_dir,compile_object,'dupfd-exec');objects.update(records)
    for alias,src,compiler in(('gexec_image_f0','src/vfs_exec_image.hepta',kernel),
        ('native_vfs_scalar_syscalls',guest.SOURCE,core)):
        _,meta=compile_object(str(compiler),alias,(ROOT/src).read_bytes(),'f0',alias,'dupfd-exec')
        meta.update(source=src,compiler_sha256=sha(compiler.read_bytes()));objects[alias]=meta
    return objects,config


def build(out,case,objects,config,image,program_table,sites,mutant=None):
    records={name:dict(meta)for name,meta in objects.items()}
    if mutant:records['gexec_image_f0']=mutant
    for meta in records.values():meta['object']=str(Path(meta['object']).resolve())
    previous=builder.prefix
    try:builder.prefix=scenario.prefix;rows,calls=builder.make_calls(image,program_table,sites)
    finally:builder.prefix=previous
    Path('build/guest-file-exec-initial-state.bin').write_bytes(original.encode(original.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(scenario.expected_state(image))
    flags=['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO','HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE','HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',*config['flags']]
    boot=out/(case+'-boot.o');observer=out/'exec-observer.o';elf=out/(case+'.elf');multiboot=out/(case+'-multiboot.elf')
    run('cc',*['-D'+flag+'=1'for flag in flags],'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privilege=entry.check_boot(boot)
    disassembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert 'gopen_flags_f0'not in disassembly and disassembly.count('native_vfs_scalar_syscalls')==1
    assert '<gopen_entry>:'in disassembly and '<gopen_capture_callback>:'not in disassembly
    run('cc','-DFCNTL_OBSERVED_STATE_BYTES=9024','-c','-m64','-nostdlib','-fno-pie','-o',observer,'tests/fixtures/vfs_fcntl_syscall_observer.S')
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','--wrap=native_vfs_scalar_syscalls',
        '-T','arch/x86_64/linker.ld','-o',elf,boot,observer,*[meta['object']for meta in records.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip()
    run('objcopy','-O','elf32-i386',elf,multiboot)
    bound=builder.verify_linked(elf,multiboot,records,image,sites,len(rows));table=symbols(elf)
    assert 'gopen_flags_f0'not in table
    spans=sorted((table[name],table[name]+length,name)for name,length in(
        ('gopen_saved',120),('fcntl_exec_saved',128),('fcntl_exec_reply',96),('gopen_state',9024),
        ('fcntl_observation_count',8),('fcntl_observation',18560),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(elf=str(elf),image=str(multiboot),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(multiboot.read_bytes()),
        objects=records,binding=bound,calls=calls,old_calls=len(rows),program_sites=sites,
        new_user_bad_rip=program_table['exec_bad'],owned_spans=spans,assembly_privilege_sites=privilege,
        observer_object=str(observer),observer_object_sha256=sha(observer.read_bytes()),
        actual_raw_capture='existing assembly capture; native raw-capture/file-exec guard retained',
        saved_view='120 captured bytes copied unchanged, plus an independent zero padding word',
        state_view_bytes=8992,observed_underlying_state_bytes=9024)


def observe(args,out,case,record,board,payload):
    elf=Path(record['elf']);image=Path(record['image']);table=symbols(elf);stem=case+'-'+board
    trace=out/(stem+'.trace');states=out/(stem+'.states');final=out/(stem+'.final-state');log=out/(stem+'.log')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
        '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace),
        '-chardev','file,id=states,path='+str(states),'-device','isa-debugcon,iobase=0xe8,chardev=states',
        '-chardev','file,id=final,path='+str(final),'-device','isa-debugcon,iobase=0xe7,chardev=final']
    result=subprocess.run(command,capture_output=True,timeout=30)
    log.write_bytes(result.stdout);(out/(stem+'.stderr')).write_bytes(result.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=result.returncode),indent=2)+'\n')
    assert not result.stderr,result.stderr
    full=guest.observations(states.read_bytes(),9024)
    expected=[row for row in scenario.history(payload)if row['case'][1]==72]
    if case!='ok':expected=[row for row in expected if row['phase']<=record['old_calls']]
    assert len(full)==len(expected),(case,len(full),len(expected))
    joined=[]
    for item,want in zip(full,expected):
        index=want['phase'];kind,nr,a,b,c,d,value,_=want['case']
        before_exec=index<record['old_calls'];suffix_index=index-record['old_calls']
        rip=(0x400000+table['gopen_return_'+str(index)]-table['gopen_user_start'])if before_exec else record['program_sites'][suffix_index][1]+2
        saved=dict(guest.capture.SEEDS,rax=nr,rdi=a,rsi=b,rdx=c,r10=d,rcx=rip,r11=0x202,rsp=0)
        q=struct.pack('<16Q',*(saved[name]&guest.capture.U64 for name in guest.capture.SAVED))
        assert item['input_before']==item['input_after']==q,(case,index,'saved registers')
        # The retained legacy LSTAR enters the supervisor high-half alias;
        # RIP-relative ABI pointers therefore use that exact mapping.
        assert item['qptr']==guest.capture.HIGH+table['fcntl_exec_saved']
        assert item['rptr']==guest.capture.HIGH+table['fcntl_exec_reply']
        assert item['sptr']==guest.capture.HIGH+table['gopen_state']
        assert item['code']==0
        if case!='ok'and not before_exec:value=1
        assert item['reply_after']==struct.pack('<Q',value&guest.capture.U64)+bytes(88),(case,index,item['reply_after'].hex(),value)
        equal=(item['state_before']==want['before']and item['state_after']==want['after'])
        if case=='ok'or before_exec:assert equal,(case,index,'whole canonical plus exec pin')
        if case!='ok'and not before_exec:assert not equal
        assert item['state_before'][8992:]==item['state_after'][8992:]
        changed=[at for at,(x,y)in enumerate(zip(item['state_before'],item['state_after']))if x!=y]
        allowed=set()
        if kind=='dupfd'and value>=0:
            obj=struct.unpack_from('<Q',item['state_before'],32*(a&0xffffffff)+8)[0]-1
            allowed=set(range(32*value,32*value+24))|set(range(256+16*value,272+16*value))|set(range(384+48*obj,432+48*obj))
        assert set(changed)<=allowed,(index,changed)
        assert item['state_before'][768:]==item['state_after'][768:]
        joined.append(dict(phase=index,kind=kind,descriptor=a&0xffffffff,command=b&0xffffffff,result=value,
            core=item['code'],state_view_bytes=8992,observed_state_bytes=9024,before_exec=before_exec,
            input_sha256=sha(q),reply_sha256=sha(item['reply_after']),before_sha256=sha(item['state_before']),after_sha256=sha(item['state_after']),
            pin_before_hex=item['state_before'][8992:].hex(),pin_after_hex=item['state_after'][8992:].hex(),
            changed_state_offsets=changed,independent_full_state_equal=equal))
    lines=result.stdout.splitlines();positive=case=='ok'
    assert result.returncode==(45 if positive else 35),(case,board,result.returncode,result.stdout[-2000:])
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    assert lines.count(b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED')==1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==5
    frames=record['calls']if positive else record['old_calls']+1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==frames,(case,lines.count(b'HIA GUEST OPEN FRAME ADMITTED'),frames)
    if positive:
        assert lines.count(b'HIA CPL3 CANONICAL FILE EXECVE PASS')==1
        assert b'HIA GUEST OPEN USER MISMATCH'not in lines and b'HIA GUEST OPEN STATE MISMATCH'not in lines
        assert final.read_bytes()==scenario.expected_state(payload)
        # No exception is a successful termination mechanism for this profile:
        # the derived program B executes exit(0), whose full-state observer
        # emits the complete state before the exact debug-exit receipt.
        unexpected=re.findall(r'v=(?:00|06|0d|0e) e=[0-9a-f]+ i=[01] cpl=[03] IP=',trace.read_text())
        assert not unexpected,unexpected
    else:
        assert lines.count(b'HIA GUEST OPEN USER MISMATCH')==1 and b'HIA CPL3 CANONICAL FILE EXECVE PASS'not in lines
        assert not final.read_bytes()
        guest.capture.verify_trace(trace,record['new_user_bad_rip'])
    builder.verify_linked(elf,image,record['objects'],payload,record['program_sites'],record['old_calls'])
    assert sha(elf.read_bytes())==record['elf_sha256']and sha(image.read_bytes())==record['image_sha256']
    return dict(case=case,board=board,status='PASS'if positive else'DETECTED',exit_code=result.returncode,
        actual_cpl3_calls=frames,native_fcntl_calls=len(full),dupfd_calls=sum(r['kind']=='dupfd'for r in joined),
        dupfd_cloexec_calls=sum(r['kind']=='dupfd'and r['command']==1030 for r in joined),
        actual_exec_publications=1,failed_exec_full_state_unchanged=5,new_program_reached=True,
        all_target_code_hia=False,native_raw_capture_exec_integration=False,joined=joined,
        final_state_bytes=len(final.read_bytes()),final_state_sha256=sha(final.read_bytes()),
        trace_sha256=sha(trace.read_bytes()),states_sha256=sha(states.read_bytes()),log_sha256=sha(result.stdout))


def linux_reference(image,path):
    assert sys.platform=='linux'and os.uname().machine=='x86_64';raw=raw_syscall()
    with tempfile.TemporaryDirectory(prefix='hepta-dupfd-exec-')as directory:
        root=Path(directory);(root/'alpha').write_bytes(image);(root/'alpha').chmod(0o700);(root/'beta').write_bytes(b'UVWXYZ')
        read,write=os.pipe();report_fd=raw(72,write,1030,64);assert report_fd>=64;os.close(write)
        names={original.PATH:C.create_string_buffer(b'alpha'),original.BETA:C.create_string_buffer(b'beta'),original.MISSING:C.create_string_buffer(b'alphb')}
        argument=C.create_string_buffer(b'alpha');argv=(C.c_void_p*2)(C.addressof(argument),0)
        pid=os.fork()
        if pid==0:
            try:
                os.chdir(directory)
                for fd in range(64):raw(3,fd)
                model=scenario.Model();history=[]
                for phase,case in enumerate(scenario.prefix(image)):
                    kind,nr,a,b,c,d,wanted,payload=case
                    if kind=='open':value=raw(nr,a,C.addressof(names[b]),c,d)
                    elif kind=='pwrite':data=C.create_string_buffer(payload);value=raw(nr,a,C.addressof(data),c,d)
                    elif kind=='exec':value=raw(nr,C.addressof(names[a]),-1 if b==-1 else C.addressof(argv),c)
                    elif kind in('dup','close'):value=raw(nr,a)
                    elif kind=='truncate':value=raw(nr,a,b)
                    elif kind in('seek','dupfd','fcntl'):value=raw(nr,a,b,c)
                    else:raise AssertionError(kind)
                    assert value==wanted,(phase,case,value)
                    scenario.advance(model,case);descriptors={}
                    for fd,(_,obj,clo)in enumerate(model.fds):
                        flag=raw(72,fd,1,0)
                        if obj is None:assert flag==-9;continue
                        cursor=raw(8,fd,0,1);assert flag==int(clo)and cursor==model.ofds[obj][2],(phase,fd,flag,cursor)
                        descriptors[str(fd)]=dict(cloexec=flag,cursor=cursor)
                    history.append(dict(phase=phase,kind=kind,syscall=nr,result=value,descriptors=descriptors))
                assert os.pread(6,4096,0)==image and os.pread(2,4096,0)==b'UVWXYZ'
                os.write(report_fd,json.dumps(dict(status='READY_FOR_EXEC',prefix=history)).encode())
                value=raw(59,C.addressof(names[original.PATH]),C.addressof(argv),0)
                raise AssertionError(('successful exec unexpectedly returned',value))
            except BaseException as error:
                os.write(report_fd,('\nERROR '+repr(error)).encode());os._exit(111)
        os.close(report_fd);chunks=[]
        while True:
            chunk=os.read(read,65536)
            if not chunk:break
            chunks.append(chunk)
        os.close(read);_,status=os.waitpid(pid,0);text=b''.join(chunks)
        assert os.WIFEXITED(status)and os.WEXITSTATUS(status)==0,(status,text)
        observed=json.loads(text);assert observed['status']=='READY_FOR_EXEC'
        assert(root/'alpha').read_bytes()==image and(root/'beta').read_bytes()==b'UVGOEXEC'
        report=dict(status='PASS',linux_release=os.uname().release,file_sha256=sha(image),file_bytes=len(image),
            matching_raw_prefix_calls=len(observed['prefix']),prefix=observed['prefix'],actual_execve_entered_identical_elf=True,
            program_exit_status=0,final_beta_hex=b'UVGOEXEC'.hex(),full_linux_acceptance='HOLD')
    path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');return report


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    inputs=frozen();identity=guest.capture.validate_kernel(args.kernel_compiler_dir);execution=guest.capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-dupfd-exec.v1',status='FAIL',source_binding=binding(),inputs=inputs,
        toolchain=identity,execution_tools=execution,observations=[],controls=[],all_target_code_hia=False,full_linux_acceptance='HOLD')
    try:
        derivations=derive(out);report['fixture_derivations']=derivations
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        objects,config=compile_base(args);report['native_entry']=config
        payload,program_table,sites=builder.program();report['linux_reference']=linux_reference(payload,out/'linux-reference.json')
        record=build(out,'ok',objects,config,payload,program_table,sites);report['positive_build']=record
        for board in('pc','q35'):
            report['observations'].append(observe(args,out,'ok',record,board,payload));print(board+': actual F_DUPFD/F_DUPFD_CLOEXEC + actual exec CLOEXEC PASS',flush=True)
        old,new=builder.CONTROLS['omit-cloexec-publication'];source=(ROOT/'src/vfs_exec_image.hepta').read_bytes();assert source.count(old)==1
        changed=source.replace(old,new);path=out/'omit-cloexec-publication.hepta';path.write_bytes(changed)
        _,meta=compile_object(str(args.kernel_compiler_dir/'compiler-rebuilt-2'),'omit-cloexec-publication',changed,'f0','gexec_image_f0','dupfd-exec-control')
        meta['source']=str(path);assert meta['native_text_sha256']!=objects['gexec_image_f0']['native_text_sha256']
        record=build(out,'omit-cloexec-publication',objects,config,payload,program_table,sites,meta)
        runs=[observe(args,out,'omit-cloexec-publication',record,board,payload)for board in('pc','q35')]
        report['controls'].append(dict(case='omit-cloexec-publication',status='DETECTED',build=record,runs=runs))
        print('Omitted native exec publication: first actual post-exec GETFD detected on PC/Q35',flush=True)
        altered={row['path']:row['after_sha256']for row in derivations}
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==altered.get(name,digest),name
        assert identity==guest.capture.validate_kernel(args.kernel_compiler_dir)
        assert execution==guest.capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',guest_runs=4,positive_cpl3_calls=sum(r['actual_cpl3_calls']for r in report['observations']),
            positive_dupfd_calls=sum(r['dupfd_calls']for r in report['observations']),
            positive_dupfd_cloexec_calls=sum(r['dupfd_cloexec_calls']for r in report['observations']),
            positive_native_fcntl_calls=sum(r['native_fcntl_calls']for r in report['observations']),all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--kernel-compiler-dir',type=Path,required=True)
    ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--workspace-worker',action='store_true');args=ap.parse_args()
    if args.workspace_worker:report=worker(args)
    else:
        out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);workspace=out/'workspace';workspace.mkdir();inputs=frozen()
        for name in('arch','src','tests','tools','compatibility'):shutil.copytree(ROOT/name,workspace/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name,digest in inputs.items():assert sha((workspace/name).read_bytes())==digest,name
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_dupfd_exec.py'),'--workspace-worker',
            '--compiler',str(args.compiler.resolve()),'--kernel-compiler-dir',str(args.kernel_compiler_dir.resolve()),
            '--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        result=subprocess.run(command,cwd=workspace)
        if result.returncode:raise SystemExit(result.returncode)
        report=json.loads((out/'run/report.json').read_text());assert inputs==report['inputs']
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,('live source changed',name)
        report.update(isolated_workspace=str(workspace),live_inputs_reread=True)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({key:report[key]for key in('status','guest_runs','positive_cpl3_calls','positive_dupfd_calls','positive_dupfd_cloexec_calls','positive_native_fcntl_calls')}),flush=True)

if __name__=='__main__':main()
