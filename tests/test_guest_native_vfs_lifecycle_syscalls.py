#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Six real CPL3 VFS workloads with single-call native dup/close ownership."""
from __future__ import annotations
import argparse
import contextlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import test_guest_native_syscall_capture as capture
from build_guest_open import compile_object,run,sha,symbols,text_section
from test_x86_vfs_lifecycle_syscalls import mutation_specs
from vfs_lifecycle_syscall_support import binding as owner_binding

FLAG='HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS'
SCALAR_FLAG='HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS'
CONTROLS={
 # The first close(2) at phase 15 becomes close(0); the next open then
 # independently exposes the wrongly freed lowest FD as 0 instead of 2.
 'wrong-fd-register':('guest-open',16,0),
 'full-width-fd':('guest-open',73,-9),
 'omit-fd-generation':('guest-open',5,-5),
 'close-keeps-object':('guest-open',13,-5),
 'close-increments-refcount':('guest-open',13,-5),
 'reset-alias-cursor':('guest-open',20,1),
 'final-close-keeps-ofd':('guest-open',16,-5),
 'force-cloexec':('guest-open',5,1),
 'write-inode-tail':('guest-open',77,None),
}


def split_records(raw):
    at=0;ordinary=[];scalar=[];lifecycle=[]
    while at<len(raw):
        assert at+9<=len(raw)
        kind=chr(raw[at]);size=struct.unpack_from('<Q',raw,at+1)[0]
        end=at+9+size;assert end<=len(raw)
        if kind in ('S','L'):
            assert size==112
            phase,code=struct.unpack_from('<2Q',raw,at+9)
            reply=raw[at+25:end]
            assert len(reply)==96 and reply[8:]==bytes(88)
            (scalar if kind=='S' else lifecycle).append(dict(phase=phase,code=code,result=struct.unpack_from('<Q',reply)[0],reply_sha256=sha(reply)))
        else:ordinary.append(raw[at:end])
        at=end
    return b''.join(ordinary),scalar,lifecycle


def build(directory,prefix,case,builder,baseline,extra,control=None):
    objects={name:dict(meta) for name,meta in baseline['objects'].items()}
    # All three retired standalone exports are absent from this link.
    # The live lifecycle path cannot silently fall back to staged dup/close.
    for old in ('gopen_flags_f0','gopen_dup_f0','gopen_close_f0'):
        assert old in objects;del objects[old]
    objects.update(extra)
    if control:objects['native_vfs_lifecycle_syscalls']=control
    for meta in objects.values():
        meta['object']=str(Path(meta['object']).resolve())
    stem=prefix+'-'+case;boot=directory/(stem+'-boot.o');elf=directory/(stem+'.elf');image=directory/(stem+'-multiboot.elf')
    flags=capture.flags(prefix,'ok',builder)+['-D'+FLAG+'=1','-D'+SCALAR_FLAG+'=1']
    run('cc',*flags,'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privileged=capture.boot_checks(boot)
    disassembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert all(name not in disassembly for name in ('gopen_flags_f0','gopen_dup_f0','gopen_close_f0'))
    assert disassembly.count('native_vfs_scalar_syscalls')==1
    assert disassembly.count('native_vfs_lifecycle_syscalls')==1
    # dup/close share one view transport site. Its actual linked bytes contain
    # no old normalized-request field stores or standalone owner/backend call.
    transport=disassembly.split('<gopen_close>:',1)[-1].split('<gopen_metadata>:',1)[0]
    assert all(name not in transport for name in ('gopen_owner_f0','gopen_backend_q','gopen_plan'))
    assert 'native_vfs_lifecycle_syscalls' in transport
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*[m['object'] for m in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip()
    run('objcopy','-O','elf32-i386',elf,image)
    table=symbols(elf);bound=builder.verify_linked(elf,image,objects)
    assert all(name not in table for name in ('gopen_flags_f0','gopen_dup_f0','gopen_close_f0','gopen_existing'))
    spans=sorted((table[name],table[name]+size,name) for name,size in (
        ('gopen_saved',128),('gopen_scalar_record',112),('gopen_lifecycle_record',112),('gopen_state',8992),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    return dict(elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),
                objects=objects,binding=bound,owned_spans=spans,assembly_privilege_sites=privileged,
                standalone_flags_dup_close_exports_absent=True,lifecycle_transport_sites=1)


def observe(args,directory,prefix,case,build,builder,scenario,board):
    elf=Path(build['elf']);image=Path(build['image']);table=symbols(elf)
    stem=prefix+'-'+case+'-'+board
    trace=directory/(stem+'.trace');frames=directory/(stem+'.frames');log=directory/(stem+'.log')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
             '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace),
             '-debugcon','file:'+str(frames),'-global','isa-debugcon.iobase=0xe9']
    result=subprocess.run(command,capture_output=True,timeout=20)
    log.write_bytes(result.stdout);(directory/(stem+'.stderr')).write_bytes(result.stderr)
    (directory/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=result.returncode),indent=2)+'\n')
    assert not result.stderr,result.stderr
    ordinary,scalars,lifecycles=split_records(frames.read_bytes())
    evidence=capture.records(ordinary,table,scenario,case,prefix)
    expected_calls=len(scenario.SCENARIO) if case=='ok' else CONTROLS[case][1]
    assert evidence['captures']==expected_calls and evidence['returns']==expected_calls
    expected_indices=[i for i in range(expected_calls) if scenario.abi(scenario.SCENARIO[i])[0] in (8,72)]
    assert [x['phase']-1 for x in scalars]==expected_indices
    lifecycle_indices=[i for i in range(expected_calls) if scenario.abi(scenario.SCENARIO[i])[0] in (3,32)]
    assert [x['phase']-1 for x in lifecycles]==lifecycle_indices
    for record in scalars+lifecycles:
        i=record['phase']-1;expected=scenario.abi(scenario.SCENARIO[i])[-1]
        if case not in ('ok','write-inode-tail') and i==expected_calls-1:expected=CONTROLS[case][2]
        assert record['code']==0 and record['result']==expected&capture.U64,(case,i,record,expected)
    for i,record in enumerate(evidence['frames']):
        expected=scenario.abi(scenario.SCENARIO[i])[-1]
        if case not in ('ok','write-inode-tail') and i==expected_calls-1:expected=CONTROLS[case][2]
        assert record['result']==expected,(case,i,record,expected)
    lines=result.stdout.splitlines();state_control=case=='write-inode-tail'
    marker=capture.POSITIVE[prefix] if case=='ok' else b'HIA GUEST OPEN STATE MISMATCH' if state_control else b'HIA GUEST OPEN USER MISMATCH'
    markers=[line for line in lines if line.startswith((b'HIA CPL3 OPEN ',b'HIA GUEST OPEN ')) and line not in (b'HIA GUEST OPEN FRAME ADMITTED',b'HIA GUEST OPEN REFUSED UNCHANGED')]
    assert result.returncode==(45 if case=='ok' else 35) and markers==[marker],(prefix,case,board,result.returncode,markers,result.stdout[-2000:])
    refusals=sum(r['result']<0 for r in evidence['frames'])
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==expected_calls
    assert lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED')==refusals
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    rip=build['binding']['user_ok_rip' if case=='ok' or state_control else 'user_bad_rip']
    events=capture.verify_trace(trace,rip)
    msrs=capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+capture.HIGH},result.stdout.decode())
    builder.verify_linked(elf,image,build['objects'])
    assert sha(elf.read_bytes())==build['elf_sha256'] and sha(image.read_bytes())==build['image_sha256']
    return dict(prefix=prefix,case=case,board=board,status='PASS',exit_code=result.returncode,raw_captures=expected_calls,
                native_scalar_calls=len(scalars),native_lifecycle_calls=len(lifecycles),
                dup_calls=sum(scenario.abi(scenario.SCENARIO[i])[0]==32 for i in lifecycle_indices),
                close_calls=sum(scenario.abi(scenario.SCENARIO[i])[0]==3 for i in lifecycle_indices),
                refusals=refusals,scalar_records=scalars,lifecycle_records=lifecycles,raw_evidence=evidence,cpl3_events=events,msrs=msrs,
                trace_sha256=sha(trace.read_bytes()),frames_sha256=sha(frames.read_bytes()),log_sha256=sha(result.stdout))


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    core=args.compiler.resolve();kernel=args.kernel_compiler_dir.resolve();cap=args.capture_compiler_dir.resolve()
    identities=dict(kernel=capture.validate_kernel(kernel),capture=capture.validate_capture(cap))
    execution=capture.tools_identity(args.qemu,args.qemu_binary)
    inputs={name:sha((ROOT/name).read_bytes()) for name in capture.INPUTS}
    for name in ('src/x86_vfs_scalar_syscalls.hepta','tests/vfs_scalar_syscall_support.py',
                 'tests/test_x86_vfs_scalar_syscalls.py','tests/test_guest_native_vfs_scalar_syscalls.py',
                 'tools/vfs_native_scalar_syscalls.mk','src/x86_vfs_lifecycle_syscalls.hepta',
                 'tests/vfs_lifecycle_syscall_support.py','tests/test_x86_vfs_lifecycle_syscalls.py',
                 'tests/test_guest_native_vfs_lifecycle_syscalls.py','tools/vfs_native_lifecycle_syscalls.mk'):
        inputs[name]=sha((ROOT/name).read_bytes())
    report=dict(schema='heptakernel.native-vfs-lifecycle-syscalls-guest.v1',status='FAIL',source_binding=owner_binding(),
                toolchains=identities,execution_tools=execution,inputs=inputs,profiles={},controls=[],observations=[],
                full_linux_acceptance='HOLD',all_target_code_hia=False)
    try:
        extras={}
        for alias,path,compiler in (
          ('native_vfs_syscall_dispatch','src/x86_native_syscall_dispatch.hepta',cap/'compiler-rebuilt-2'),
          ('native_vfs_syscall_gs','src/x86_vfs_syscall_gs.hepta',kernel/'compiler-rebuilt-2'),
          ('native_vfs_syscall_frame','src/x86_vfs_syscall_frame.hepta',core),
          ('native_vfs_scalar_syscalls','src/x86_vfs_scalar_syscalls.hepta',core),
          ('native_vfs_lifecycle_syscalls','src/x86_vfs_lifecycle_syscalls.hepta',core)):
            _,meta=compile_object(str(compiler),alias,(ROOT/path).read_bytes(),'f0',alias,'native-vfs-lifecycle')
            meta.update(source=path,compiler_sha256=sha(compiler.read_bytes()));extras[alias]=meta
        assert extras['native_vfs_syscall_dispatch']['native_text_sha256']==json.loads((ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json').read_text())['terminal_text_sha256']
        baselines={}
        for prefix in capture.PREFIXES:
            directory=out/prefix;directory.mkdir()
            builder=capture.module(prefix,'build');scenario=importlib.import_module(prefix.replace('-','_')+'_scenario')
            tester=capture.module(prefix,'test')
            with (directory/'baseline-build.stdout').open('w') as stdout,contextlib.redirect_stdout(stdout):
                builder.main(str(core),native_entry_compiler_dir=kernel)
            baseline=json.loads(Path('build',prefix+'-build-report.json').read_text())
            for name,digest in baseline['inputs'].items():
                assert sha((ROOT/name).read_bytes())==digest
                assert name not in inputs or inputs[name]==digest;inputs[name]=digest
            base=baseline['cases']['ok'];baselines[prefix]=base
            for meta in base['objects'].values():inputs[meta['source']]=meta['source_sha256']
            for fixture in Path('build').iterdir():
                if fixture.is_file() and (fixture.suffix=='.bin' or fixture.name.endswith('.inc.S')):
                    name=str(fixture);digest=sha(fixture.read_bytes())
                    assert name not in inputs or inputs[name]==digest;inputs[name]=digest
            record=build(directory,prefix,'ok',builder,base,extras)
            linux=tester.linux_reference(directory/'linux-reference.json')
            runs=[observe(args,directory,prefix,'ok',record,builder,scenario,board) for board in ('pc','q35')]
            report['profiles'][prefix]=dict(build=record,linux=linux)
            report['observations'].extend(runs)
            print(prefix+': PC/Q35 passed; '+str(sum(r['native_lifecycle_calls'] for r in runs))+' native lifecycle calls',flush=True)
        directory=out/'controls';directory.mkdir();source=(ROOT/'src/x86_vfs_lifecycle_syscalls.hepta').read_bytes()
        for name,(prefix,_,_) in CONTROLS.items():
            old,new,_,_=mutation_specs()[name];assert source.count(old)==1
            changed=source.replace(old,new);path=directory/(name+'.hepta');path.write_bytes(changed)
            _,meta=compile_object(str(core),name,changed,'f0','native_vfs_lifecycle_syscalls','native-vfs-lifecycle-control')
            meta['source']=str(path);assert meta['native_text_sha256']!=extras['native_vfs_lifecycle_syscalls']['native_text_sha256']
            builder=capture.module(prefix,'build');scenario=importlib.import_module(prefix.replace('-','_')+'_scenario')
            record=build(directory,prefix,name,builder,baselines[prefix],extras,meta)
            runs=[observe(args,directory,prefix,name,record,builder,scenario,board) for board in ('pc','q35')]
            report['controls'].append(dict(case=name,status='DETECTED',build=record,runs=runs))
            print(name+': PC/Q35 detected',flush=True)
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,name
        assert identities==dict(kernel=capture.validate_kernel(kernel),capture=capture.validate_capture(cap))
        assert execution==capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',guest_runs=len(report['observations'])+sum(len(c['runs']) for c in report['controls']),
            positive_raw_captures=sum(r['raw_captures'] for r in report['observations']),
            positive_native_scalar_calls=sum(r['native_scalar_calls'] for r in report['observations']),
            positive_native_lifecycle_calls=sum(r['native_lifecycle_calls'] for r in report['observations']),
            positive_dup_calls=sum(r['dup_calls'] for r in report['observations']),
            positive_close_calls=sum(r['close_calls'] for r in report['observations']),all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def legacy(out):
    historical=out/'legacy-source';historical.mkdir()
    for name in subprocess.check_output(['git','ls-files','arch/x86_64'],cwd=ROOT,text=True).splitlines():
        if Path(name).suffix not in ('.S','.inc','.ld'):continue
        target=historical/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(subprocess.check_output(['git','show','HEAD:'+name],cwd=ROOT))
    rows=[];head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    for prefix in capture.PREFIXES:
        builder=capture.module(prefix,'build')
        for raw_capture,scalar in ((False,False),(True,False),(True,True)):
            flags=capture.flags(prefix,'ok',builder,raw_capture)
            if scalar:flags+=['-D'+SCALAR_FLAG+'=1']
            def expand(path):
                data=subprocess.check_output(['cc',*flags,'-E','-P',str(path)],cwd=ROOT)
                return b'\n'.join(line.strip() for line in data.splitlines() if line.strip())
            before=expand(historical/'arch/x86_64/boot.S');after=expand(ROOT/'arch/x86_64/boot.S')
            assert before==after,(prefix,raw_capture)
            rows.append(dict(profile=prefix,native_raw_capture=raw_capture,native_scalar=scalar,base_commit=head,preprocessed_sha256=sha(after)))
    return rows


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--kernel-compiler-dir',type=Path,required=True)
    ap.add_argument('--capture-compiler-dir',type=Path,required=True);ap.add_argument('--qemu',required=True)
    ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--workspace-worker',action='store_true');args=ap.parse_args()
    if args.workspace_worker:
        report=worker(args)
    else:
        os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
        unchanged=legacy(out);workspace=out/'workspace';workspace.mkdir()
        for name in ('arch','src','tests','tools','compatibility'):
            shutil.copytree(ROOT/name,workspace/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        command=[sys.executable,'-B',str(workspace/'tests/test_guest_native_vfs_lifecycle_syscalls.py'),
                 '--workspace-worker','--compiler',str(args.compiler.resolve()),
                 '--kernel-compiler-dir',str(args.kernel_compiler_dir.resolve()),
                 '--capture-compiler-dir',str(args.capture_compiler_dir.resolve()),'--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        result=subprocess.run(command,cwd=workspace)
        report=json.loads((out/'run/report.json').read_text())
        report.update(legacy_equivalence=unchanged,isolated_workspace=str(workspace),worker_exit=result.returncode)
        for name,digest in report['inputs'].items():
            if not name.startswith('build/'):
                assert sha((ROOT/name).read_bytes())==digest,name
        report['original_runtime_inputs_reread']=True
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        assert result.returncode==0 and report['status']=='PASS'
    print(json.dumps({k:report[k] for k in ('status','guest_runs','positive_raw_captures','positive_native_lifecycle_calls','positive_dup_calls','positive_close_calls')}),flush=True)


if __name__=='__main__':main()
