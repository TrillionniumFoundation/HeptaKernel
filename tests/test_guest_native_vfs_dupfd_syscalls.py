#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real native SYSCALL F_DUPFD/F_DUPFD_CLOEXEC, complete states and independently compiled controls."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import resource
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import build_guest_open as builder
import native_guest_entry as entry
import test_guest_native_syscall_capture as capture
import test_guest_native_vfs_scalar_syscalls as scalar_guest
import vfs_dupfd_syscall_scenario as scenario
from test_x86_vfs_dupfd_syscalls import mutations
from test_x86_vfs_fcntl_syscalls import raw_syscall
from vfs_dupfd_syscall_support import binding
from build_guest_open import compile_object,run,sha,symbols,text_section

SOURCE='src/x86_vfs_dupfd_syscalls.hepta'
FLAG='HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS'
CONTROLS={'ignore-minimum':(3,1,2),'omit-cloexec':(7,0,5),
    'omit-ofd-reference':(6,-5,2),'write-inode-tail':(77,None,2)}


def frozen():
    names=set(capture.INPUTS)
    names.update(str(p.relative_to(ROOT)) for p in (ROOT/'arch/x86_64').iterdir() if p.is_file())
    names.update(src for src,_,_ in (*builder.OBJECTS[:-2],*builder.SUBJECTS))
    names.update(src for _,src,_ in entry.SUBJECTS)
    names.update((SOURCE,'src/x86_vfs_scalar_syscalls.hepta','src/vfs_fd_flags_sidecar.hepta',
        'tests/fixtures/vfs_fcntl_syscall_observer.S','tests/boot-cases.json','tools/pack_boot_cases.py',
        'tools/vfs_native_dupfd_syscalls.mk','src/x86_vfs_fcntl_syscalls.hepta','src/x86_vfs_lifecycle_syscalls.hepta',
        'compatibility/hia-toolchain-lock.json','compatibility/hia-kernel-toolchain-lock.json'))
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():names.add(str(path.relative_to(ROOT)))
    return {name:sha((ROOT/name).read_bytes()) for name in sorted(names) if (ROOT/name).is_file()}


def observations(raw,size=8992):
    length=512+2*size;assert len(raw)%length==0
    result=[]
    for start in range(0,len(raw),length):
        chunk=raw[start:start+length];counter,qlen,rlen,slen,code,qptr,rptr,sptr=struct.unpack_from('<8Q',chunk)
        assert (counter,qlen,rlen,slen)==(len(result)+1,128,96,8992)
        result.append(dict(counter=counter,code=code,qptr=qptr,rptr=rptr,sptr=sptr,
            input_before=chunk[64:192],reply_before=chunk[192:288],state_before=chunk[288:288+size],
            input_after=chunk[288+size:416+size],reply_after=chunk[416+size:512+size],state_after=chunk[512+size:]))
    return result


def compile_base(args):
    objects={};core=args.compiler.resolve()
    assert sha(core.read_bytes())==builder.LOCK
    for src,original,alias in (*builder.OBJECTS[:-2],*builder.SUBJECTS):
        if alias=='gopen_flags_f0':continue
        name=alias or Path(src).stem
        _,meta=compile_object(str(core),name,(ROOT/src).read_bytes(),original,alias,'dupfd-guest')
        meta.update(source=src,compiler_sha256=sha(core.read_bytes()));objects[name]=meta
    _,records,config=entry.prepare(args.kernel_compiler_dir,compile_object,'dupfd-guest');objects.update(records)
    for alias,path,compiler in (
        ('native_vfs_syscall_dispatch','src/x86_native_syscall_dispatch.hepta',args.capture_compiler_dir/'compiler-rebuilt-2'),
        ('native_vfs_syscall_gs','src/x86_vfs_syscall_gs.hepta',args.kernel_compiler_dir/'compiler-rebuilt-2'),
        ('native_vfs_syscall_frame','src/x86_vfs_syscall_frame.hepta',core),
        ('native_vfs_scalar_syscalls',SOURCE,core)):
        _,meta=compile_object(str(compiler),alias,(ROOT/path).read_bytes(),'f0',alias,'dupfd-guest')
        meta.update(source=path,compiler_sha256=sha(compiler.read_bytes()));objects[alias]=meta
    assert objects['native_vfs_syscall_dispatch']['native_text_sha256']==json.loads((ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json').read_text())['terminal_text_sha256']
    return objects,config


def build(directory,case,base,mutant=None):
    objects={name:dict(meta)for name,meta in base.items()}
    if mutant:objects['native_vfs_scalar_syscalls']=mutant
    for meta in objects.values():meta['object']=str(Path(meta['object']).resolve())
    boot=directory/(case+'-boot.o');observer=directory/'observer.o';elf=directory/(case+'.elf');image=directory/(case+'-multiboot.elf')
    flags=capture.flags('guest-open','ok',builder)+['-D'+FLAG+'=1']
    run('cc',*flags,'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privilege=capture.boot_checks(boot)
    disassembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert 'gopen_flags_f0' not in disassembly and disassembly.count('native_vfs_scalar_syscalls')==1
    run('cc','-c','-m64','-nostdlib','-fno-pie','-o',observer,'tests/fixtures/vfs_fcntl_syscall_observer.S')
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','--wrap=native_vfs_scalar_syscalls',
        '-T','arch/x86_64/linker.ld','-o',elf,boot,observer,*[meta['object']for meta in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip()
    run('objcopy','-O','elf32-i386',elf,image)
    table=symbols(elf);bound=builder.verify_linked(elf,image,objects,scenario.SCENARIO)
    assert 'gopen_flags_f0' not in table
    spans=sorted((table[name],table[name]+length,name)for name,length in (
        ('gopen_saved',128),('gopen_scalar_record',112),('gopen_state',8992),
        ('fcntl_observation_count',8),('fcntl_observation',18496),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),
        objects=objects,binding=bound,owned_spans=spans,assembly_privilege_sites=privilege,
        observer_object=str(observer),observer_object_sha256=sha(observer.read_bytes()),
        standalone_flags_export_absent=True,ordinary_transport_sites=1)


def observe(args,directory,case,build,board):
    elf=Path(build['elf']);image=Path(build['image']);table=symbols(elf);stem=case+'-'+board
    trace=directory/(stem+'.trace');frames=directory/(stem+'.frames');states=directory/(stem+'.states');log=directory/(stem+'.log')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
        '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace),
        '-chardev','file,id=capture,path='+str(frames),'-device','isa-debugcon,iobase=0xe9,chardev=capture',
        '-chardev','file,id=states,path='+str(states),'-device','isa-debugcon,iobase=0xe8,chardev=states']
    result=subprocess.run(command,capture_output=True,timeout=30)
    log.write_bytes(result.stdout);(directory/(stem+'.stderr')).write_bytes(result.stderr)
    (directory/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=result.returncode),indent=2)+'\n')
    assert not result.stderr,result.stderr
    ordinary,scalars=scalar_guest.split_records(frames.read_bytes())
    evidence=capture.records(ordinary,table,scenario,case,'guest-open')
    count=len(scenario.SCENARIO)if case=='ok'else CONTROLS[case][0]
    assert evidence['captures']==evidence['returns']==count,(case,evidence['captures'])
    expected_indices=[i for i in range(count)if scenario.abi(scenario.SCENARIO[i])[0]==72]
    assert [record['phase']-1 for record in scalars]==expected_indices
    full=observations(states.read_bytes());assert len(full)==len(expected_indices)
    saved=[data for kind,data in capture.parse(ordinary)if kind=='B'];history=scenario.history();changes=[];joined=[]
    for position,(index,record,whole)in enumerate(zip(expected_indices,scalars,full)):
        wanted=scenario.abi(scenario.SCENARIO[index])[-1]
        if case not in ('ok','write-inode-tail')and index==count-1:wanted=CONTROLS[case][1]
        assert record['code']==whole['code']==0 and record['result']==wanted&capture.U64
        assert whole['input_before']==whole['input_after']==saved[index]
        assert whole['qptr']==table['gopen_saved'] and whole['rptr']==table['gopen_scalar_record']+16 and whole['sptr']==table['gopen_state']
        assert whole['reply_after']==struct.pack('<Q',wanted&capture.U64)+bytes(88)
        changed=[at for at,(a,b)in enumerate(zip(whole['state_before'],whole['state_after']))if a!=b]
        equal=(whole['state_before']==history[index]['before']and whole['state_after']==history[index]['after'])
        if case=='ok':
            assert equal,(index,'independent full canonical state')
            row=scenario.SCENARIO[index];fd=row[2]&0xffffffff
            allowed=set()
            if row[0]=='setfd'and wanted==0:allowed=set(range(264+16*fd,272+16*fd))
            if row[0]=='dupfd'and wanted>=0:
                obj=struct.unpack_from('<Q',whole['state_before'],32*fd+8)[0]-1
                allowed=set(range(32*wanted,32*wanted+24))|set(range(256+16*wanted,272+16*wanted))|set(range(384+48*obj,432+48*obj))
            assert set(changed)<=allowed,(index,changed)
            assert whole['state_before'][768:]==whole['state_after'][768:]
        if not equal:changes.append(index)
        joined.append(dict(phase=index,observation=position+1,syscall=72,kind=scenario.SCENARIO[index][0],
            result=wanted,core=whole['code'],input_sha256=sha(whole['input_before']),reply_sha256=sha(whole['reply_after']),
            before_sha256=sha(whole['state_before']),after_sha256=sha(whole['state_after']),
            changed_state_offsets=changed,independent_full_state_equal=equal))
    for index,record in enumerate(evidence['frames']):
        wanted=scenario.abi(scenario.SCENARIO[index])[-1]
        if case not in ('ok','write-inode-tail')and index==count-1:wanted=CONTROLS[case][1]
        assert record['result']==wanted,(case,index,record,wanted)
    tail=case=='write-inode-tail'
    marker=capture.POSITIVE['guest-open']if case=='ok'else b'HIA GUEST OPEN STATE MISMATCH'if tail else b'HIA GUEST OPEN USER MISMATCH'
    lines=result.stdout.splitlines();markers=[line for line in lines if line.startswith((b'HIA CPL3 OPEN ',b'HIA GUEST OPEN '))and line not in (b'HIA GUEST OPEN FRAME ADMITTED',b'HIA GUEST OPEN REFUSED UNCHANGED')]
    assert result.returncode==(45 if case=='ok'else 35)and markers==[marker],(case,board,result.returncode,markers,result.stdout[-2000:])
    refusals=sum(row['result']<0 for row in evidence['frames'])
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==count
    assert lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED')==refusals
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    rip=build['binding']['user_ok_rip'if case=='ok'or tail else 'user_bad_rip']
    events=capture.verify_trace(trace,rip)
    msrs=capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+capture.HIGH},result.stdout.decode())
    if case!='ok':assert changes and changes[0]==CONTROLS[case][2]
    if tail:assert 8991 in joined[1]['changed_state_offsets']
    builder.verify_linked(elf,image,build['objects'],scenario.SCENARIO)
    assert sha(elf.read_bytes())==build['elf_sha256']and sha(image.read_bytes())==build['image_sha256']
    return dict(case=case,board=board,status='PASS'if case=='ok'else'DETECTED',exit_code=result.returncode,
        raw_captures=count,native_fcntl_calls=len(full),dupfd_calls=sum(scenario.SCENARIO[i][0]=='dupfd'for i in expected_indices),
        dupfd_cloexec_calls=sum(scenario.SCENARIO[i][0]=='dupfd'and scenario.SCENARIO[i][3]&0xffffffff==1030 for i in expected_indices),
        setfd_calls=sum(scenario.SCENARIO[i][0]=='setfd'for i in expected_indices),
        getfd_calls=sum(scenario.SCENARIO[i][0]=='getfd'for i in expected_indices),refusals=refusals,
        full_state_bytes_per_snapshot=8992,state_disagreement_phases=changes,joined=joined,scalar_records=scalars,
        raw_evidence=evidence,cpl3_events=events,msrs=msrs,
        trace_sha256=sha(trace.read_bytes()),frames_sha256=sha(frames.read_bytes()),states_sha256=sha(states.read_bytes()),log_sha256=sha(result.stdout))


def linux_child(directory):
    assert sys.platform=='linux'and os.uname().machine=='x86_64';raw=raw_syscall();mask=capture.U64
    def mapped(fd):
        low=fd&0xffffffff
        return(fd&~0xffffffff)|(32+low if low<8 else 0xffffffff)
    old=resource.getrlimit(resource.RLIMIT_NOFILE)
    for fd in range(3,40):assert raw(72,fd,1,0)==-9,('unexpected inherited descriptor',fd)
    os.chdir(directory);reserve=os.open('/dev/null',os.O_RDWR)
    for fd in range(3,32):os.dup2(reserve,fd)
    resource.setrlimit(resource.RLIMIT_NOFILE,(40,old[1]));model=scenario.Model();history=[]
    names={value:C.create_string_buffer(key.encode())for key,value in scenario.PATHS.items()}
    buffer=C.create_string_buffer(b'Z'*4096,4096)
    try:
        for index,row in enumerate(scenario.SCENARIO):
            kind,nr,a,b,c,wanted,payload=row
            if index in scenario.POLICY_EXCLUDED:scenario.advance(model,row);continue
            if nr==257:
                value=raw(nr,a,C.addressof(names[b]),c,0);value=value-32 if value>=0 else value
            elif nr in(3,32):
                value=raw(nr,mapped(a));value=value-32 if value>=0 and nr==32 else value
            elif nr==72:
                if b&0xffffffff in(0,1030):
                    low=c&0xffffffff;minimum=(c&~0xffffffff)|(32+low if low<32 else low)
                    value=raw(nr,mapped(a),b,minimum);value=value-32 if value>=0 else value
                else:value=raw(nr,mapped(a),b,c)
            elif nr==0:
                C.memset(C.addressof(buffer),0x5a,4096);value=raw(nr,mapped(a),C.addressof(buffer),c)
                assert buffer.raw==payload+b'Z'*(4096-len(payload))
            else:raise AssertionError(nr)
            assert value==wanted,(index,row,value)
            scenario.advance(model,row);descriptors={}
            for fd,(_,obj,clo)in enumerate(model.fds):
                flag=raw(72,32+fd,1,0);cursor=raw(8,32+fd,0,1)
                if obj is None:assert flag==cursor==-9
                else:assert flag==int(clo)and cursor==model.ofds[obj][2],(index,fd,flag,cursor)
                descriptors[str(fd)]=dict(cloexec=flag,cursor=cursor)
            history.append(dict(phase=index,syscall=nr,result=value,descriptors=descriptors))
        assert all(raw(72,fd,1,0)==-9 for fd in range(32,40))
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE,old)
        for fd in range(3,40):raw(3,fd)
    print(json.dumps(dict(status='PASS',matching_raw_syscall_calls=len(history),guest_call_count=len(scenario.SCENARIO),
        excluded_policy_phases=scenario.POLICY_EXCLUDED,descriptor_mapping={str(i):32+i for i in range(8)},history=history,
        all_open_slots_closed=True,linux_release=os.uname().release,full_linux_acceptance='HOLD'),sort_keys=True))


def linux_reference(path):
    with tempfile.TemporaryDirectory(prefix='hepta-dupfd-guest-')as tmp:
        directory=Path(tmp);(directory/'alpha').write_bytes(b'abcdef');(directory/'beta').write_bytes(b'UVWXYZ')
        result=subprocess.run([sys.executable,'-I','-S','-B',__file__,'--linux-child',tmp],capture_output=True,text=True,timeout=20,check=True)
    report=json.loads(result.stdout);assert report['matching_raw_syscall_calls']==77
    path.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');return report


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    inputs=frozen();identity=dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
    execution=capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-dupfd-syscalls-guest.v1',status='FAIL',source_binding=binding(),
        inputs=inputs,execution_tools=execution,toolchains=identity,observations=[],controls=[],all_target_code_hia=False,full_linux_acceptance='HOLD')
    try:
        fixture=ROOT/'arch/x86_64/vfs_guest_open_user.inc.S';before=fixture.read_bytes();after=scenario.user_source(before.decode()).encode()
        assert sha(before)==inputs[str(fixture.relative_to(ROOT))];fixture.write_bytes(after)
        report['derived_user_fixture']=dict(path=str(fixture.relative_to(ROOT)),original_sha256=sha(before),derived_sha256=sha(after),
            derivation='Original GPR/stack observer macros and initial paths followed by independent 77-call lifecycle')
        (out/'original-user.inc.S').write_bytes(before);(out/'derived-user.inc.S').write_bytes(after)
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        history=scenario.history();Path('build/guest-open-initial-state.bin').write_bytes(scenario.Model().encode())
        Path('build/guest-open-expected-state.bin').write_bytes(history[-1]['after'])
        base,config=compile_base(args);report['native_entry']=config
        record=build(out,'ok',base);report['positive_build']=record;report['linux_reference']=linux_reference(out/'linux-reference.json')
        for board in('pc','q35'):
            report['observations'].append(observe(args,out,'ok',record,board));print(board+': 77 native captures; complete F_DUPFD/F_DUPFD_CLOEXEC states PASS',flush=True)
        for name in CONTROLS:
            changed,_,_=mutations((ROOT/SOURCE).read_bytes())[name];path=out/(name+'.hepta');path.write_bytes(changed)
            _,meta=compile_object(str(args.compiler),name,changed,'f0','native_vfs_scalar_syscalls','dupfd-control')
            meta['source']=str(path);assert meta['native_text_sha256']!=base['native_vfs_scalar_syscalls']['native_text_sha256']
            record=build(out,name,base,meta);runs=[observe(args,out,name,record,board)for board in('pc','q35')]
            report['controls'].append(dict(case=name,status='DETECTED',build=record,runs=runs));print(name+': PC/Q35 normal controlled failure detected',flush=True)
        for name,digest in inputs.items():
            expected=sha(after)if name==str(fixture.relative_to(ROOT))else digest
            assert sha((ROOT/name).read_bytes())==expected,name
        assert identity==dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
        assert execution==capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',guest_runs=len(report['observations'])+sum(len(c['runs'])for c in report['controls']),
            positive_raw_captures=sum(r['raw_captures']for r in report['observations']),
            positive_native_fcntl_calls=sum(r['native_fcntl_calls']for r in report['observations']),
            positive_dupfd_calls=sum(r['dupfd_calls']for r in report['observations']),
            positive_dupfd_cloexec_calls=sum(r['dupfd_cloexec_calls']for r in report['observations']),all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def main():
    if len(sys.argv)>1 and sys.argv[1]=='--linux-child':linux_child(sys.argv[2]);return
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--kernel-compiler-dir',type=Path,required=True)
    ap.add_argument('--capture-compiler-dir',type=Path,required=True);ap.add_argument('--qemu',required=True)
    ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True);ap.add_argument('--workspace-worker',action='store_true')
    args=ap.parse_args()
    if args.workspace_worker:report=worker(args)
    else:
        out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);workspace=out/'workspace';workspace.mkdir();inputs=frozen()
        for name in('arch','src','tests','tools','compatibility'):shutil.copytree(ROOT/name,workspace/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name,digest in inputs.items():assert sha((workspace/name).read_bytes())==digest,name
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_dupfd_syscalls.py'),'--workspace-worker',
            '--compiler',str(args.compiler.resolve()),'--kernel-compiler-dir',str(args.kernel_compiler_dir.resolve()),
            '--capture-compiler-dir',str(args.capture_compiler_dir.resolve()),'--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        result=subprocess.run(command,cwd=workspace)
        if result.returncode:raise SystemExit(result.returncode)
        report=json.loads((out/'run/report.json').read_text())
        assert report['inputs']==inputs
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,('live source changed',name)
        report.update(isolated_workspace=str(workspace),live_inputs_reread=True)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({name:report[name]for name in('status','guest_runs','positive_raw_captures','positive_native_fcntl_calls','positive_dupfd_calls','positive_dupfd_cloexec_calls')}),flush=True)

if __name__=='__main__':main()
