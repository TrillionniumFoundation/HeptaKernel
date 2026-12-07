#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual PC/Q35 native raw SYSCALL read/write with complete user/state receipts."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import build_guest_open as builder
import guest_open_scenario as scenario
import native_guest_entry as entry
import test_guest_native_syscall_capture as capture
import test_guest_open as original_guest
import test_guest_open_native as original
from test_x86_vfs_io_syscalls import mutations
from vfs_io_syscall_support import binding
from build_guest_open import compile_object,run,sha,symbols

SOURCE='src/x86_vfs_io_syscalls.hepta'
OBSERVER='tests/fixtures/vfs_io_syscall_observer.S'
REMOVED=('gopen_route_f0','gopen_admit_f0','gopen_ram_f0')
# Actual raw captures, last returned result override, first disagreement, terminal.
CONTROLS={'ignore-user-offset':(7,None,6,'user'),'ignore-append':(20,1,17,'user'),
    'omit-ofd-epoch':(77,None,6,'state'),'skip-user-admission':(39,0,38,'user')}
BRIDGE='''gopen_io:
    /* NON-HIA ABI transport: one fixed, already mapped user page. The native
     * result is limited to signed errno or count 0..4096, then sign-extended. */
    leaq gopen_saved(%rip), %rdi
    movl $128, %esi
    movl $0x600000, %edx
    movl $4096, %ecx
    leaq gopen_state(%rip), %r8
    movl $8992, %r9d
    call native_vfs_io_syscalls
    movslq %eax, %rax
    jmp gopen_dispatch_return

'''


def frozen():
    names=set(capture.INPUTS)
    names.update(str(p.relative_to(ROOT))for p in(ROOT/'arch/x86_64').iterdir()if p.is_file())
    names.update(src for src,_,_ in(*builder.OBJECTS[:-2],*builder.SUBJECTS))
    names.update(src for _,src,_ in entry.SUBJECTS)
    names.update((SOURCE,OBSERVER,'tools/vfs_native_io_syscalls.mk','tests/boot-cases.json','tools/pack_boot_cases.py',
        'src/x86_vfs_lifecycle_syscalls.hepta','src/vfs_fd_route.hepta','src/vfs_open_owner.hepta','src/x86_guest_io_admit.hepta',
        'compatibility/hia-toolchain-lock.json','compatibility/hia-kernel-toolchain-lock.json'))
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT)and path.is_file():names.add(str(path.relative_to(ROOT)))
    return{name:sha((ROOT/name).read_bytes())for name in sorted(names)if(ROOT/name).is_file()}


def history():
    model=original.Model();result=[]
    for index,row in enumerate(scenario.SCENARIO):
        before=model.encode();nr,fd,address,count,wanted=scenario.abi(row);kind=row[0]
        skip=(index in scenario.POLICY_EXCLUDED or kind in('unknown','badpath')or kind=='open'and row[2]=='alphb')
        if not skip:
            if nr==72:assert int(model.fds[fd][2])==wanted
            elif nr==257:
                value,_=model.operate(0,2 if row[2]=='beta'else 1,(count&3)+1,count&1024,int(bool(count&524288)));assert value==wanted
            elif nr in(3,32):
                value,_=model.operate(2 if nr==3 else 1,fd);assert value==wanted
            else:
                user=row[2]if kind=='write'else b'Z'*count
                value,after=model.operate(nr+3,fd,count,user=user);assert value==wanted
                if kind=='read':assert after==row[3]+b'Z'*(count-len(row[3]))
        result.append(dict(phase=index,before=before,after=model.encode()))
    assert model.encode()==scenario.expected_state()
    return result


def observations(raw):
    size=26496;assert len(raw)%size==0;result=[]
    for start in range(0,len(raw),size):
        data=raw[start:start+size];counter,qlen,ulen,slen,value,qptr,uptr,sptr=struct.unpack_from('<8Q',data)
        assert(counter,qlen,ulen,slen)==(len(result)+1,128,4096,8992)and value<=0xffffffff
        result.append(dict(counter=counter,result=C.c_int32(value).value,raw_u32=value,qptr=qptr,uptr=uptr,sptr=sptr,
            input_before=data[64:192],user_before=data[192:4288],state_before=data[4288:13280],
            input_after=data[13280:13408],user_after=data[13408:17504],state_after=data[17504:26496]))
    return result


def compile_base(args):
    objects={};core=args.compiler.resolve();assert sha(core.read_bytes())==builder.LOCK
    for src,original_symbol,alias in(*builder.OBJECTS[:-2],*builder.SUBJECTS):
        if alias in REMOVED:continue
        name=alias or Path(src).stem
        _,meta=compile_object(str(core),name,(ROOT/src).read_bytes(),original_symbol,alias,'io-syscall-guest')
        meta.update(source=src,compiler_sha256=sha(core.read_bytes()));objects[name]=meta
    _,records,config=entry.prepare(args.kernel_compiler_dir,compile_object,'io-syscall-guest');objects.update(records)
    for alias,path,compiler in(
        ('native_vfs_syscall_dispatch','src/x86_native_syscall_dispatch.hepta',args.capture_compiler_dir/'compiler-rebuilt-2'),
        ('native_vfs_syscall_gs','src/x86_vfs_syscall_gs.hepta',args.kernel_compiler_dir/'compiler-rebuilt-2'),
        ('native_vfs_syscall_frame','src/x86_vfs_syscall_frame.hepta',core),
        ('native_vfs_io_syscalls',SOURCE,core)):
        _,meta=compile_object(str(compiler),alias,(ROOT/path).read_bytes(),'f0',alias,'io-syscall-guest')
        meta.update(source=path,compiler_sha256=sha(compiler.read_bytes()));objects[alias]=meta
    assert objects['native_vfs_syscall_dispatch']['native_text_sha256']==json.loads((ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json').read_text())['terminal_text_sha256']
    return objects,config


def build(directory,case,base,mutant=None):
    objects={name:dict(meta)for name,meta in base.items()}
    if mutant:objects['native_vfs_io_syscalls']=mutant
    for meta in objects.values():meta['object']=str(Path(meta['object']).resolve())
    boot=directory/(case+'-boot.o');observer=directory/'observer.o';elf=directory/(case+'.elf');image=directory/(case+'-multiboot.elf')
    run('cc',*capture.flags('guest-open','ok',builder),'-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privilege=capture.boot_checks(boot);disassembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert all(name not in disassembly for name in REMOVED)and disassembly.count('native_vfs_io_syscalls')==1
    run('cc','-c','-m64','-nostdlib','-fno-pie','-o',observer,OBSERVER)
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','--wrap=native_vfs_io_syscalls',
        '-T','arch/x86_64/linker.ld','-o',elf,boot,observer,*[meta['object']for meta in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip()
    run('objcopy','-O','elf32-i386',elf,image)
    table=symbols(elf);bound=builder.verify_linked(elf,image,objects,scenario.SCENARIO)
    assert all(name not in table for name in REMOVED)
    spans=sorted((table[name],table[name]+length,name)for name,length in(
        ('gopen_saved',128),('gopen_state',8992),('io_observation_count',8),('io_observation',26496),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),
        objects=objects,binding=bound,owned_spans=spans,assembly_privilege_sites=privilege,
        observer_object=str(observer),observer_object_sha256=sha(observer.read_bytes()),
        removed_standalone_exports=list(REMOVED),ordinary_transport_sites=1,fixed_actual_user_view=[0x600000,4096],
        public_return='u32 errno or 0..4096 count, bridge sign-extends EAX to full RAX')


def observe(args,directory,case,record,board):
    elf=Path(record['elf']);image=Path(record['image']);table=symbols(elf);stem=case+'-'+board
    trace=directory/(stem+'.trace');frames=directory/(stem+'.frames');states=directory/(stem+'.states');log=directory/(stem+'.log')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
        '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace),
        '-chardev','file,id=capture,path='+str(frames),'-device','isa-debugcon,iobase=0xe9,chardev=capture',
        '-chardev','file,id=states,path='+str(states),'-device','isa-debugcon,iobase=0xe8,chardev=states']
    process=subprocess.run(command,capture_output=True,timeout=30)
    log.write_bytes(process.stdout);(directory/(stem+'.stderr')).write_bytes(process.stderr)
    (directory/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=process.returncode),indent=2)+'\n')
    assert not process.stderr,process.stderr
    evidence=capture.records(frames.read_bytes(),table,scenario,case,'guest-open')
    count=77 if case=='ok'else CONTROLS[case][0]
    assert evidence['captures']==evidence['returns']==count,(case,evidence['captures'])
    indices=[i for i in range(count)if scenario.abi(scenario.SCENARIO[i])[0]in(0,1)]
    full=observations(states.read_bytes());assert len(full)==len(indices)
    saved=[data for kind,data in capture.parse(frames.read_bytes())if kind=='B'];expected=history();joined=[];disagreements=[]
    for index,item in zip(indices,full):
        row=scenario.SCENARIO[index];nr,fd,address,requested,wanted=scenario.abi(row);actual=wanted
        if case!='ok'and index==count-1 and CONTROLS[case][1]is not None:actual=CONTROLS[case][1]
        assert item['result']==actual and item['raw_u32']==actual&0xffffffff
        assert evidence['frames'][index]['result']==actual
        assert item['input_before']==item['input_after']==saved[index]
        assert(item['qptr'],item['uptr'],item['sptr'])==(table['gopen_saved'],0x600000,table['gopen_state'])
        user=bytearray(item['user_before'])
        if row[0]=='read':user[address-0x600000:address-0x600000+len(row[3])]=row[3]
        if row[0]=='write':assert user[address-0x600000:address-0x600000+len(row[2])]==row[2]
        state_equal=(item['state_before']==expected[index]['before']and item['state_after']==expected[index]['after'])
        user_equal=item['user_after']==bytes(user)
        all_equal=state_equal and user_equal and actual==wanted
        if case=='ok':assert all_equal,(index,'full native IO result/user/state')
        if not all_equal:disagreements.append(index)
        changed=[at for at,(a,b)in enumerate(zip(item['state_before'],item['state_after']))if a!=b]
        user_changed=[at for at,(a,b)in enumerate(zip(item['user_before'],item['user_after']))if a!=b]
        if case=='ok':
            if actual<=0:assert not changed and not user_changed
            else:
                obj=struct.unpack_from('<Q',item['state_before'],32*(fd&0xffffffff)+8)[0]-1;ob=384+48*obj
                allowed=set(range(ob,ob+8))|set(range(ob+16,ob+24))
                if nr==1:
                    inode=struct.unpack_from('<Q',item['state_before'],ob+8)[0]-1;ib=768+4112*inode
                    allowed|=set(range(ib,ib+4112));assert not user_changed
                else:assert all(address-0x600000<=at<address-0x600000+actual for at in user_changed)
                assert set(changed)<=allowed
        joined.append(dict(phase=index,observation=item['counter'],syscall=nr,result=actual,expected_result=wanted,
            native_raw_u32=item['raw_u32'],input_sha256=sha(item['input_before']),user_before_sha256=sha(item['user_before']),
            user_after_sha256=sha(item['user_after']),state_before_sha256=sha(item['state_before']),state_after_sha256=sha(item['state_after']),
            changed_state_offsets=changed,changed_user_offsets=user_changed,independent_state_equal=state_equal,
            independent_user_equal=user_equal,result_equal=actual==wanted))
    for index,item in enumerate(evidence['frames']):
        wanted=scenario.abi(scenario.SCENARIO[index])[-1]
        if case!='ok'and index==count-1 and CONTROLS[case][1]is not None:wanted=CONTROLS[case][1]
        assert item['result']==wanted,(case,index,item,wanted)
    state_control=case!='ok'and CONTROLS[case][3]=='state'
    marker=capture.POSITIVE['guest-open']if case=='ok'else b'HIA GUEST OPEN STATE MISMATCH'if state_control else b'HIA GUEST OPEN USER MISMATCH'
    lines=process.stdout.splitlines();markers=[line for line in lines if line.startswith((b'HIA CPL3 OPEN ',b'HIA GUEST OPEN '))and line not in(b'HIA GUEST OPEN FRAME ADMITTED',b'HIA GUEST OPEN REFUSED UNCHANGED')]
    assert process.returncode==(45 if case=='ok'else 35)and markers==[marker],(case,board,process.returncode,markers,process.stdout[-2000:])
    refusals=sum(row['result']<0 for row in evidence['frames'])
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==count
    assert lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED')==refusals
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    rip=record['binding']['user_ok_rip'if case=='ok'or state_control else'user_bad_rip']
    events=capture.verify_trace(trace,rip)
    msrs=capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+capture.HIGH},process.stdout.decode())
    if case!='ok':assert disagreements and disagreements[0]==CONTROLS[case][2],(case,disagreements)
    builder.verify_linked(elf,image,record['objects'],scenario.SCENARIO)
    assert sha(elf.read_bytes())==record['elf_sha256']and sha(image.read_bytes())==record['image_sha256']
    return dict(case=case,board=board,status='PASS'if case=='ok'else'DETECTED',exit_code=process.returncode,
        raw_captures=count,native_io_calls=len(full),read_calls=sum(scenario.abi(scenario.SCENARIO[i])[0]==0 for i in indices),
        write_calls=sum(scenario.abi(scenario.SCENARIO[i])[0]==1 for i in indices),refusals=refusals,
        state_bytes_per_snapshot=8992,user_bytes_per_snapshot=4096,disagreement_phases=disagreements,
        joined=joined,raw_evidence=evidence,cpl3_events=events,msrs=msrs,
        trace_sha256=sha(trace.read_bytes()),frames_sha256=sha(frames.read_bytes()),states_sha256=sha(states.read_bytes()),log_sha256=sha(process.stdout))


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    inputs=frozen();identity=dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
    execution=capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-io-syscalls-guest.v1',status='FAIL',source_binding=binding(),
        inputs=inputs,execution_tools=execution,toolchains=identity,observations=[],controls=[],all_target_code_hia=False,
        full_linux_acceptance='HOLD',general_faultable_user_copy=False,exec_pin_integration=False)
    try:
        fixture=ROOT/'arch/x86_64/vfs_guest_open.inc.S';before=fixture.read_bytes()
        start=before.index(b'gopen_io:\n');end=before.index(b'#include "vfs_guest_open_otrunc.inc.S"',start)
        after=before[:start]+BRIDGE.encode()+before[end:];fixture.write_bytes(after)
        assert sha(before)==inputs[str(fixture.relative_to(ROOT))]
        report['derived_fixture']=dict(path=str(fixture.relative_to(ROOT)),original_sha256=sha(before),derived_sha256=sha(after),
            before_text=before[start:end].decode(),after_text=BRIDGE,derivation='Replace only read/write coordination with one native call over saved128/user4096/state8992 and sign-extend bounded u32 result')
        (out/'original-open.inc.S').write_bytes(before);(out/'derived-open.inc.S').write_bytes(after)
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        history();Path('build/guest-open-initial-state.bin').write_bytes(original.Model().encode())
        Path('build/guest-open-expected-state.bin').write_bytes(scenario.expected_state())
        base,config=compile_base(args);report['native_entry']=config
        record=build(out,'ok',base);report['positive_build']=record
        report['linux_reference']=original_guest.linux_reference(out/'linux-reference.json')
        for board in('pc','q35'):
            report['observations'].append(observe(args,out,'ok',record,board));print(board+': 77 native captures; complete 30 read/write calls PASS',flush=True)
        for name in CONTROLS:
            changed,_,_=mutations((ROOT/SOURCE).read_bytes())[name];path=out/(name+'.hepta');path.write_bytes(changed)
            _,meta=compile_object(str(args.compiler),name,changed,'f0','native_vfs_io_syscalls','io-syscall-control')
            meta['source']=str(path);assert meta['native_text_sha256']!=base['native_vfs_io_syscalls']['native_text_sha256']
            record=build(out,name,base,meta);runs=[observe(args,out,name,record,board)for board in('pc','q35')]
            report['controls'].append(dict(case=name,status='DETECTED',build=record,runs=runs));print(name+': PC/Q35 normal controlled failure detected',flush=True)
        for name,digest in inputs.items():
            expected=sha(after)if name==str(fixture.relative_to(ROOT))else digest
            assert sha((ROOT/name).read_bytes())==expected,name
        assert identity==dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
        assert execution==capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',guest_runs=10,positive_raw_captures=sum(r['raw_captures']for r in report['observations']),
            positive_native_io_calls=sum(r['native_io_calls']for r in report['observations']),
            positive_read_calls=sum(r['read_calls']for r in report['observations']),positive_write_calls=sum(r['write_calls']for r in report['observations']),all_inputs_reread=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def main():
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
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_io_syscalls.py'),'--workspace-worker',
            '--compiler',str(args.compiler.resolve()),'--kernel-compiler-dir',str(args.kernel_compiler_dir.resolve()),
            '--capture-compiler-dir',str(args.capture_compiler_dir.resolve()),'--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        result=subprocess.run(command,cwd=workspace)
        if result.returncode:raise SystemExit(result.returncode)
        report=json.loads((out/'run/report.json').read_text());assert report['inputs']==inputs
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,('live source changed',name)
        report.update(isolated_workspace=str(workspace),live_inputs_reread=True)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({name:report[name]for name in('status','guest_runs','positive_raw_captures','positive_native_io_calls','positive_read_calls','positive_write_calls')}),flush=True)

if __name__=='__main__':main()
