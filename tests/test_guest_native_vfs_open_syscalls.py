#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One native openat call in six real raw-SYSCALL VFS workloads on PC/Q35."""
from __future__ import annotations
import argparse
import importlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import native_guest_entry as entry
import test_guest_native_syscall_capture as capture
import test_guest_native_vfs_lifecycle_syscalls as life
from build_guest_open import compile_object,run,sha,symbols,text_section
from test_guest_open_native import namespace
from test_guest_open_otrunc_native import Model
from test_x86_vfs_open_syscalls import mutation_specs,CLO,APPEND,TRUNC
from vfs_open_syscall_support import binding
import vfs_open_syscall_guest as transport

RETIRED=('gopen_flags_f0','gopen_dup_f0','gopen_close_f0','gopen_install_f0','gopen_path_f0')
CONTROLS={
 'wrong-path-register':('guest-open',1,-14),
 'full-width-flags':('guest-open',72,-95),
 'name-before-capacity':('guest-open-otrunc',33,-14),
 'drop-cloexec':('guest-open',2,0),
 'omit-fd-generation':('guest-open',2,-5),
 'omit-zero-data':('guest-open-otrunc',89,None),
}


def modules():
    return {p:(capture.module(p,'build'),importlib.import_module(p.replace('-','_')+'_scenario'))for p in capture.PREFIXES}


def frozen():
    names=set(capture.INPUTS)
    for builder,_ in modules().values():names.update(src for src,_,_ in(*builder.OBJECTS[:-2],*builder.SUBJECTS))
    names.update(src for _,src,_ in entry.SUBJECTS)
    names.update(str(p.relative_to(ROOT))for p in(ROOT/'arch/x86_64').iterdir()if p.is_file())
    names.update((transport.SOURCE,transport.FIXTURE,'src/x86_vfs_scalar_syscalls.hepta','src/x86_vfs_lifecycle_syscalls.hepta',
        'src/vfs_exec_image.hepta','tools/vfs_native_open_syscalls.mk','tests/boot-cases.json','tools/pack_boot_cases.py',
        'compatibility/hia-toolchain-lock.json','compatibility/hia-kernel-toolchain-lock.json'))
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename and Path(filename).is_file()and Path(filename).resolve().is_relative_to(ROOT):names.add(str(Path(filename).resolve().relative_to(ROOT)))
    return {name:sha((ROOT/name).read_bytes())for name in sorted(names)}


def flags(prefix,builder):return capture.flags(prefix,'ok',builder)+['-D'+life.FLAG+'=1','-D'+life.SCALAR_FLAG+'=1']


def expanded(prefix,builder):
    data=subprocess.check_output(['cc',*flags(prefix,builder),'-E','-P','arch/x86_64/boot.S'])
    return b'\n'.join(line.strip()for line in data.splitlines()if line.strip())


def compile_base(args,profiles):
    records={};sources={}
    for builder,_ in profiles.values():
        for src,original,alias in(*builder.OBJECTS[:-2],*builder.SUBJECTS):
            name=alias or Path(src).stem
            if name in RETIRED:continue
            assert name not in sources or sources[name]==(src,original,alias)
            sources[name]=src,original,alias
    for name,(src,original,alias)in sources.items():
        _,meta=compile_object(str(args.compiler),name,(ROOT/src).read_bytes(),original,alias,'native-open')
        meta.update(source=src,compiler_sha256=sha(args.compiler.read_bytes()));records[name]=meta
    _,added,config=entry.prepare(args.kernel_compiler_dir,compile_object,'native-open');records.update(added)
    for alias,src,compiler in(
      ('native_vfs_syscall_dispatch','src/x86_native_syscall_dispatch.hepta',args.capture_compiler_dir/'compiler-rebuilt-2'),
      ('native_vfs_syscall_gs','src/x86_vfs_syscall_gs.hepta',args.kernel_compiler_dir/'compiler-rebuilt-2'),
      ('native_vfs_syscall_frame','src/x86_vfs_syscall_frame.hepta',args.compiler),
      ('native_vfs_scalar_syscalls','src/x86_vfs_scalar_syscalls.hepta',args.compiler),
      ('native_vfs_lifecycle_syscalls','src/x86_vfs_lifecycle_syscalls.hepta',args.compiler),
      ('native_vfs_open_syscalls',transport.SOURCE,args.compiler)):
        _,meta=compile_object(str(compiler),alias,(ROOT/src).read_bytes(),'f0',alias,'native-open')
        meta.update(source=src,compiler_sha256=sha(compiler.read_bytes()));records[alias]=meta
    assert records['native_vfs_syscall_dispatch']['native_text_sha256']==json.loads((ROOT/'compatibility/hia-syscall-capture-toolchain-lock.json').read_text())['terminal_text_sha256']
    return records,config


def build(out,prefix,case,builder,base,control=None):
    objects={n:dict(m)for n,m in base.items()}
    if control:objects['native_vfs_open_syscalls']=dict(control)
    for meta in objects.values():meta['object']=str(Path(meta['object']).resolve())
    stem=prefix+'-'+case;boot=out/(stem+'-boot.o');elf=out/(stem+'.elf');image=out/(stem+'-multiboot.elf')
    run('cc',*flags(prefix,builder),'-D'+transport.FLAG+'=1','-c','-m64','-nostdlib','-fno-pie','-o',boot,'arch/x86_64/boot.S')
    privileged=capture.boot_checks(boot);assembly=subprocess.check_output(['objdump','-dr',boot],text=True)
    assert all(name not in assembly for name in(*RETIRED,'<gopen_metadata>:','<gopen_open_truncate>:'))
    active=assembly.split('<gopen_open>:',1)[1].split('<gopen_dup>:',1)[0]
    assert active.count('native_vfs_open_syscalls')==1
    assert all(name not in active for name in('gopen_owner_f0','gopen_exec_gate','gopen_plan','gopen_backend_q'))
    run('ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T','arch/x86_64/linker.ld','-o',elf,boot,*[m['object']for m in objects.values()])
    assert not subprocess.check_output(['nm','-u',elf]).strip()
    run('objcopy','-O','elf32-i386',elf,image);bound=builder.verify_linked(elf,image,objects);table=symbols(elf)
    assert all(name not in table for name in(*RETIRED,'gopen_metadata','gopen_open_truncate','gopen_existing'))
    spans=sorted((table[n],table[n]+size,n)for n,size in(
      ('gopen_capture_descriptor',16),('gopen_capture_frame',8),('gopen_capture_request',16),('gopen_capture_context',56),
      ('gopen_saved',128),('gopen_scalar_record',112),('gopen_lifecycle_record',112),('gopen_state',8992),
      ('gopen_open_request',224),('gopen_open_record',16),('gopen_namespace',96),('stack_bottom',262144)))
    assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    return dict(prefix=prefix,case=case,elf=str(elf),image=str(image),elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),objects=objects,binding=bound,
      fixtures={str(Path('build',n).resolve()):sha(Path('build',n).read_bytes())for n in('boot-cases.bin',prefix+'-initial-state.bin',prefix+'-expected-state.bin')},
      owned_spans=spans,assembly_privilege_sites=privileged,retired_exports_absent=list(RETIRED),active_open_transport_sha256=sha(active.encode()),native_open_call_sites=1)


class ZeroOmitted(Model):
    def operate(self,op,arg,extra=0,append=0,clo=0,user=b''):
        old=bytes(self.inodes[arg-1][2])if op==0 and arg in(1,2)and append&TRUNC else None
        size=self.inodes[arg-1][1]if old is not None else 0
        result,after=super().operate(op,arg,extra,append,clo,user)
        if old is not None and result>=0:self.inodes[arg-1][2][:size]=old[:size]
        return result,after


def advance(model,scenario,index):
    row=scenario.SCENARIO[index];fields=scenario.abi(row)
    nr,a,b,c=fields[:4];d=fields[4]if len(fields)==6 else 0;wanted=fields[-1]
    if wanted<0:return
    kind=row[0]
    if nr==257:result,_=model.operate(0,2 if row[2]=='beta'else 1,(c&3)+1,c&(APPEND|TRUNC),int(bool(c&CLO)))
    elif nr in(3,32):result,_=model.operate(1 if nr==32 else 2,a)
    elif nr==72:result=int(model.fds[a&0xffffffff][2])
    elif nr==8:result,_=model.operate(7,a,b,c)
    elif nr==77:result,_=model.operate(8,a,b)
    elif nr in(33,292):result,_=model.operate(9 if nr==33 else 10,a,b,c)
    elif nr in(0,1,17,18):
        payload=row[2]if kind in('write','pwrite')else b'Z'*c
        result,after=model.operate(nr-12 if nr in(17,18)else nr+3,a,c,d,user=payload)
        if kind in('read','pread'):
            expected=row[3]if kind=='read'else row[4]
            assert after==expected+b'Z'*(c-len(expected)),(index,kind)
    else:raise AssertionError((index,row))
    assert result==wanted,(index,row,result)


def check_open_states(opens,ordinary,scenario,case,count):
    original=[v for k,v in capture.parse(ordinary)if k=='A']
    indices=[i for i in range(count)if scenario.abi(scenario.SCENARIO[i])[0]==257]
    assert[r['phase']-1 for r in opens]==indices
    by_phase={r['phase']-1:r for r in opens};model=ZeroOmitted()if case=='omit-zero-data'else Model();records=[]
    for i in range(count):
        before=model.encode();record=by_phase.get(i);expected=scenario.abi(scenario.SCENARIO[i])[-1]
        if case not in('ok','omit-zero-data')and i==count-1:
            expected=CONTROLS[case][2]
            # Independently prescribed wrong result stops the real CPL3 checker.
        else:advance(model,scenario,i)
        after=model.encode()
        if case=='drop-cloexec'and i==0:model.fds[0][2]=False;after=model.encode()
        if case=='omit-fd-generation'and i==0:
            changed=bytearray(after);struct.pack_into('<Q',changed,0,10);after=bytes(changed)
        if record:
            transport.request_matches_raw(record['request'],original[i],namespace())
            assert record['result']==expected&capture.U64,(case,i,'open result')
            assert record['before']==before and record['after']==after,(case,i,'full canonical image',next((a for a,(x,y)in enumerate(zip(record['after'],after))if x!=y),None))
            if expected<0:assert record['before']==record['after']
            records.append(transport.summarize(record)|dict(full_independent_state_equal=True))
    if case=='ok':assert model.encode()==scenario.expected_state()
    if case=='omit-zero-data':assert model.encode()!=scenario.expected_state()
    return records


def observe(args,out,prefix,case,record,builder,scenario,board):
    stem=prefix+'-'+case+'-'+board;trace=out/(stem+'.trace');frames=out/(stem+'.frames')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
      '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',record['image'],'-d','int','-D',str(trace),'-debugcon','file:'+str(frames),'-global','isa-debugcon.iobase=0xe9']
    result=subprocess.run(command,capture_output=True,timeout=30)
    (out/(stem+'.log')).write_bytes(result.stdout);(out/(stem+'.stderr')).write_bytes(result.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=result.returncode),indent=2)+'\n')
    assert not result.stderr,result.stderr
    stripped,opens=transport.split_records(frames.read_bytes(),8992)
    ordinary,scalars,lifecycles=life.split_records(stripped);table=symbols(record['elf'])
    evidence=capture.records(ordinary,table,scenario,case,prefix)
    count=len(scenario.SCENARIO)if case=='ok'else CONTROLS[case][1]
    assert evidence['captures']==evidence['returns']==count
    for observed,numbers in((scalars,(8,72)),(lifecycles,(3,32))):
        assert[r['phase']-1 for r in observed]==[i for i in range(count)if scenario.abi(scenario.SCENARIO[i])[0]in numbers]
        for item in observed:
            i=item['phase']-1;expected=scenario.abi(scenario.SCENARIO[i])[-1]
            if case not in('ok','omit-zero-data')and i==count-1:expected=CONTROLS[case][2]
            assert item['code']==0 and item['result']==expected&capture.U64
    for i,item in enumerate(evidence['frames']):
        wanted=scenario.abi(scenario.SCENARIO[i])[-1]
        if case not in('ok','omit-zero-data')and i==count-1:wanted=CONTROLS[case][2]
        assert item['result']==wanted,(case,i,item['result'],wanted)
    states=check_open_states(opens,ordinary,scenario,case,count)
    lines=result.stdout.splitlines();state_control=case=='omit-zero-data'
    marker=capture.POSITIVE[prefix]if case=='ok'else b'HIA GUEST OPEN STATE MISMATCH'if state_control else b'HIA GUEST OPEN USER MISMATCH'
    markers=[line for line in lines if line.startswith((b'HIA CPL3 OPEN ',b'HIA GUEST OPEN '))and line not in(b'HIA GUEST OPEN FRAME ADMITTED',b'HIA GUEST OPEN REFUSED UNCHANGED')]
    assert result.returncode==(45 if case=='ok'else 35)and markers==[marker],(prefix,case,board,result.returncode,markers,result.stdout[-2000:])
    refusals=sum(r['result']<0 for r in evidence['frames'])
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==count
    assert lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED')==refusals
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    events=capture.verify_trace(trace,record['binding']['user_ok_rip'if case=='ok'or state_control else'user_bad_rip'])
    msrs=capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+capture.HIGH},result.stdout.decode())
    for name,digest in record['fixtures'].items():assert sha(Path(name).read_bytes())==digest
    builder.verify_linked(Path(record['elf']),Path(record['image']),record['objects'])
    assert sha(Path(record['elf']).read_bytes())==record['elf_sha256']and sha(Path(record['image']).read_bytes())==record['image_sha256']
    return dict(prefix=prefix,case=case,board=board,status='PASS'if case=='ok'else'DETECTED',exit_code=result.returncode,
      raw_captures=count,native_open_calls=len(opens),native_scalar_calls=len(scalars),native_lifecycle_calls=len(lifecycles),
      open_records=states,raw_evidence=evidence,scalar_records=scalars,lifecycle_records=lifecycles,cpl3_events=events,msrs=msrs,
      frames_sha256=sha(frames.read_bytes()),trace_sha256=sha(trace.read_bytes()),log_sha256=sha(result.stdout))


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    profiles=modules();inputs=frozen()
    assert sha(args.compiler.read_bytes())==capture.module('guest-open','build').LOCK
    identities=dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
    execution=capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-open-syscalls-guest.v1',status='FAIL',inputs=inputs,toolchains=identities,
      execution_tools=execution,source_binding=binding(),builds=[],observations=[],controls=[],full_linux_acceptance='HOLD',all_target_code_hia=False)
    try:
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        for prefix,(_,scenario)in profiles.items():
            Path('build',prefix+'-initial-state.bin').write_bytes(Model().encode())
            Path('build',prefix+'-expected-state.bin').write_bytes(scenario.expected_state())
        original={p:expanded(p,b)for p,(b,_)in profiles.items()}
        report['fixture_derivation']=transport.derive(out);report['disabled_macro_equivalence']=[]
        for prefix,(builder,_)in profiles.items():
            after=expanded(prefix,builder);assert original[prefix]==after
            report['disabled_macro_equivalence'].append(dict(profile=prefix,preprocessed_sha256=sha(after)))
        base,config=compile_base(args,profiles);report['native_entry']=config
        for prefix,(builder,scenario)in profiles.items():
            record=build(out,prefix,'ok',builder,base);report['builds'].append(record)
            for board in('pc','q35'):report['observations'].append(observe(args,out,prefix,'ok',record,builder,scenario,board))
            print(prefix+': PC/Q35 native openat and full state PASS',flush=True)
        source=(ROOT/transport.SOURCE).read_bytes()
        for case,(prefix,_,_)in CONTROLS.items():
            old,new,*_=mutation_specs()[case];assert source.count(old)==1
            changed=source.replace(old,new);path=out/(case+'.hepta');path.write_bytes(changed)
            _,meta=compile_object(str(args.compiler),case,changed,'f0','native_vfs_open_syscalls','native-open-control');meta['source']=str(path)
            assert meta['native_text_sha256']!=base['native_vfs_open_syscalls']['native_text_sha256']
            builder,scenario=profiles[prefix];record=build(out,prefix,case,builder,base,meta)
            runs=[observe(args,out,prefix,case,record,builder,scenario,board)for board in('pc','q35')]
            report['controls'].append(dict(case=case,status='DETECTED',build=record,runs=runs))
            print(case+': PC/Q35 semantic control DETECTED',flush=True)
        changed=report['fixture_derivation']
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==(changed['after_sha256']if name==changed['path']else digest),name
        assert identities==dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
        assert execution==capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',all_inputs_reread=True,guest_runs=len(report['observations'])+sum(len(c['runs'])for c in report['controls']),
          positive_raw_captures=sum(r['raw_captures']for r in report['observations']),positive_native_open_calls=sum(r['native_open_calls']for r in report['observations']))
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for name in('compiler','kernel-compiler-dir','capture-compiler-dir'):ap.add_argument('--'+name,type=Path,required=True)
    ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--workspace-worker',action='store_true');args=ap.parse_args()
    args.compiler=args.compiler.resolve();args.kernel_compiler_dir=args.kernel_compiler_dir.resolve();args.capture_compiler_dir=args.capture_compiler_dir.resolve()
    if args.workspace_worker:report=worker(args)
    else:
        out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);workspace=out/'workspace';workspace.mkdir();inputs=frozen()
        for name in('arch','src','tests','tools','compatibility'):shutil.copytree(ROOT/name,workspace/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name,digest in inputs.items():assert sha((workspace/name).read_bytes())==digest
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_open_syscalls.py'),'--workspace-worker',
          '--compiler',str(args.compiler),'--kernel-compiler-dir',str(args.kernel_compiler_dir),'--capture-compiler-dir',str(args.capture_compiler_dir),
          '--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        result=subprocess.run(command,cwd=workspace);report=json.loads((out/'run/report.json').read_text())
        assert report['inputs']==inputs
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,('live input changed',name)
        report.update(isolated_workspace=str(workspace),worker_exit=result.returncode,live_inputs_reread=True)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        assert result.returncode==0 and report['status']=='PASS'
    print(json.dumps({name:report[name]for name in('status','guest_runs','positive_raw_captures','positive_native_open_calls')}),flush=True)


if __name__=='__main__':main()
