#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native openat against real raw-capture ELF exec/reexec and canonical pins."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'));sys.path.insert(0,str(ROOT))
import test_guest_native_raw_file_exec as execution
import test_guest_native_syscall_capture as capture
import vfs_open_syscall_guest as transport
from vfs_open_syscall_support import binding
from test_guest_open_native import namespace
from build_guest_open import compile_object,run,sha,symbols,text_section


def frozen():
    names=set(execution.frozen())
    names.update(('tools/vfs_native_open_syscalls.mk',transport.SOURCE,transport.FIXTURE,'tests/vfs_open_syscall_guest.py',
      'tests/vfs_open_syscall_support.py','tests/test_guest_native_vfs_open_exec.py',
      'src/vfs_open_owner.hepta','src/vfs_open_existing_path.hepta','src/vfs_exec_image.hepta'))
    return {n:sha((ROOT/n).read_bytes())for n in sorted(names)}


def link(out,prepared,base,config):
    config=dict(config,flags=[*config['flags'],transport.FLAG])
    record=execution.link(out,prepared,base,config);table=symbols(record['elf'])
    assert 'gopen_install_f0'not in table and 'gopen_metadata'not in table and 'gopen_open_truncate'not in table
    assembly=subprocess.check_output(['objdump','-dr',out/(prepared['profile']+'-'+prepared['case']+'-boot.o')],text=True)
    active=assembly.split('<gopen_open>:',1)[1].split('<gopen_dup>:',1)[0]
    assert active.count('native_vfs_open_syscalls')==1
    assert all(name not in active for name in('gopen_path_f0','gopen_owner_f0','gexec_open_gate','gopen_plan','gopen_backend_q'))
    spans=record['owned_spans']+[(table[n],table[n]+size,n)for n,size in(('gopen_open_request',224),('gopen_open_record',16),('gopen_namespace',96))]
    spans.sort();assert all(0x100000<=a<b<=0x400000 for a,b,_ in spans)
    assert all(a[1]<=b[0]for a,b in zip(spans,spans[1:]))
    record.update(owned_spans=spans,native_open_call_sites=1,active_open_transport_sha256=sha(active.encode()),
      retired_install_export_absent=True,path_export_remaining_scope='exec pathname resolution only')
    return record


def check_open_states(opens,ordinary,prepared):
    originals=[v for k,v in execution.parse(ordinary)if k=='A']
    indices=[i for i,row in enumerate(prepared['rows'])if row[1]==257]
    assert[r['phase']-1 for r in opens]==indices
    by_phase={r['phase']-1:r for r in opens};model=execution.initial.Model();generation=1;active=0;records=[]
    for i,item in enumerate(prepared['rows']):
        _,nr,a,b,c,d,wanted,_=item
        before=execution.initial.encode(model,generation,active)
        if nr==59 and wanted==0:
            execution.initial.close_exec(model);generation+=1
            active=2 if a==execution.initial.BETA else 1
        else:execution.setter_scenario.advance(model,item)
        after=execution.initial.encode(model,generation,active)
        if i in by_phase:
            record=by_phase[i];transport.request_matches_raw(record['request'],originals[i],namespace())
            assert record['result']==wanted&capture.U64,(i,'result')
            assert record['before']==before and record['after']==after,(prepared['profile'],prepared['case'],i,'whole9024')
            assert record['before'][8992:]==record['after'][8992:]
            if wanted<0:assert before==after
            records.append(transport.summarize(record)|dict(full_independent_state_equal=True,active_inode=active,
              exec_generation=generation,write_or_truncate_textbusy=wanted==-26,pin_bytes_unchanged=True))
    assert execution.initial.encode(model,generation,active)==prepared['expected_state']
    assert any(r['write_or_truncate_textbusy']for r in records)
    return records


def observe(args,out,record,prepared,board):
    stem=record['profile']+'-'+record['case']+'-'+board;trace=out/(stem+'.trace');frames=out/(stem+'.frames')
    command=[args.qemu,'-accel','tcg','-machine',board,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
      '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',record['image'],'-d','int','-D',str(trace),'-debugcon','file:'+str(frames),'-global','isa-debugcon.iobase=0xe9']
    result=subprocess.run(command,capture_output=True,timeout=30)
    (out/(stem+'.log')).write_bytes(result.stdout);(out/(stem+'.stderr')).write_bytes(result.stderr)
    (out/(stem+'.process.json')).write_text(json.dumps(dict(command=command,returncode=result.returncode),indent=2)+'\n')
    assert not result.stderr,result.stderr
    ordinary,opens=transport.split_records(frames.read_bytes(),9024)
    evidence=execution.check_records(ordinary,record,prepared)
    open_records=check_open_states(opens,ordinary,prepared)
    lines=result.stdout.splitlines();events=execution.trace_events(trace)
    assert result.returncode==45 and lines.count(execution.old_single.SUCCESS)==1 and not events,(stem,result.returncode,result.stdout[-2000:],events)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==evidence['raw_captures']
    assert lines.count(execution.old_single.PUBLISH)==len(evidence['publications'])
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==sum(row[1]==59 and row[6]<0 for row in prepared['rows'])
    table=symbols(record['elf']);msrs=capture.msr_snapshot({'expected_lstar':table['native_vfs_syscall_dispatch']+capture.HIGH},result.stdout.decode())
    assert sha(Path(record['elf']).read_bytes())==record['elf_sha256']and sha(Path(record['image']).read_bytes())==record['image_sha256']
    if record['profile']=='single':execution.single_build.verify_linked(Path(record['elf']),Path(record['image']),record['objects'],prepared['payloads']['parent'],prepared['sites'],prepared['old_calls'])
    else:execution.repeat_build.verify_linked(Path(record['elf']),Path(record['image']),record['objects'],prepared['payloads'],prepared['tables'],prepared['old_calls'])
    return dict(profile=record['profile'],case=record['case'],board=board,status='PASS',exit_code=result.returncode,evidence=evidence,
      native_open_calls=len(opens),open_records=open_records,events=events,msrs=msrs,
      frames_sha256=sha(frames.read_bytes()),trace_sha256=sha(trace.read_bytes()),log_sha256=sha(result.stdout),stderr_sha256=sha(result.stderr))


def worker(args):
    os.chdir(ROOT);out=args.output.resolve();out.mkdir(parents=True,exist_ok=False);Path('build').mkdir(exist_ok=True)
    inputs=frozen();identities=dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
    tools=capture.tools_identity(args.qemu,args.qemu_binary)
    report=dict(schema='heptakernel.native-vfs-open-raw-exec.v1',status='FAIL',inputs=inputs,toolchains=identities,execution_tools=tools,
      source_binding=binding(),builds=[],observations=[],full_linux_acceptance='HOLD',all_target_code_hia=False)
    try:
        report['original_raw_exec_guard_refusal']=execution.guard_refusal(out)
        derivations=execution.derive(out);derivations.append(transport.derive(out));report['fixture_derivations']=derivations
        run(sys.executable,'tools/pack_boot_cases.py','tests/boot-cases.json','build/boot-cases.bin')
        base,config=execution.compile_base(args);assert 'gopen_install_f0'in base;del base['gopen_install_f0']
        _,meta=compile_object(str(args.compiler),'native_vfs_open_syscalls',(ROOT/transport.SOURCE).read_bytes(),'f0','native_vfs_open_syscalls','native-open-exec')
        meta.update(source=transport.SOURCE,compiler_sha256=sha(args.compiler.read_bytes()));base['native_vfs_open_syscalls']=meta
        report['native_entry']=config
        for profile in('single','repeat'):
            cases=('ok',*execution.single_build.REFUSALS)if profile=='single'else('ok',*execution.repeat_build.REFUSALS)
            for case in cases:
                prepared=execution.prepare_case(profile,case);record=link(out,prepared,base,config);report['builds'].append(record)
                for board in('pc','q35'):
                    report['observations'].append(observe(args,out,record,prepared,board))
                    print(profile+'/'+case+'/'+board+': native openat + real raw exec/pin PASS',flush=True)
        altered={r['path']:r['after_sha256']for r in derivations}
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==altered.get(name,digest),name
        assert identities==dict(kernel=capture.validate_kernel(args.kernel_compiler_dir),capture=capture.validate_capture(args.capture_compiler_dir))
        assert tools==capture.tools_identity(args.qemu,args.qemu_binary)
        report.update(status='PASS',all_inputs_reread=True,guest_runs=len(report['observations']),
          positive_native_open_calls=sum(r['native_open_calls']for r in report['observations']),
          positive_textbusy_calls=sum(r['write_or_truncate_textbusy']for o in report['observations']for r in o['open_records']),
          positive_raw_captures=sum(r['evidence']['raw_captures']for r in report['observations']),
          positive_selected_returns=sum(r['evidence']['selected_returns']for r in report['observations']),
          positive_exec_publications=sum(len(r['evidence']['publications'])for r in report['observations']))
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
        command=[sys.executable,'-I','-S','-B',str(workspace/'tests/test_guest_native_vfs_open_exec.py'),'--workspace-worker',
          '--compiler',str(args.compiler),'--kernel-compiler-dir',str(args.kernel_compiler_dir),'--capture-compiler-dir',str(args.capture_compiler_dir),
          '--qemu',args.qemu,'--output',str(out/'run')]
        if args.qemu_binary:command+=['--qemu-binary',str(args.qemu_binary.resolve())]
        result=subprocess.run(command,cwd=workspace);report=json.loads((out/'run/report.json').read_text())
        assert report['inputs']==inputs
        for name,digest in inputs.items():assert sha((ROOT/name).read_bytes())==digest,('live input changed',name)
        report.update(isolated_workspace=str(workspace),worker_exit=result.returncode,live_inputs_reread=True)
        (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        assert result.returncode==0 and report['status']=='PASS'
    print(json.dumps({name:report[name]for name in('status','guest_runs','positive_native_open_calls','positive_textbusy_calls','positive_raw_captures','positive_selected_returns','positive_exec_publications')}),flush=True)


if __name__=='__main__':main()
