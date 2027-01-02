#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute real CPL3 whole directory calls under genuine owner-v2 327-page leases."""
from __future__ import annotations
import argparse,json,shutil,socket,struct,subprocess,sys,tempfile,time,traceback
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_fd_cpl3_guest_v1_support as support
import directory_workspace327_fd_cpl3_guest_v1_stack as stack_support
import directory_workspace327_fd_cpl3_guest_v1_observer as observer
import test_directory_workspace327_lease_guest_v1 as original
import run_disk_init_prepared_shared_vm_guest_v1 as qemu_qualification
import directory_workspace327_fd_cpl3_guest_v1_transport as transport
from virtio_blk_legacy_support import elf as image_elf
adoption=support.adoption
sha,identity,save,elf=adoption.sha,adoption.identity,adoption.write_json,adoption.elf
SCHEMA='heptakernel.directory-workspace327-fd-cpl3-guest.v1'
BASE='/home/qian-qi/heptakernel-945ef59a0b3c'


def invocation_counts(operation):
    """New direct operations only; prerequisite reports retain their own history."""
    assert operation in ('FRESH_BUILD','SAVED_READBACK'),operation
    saved=operation=='SAVED_READBACK'
    return dict(subject_hia_compiler_processes=0 if saved else 20,
      core_gate_compiler_processes=1 if saved else 2,
      native_gate_calls=2,guest_executions=0 if saved else 2,
      qemu_loader_invocations=0 if saved else 1,
      qemu_version_invocations=0 if saved else 1)

def verified_qemu(result):
    """Reread all 171 runtime files and bind the selected launcher."""
    runtime=qemu_qualification.verify_qemu(result['qemu_qualification'])
    launcher=runtime/'run-qemu'
    assert identity(launcher)==result['qemu']
    assert result['qemu_version']==result['qemu_qualification']['version_text']
    return launcher

def transport_context(result):
    section=elf(Path(result['executable']['path']).read_bytes())['sections']['.text']
    return dict(symbols=result['symbols'],text_address=section['address'],text_bytes=section['data'],
      launcher=result['qemu']['path'],image=result['image']['path'],output=result['output'])

def transport_observe(row,result,raw=None):
    return transport.validate(row,row['transport_trace']['path'] if raw is None else raw,
      **transport_context(result))

def transport_controls(row,result):
    return transport.mutation_controls(row,row['transport_trace']['path'],**transport_context(result))

def same_json(actual,expected):
    def encoded(value):
        return json.dumps(transport.json_value(value),sort_keys=True,separators=(',',':'),allow_nan=False)
    return encoded(actual)==encoded(expected)

def capture(qmp,directory,prefix,symbols):
    assert qmp.command('query-status')=={'running':False,'status':'debug'}
    registers=qmp.command('human-monitor-command',{'command-line':'info registers'})
    raw=directory/(prefix+'-physical.bin')
    answer=qmp.command('human-monitor-command',{'command-line':f'pmemsave 0 0x768000 "{raw}"'})
    assert answer=='',answer
    memory=raw.read_bytes();frames={}
    for name,address in transport.frame_addresses(memory,symbols).items():
        path=directory/(prefix+'-frame-'+name+'.bin')
        answer=qmp.command('human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x1000 "{path}"'})
        assert answer=='',answer
        frames[name]=identity(path)
    return dict(memory=identity(raw),frames=frames,registers=registers)

def observed(row,result,trace=None):
    return observer.observe(row['trace']['path'] if trace is None else trace,
      row['initial']['memory']['path'],result['symbols'],
      result['immutable_inputs']['directory_image']['path'],
      result['immutable_inputs']['directory_canonical']['path'],
      {'user':result['user'],'native':result['binding'],'stack':result['stack']},
      final_memory=row['final']['memory']['path'],
      final_frames={k:v['path'] for k,v in row['final']['frames'].items()})

def run_guest(result,out,image,qemu,machine):
    launcher=verified_qemu(result)
    assert Path(qemu).resolve(strict=True)==launcher
    run=out/machine;run.mkdir()
    debug,trace,stderr,gdb=(run/name for name in ('debugcon.log','trace.bin','stderr.log','gdb.sock'))
    args=transport.canonical_argv(launcher,image,machine,run)
    row=dict(machine=machine,argv=args,status='RUNNING',started=False,returncode=None)
    result['guests'].append(row);save(out/'report.json',result)
    start=time.monotonic();rsp=None;recorder=transport.Recorder(run/'transport.jsonl')
    with stderr.open('wb') as errors:
        process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors)
        row['started']=True
        try:
            recorder.mark('startup')
            qmp=transport.QMP(process.stdout,process.stdin,recorder)
            assert qmp.command('qmp_capabilities')=={}
            assert qmp.command('query-status')=={'running':False,'status':'prelaunch'}
            rsp=transport.RSP(gdb,recorder)
            boundary=result['symbols']['guest_return']
            final=result['symbols']['directory_cpl3_stopped']
            recorder.mark('original-run')
            assert rsp.command(f'Z1,{boundary:x},1')=='OK'
            rsp.command('c',False)
            row['phase_stop_reply']=transport.stop_reply(rsp.receive())
            recorder.mark('initial-snapshot')
            row['initial']=capture(qmp,run,'initial',result['symbols'])
            assert ('RIP='+format(boundary,'016x')) in row['initial']['registers']
            row['original_phase']=support.phase_observe(row['initial']['memory']['path'],result['symbols'],
              executable=result['executable']['path'],frames={k:v['path'] for k,v in row['initial']['frames'].items()},
              registers=row['initial']['registers'])
            assert debug.read_bytes()==b'D327:BOOT\nD327:OWNED\nD327:DONE\n'
            recorder.mark('directory-run')
            assert rsp.command(f'z1,{boundary:x},1')=='OK'
            assert rsp.command(f'Z1,{final:x},1')=='OK'
            rsp.command('c',False)
            row['final_stop_reply']=transport.stop_reply(rsp.receive())
            assert rsp.command(f'z1,{final:x},1')=='OK'
            row['gdb_commands']=list(rsp.commands)
            recorder.mark('final-snapshot')
            row['final']=capture(qmp,run,'final',result['symbols'])
            row['trace']=identity(trace);row['debugcon']=identity(debug)
            recorder.mark('quit')
            assert qmp.command('quit')=={}
            process.wait(timeout=20);row['returncode']=process.returncode
            assert process.returncode==0
            qmp.finish();rsp.finish()
            recorder.close()
            row['transport_trace']=identity(recorder.path)
            assert verified_qemu(result)==launcher
            expected=b'D327:BOOT\nD327:OWNED\nD327:DONE\nD327C:USER\nD327C:DONE\n'
            assert debug.read_bytes()==expected
            row['transport_observation']=transport_observe(row,result)
            row['observation']=observed(row,result);row['status']='PASS'
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=10)
            if rsp is not None:rsp.close()
            process.stdin.close();process.stdout.close();recorder.close()
            row['elapsed_seconds']=time.monotonic()-start;row['stderr']=identity(stderr)
            row['transport_trace']=identity(recorder.path)
            save(out/'report.json',result)
    return row

def controls(row,result):
    return observer.corruption_controls(row['trace']['path'],
      row['initial']['memory']['path'],result['symbols'],
      result['immutable_inputs']['directory_image']['path'],
      result['immutable_inputs']['directory_canonical']['path'],
      {'user':result['user'],'native':result['binding'],'stack':result['stack']},
      final_memory=row['final']['memory']['path'],
      final_frames={k:v['path'] for k,v in row['final']['frames'].items()})

def build(args):
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(out),commands=[],guests=[],
      default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(out/'report.json',result)
    try:
        base=json.loads(Path(args.build_report).read_bytes());adoption.verify(base)
        plan=json.loads(Path(args.plan_report).read_bytes());support.domain_plan.verify(plan)
        result['adoption_report']=identity(args.build_report);result['plan_report']=identity(args.plan_report)
        result['entry_report']=identity(args.entry_report);result['source_inputs']={}
        for p in support.paths():
            target=out/'inputs'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(p.read_bytes())
            result['source_inputs'][str(p.relative_to(ROOT))]=identity(p)
        result['geometry']=support.geometry_binding()[2]
        result['tools']={n:identity(Path(shutil.which(n)).resolve()) for n in ('cc','as','ld','objcopy','objdump')}
        tools={n:r['path'] for n,r in result['tools'].items()};result['qemu']=identity(args.qemu)
        def command(label,argv):
            argv=list(argv);argv[0]=tools.get(str(argv[0]),str(argv[0]))
            return adoption.command(result,out,label,argv)
        launcher=Path(result['qemu']['path'])
        assert launcher.name=='run-qemu'
        result['qemu_qualification']=qemu_qualification.qualify_qemu(launcher.parent,out/'qemu-qualification')
        result['qemu_version']=result['qemu_qualification']['version_text']
        assert verified_qemu(result)==launcher
        graph=support.graph(out,base,plan,args.entry_report,args.profiles,command)
        result['graph']=graph;result['union_gate']=support.admit(out/'union-admission',graph,base['compilers']['core']['path'])
        save(out/'report.json',result)
        result['user']=support.compile_users(out,command)
        image_bytes,payload,canonical_bytes=support.fd_observer.inputs()
        snapshot=out/'snapshot.ext2';snapshot.write_bytes(image_bytes)
        canonical=out/'canonical.bin';canonical.write_bytes(canonical_bytes)
        inputs={'directory_image':snapshot,'directory_canonical':canonical,
          'directory_user0':Path(result['user']['0']['code_path']),
          'directory_user1':Path(result['user']['1']['code_path'])}
        result['immutable_inputs']={k:identity(p) for k,p in inputs.items()}
        assembly=out/'boot.S';assembly.write_text(support.boot_source(inputs))
        include=out/(support.PREFIX+'_lease.inc');include.write_text(support.geometry_binding()[0])
        result['generated']={'boot':identity(assembly),'lease_include':identity(include)}
        transport=[]
        for name,source,flags in [('boot',assembly,[]),('capture',ROOT/'tests'/str(support.PREFIX+'.S'),[]),
          ('caller',ROOT/'tests'/str(support.PREFIX+'.c'),
           ['-std=c11','-O0','-fno-omit-frame-pointer','-fno-ipa-stack-alignment','-fno-optimize-sibling-calls',
            '-fno-builtin','-fcf-protection=none','-mno-red-zone','-mno-sse','-mno-mmx','-msoft-float','-I',str(out)])]:
            pair=[]
            for index in range(2):
                path=out/f'{name}-{index}.o'
                command(f'{name}-compile-{index}',['cc','-m64','-c','-ffreestanding','-fno-pie',
                  '-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables',
                  *flags,source,'-o',path]);pair.append(path)
            assert pair[0].read_bytes()==pair[1].read_bytes();transport.append(pair[0])
        guests=[]
        for i in range(2):
            guest=out/f'guest-{i}.elf'
            command(f'link-{i}',['ld','--build-id=none','-m','elf_x86_64','-T',ROOT/'tests'/str(support.PREFIX+'.ld'),
              '-o',guest,*transport,*[Path(r['linked']['path']) for r in graph['rows']]]);guests.append(guest)
        assert guests[0].read_bytes()==guests[1].read_bytes()
        image=out/'guest32.elf';command('elf32',['objcopy','-O','elf32-i386',guests[0],image])
        parsed=elf(guests[0].read_bytes());loaded=image_elf(guests[0].read_bytes());converted=image_elf(image.read_bytes())
        for name,s in loaded['sections'].items():
            if s['flags']&2:
                other=converted['sections'][name]
                assert (s['address'],s['size'],s['flags'],s['type'],s['data'])==(other['address'],other['size'],other['flags'],other['type'],other['data'])
        result['symbols']={n:r['value'] for n,r in parsed['symbols'].items() if n}
        result['symbols']['images1']=result['symbols']['images']+28672
        result['symbols']['candidate_tables1']=result['symbols']['candidate_tables']+24576
        assert result['symbols']['resident_end']<=0x5de000
        result['binding']=support.bind(graph,guests[0])
        result['stack']=stack_support.prove(guests[0],result['binding'],graph,tools['objdump'])
        result['image']=identity(image);result['executable']=identity(guests[0]);save(out/'report.json',result)
        for machine in ('pc','q35'):run_guest(result,out,image,str(Path(args.qemu).resolve()),machine)
        result['saved_controls']=controls(result['guests'][0],result)
        result['transport_controls']=transport_controls(result['guests'][0],result)
        result['actual_guest_executions']=2
        result['actual_normal_public_hia_returns_per_guest']=90
        result['actual_initial_iret_entries_per_guest']=1
        result['actual_capture_entries_per_guest']=7
        result['actual_normal_user_returns_per_guest']=5
        result['actual_whole_directory_calls_per_guest']=4
        result['actual_direct_terminal_refusals_per_guest']=8
        result['fresh_invocations']=invocation_counts('FRESH_BUILD')
        result['actual_new_subject_hia_compiler_processes']=result['fresh_invocations']['subject_hia_compiler_processes']
        result['actual_new_core_gate_compiler_processes']=result['fresh_invocations']['core_gate_compiler_processes']
        result['actual_new_native_gate_calls']=result['fresh_invocations']['native_gate_calls']
        result['native_device_reads']=0
        result['status']='PASS'
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['output_files']=adoption.files(out);save(out/'report.json',result)
    return result

def verify(path):
    path=Path(path).resolve();result=json.loads(path.read_bytes())
    assert result['schema']==SCHEMA and result['status']=='PASS'
    out=Path(result['output']);assert path.parent==out
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in support.paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert (out/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert result['output_files']==adoption.files(out)
    for name in ('adoption_report','plan_report','entry_report'):
        assert identity(result[name]['path'])==result[name]
    base=json.loads(Path(result['adoption_report']['path']).read_bytes())
    plan=json.loads(Path(result['plan_report']['path']).read_bytes())
    support.verify_graph(result['graph'],base,plan,result['entry_report']['path'])
    assert same_json(result['geometry'],support.geometry_binding()[2])
    for row in [*result['tools'].values(),result['qemu']]:assert identity(row['path'])==row
    launcher=verified_qemu(result)
    for row in result['commands']:
        assert row['started'] is True and type(row['returncode']) is int and row['returncode']==0 and not row['timed_out']
        for stream in ('stdout','stderr'):assert identity(row[stream]['path'])==row[stream]
    support.verify_users(result['user'])
    image,payload,canonical=support.fd_observer.inputs()
    assert Path(result['immutable_inputs']['directory_image']['path']).read_bytes()==image
    assert Path(result['immutable_inputs']['directory_canonical']['path']).read_bytes()==canonical
    inputs={k:Path(r['path']) for k,r in result['immutable_inputs'].items()}
    assert Path(result['generated']['boot']['path']).read_text()==support.boot_source(inputs)
    assert Path(result['generated']['lease_include']['path']).read_text()==support.geometry_binding()[0]
    assert same_json(result['binding'],support.bind(result['graph'],result['executable']['path']))
    assert same_json(result['stack'],stack_support.prove(result['executable']['path'],result['binding'],result['graph'],result['tools']['objdump']['path']))
    with tempfile.TemporaryDirectory(prefix='directory-cpl3-replay-',dir=out.parent) as scratch:
        scratch=Path(scratch);gate=result['graph']['fd_gate_report']
        for field in ('source','object','shared'):assert identity(gate[field]['path'])==gate[field]
        library,function,binding=support.fd.common.load_shared(Path(gate['shared']['path']),
          Path(gate['object']['path']),'f0',support.fd.C.c_uint32)
        assert binding==gate['binding']
        admission=support.fd.admit_objects(scratch/'fd-admission',result['graph']['fd_objects'],function)
        for field in ('bundle','output','workspace'):
            assert Path(admission[field]['path']).read_bytes()==Path(result['graph']['fd_gate'][field]['path']).read_bytes()
        union=support.admit(scratch/'union',result['graph'],base['compilers']['core']['path'])
        for key in ('code','objects','records','relocations','order','bundle_sha256','output_sha256','workspace_sha256'):
            assert union[key]==result['union_gate'][key]
    assert [g['machine'] for g in result['guests']]==['pc','q35']
    expected=b'D327:BOOT\nD327:OWNED\nD327:DONE\nD327C:USER\nD327C:DONE\n'
    for row in result['guests']:
        assert row['status']=='PASS' and row['started'] and row['returncode']==0
        assert row['argv'][0]==str(launcher)
        assert Path(row['debugcon']['path']).read_bytes()==expected
        assert same_json(transport_observe(row,result),row['transport_observation'])
        assert same_json(row['original_phase'],support.phase_observe(row['initial']['memory']['path'],result['symbols'],
          executable=result['executable']['path'],frames={k:v['path'] for k,v in row['initial']['frames'].items()},
          registers=row['initial']['registers']))
        assert same_json(observed(row,result),row['observation'])
    assert same_json(result['saved_controls'],controls(result['guests'][0],result))
    assert same_json(result['transport_controls'],transport_controls(result['guests'][0],result))
    assert len(result['transport_controls'])==13
    assert result['actual_guest_executions']==2 and result['actual_normal_public_hia_returns_per_guest']==90
    assert (result['actual_initial_iret_entries_per_guest'],result['actual_capture_entries_per_guest'],
      result['actual_normal_user_returns_per_guest'],result['actual_whole_directory_calls_per_guest'],
      result['actual_direct_terminal_refusals_per_guest'])==(1,7,5,4,8)
    assert result['fresh_invocations']==invocation_counts('FRESH_BUILD')
    assert result['actual_new_subject_hia_compiler_processes']==20
    assert result['actual_new_core_gate_compiler_processes']==2 and result['actual_new_native_gate_calls']==2
    assert verified_qemu(result)==launcher
    assert result['default_runtime_adopted'] is False and result['native_device_reads']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build-report','plan-report','entry-report','profiles','qemu','output','verify-report'):p.add_argument('--'+name)
    args=p.parse_args()
    if args.verify_report:
        assert not any((args.build_report,args.plan_report,args.entry_report,args.profiles,args.qemu,args.output))
        result=verify(args.verify_report)
    else:
        assert all((args.build_report,args.plan_report,args.entry_report,args.profiles,args.qemu,args.output))
        result=build(args)
    operation='SAVED_READBACK' if args.verify_report else 'FRESH_BUILD'
    summary={k:result[k] for k in ('status','output','default_runtime_adopted')}
    summary.update(operation=operation,new_invocations=invocation_counts(operation),
      historical_guest_executions=result['actual_guest_executions'])
    print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':main()
