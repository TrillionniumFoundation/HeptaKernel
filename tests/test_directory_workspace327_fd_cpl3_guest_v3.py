#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the whole CPL3 matrix only after a native read-only device snapshot publication."""
from __future__ import annotations
import argparse,json,shutil,subprocess,sys,tempfile,time,traceback
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_fd_cpl3_guest_v3_support as support
import directory_workspace327_fd_cpl3_guest_v2_cases as cases
import directory_workspace327_fd_cpl3_guest_v3_observer as observer
import directory_workspace327_fd_cpl3_guest_v3_transport as transport
import directory_workspace327_fd_cpl3_guest_v3_stack as stack_support
import test_directory_workspace327_fd_cpl3_guest_v1 as previous
from virtio_blk_legacy_support import elf as image_elf
original=support.original
adoption=original.adoption
sha,identity,save,elf=adoption.sha,adoption.identity,adoption.write_json,adoption.elf
same_json,verified_qemu=previous.same_json,previous.verified_qemu
SCHEMA='heptakernel.directory-workspace327-fd-cpl3-guest.v3'
CASE_SCHEMA='heptakernel.directory-workspace327-fd-cpl3-case.v3'
DEBUG=b'D327:BOOT\nD327:OWNED\nD327:DONE\nD327D:READY\nD327C:USER\nD327C:DONE\n'

def invocation_counts(operation):
    assert operation in ('FRESH_BUILD','SAVED_READBACK')
    saved=operation=='SAVED_READBACK'
    return dict(subject_hia_compiler_processes=0 if saved else 22,
      core_gate_compiler_processes=1 if saved else 2,native_gate_calls=2,
      guest_executions=0 if saved else 20,qemu_loader_invocations=0 if saved else 1,
      qemu_version_invocations=0 if saved else 1,
      c_and_assembly_transport_compiler_processes=0 if saved else 60,
      user_assembler_processes=0 if saved else 20,
      user_and_guest_linker_processes=0 if saved else 40,
      user_and_guest_objcopy_processes=0 if saved else 30,
      stack_disassembler_processes=10,
      python_load_projection_files_created=0 if saved else 20,
      guest_snapshot_loader_devices=0 if saved else 20)

def command_for(result,out,tools):
    def command(label,argv):
        argv=list(argv);argv[0]=tools.get(str(argv[0]),str(argv[0]))
        return adoption.command(result,out,label,argv)
    return command

def capture(qmp,directory,prefix,symbols):
    result=previous.capture(qmp,directory,prefix,symbols)
    size=symbols['directory_image_end']-symbols['directory_image']
    assert symbols['directory_image']==cases.SNAPSHOT_ADDRESS and 0<size<=cases.SNAPSHOT_CAPACITY
    path=directory/(prefix+'-snapshot.bin')
    line=f'pmemsave {cases.SNAPSHOT_ADDRESS:#x} {size:#x} "{path}"'
    assert qmp.command('human-monitor-command',{'command-line':line})==''
    result['snapshot']=identity(path)
    assert result['snapshot']['bytes']==size
    result['snapshot_guards']={}
    for name,address in (('prefix',cases.SNAPSHOT_ADDRESS-64),('suffix',cases.SNAPSHOT_ADDRESS+size)):
        path=directory/(prefix+'-snapshot-'+name+'.bin')
        line=f'pmemsave {address:#x} 0x40 "{path}"'
        assert qmp.command('human-monitor-command',{'command-line':line})==''
        result['snapshot_guards'][name]=identity(path)
        assert result['snapshot_guards'][name]['bytes']==64
    return result

def observation_binding(row,result):
    return dict(case=result['case'],user=result['user'],native=result['binding'],stack=result['stack'],
      readonly_spans=result['readonly_spans'],
      snapshots={phase:row[phase]['snapshot']['path'] for phase in ('initial','final')})

def device_inputs(row,result):
    return dict(before_memory=row['before']['memory']['path'],initial_memory=row['initial']['memory']['path'],
      final_memory=row['final']['memory']['path'],symbols=result['symbols'],
      disk=result['immutable_inputs']['directory_image']['path'],
      before_snapshot=row['before']['snapshot']['path'],initial_snapshot=row['initial']['snapshot']['path'],
      final_snapshot=row['final']['snapshot']['path'],
      before_frames={k:v['path'] for k,v in row['before']['frames'].items()},
      initial_frames={k:v['path'] for k,v in row['initial']['frames'].items()},
      guard_snapshots={phase:{k:v['path'] for k,v in row[phase]['snapshot_guards'].items()}
        for phase in ('before','initial','final')})

def observed(row,result,trace=None):
    return observer.observe(row['trace']['path'] if trace is None else trace,
      row['initial']['memory']['path'],result['symbols'],
      result['immutable_inputs']['directory_image']['path'],
      result['immutable_inputs']['directory_canonical']['path'],observation_binding(row,result),
      final_memory=row['final']['memory']['path'],
      final_frames={k:v['path'] for k,v in row['final']['frames'].items()},device_inputs=device_inputs(row,result))

def transport_context(result):
    context=previous.transport_context(result)
    context['image']=result['load_projection']['boot']['path']
    context['snapshot']=Path(result['immutable_inputs']['directory_image']['path']).read_bytes()
    return context

def transport_observe(row,result,raw=None):
    return transport.validate(row,row['transport_trace']['path'] if raw is None else raw,
      **transport_context(result))

def transport_controls(row,result):
    return transport.mutation_controls(row,row['transport_trace']['path'],**transport_context(result))

def controls(row,result):
    return observer.matrix.corruption_controls(row['trace']['path'],
      row['initial']['memory']['path'],result['symbols'],
      result['immutable_inputs']['directory_image']['path'],
      result['immutable_inputs']['directory_canonical']['path'],observation_binding(row,result),
      final_memory=row['final']['memory']['path'],
      final_frames={k:v['path'] for k,v in row['final']['frames'].items()})

def projection_observe(result,case):
    saved=result['load_projection']
    return support.projection_binding(result['image']['path'],saved['boot']['path'],saved['snapshot']['path'],case)

def projection_controls(result,case):
    saved=result['load_projection']
    return support.projection_controls(Path(result['image']['path']).read_bytes(),
      Path(saved['boot']['path']).read_bytes(),Path(saved['snapshot']['path']).read_bytes(),case)

def run_guest(result,out,image,qemu,machine):
    case=cases.selected(result['case']['name'])
    assert Path(image)==Path(result['image']['path'])
    assert same_json(result['load_projection'],projection_observe(result,case))
    launcher=verified_qemu(result)
    assert Path(qemu).resolve(strict=True)==launcher
    run=out/machine;run.mkdir()
    debug,trace,stderr,gdb=(run/name for name in ('debugcon.log','trace.bin','stderr.log','gdb.sock'))
    boot=Path(result['load_projection']['boot']['path'])
    disk=Path(result['immutable_inputs']['directory_image']['path'])
    assert disk==boot.parent/'snapshot.ext2' and disk.read_bytes()==case['image']
    args=transport.canonical_argv(launcher,boot,machine,run)
    row=dict(machine=machine,argv=args,status='RUNNING',started=False,returncode=None,device_disk=identity(disk))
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
            boundary,middle,final=(result['symbols'][n] for n in
              ('guest_return','device_guest_return','directory_cpl3_stopped'))
            recorder.mark('original-run')
            assert rsp.command(f'Z1,{boundary:x},1')=='OK'
            rsp.command('c',False);row['phase_stop_reply']=transport.stop_reply(rsp.receive())
            recorder.mark('before-snapshot')
            row['before']=capture(qmp,run,'before',result['symbols'])
            assert ('RIP='+format(boundary,'016x')) in row['before']['registers']
            row['original_phase']=original.phase_observe(row['before']['memory']['path'],result['symbols'],
              executable=result['executable']['path'],frames={k:v['path'] for k,v in row['before']['frames'].items()},
              registers=row['before']['registers'])
            assert debug.read_bytes()==b'D327:BOOT\nD327:OWNED\nD327:DONE\n'
            recorder.mark('device-run')
            assert rsp.command(f'z1,{boundary:x},1')=='OK'
            assert rsp.command(f'Z1,{middle:x},1')=='OK'
            rsp.command('c',False);row['device_stop_reply']=transport.stop_reply(rsp.receive())
            recorder.mark('initial-snapshot')
            row['initial']=capture(qmp,run,'initial',result['symbols'])
            assert ('RIP='+format(middle,'016x')) in row['initial']['registers']
            assert debug.read_bytes()==b'D327:BOOT\nD327:OWNED\nD327:DONE\nD327D:READY\n'
            assert disk.read_bytes()==case['image'] and identity(disk)==row['device_disk']
            temporary=dict(row,final=row['initial'])
            row['device_before_consumer']=observer.observe_device(**device_inputs(temporary,result))
            recorder.mark('directory-run')
            assert rsp.command(f'z1,{middle:x},1')=='OK'
            assert rsp.command(f'Z1,{final:x},1')=='OK'
            rsp.command('c',False);row['final_stop_reply']=transport.stop_reply(rsp.receive())
            assert rsp.command(f'z1,{final:x},1')=='OK'
            row['gdb_commands']=list(rsp.commands)
            recorder.mark('final-snapshot')
            row['final']=capture(qmp,run,'final',result['symbols'])
            row['trace']=identity(trace);row['debugcon']=identity(debug)
            recorder.mark('quit');assert qmp.command('quit')=={}
            process.wait(timeout=20);row['returncode']=process.returncode
            assert process.returncode==0
            qmp.finish();rsp.finish();recorder.close()
            row['transport_trace']=identity(recorder.path)
            assert verified_qemu(result)==launcher and debug.read_bytes()==DEBUG
            assert disk.read_bytes()==case['image'] and identity(disk)==row['device_disk']
            row['transport_observation']=transport_observe(row,result)
            row['observation']=observed(row,result);row['status']='PASS'
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=10)
            if rsp is not None:rsp.close()
            process.stdin.close();process.stdout.close();recorder.close()
            row['elapsed_seconds']=time.monotonic()-start;row['stderr']=identity(stderr)
            row['transport_trace']=identity(recorder.path);save(out/'report.json',result)
    assert same_json(result['load_projection'],projection_observe(result,case))
    return row

def loaded_binding(executable,converted,case):
    a,b=image_elf(Path(executable).read_bytes()),image_elf(Path(converted).read_bytes())
    assert a['bits']==64 and b['bits']==32 and a['kind']==b['kind']==2
    assert a['entry']==b['entry']==a['symbols']['_start']['value']
    allocated_a={name for name,s in a['sections'].items() if s['flags']&2}
    allocated_b={name for name,s in b['sections'].items() if s['flags']&2}
    assert allocated_a==allocated_b
    for name in allocated_a:
        left,right=a['sections'][name],b['sections'][name]
        fields=('address','size','flags','type','data')
        assert tuple(left[k] for k in fields)==tuple(right[k] for k in fields)
    left=support.snapshot_binding(executable,case);right=support.snapshot_binding(converted,case)
    fields=('flags','address','physical','file_bytes','memory_bytes')
    assert [tuple(r[k] for k in fields) for r in left['load_segments']]==[
      tuple(r[k] for k in fields) for r in right['load_segments']]
    return dict(elf64=left,elf32=right,complete_allocated_sections=sorted(allocated_a),
      complete_allocated_section_bytes_equal=True,complete_loaded_segment_geometry_equal=True)

def aggregate(results):
    assert len(results)==10 and [r['case']['name'] for r in results]==list(cases.NAMES)
    total=dict(guests=0,whole_calls=0,normal_public_hia_returns=0,trace_records=0,
      initial_iret_entries=0,capture_entries=0,normal_user_returns=0,terminal_refusals=0,
      original_lease_public_returns=0,new_returning_public_hia_calls=0)
    for result in results:
        case=cases.selected(result['case']['name']);metric=cases.metrics(case)
        assert [r['machine'] for r in result['guests']]==['pc','q35']
        for row in result['guests']:
            assert row['status']=='PASS' and row['started'] and row['returncode']==0
            value=row['observation']
            assert value['complete_trace_events']==metric['trace_records']
            assert value['counters']['whole_calls']==metric['whole_calls']
            assert value['new_returning_public_hia_calls']==metric['new_public_returns']
            assert value['actual_capture_entries']==metric['capture_entries']
            assert value['normal_user_returns']==metric['normal_user_returns']
            total['guests']+=1;total['whole_calls']+=metric['whole_calls']
            total['normal_public_hia_returns']+=metric['total_public_returns']
            total['trace_records']+=metric['trace_records'];total['initial_iret_entries']+=1
            total['capture_entries']+=metric['capture_entries']
            total['normal_user_returns']+=metric['normal_user_returns'];total['terminal_refusals']+=8
            total['original_lease_public_returns']+=50
            total['new_returning_public_hia_calls']+=metric['new_public_returns']
    assert (total['guests'],total['whole_calls'],total['normal_public_hia_returns'],total['trace_records'])==(20,62,1728,1008)
    total.update(native_snapshot_returns=180,native_snapshot_shape_refusals=160,
      native_e820_returns=20,complete_public_hia_returns_including_device=1928,native_device_reads=0)
    for result in results:
        for row in result['guests']:
            device=row['observation']['device_publication']
            assert (device['native_snapshot_returns'],device['shape_refusals'],device['native_e820_returns'])==(9,8,1)
            assert device['complete_public_native_returns']==10
            total['native_device_reads']+=device['device']['device_completed_reads']
    assert total['native_device_reads']==2*sum(len(c['image'])//512 for c in cases.catalog())
    return total

def build_case(out,case,cohort,tools):
    out.mkdir()
    result=dict(schema=CASE_SCHEMA,status='RUNNING',output=str(out),commands=[],guests=[],
      case=cases.receipt(case),qemu=cohort['qemu'],qemu_qualification=cohort['qemu_qualification'],
      qemu_version=cohort['qemu_version'],default_runtime_adopted=False,full_linux_acceptance='HOLD')
    cohort['cases'].append(result);save(out/'report.json',result)
    command=command_for(result,out,tools)
    try:
        result['user']=support.compile_users(out,case,command)
        filenames={'directory_image':'snapshot.ext2','directory_canonical':'canonical.bin',
          'directory_case':'case.bin','directory_setup':'setup.bin'}
        inputs={}
        for key,data in cases.guest_inputs(case).items():
            path=out/filenames[key];path.write_bytes(data);inputs[key]=path
        for task in (0,1):inputs['directory_user'+str(task)]=Path(result['user'][str(task)]['code_path'])
        result['immutable_inputs']={key:identity(path) for key,path in inputs.items()}
        assembly=out/'boot.S';assembly.write_text(support.boot_source(inputs))
        include=out/(support.PREFIX+'_lease.inc');include.write_text(original.geometry_binding()[0])
        result['generated']=dict(boot=identity(assembly),lease_include=identity(include))
        objects=[]
        for name,source,flags in [('boot',assembly,[]),
          ('capture',ROOT/'tests'/str(original.PREFIX+'.S'),[]),
          ('caller',ROOT/'tests'/str(support.PREFIX+'.c'),
           ['-std=c11','-O0','-fno-omit-frame-pointer','-fno-ipa-stack-alignment','-fno-optimize-sibling-calls',
            '-fno-builtin','-fcf-protection=none','-mno-red-zone','-mno-sse','-mno-mmx','-msoft-float','-I',str(out)])]:
            pair=[]
            for index in range(2):
                path=out/f'{name}-{index}.o'
                command(f'{name}-compile-{index}',['cc','-m64','-c','-ffreestanding','-fno-pie',
                  '-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables',
                  *flags,source,'-o',path]);pair.append(path)
            assert pair[0].read_bytes()==pair[1].read_bytes();objects.append(pair[0])
        guests=[]
        for index in range(2):
            path=out/f'guest-{index}.elf'
            command(f'link-{index}',['ld','--build-id=none','-m','elf_x86_64',
              '-T',ROOT/'tests'/str(support.PREFIX+'.ld'),'-o',path,*objects,
              *[Path(row['linked']['path']) for row in cohort['graph']['rows']]])
            guests.append(path)
        assert guests[0].read_bytes()==guests[1].read_bytes()
        image=out/'guest32.elf';command('elf32',['objcopy','-O','elf32-i386',guests[0],image])
        result['loaded_binding']=loaded_binding(guests[0],image,case)
        parsed=elf(guests[0].read_bytes())
        result['symbols']={n:r['value'] for n,r in parsed['symbols'].items() if n}
        result['symbols']['images1']=result['symbols']['images']+28672
        result['symbols']['candidate_tables1']=result['symbols']['candidate_tables']+24576
        assert result['symbols']['resident_end']<=0x5de000
        result['readonly_spans']=[dict(name=name,address=parsed['sections'][name]['address'],
          bytes=parsed['sections'][name]['size']) for name in ('.text','.rodata')]
        result['binding']=support.bind(cohort['graph'],guests[0])
        result['stack']=stack_support.prove(guests[0],result['binding'],cohort['graph'],tools['objdump'])
        result['image']=identity(image);result['executable']=identity(guests[0])
        boot,snapshot=out/'boot32.elf',out/'snapshot32.elf'
        assert not boot.exists() and not snapshot.exists()
        low_bytes,high_bytes=support.load_projection_bytes(image.read_bytes(),case)
        boot.write_bytes(low_bytes);snapshot.write_bytes(high_bytes)
        result['load_projection']=support.projection_binding(image,boot,snapshot,case)
        result['load_projection_controls']=projection_controls(result,case)
        assert len(result['load_projection_controls'])==14
        save(out/'report.json',result)
        for machine in ('pc','q35'):run_guest(result,out,image,cohort['qemu']['path'],machine)
        result['status']='PASS'
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:save(out/'report.json',result)
    return result

def build(args):
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(out),commands=[],cases=[],
      default_runtime_adopted=False,full_linux_acceptance='HOLD',native_device_reads=None)
    save(out/'report.json',result)
    try:
        base=json.loads(Path(args.build_report).read_bytes());adoption.verify(base)
        plan=json.loads(Path(args.plan_report).read_bytes());original.domain_plan.verify(plan)
        result['adoption_report']=identity(args.build_report);result['plan_report']=identity(args.plan_report)
        result['entry_report']=identity(args.entry_report);result['source_inputs']={}
        for path in support.paths():
            target=out/'inputs'/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(path.read_bytes());assert target.read_bytes()==path.read_bytes()
            result['source_inputs'][str(path.relative_to(ROOT))]=identity(path)
        result['geometry']=original.geometry_binding()[2]
        result['source_contract']=support.source_contract()
        result['transport_source_contract']=transport.derived_validate_source()[1]
        catalog=cases.catalog();result['catalog']=[cases.receipt(case) for case in catalog]
        result['tools']={name:identity(Path(shutil.which(name)).resolve())
          for name in ('cc','as','ld','objcopy','objdump')}
        tools={name:row['path'] for name,row in result['tools'].items()}
        result['qemu']=identity(args.qemu);launcher=Path(result['qemu']['path'])
        assert launcher.name=='run-qemu'
        result['qemu_qualification']=previous.qemu_qualification.qualify_qemu(launcher.parent,out/'qemu-qualification')
        result['qemu_version']=result['qemu_qualification']['version_text']
        assert verified_qemu(result)==launcher
        command=command_for(result,out,tools)
        graph=support.graph(out,base,plan,args.entry_report,args.profiles,command)
        result['graph']=graph
        result['union_gate']=original.admit(out/'union-admission',graph,base['compilers']['core']['path'])
        result['graph_shared_across_all_twenty_guests']=True
        save(out/'report.json',result)
        for index,case in enumerate(catalog):
            build_case(out/f'c{index:02d}',case,result,tools);save(out/'report.json',result)
        controlled=result['cases'][2]
        result['saved_controls']=controls(controlled['guests'][0],controlled)
        result['transport_controls']=transport_controls(controlled['guests'][0],controlled)
        result['device_controls']=observer.device_corruption_controls(device_inputs(controlled['guests'][0],controlled))
        assert len(result['device_controls'])==25
        assert result['saved_controls']['saved_corruptions_rejected']==30
        assert len(result['transport_controls'])==45
        result['totals']=aggregate(result['cases'])
        result['native_device_reads']=result['totals']['native_device_reads']
        result['actual_guest_executions']=result['totals']['guests']
        result['fresh_invocations']=invocation_counts('FRESH_BUILD')
        result['status']='PASS'
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['output_files']=adoption.files(out);save(out/'report.json',result)
    return result

def verify_commands(result):
    assert result['commands']
    for row in result['commands']:
        assert row['started'] is True and type(row['returncode']) is int and row['returncode']==0
        assert row['timed_out'] is False
        for stream in ('stdout','stderr'):assert identity(row[stream]['path'])==row[stream]

def verify_case(result,case,cohort):
    assert result['schema']==CASE_SCHEMA and result['status']=='PASS'
    assert Path(result['output'])==Path(cohort['output'])/f"c{case['index']:02d}"
    assert same_json(result['case'],cases.receipt(case))
    assert same_json(result,json.loads((Path(result['output'])/'report.json').read_bytes()))
    for key in ('qemu','qemu_qualification','qemu_version'):assert same_json(result[key],cohort[key])
    verify_commands(result);support.verify_users(case,result['user'])
    expected=cases.guest_inputs(case)
    assert set(result['immutable_inputs'])==set(expected)|{'directory_user0','directory_user1'}
    for key,data in expected.items():
        row=result['immutable_inputs'][key];assert identity(row['path'])==row
        assert Path(row['path']).read_bytes()==data
    for task in (0,1):
        row=result['immutable_inputs']['directory_user'+str(task)]
        assert row==identity(result['user'][str(task)]['code_path'])
    inputs={key:Path(row['path']) for key,row in result['immutable_inputs'].items()}
    assert Path(result['generated']['boot']['path']).read_text()==support.boot_source(inputs)
    assert Path(result['generated']['lease_include']['path']).read_text()==original.geometry_binding()[0]
    for row in (result['executable'],result['image'],*result['generated'].values()):
        assert identity(row['path'])==row
    assert same_json(result['loaded_binding'],loaded_binding(result['executable']['path'],result['image']['path'],case))
    assert same_json(result['load_projection'],projection_observe(result,case))
    assert same_json(result['load_projection_controls'],projection_controls(result,case))
    assert len(result['load_projection_controls'])==14
    parsed=elf(Path(result['executable']['path']).read_bytes())
    symbols={name:row['value'] for name,row in parsed['symbols'].items() if name}
    symbols.update(images1=symbols['images']+28672,candidate_tables1=symbols['candidate_tables']+24576)
    assert result['symbols']==symbols
    spans=[dict(name=name,address=parsed['sections'][name]['address'],bytes=parsed['sections'][name]['size'])
      for name in ('.text','.rodata')]
    assert same_json(result['readonly_spans'],spans)
    assert same_json(result['binding'],support.bind(cohort['graph'],result['executable']['path']))
    assert same_json(result['stack'],stack_support.prove(result['executable']['path'],
      result['binding'],cohort['graph'],cohort['tools']['objdump']['path']))
    assert [row['machine'] for row in result['guests']]==['pc','q35']
    launcher=verified_qemu(result)
    for row in result['guests']:
        assert row['status']=='PASS' and row['started'] is True and type(row['returncode']) is int and row['returncode']==0
        assert row['argv'][0]==str(launcher)
        assert Path(row['debugcon']['path']).read_bytes()==DEBUG
        assert same_json(transport_observe(row,result),row['transport_observation'])
        assert same_json(row['original_phase'],original.phase_observe(row['before']['memory']['path'],symbols,
          executable=result['executable']['path'],frames={key:value['path'] for key,value in row['before']['frames'].items()},
          registers=row['before']['registers']))
        temporary=dict(row,final=row['initial'])
        assert same_json(row['device_before_consumer'],observer.observe_device(**device_inputs(temporary,result)))
        assert row['device_disk']==identity(result['immutable_inputs']['directory_image']['path'])
        assert same_json(observed(row,result),row['observation'])
    assert result['default_runtime_adopted'] is False and result['full_linux_acceptance']=='HOLD'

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
    assert same_json(result['geometry'],original.geometry_binding()[2])
    assert same_json(result['source_contract'],support.source_contract())
    assert same_json(result['transport_source_contract'],transport.derived_validate_source()[1])
    catalog=cases.catalog()
    assert same_json(result['catalog'],[cases.receipt(case) for case in catalog])
    for row in (*result['tools'].values(),result['qemu']):assert identity(row['path'])==row
    launcher=verified_qemu(result);verify_commands(result)
    # Both original native gates remain mandatory. The union gate uses one
    # freshly compiled Core object even during a saved subject/guest replay.
    with tempfile.TemporaryDirectory(prefix='directory-cpl3-matrix-replay-',dir=out.parent) as scratch:
        scratch=Path(scratch);gate=result['graph']['fd_gate_report']
        for field in ('source','object','shared'):assert identity(gate[field]['path'])==gate[field]
        library,function,binding=original.fd.common.load_shared(Path(gate['shared']['path']),
          Path(gate['object']['path']),'f0',original.fd.C.c_uint32)
        assert binding==gate['binding']
        admission=original.fd.admit_objects(scratch/'fd-admission',result['graph']['fd_objects'],function)
        for field in ('bundle','output','workspace'):
            assert Path(admission[field]['path']).read_bytes()==Path(result['graph']['fd_gate'][field]['path']).read_bytes()
        union=original.admit(scratch/'union',result['graph'],base['compilers']['core']['path'])
        for key in ('code','objects','records','relocations','order','bundle_sha256','output_sha256','workspace_sha256'):
            assert union[key]==result['union_gate'][key]
    assert result['graph_shared_across_all_twenty_guests'] is True
    assert len(result['cases'])==10
    for case,observation in zip(catalog,result['cases'],strict=True):
        verify_case(observation,case,result)
    controlled=result['cases'][2]
    assert same_json(result['saved_controls'],controls(controlled['guests'][0],controlled))
    assert same_json(result['transport_controls'],transport_controls(controlled['guests'][0],controlled))
    assert same_json(result['device_controls'],observer.device_corruption_controls(device_inputs(controlled['guests'][0],controlled)))
    assert len(result['device_controls'])==25
    assert result['saved_controls']['saved_corruptions_rejected']==30
    assert len(result['transport_controls'])==45
    assert same_json(result['totals'],aggregate(result['cases']))
    assert result['actual_guest_executions']==20
    assert result['fresh_invocations']==invocation_counts('FRESH_BUILD')
    assert verified_qemu(result)==launcher
    assert result['default_runtime_adopted'] is False
    assert result['native_device_reads']==result['totals']['native_device_reads']>0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('build-report','plan-report','entry-report','profiles','qemu','output','verify-report'):
        parser.add_argument('--'+name)
    args=parser.parse_args()
    if args.verify_report:
        assert not any((args.build_report,args.plan_report,args.entry_report,args.profiles,args.qemu,args.output))
        result=verify(args.verify_report)
    else:
        assert all((args.build_report,args.plan_report,args.entry_report,args.profiles,args.qemu,args.output))
        result=build(args)
    operation='SAVED_READBACK' if args.verify_report else 'FRESH_BUILD'
    print(json.dumps(dict(status=result['status'],output=result['output'],operation=operation,
      new_invocations=invocation_counts(operation),historical_totals=result['totals'],
      default_runtime_adopted=False,native_device_reads=result['native_device_reads'],full_linux_acceptance='HOLD'),sort_keys=True))
if __name__=='__main__':main()
