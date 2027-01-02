#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute original directory FD providers under actual 327-page CR3 leases."""
from __future__ import annotations
import argparse,ast,json,shutil,struct,subprocess,sys,tempfile,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_build as adoption
import test_directory_workspace327_lease_guest_v1 as original
import test_x86_ext2_dir_fd_owner as fd
import directory_workspace327_fd_guest_v1_support as support
import directory_workspace327_fd_guest_v1_observer as observer
from virtio_blk_legacy_support import elf as image_elf
sha,identity,save,elf=adoption.sha,adoption.identity,adoption.write_json,adoption.elf
SCHEMA='heptakernel.directory-workspace327-fd-guest.v1'
OWN=('tests/directory_workspace327_fd_guest_v1.c','tests/directory_workspace327_fd_guest_v1.ld',
 'tests/directory_workspace327_fd_guest_v1_support.py','tests/directory_workspace327_fd_guest_v1_observer.py',
 'tests/directory_workspace327_fd_lease_observer_v1.py','tests/test_directory_workspace327_fd_guest_v1.py',
 '.github/workflows/directory-workspace327-fd-guest-v1.yml')

def paths():
    found=set(original.paths())|set(fd.support.source_paths())|{ROOT/p for p in OWN}
    pending=list(found)
    while pending:
        p=pending.pop()
        if p.suffix!='.py':continue
        for node in ast.walk(ast.parse(p.read_bytes())):
            modules=[x.name for x in node.names] if isinstance(node,ast.Import) else ([node.module] if isinstance(node,ast.ImportFrom) and node.module else [])
            for name in modules:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for directory in (ROOT,ROOT/'tests',ROOT/'tools'):
                    candidate=directory/suffix
                    if candidate.is_file() and candidate not in found:found.add(candidate);pending.append(candidate)
    return sorted(found)

def observed(row,result,trace=None):
    return observer.observe(row['trace']['path'] if trace is None else trace,row['physical_memory']['path'],
      result['symbols'],executable=result['executable']['path'],
      frames={k:v['path'] for k,v in row['task_frames'].items()},registers=row['registers'])

def run_guest(result,out,image,qemu,machine):
    run=out/machine;run.mkdir();debug_path=run/'debugcon.log';trace_path=run/'directory-trace.bin';stderr=run/'stderr.log'
    assert not any(',' in str(p) for p in (debug_path,trace_path))
    args=[qemu,'-machine',machine,'-accel','tcg','-cpu','qemu64','-smp','1','-m','128M',
      '-display','none','-serial','none','-monitor','none','-no-reboot','-no-shutdown','-qmp','stdio',
      '-chardev','file,id=debug,path='+str(debug_path),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
      '-chardev','file,id=directorytrace,path='+str(trace_path),'-device','isa-debugcon,iobase=0xea,chardev=directorytrace',
      '-kernel',str(image)]
    row=dict(machine=machine,argv=args,status='RUNNING',started=False,elapsed_seconds=None)
    result['guests'].append(row);save(out/'report.json',result);begin=time.monotonic()
    with stderr.open('wb') as errors:
        process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors);row['started']=True
        try:
            deadline=time.monotonic()+240;stream=process.stdin;reader=process.stdout
            assert 'QMP' in json.loads(reader.readline());original.qmp(reader,stream,'qmp_capabilities')
            while True:
                debug=debug_path.read_bytes() if debug_path.exists() else b''
                if b'D327FD:DONE\n' in debug or b'D327:FAIL\n' in debug or b'!' in debug:break
                assert process.poll() is None and time.monotonic()<deadline,('guest timeout',debug)
                time.sleep(.05)
            original.qmp(reader,stream,'stop')
            row['registers']=original.qmp(reader,stream,'human-monitor-command',{'command-line':'info registers'})
            raw=run/'physical-memory.bin'
            answer=original.qmp(reader,stream,'human-monitor-command',{'command-line':f'pmemsave 0 0x768000 "{raw}"'})
            assert answer=='',answer
            row['physical_memory']=identity(raw);row['debugcon']=identity(debug_path);row['trace']=identity(trace_path)
            captures=raw.read_bytes();row['task_frames']={}
            for task in (0,1):
                for role in range(6):
                    address=struct.unpack_from('<Q',captures,result['symbols']['contexts']+task*122880+40960+128+role*8)[0]
                    assert 0xc01000<=address<=0x4000000-4096 and address%4096==0
                    frame=run/f'frame-{task}-{role}.bin'
                    answer=original.qmp(reader,stream,'human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x1000 "{frame}"'})
                    assert answer=='',answer;row['task_frames'][f'{task}-{role}']=identity(frame)
            original.qmp(reader,stream,'quit');process.wait(timeout=15);row['returncode']=process.returncode
            reader.close();stream.close();assert process.returncode==0
            expected=b'D327:BOOT\nD327:OWNED\nD327:DONE\nD327FD:DONE\n'
            assert debug in (expected,expected+b'\n'),debug
            row['observation']=observed(row,result);row['status']='PASS'
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=10)
            row['elapsed_seconds']=time.monotonic()-begin;row['stderr']=identity(stderr)
            save(out/'report.json',result)
    return row

def controls(row,result):
    data=Path(row['trace']['path']).read_bytes();record=observer.RECORD
    mutations=[('initial-owner',704),('lease-expected-token',3*record+72),
      ('wrong-root',11*record+96),('full-width-result',8*record+88),
      ('actual-lease-token',record+448+64),
      ('retained-directory-cursor',8*record+704+observer.directory.STATE+384+16),
      ('last-tail-byte',8*record+704+observer.LENGTH-1),
      ('emitted-dirent',8*record+704+observer.LENGTH)]
    rows=[]
    for name,offset in mutations:
        changed=bytearray(data);changed[offset]^=1
        try:observed(row,result,bytes(changed))
        except AssertionError:pass
        else:raise AssertionError('Observer accepted '+name)
        rows.append(dict(name=name,offset=offset,rejected=True))
    try:observed(row,result,data[:-1])
    except AssertionError:pass
    else:raise AssertionError('Observer accepted truncation')
    rows.append(dict(name='truncation',removed_bytes=1,rejected=True))
    return dict(status='PASS',controls=rows,actual_guest_executions=0,actual_native_directory_calls=0,
      original_trace_bytes=len(data),original_trace_sha256=sha(data))

def build(args):
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(out),commands=[],guests=[],
      default_runtime_adopted=False,cpl3_entries=0,full_linux_acceptance='HOLD')
    save(out/'report.json',result)
    try:
        base=json.loads(Path(args.build_report).read_bytes());adoption.verify(base)
        result['adoption_report']=identity(Path(args.build_report));result['source_inputs']={}
        for p in paths():
            target=out/'inputs'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(p.read_bytes())
            result['source_inputs'][str(p.relative_to(ROOT))]=identity(p)
        result['phase_observer_binding']=observer.phase_source_binding()
        result['component_contract']=fd.support.owner.check_contract()
        result['tools']={n:identity(Path(shutil.which(n)).resolve()) for n in ('cc','ld','objcopy','objdump')}
        tools={n:r['path'] for n,r in result['tools'].items()};result['qemu']=identity(args.qemu)
        command=lambda label,argv:adoption.command(result,out,label,argv)
        version=command('qemu-version',[str(Path(args.qemu).resolve()),'--version'])
        assert version.startswith(b'QEMU emulator version ');result['qemu_version']=version.decode()
        arguments={'core_compiler':base['compilers']['core']['path']}
        for role in ('views','disjoint','kernel'):
            arguments[role+'_compiler_dir']=str(Path(base['compilers'][role]['path']).parent)
        objects=fd.compile_objects(out/'directory-objects',arguments);fd.verify_objects(objects)
        result['directory_objects']=objects;save(out/'report.json',result)
        gate_library,gate,gate_report=fd.common.make_gate(Path(arguments['core_compiler']),out/'directory-gate')
        result['directory_gate']=gate_report
        result['directory_admission']=fd.admit_objects(out/'directory-admission',objects,gate)
        result['union_admission']=support.admit_union(out/'union-admission',base,objects,arguments['core_compiler'])
        image_bytes,payload,canonical_bytes=observer.inputs()
        snapshot=out/'snapshot.ext2';snapshot.write_bytes(image_bytes)
        canonical=out/'canonical.bin';canonical.write_bytes(canonical_bytes)
        result['immutable_inputs']={'image':identity(snapshot),'canonical':identity(canonical)}
        assembly=out/'boot.S';assembly.write_text(support.boot_source(snapshot,canonical))
        result['generated_boot']=identity(assembly)
        transport=[]
        for name,source,flags in [('boot',assembly,[]),('caller',ROOT/OWN[0],
            ['-std=c11','-O0','-fno-omit-frame-pointer','-fno-ipa-stack-alignment','-fno-optimize-sibling-calls',
             '-fno-builtin','-fcf-protection=none','-mno-red-zone','-mno-sse','-mno-mmx','-msoft-float'])]:
            pair=[]
            for index in range(2):
                p=out/f'{name}-{index}.o'
                command(f'{name}-compile-{index}',[tools['cc'],'-m64','-c','-ffreestanding','-fno-pie',
                  '-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables',
                  *flags,str(source),'-o',str(p)]);pair.append(p)
            assert pair[0].read_bytes()==pair[1].read_bytes();transport.append(pair[0])
        ordinary=[Path(base['objects'][r]['path']) for r in adoption.LINK_ORDER]
        ordinary += [Path(objects[r]['object']['path']) for r in fd.support.ORDINARY]
        privileged=[]
        for role,row in base['privileged_objects'].items():
            p=out/(role+'.o');command('rename-'+role,[tools['objcopy'],'--redefine-sym',
              'f0='+adoption.KERNEL_EXPORTS[role],row['path'],str(p)]);privileged.append(p)
        guests=[]
        for i in range(2):
            guest=out/f'guest-{i}.elf'
            command(f'link-{i}',[tools['ld'],'--build-id=none','-m','elf_x86_64','-T',str(ROOT/OWN[1]),
              '-o',str(guest),*map(str,[*transport,*ordinary,*privileged])]);guests.append(guest)
        assert guests[0].read_bytes()==guests[1].read_bytes()
        image=out/'guest32.elf';command('elf32',[tools['objcopy'],'-O','elf32-i386',str(guests[0]),str(image)])
        parsed=elf(guests[0].read_bytes());loaded=image_elf(guests[0].read_bytes());converted=image_elf(image.read_bytes())
        for name,s in loaded['sections'].items():
            if s['flags']&2:
                other=converted['sections'][name]
                assert (s['address'],s['size'],s['flags'],s['type'],s['data'])==(other['address'],other['size'],other['flags'],other['type'],other['data'])
        result['symbols']={n:r['value'] for n,r in parsed['symbols'].items() if n}
        result['symbols']['images1']=result['symbols']['images']+28672
        result['symbols']['candidate_tables1']=result['symbols']['candidate_tables']+24576
        assert result['symbols']['resident_end']<=0x5de000
        result['binding']=support.bind_objects(base,objects,guests[0])
        result['stack']=support.prove_stack(guests[0],result['binding'],tools['objdump'])
        result['image']=identity(image);result['executable']=identity(guests[0]);save(out/'report.json',result)
        for machine in ('pc','q35'):run_guest(result,out,image,str(Path(args.qemu).resolve()),machine)
        result['observer_controls']=controls(result['guests'][0],result)
        result['actual_guest_executions']=2;result['actual_public_hia_calls']=138
        result['actual_directory_calls']=14;result['actual_native_admission_calls']=2
        result['retained_adoption_native_admission_calls']=1
        result['compiled_unlinked_snapshot_objects']=1
        result['status']='PASS'
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['output_files']={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p!=out/'report.json'}
        save(out/'report.json',result)
    return result

def verify(path):
    path=Path(path).resolve();result=json.loads(path.read_bytes())
    assert result['schema']==SCHEMA and result['status']=='PASS'
    out=Path(result['output']);assert path.parent==out
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row
        assert (out/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert result['output_files']=={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p!=path}
    assert identity(result['adoption_report']['path'])==result['adoption_report']
    base=json.loads(Path(result['adoption_report']['path']).read_bytes());adoption.verify(base)
    fd.verify_objects(result['directory_objects'])
    assert result['component_contract']==fd.support.owner.check_contract()
    assert result['phase_observer_binding']==observer.phase_source_binding()
    for row in [*result['tools'].values(),result['qemu']]:assert identity(row['path'])==row
    image,payload,canonical=observer.inputs()
    assert Path(result['immutable_inputs']['image']['path']).read_bytes()==image
    assert Path(result['immutable_inputs']['canonical']['path']).read_bytes()==canonical
    assert Path(result['generated_boot']['path']).read_text()==support.boot_source(
      Path(result['immutable_inputs']['image']['path']),Path(result['immutable_inputs']['canonical']['path']))
    assert len(result['commands'])==11
    assert all(r['started'] is True and type(r['returncode']) is int and r['returncode']==0 and r['timed_out'] is False for r in result['commands'])
    assert result['binding']==support.bind_objects(base,result['directory_objects'],result['executable']['path'])
    assert result['stack']==support.prove_stack(result['executable']['path'],result['binding'],result['tools']['objdump']['path'])
    assert result['union_admission']['objects']==18 and result['union_admission']['records']==45 and result['union_admission']['relocations']==18
    assert result['directory_admission']['ordinary_objects']==5 and result['directory_admission']['public_abi_records']==12
    # Replay both original native ordinary gates in a separate temporary tree.
    # Saved subject objects are never loaded into a host executable library.
    with tempfile.TemporaryDirectory(prefix='directory-fd-replay-',dir=out.parent) as scratch:
        scratch=Path(scratch);gate=result['directory_gate']
        for field in ('source','object','shared'):assert identity(gate[field]['path'])==gate[field]
        assert gate['source']==identity(fd.common.GATE_SOURCE)
        library,function,binding=fd.common.load_shared(Path(gate['shared']['path']),Path(gate['object']['path']),'f0',fd.C.c_uint32)
        assert binding==gate['binding']
        admission=fd.admit_objects(scratch/'directory-admission',result['directory_objects'],function)
        for field in ('bundle','output','workspace'):
            assert Path(admission[field]['path']).read_bytes()==Path(result['directory_admission'][field]['path']).read_bytes()
        union=support.admit_union(scratch/'union-admission',base,result['directory_objects'],base['compilers']['core']['path'])
        for key in ('code','objects','records','relocations','order','bundle_sha256','output_sha256','workspace_sha256'):
            assert union[key]==result['union_admission'][key]
    assert [g['machine'] for g in result['guests']]==['pc','q35']
    for row in result['guests']:
        assert row['started'] is True and type(row['returncode']) is int and row['returncode']==0 and row['status']=='PASS'
        assert observed(row,result)==row['observation']
        expected=b'D327:BOOT\nD327:OWNED\nD327:DONE\nD327FD:DONE\n'
        assert Path(row['debugcon']['path']).read_bytes() in (expected,expected+b'\n')
    assert result['observer_controls']==controls(result['guests'][0],result)
    assert (result['actual_guest_executions'],result['actual_public_hia_calls'],result['actual_directory_calls'],
      result['actual_native_admission_calls'])==(2,138,14,2)
    assert result['retained_adoption_native_admission_calls']==1 and result['compiled_unlinked_snapshot_objects']==1
    assert result['default_runtime_adopted'] is False and result['cpl3_entries']==0 and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report');parser.add_argument('--qemu');parser.add_argument('--output');parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        assert not any((args.build_report,args.qemu,args.output));result=verify(args.verify_report)
    else:
        assert all((args.build_report,args.qemu,args.output));result=build(args)
    print(json.dumps({k:result[k] for k in ('status','output','default_runtime_adopted')},sort_keys=True))
if __name__=='__main__':main()
