#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual Multiboot/CR3/327-page lease execution, isolated from default runtime."""
from __future__ import annotations
import argparse,ast,json,os,shutil,socket,struct,subprocess,sys,time,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_owner_v2_adoption_build as adoption
import directory_workspace327_lease_guest_v1_support as support
from directory_workspace327_lease_guest_v1_observer import observe
from virtio_blk_legacy_support import elf as image_elf
sha,identity,save,elf=adoption.sha,adoption.identity,adoption.write_json,adoption.elf
SCHEMA='heptakernel.directory-workspace327-lease-guest.v1'
OWN=('arch/x86_64/directory_workspace327_lease_guest_v1.S',
 'tests/directory_workspace327_lease_guest_v1.c','tests/directory_workspace327_lease_guest_v1.ld',
 'tests/directory_workspace327_lease_guest_v1_support.py','tests/test_directory_workspace327_lease_guest_v1.py',
 'tests/directory_workspace327_lease_guest_v1_observer.py')

def paths():
    found=set(adoption.source_paths())|{ROOT/p for p in OWN}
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

def qmp(reader,stream,command,arguments=None):
    request={'execute':command}
    if arguments is not None:request['arguments']=arguments
    stream.write((json.dumps(request)+'\n').encode());stream.flush()
    while True:
        line=reader.readline();assert line,'QMP disconnected'
        value=json.loads(line)
        if 'return' in value:return value['return']
        assert 'error' not in value,value

def run_guest(result,out,image,qemu,machine,*,expected_failure=None):
    run=out/machine;run.mkdir();stdout=run/'debugcon.log';stderr=run/'stderr.log'
    args=[qemu,'-machine',machine,'-accel','tcg','-cpu','qemu64','-smp','1','-m','128M',
       '-display','none','-serial','none','-monitor','none','-no-reboot','-no-shutdown',
       '-qmp','stdio','-debugcon','file:'+str(stdout),
       '-global','isa-debugcon.iobase=0xe9','-kernel',str(image)]
    row=dict(machine=machine,argv=args,status='RUNNING',started=False,elapsed_seconds=None)
    result['guests'].append(row);save(out/'report.json',result);begin=time.monotonic()
    with stderr.open('wb') as errors:
        process=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors)
        row['started']=True
        try:
            deadline=time.monotonic()+90
            stream=process.stdin;reader=process.stdout
            assert 'QMP' in json.loads(reader.readline());qmp(reader,stream,'qmp_capabilities')
            while True:
                debug=stdout.read_bytes() if stdout.exists() else b''
                if b'D327:DONE\n' in debug or b'D327:FAIL\n' in debug or b'!' in debug:break
                assert process.poll() is None and time.monotonic()<deadline,('guest timeout',debug)
                time.sleep(.05)
            qmp(reader,stream,'stop')
            row['registers']=qmp(reader,stream,'human-monitor-command',{'command-line':'info registers'})
            raw=run/'physical-memory.bin'
            answer=qmp(reader,stream,'human-monitor-command',{'command-line':f'pmemsave 0 0x768000 "{raw}"'})
            assert answer=='',answer
            row['physical_memory']=identity(raw);row['debugcon']=identity(stdout)
            captures=raw.read_bytes();row['task_frames']={}
            for task in (0,1):
                for role in range(6):
                    address=struct.unpack_from('<Q',captures,result['symbols']['contexts']+task*122880+40960+128+role*8)[0]
                    assert 0xc01000<=address<=0x4000000-4096 and address%4096==0
                    frame=run/f'frame-{task}-{role}.bin'
                    answer=qmp(reader,stream,'human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x1000 "{frame}"'})
                    assert answer=='',answer
                    row['task_frames'][f'{task}-{role}']=identity(frame)
            qmp(reader,stream,'quit');process.wait(timeout=15);row['returncode']=process.returncode
            reader.close();stream.close()
            assert process.returncode==0
            if expected_failure is None:
                assert debug in (b'D327:BOOT\nD327:OWNED\nD327:DONE\n',b'D327:BOOT\nD327:OWNED\nD327:DONE\n\n'),debug
                row['observation']=observe(raw,result['symbols'],executable=result['executable']['path'],
                   frames={k:v['path'] for k,v in row['task_frames'].items()},registers=row['registers'])
                row['status']='PASS'
            else:
                assert debug==b'D327:BOOT\nD327:OWNED\nD327:FAIL\n',debug
                at=result['symbols']['observations'];head=struct.unpack_from('<16Q',captures,at)
                assert head[0:2]==(0x3156473732334b48,1) and head[3:6]==(16,0,10000+expected_failure),head
                last=struct.unpack_from('<12Q',captures,at+128+32*32+(head[2]-1)*608)
                assert last[0]==expected_failure and last[1]!=last[2] and last[7]==1
                row['observation']=dict(status='DETECTED',failed_public_call=expected_failure,
                  public_hia_calls=head[2],lease_calls=head[2]-21,hardware_page_faults=head[3],
                  actual_result=last[1],expected_result=last[2],token_before=last[5],token_after=last[6])
                row['status']='DETECTED'
        finally:
            if process.poll() is None:process.kill();process.wait(timeout=10)
            row['elapsed_seconds']=time.monotonic()-begin;row['stderr']=identity(stderr)
            save(out/'report.json',result)
    return row


def build(args):
    out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='RUNNING',output=str(out),commands=[],guests=[],default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(out/'report.json',result)
    try:
        base=json.loads(Path(args.build_report).read_bytes());adoption.verify(base)
        result['adoption_report']=identity(Path(args.build_report));result['source_inputs']={}
        for p in paths():
            target=out/'inputs'/p.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(p.read_bytes())
            result['source_inputs'][str(p.relative_to(ROOT))]=identity(p)
        result['tools']={n:identity(Path(shutil.which(n)).resolve()) for n in ('cc','ld','objcopy','objdump')}
        tools={n:r['path'] for n,r in result['tools'].items()};result['qemu']=identity(args.qemu)
        command=lambda label,argv:adoption.command(result,out,label,argv)
        objects=[]
        for name,source,flags in [('boot',OWN[0],[]),('caller',OWN[1],['-std=c11','-O0','-fno-omit-frame-pointer','-fno-ipa-stack-alignment','-fno-optimize-sibling-calls','-fno-builtin','-fcf-protection=none','-mno-red-zone','-mno-sse','-mno-mmx','-msoft-float'])]:
            pair=[]
            for index in range(2):
                p=out/f'{name}-{index}.o'
                command(f'{name}-compile-{index}',[tools['cc'],'-m64','-c','-ffreestanding','-fno-pie','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables',*flags,str(ROOT/source),'-o',str(p)])
                pair.append(p)
            assert pair[0].read_bytes()==pair[1].read_bytes();objects.append(pair[0])
        ordinary=[Path(base['objects'][r]['path']) for r in adoption.LINK_ORDER]
        privileged=[]
        for role,row in base['privileged_objects'].items():
            p=out/(role+'.o');command('rename-'+role,[tools['objcopy'],'--redefine-sym','f0='+adoption.KERNEL_EXPORTS[role],row['path'],str(p)]);privileged.append(p)
        guests=[]
        for i in range(2):
            guest=out/f'guest-{i}.elf';command(f'link-{i}',[tools['ld'],'--build-id=none','-m','elf_x86_64','-T',str(ROOT/OWN[2]),'-o',str(guest),*map(str,[*objects,*ordinary,*privileged])]);guests.append(guest)
        assert guests[0].read_bytes()==guests[1].read_bytes();image=out/'guest32.elf'
        command('elf32',[tools['objcopy'],'-O','elf32-i386',str(guests[0]),str(image)])
        parsed=elf(guests[0].read_bytes());converted=image_elf(image.read_bytes())
        assert parsed['sections']['.text']['data']==converted['sections']['.text']['data']
        result['symbols']={n:r['value'] for n,r in parsed['symbols'].items() if n}
        result['symbols']['images1']=result['symbols']['images']+28672
        result['symbols']['candidate_tables1']=result['symbols']['candidate_tables']+24576
        assert result['symbols']['resident_end']<=0x5de000
        result['binding']=support.bind_objects(base,guests[0]);result['stack']=support.prove_stack(guests[0],result['binding'],tools['objdump'])
        result['image']=identity(image);result['executable']=identity(guests[0]);save(out/'report.json',result)
        for machine in ('pc','q35'):run_guest(result,out,image,str(Path(args.qemu).resolve()),machine)
        result['status']='PASS'
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        result['output_files']={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p!=out/'report.json'}
        save(out/'report.json',result)
    return result

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)

def verify(path):
    path=Path(path).resolve();result=json.loads(path.read_bytes())
    assert result['schema']==SCHEMA and result['status']=='PASS'
    out=Path(result['output']);assert out==path.parent
    assert set(result['source_inputs'])=={str(p.relative_to(ROOT)) for p in paths()}
    for name,row in result['source_inputs'].items():
        assert canonical(identity(ROOT/name))==canonical(row)
        assert (out/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    actual={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p!=path}
    assert canonical(actual)==canonical(result['output_files'])
    assert identity(result['adoption_report']['path'])==result['adoption_report']
    base=json.loads(Path(result['adoption_report']['path']).read_bytes());adoption.verify(base)
    for row in result['tools'].values():assert identity(row['path'])==row
    assert identity(result['qemu']['path'])==result['qemu']
    assert len(result['commands'])==10
    assert all(r['started'] is True and type(r['returncode']) is int and r['returncode']==0 and r['timed_out'] is False for r in result['commands'])
    assert canonical(support.bind_objects(base,result['executable']['path']))==canonical(result['binding'])
    assert canonical(support.prove_stack(result['executable']['path'],result['binding'],result['tools']['objdump']['path']))==canonical(result['stack'])
    assert [g['machine'] for g in result['guests']]==['pc','q35']
    for g in result['guests']:
        assert g['started'] is True and type(g['returncode']) is int and g['returncode']==0 and g['status']=='PASS'
        observation=observe(g['physical_memory']['path'],result['symbols'],executable=result['executable']['path'],
          frames={k:v['path'] for k,v in g['task_frames'].items()},registers=g['registers'])
        assert canonical(observation)==canonical(g['observation'])
        assert Path(g['debugcon']['path']).read_bytes() in (b'D327:BOOT\nD327:OWNED\nD327:DONE\n',b'D327:BOOT\nD327:OWNED\nD327:DONE\n\n')
    assert result['default_runtime_adopted'] is False and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report');parser.add_argument('--qemu');parser.add_argument('--output');parser.add_argument('--verify-report')
    args=parser.parse_args()
    if args.verify_report:
        assert not any((args.build_report,args.qemu,args.output));result=verify(args.verify_report)
    else:
        assert all((args.build_report,args.qemu,args.output));result=build(args)
    print(json.dumps({k:result[k] for k in ('status','output','default_runtime_adopted')}))
if __name__=='__main__':main()
