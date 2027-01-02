#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh prepared-VM guest campaign; no inherited runtime109 guest credit."""
from __future__ import annotations
import argparse,json,secrets,shutil,stat,sys,time,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
if not __debug__ or sys.flags.optimize:raise SystemExit('Guest qualification requires assertions')
import disk_init_runtime_support as support
import disk_init_prepared_shared_vm_guest_reference_v1 as oracle
import disk_init_prepared_shared_vm_guest_observer_v1 as observer
import disk_init_prepared_shared_vm_guest_observer_helpers_v1 as helpers
import author_disk_init_prepared_shared_vm_guest_observer_v1 as author
import restore_hia_qualified_qemu_v1 as qemu_reader
SCHEMA='heptakernel.prepared-shared-vm-guest-campaign.v1'
sha,identity,save=support.sha,support.identity,support.write_json

def cases():
    rows=[dict(name=board+'-'+variant,board=board,variant=variant,kind='positive',
        ram_mib=64 if variant=='a' else 32,block_size=1024 if variant=='a' else 4096,
        module_bytes=0 if variant=='a' else 1024,prefix=24)
        for board in ('pc','q35') for variant in ('a','b')]
    rows += [dict(name='pc-prefix-'+str(n).zfill(2),board='pc',variant='a',kind='positive',
        ram_mib=64,block_size=1024,module_bytes=0,prefix=n) for n in range(1,24)]
    for board in ('pc','q35'):
        for kind in ('missing-second','bad-elf','bad-layout'):
            rows.append(dict(name=board+'-'+kind,board=board,variant='a',kind=kind,
                ram_mib=64,block_size=1024,module_bytes=0,prefix=24))
    rows += [dict(name='pc-low-ram',board='pc',variant='a',kind='low-ram',ram_mib=8,
                  block_size=1024,module_bytes=0,prefix=24),
             dict(name='q35-module-overlap',board='q35',variant='a',kind='module-overlap',ram_mib=64,
                  block_size=1024,module_bytes=2*1024*1024,prefix=24)]
    assert len(rows)==35 and len({r['name'] for r in rows})==35
    return rows

def qemu_inputs(runtime):
    runtime=Path(runtime).resolve(strict=True)
    raw=qemu_reader.read_regular(runtime/'manifest.json',dict(bytes=69012,sha256=qemu_reader.RUNTIME_MANIFEST_SHA))[0]
    parsed=qemu_reader.parse(raw)
    selected={r['path']:{k:r[k] for k in ('bytes','sha256','mode')} for r in parsed['files']}
    assert len(selected)==len(parsed['files'])==169
    for name in ('manifest.json','run-qemu'):
        row=qemu_reader.identity(runtime/name);selected[name]={k:row[k] for k in ('bytes','sha256','mode')}
    assert len(selected)==171 and sum(r['bytes'] for r in selected.values())==86022181
    assert selected['run-qemu']['sha256']==qemu_reader.WRAPPER_SHA
    assert selected['usr/bin/qemu-system-x86_64']['sha256']==qemu_reader.BINARY_SHA
    return runtime,selected,qemu_reader.runtime_snapshot(runtime,selected)

def qualify_qemu(runtime,output):
    runtime,selected,proof=qemu_inputs(runtime);output.mkdir()
    raw,loader=qemu_reader.command(output,'loader',qemu_reader.loader_argv(runtime))
    loaded=qemu_reader.loaded_paths(raw,runtime,selected)
    raw,version=qemu_reader.command(output,'version',[runtime/'run-qemu','--version'])
    assert raw.decode().splitlines()[0]==qemu_reader.VERSION
    assert qemu_inputs(runtime)[2]==proof
    result=dict(schema=SCHEMA+'.qemu',status='QUALIFIED_CURRENT_RUNTIME',runtime=str(runtime),
        runtime_files=selected,original_qualification=proof,loaded_libraries=loaded,
        loader=loader,version=version,version_text=raw.decode(),complete_runtime_files=171,
        guest_executions=0,version_invocations=1,loader_invocations=1,
        original_archive_full_payload_readback_claimed=False)
    save(output/'report.json',result);return result

def verify_qemu(report):
    assert report['schema']==SCHEMA+'.qemu' and report['status']=='QUALIFIED_CURRENT_RUNTIME'
    runtime,selected,proof=qemu_inputs(report['runtime'])
    assert report['runtime_files']==selected and report['original_qualification']==proof
    for name in ('loader','version'):
        row=report[name];assert row['exit']==0 and row['started_monotonic_ns']<row['finished_monotonic_ns']
        for stream in ('stdout','stderr'):assert qemu_reader.identity(row[stream]['path'])==row[stream]
        assert Path(row['stderr']['path']).read_bytes()==b''
    assert report['loader']['argv']==qemu_reader.loader_argv(runtime)
    assert report['version']['argv']==[str(runtime/'run-qemu'),'--version']
    assert report['loaded_libraries']==qemu_reader.loaded_paths(Path(report['loader']['stdout']['path']).read_bytes(),runtime,selected)
    assert Path(report['version']['stdout']['path']).read_text()==report['version_text']
    assert report['version_text'].splitlines()[0]==qemu_reader.VERSION
    assert report['complete_runtime_files']==171 and report['guest_executions']==0
    assert report['version_invocations']==report['loader_invocations']==1
    assert report['original_archive_full_payload_readback_claimed'] is False
    return runtime

def build_view(build_path,linked,image_path):
    before=identity(build_path);built=json.loads(Path(build_path).read_bytes())
    assert built['schema']=='heptakernel.prepared-shared-vm-runtime-build.v1' and built['status']=='BUILT'
    assert built['all_static_gates_passed'] is True and built['native_linked_object_count']==120
    assert built['full_linux_acceptance']=='HOLD' and built['guest_executions']==0
    for name in ('runtime_qualified','guest_qualified','default_runtime_integrated','default_runtime_adopted',
                 'unified_mixed_profile_gate_claimed'):assert built[name] is False
    images={key:identity(path) for key,path in (('linked',linked),('image',image_path))}
    for key,row in images.items():
        assert {k:row[k] for k in ('bytes','sha256')}=={k:built['executable'][key][k] for k in ('bytes','sha256')}
    proof=built['proofs'];assert proof['static_only'] is True and proof['guest_executions']==0
    assert identity(build_path)==before
    return dict(schema=SCHEMA+'.provider',native_linked_object_count=120,
        executable=images,physical_binding=proof['physical_binding'],original_build_report=before,
        original_build_output=built['output'],original_report_bytes_unchanged=True)

def source_inputs():
    # This runner uses an isolated source snapshot. Include data fixtures and
    # imports that occur only after guest launch, without changing old readers.
    return {str(p.relative_to(ROOT)):dict(identity(p),mode=stat.S_IMODE(p.stat().st_mode))
        for p in sorted(ROOT.rglob('*')) if p.is_file() and not p.is_symlink() and '.git' not in p.parts
        and '__pycache__' not in p.parts and 'validation' not in p.relative_to(ROOT).parts}

def verify_inputs(report):
    assert source_inputs()==report['source_inputs']
    assert author.check()==report['observer_derivation']
    assert build_view(report['build_report']['path'],report['view']['executable']['linked']['path'],
        report['view']['executable']['image']['path'])==report['view']
    assert identity(report['build_report']['path'])==report['build_report']
    for row in report['tools'].values():assert identity(row['path'])==row
    verify_qemu(report['qemu_qualification'])

def machine_custody(machine,fixture,case,view):
    assert machine['returncode']==0 and machine['readonly_media'] is True
    assert machine['image']==view['executable']['image']
    assert machine['started_monotonic_ns']<machine['stopped_monotonic_ns']<machine['finished_monotonic_ns']
    for row in machine['dumps'].values():
        assert identity(row['file']['path'])==row['file'] and row['bytes']==row['file']['bytes']
    for key in ('cpu_registers_snapshot','pic_registers_snapshot'):assert identity(machine[key]['path'])==machine[key]
    raw=Path(machine['cpu_registers_snapshot']['path']).read_bytes().decode()
    assert support.cpu_registers(raw)==machine['cpu']
    command=machine['command']
    for flag,value in (('-machine',case['board']),('-accel','tcg'),('-cpu','qemu64'),('-smp','1'),
        ('-m',str(case['ram_mib'])+'M'),('-kernel',view['executable']['image']['path'])):
        assert command.count(flag)==1 and command[command.index(flag)+1]==value
    assert command.count('-blockdev')==2
    devices=[json.loads(command[i+1]) for i,x in enumerate(command) if x=='-blockdev']
    assert devices==[dict(driver='file',filename=fixture['image'],**{'node-name':'ext2-file','read-only':True,'auto-read-only':False}),
        dict(driver='raw',file='ext2-file',**{'node-name':'ext2','read-only':True,'auto-read-only':False})]
    assert not set(command)&{'-virtfs','-fsdev','-netdev','-nic','-drive','-hda','-hdb','-chardev-stdio'}

def run_case(output,case,report):
    output.mkdir();kind=case['kind'];positive=kind=='positive';frozen=report['frozen_monotonic_ns']
    result=dict(case=case,status='FAIL',guest_executions=0)
    try:
        program=support.user_program(output/'program',frozen,case['variant'],
            plan=oracle.plan(case['variant'],case['prefix']),bad_magic=kind=='bad-elf',
            elf_kind=3 if kind=='bad-layout' else 2)
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen,missing_second=kind=='missing-second')
        module=None
        if case['module_bytes']:
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        disk=Path(fixture['image']).read_bytes()
        result.update(fixture=fixture,module=identity(module) if module else None,
            disk_before_sha256=sha(disk),program_created_after_freeze=program['created_monotonic_ns']>frozen)
        save(output/'report.json',result)
        result['guest_executions']=1
        machine=support.run_machine(output,case['board'],case['ram_mib'],
            Path(report['qemu_qualification']['runtime'])/'run-qemu',report['view'],fixture,
            module=module,timeout=480,readonly=True,frame_dumper=helpers.dump_frames(fixture,positive))
        result['machine']=machine;save(output/'report.json',result)
        machine_custody(machine,fixture,case,report['view'])
        observed=observer.observe(output,report['view'],fixture,machine,kind,module)
        assert Path(fixture['image']).read_bytes()==disk
        result.update(status='PASS',observations=observed,disk_unchanged=True,
            disk_after_sha256=sha(disk),backing_disk_bytes_compared=len(disk))
    except BaseException as error:
        result['error']=repr(error);(output/'failure.txt').write_text(traceback.format_exc());raise
    finally:save(output/'report.json',result)
    return result

def run(args):
    output=Path(args.output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),build_report=identity(args.build_report),
        view=build_view(args.build_report,args.linked,args.image),source_inputs=source_inputs(),
        observer_derivation=author.check(),cases=cases(),results=[],
        old_runtime109_qualification_inherited=False,prepared_campaign_complete=False,
        full_linux_acceptance='HOLD',default_runtime_integrated=False,
        controller_subject_native_calls=0,controller_hia_compiler_invocations=0,
        remote_original_build_reader_reexecuted=False)
    save(output/'report.json',report)
    try:
        report['qemu_qualification']=qualify_qemu(Path(args.qemu_runtime).resolve(),output/'qemu-qualification')
        report['tools']={name:identity(shutil.which(name)) for name in ('as','ld','objdump','mke2fs','debugfs','e2fsck')}
        report['tools']['python']=identity(Path(sys.executable).resolve())
        report['frozen_monotonic_ns']=time.monotonic_ns();save(output/'report.json',report)
        for case in report['cases']:
            verify_inputs(report)
            result=run_case(output/case['name'],case,report);report['results'].append(result)
            save(output/'report.json',report)
            print(json.dumps(dict(case=case['name'],status='PASS',completed_returns=result['observations']['completed_returns'])),flush=True)
        verify_inputs(report)
        report.update(status='PASS',prepared_campaign_complete=True,guest_executions=len(report['results']),
            positive_guests=sum(r['case']['kind']=='positive' for r in report['results']),
            refusal_guests=sum(r['case']['kind']!='positive' for r in report['results']),
            completed_returns=sum(r['observations']['completed_returns'] for r in report['results']))
        assert (report['guest_executions'],report['positive_guests'],report['refusal_guests'],report['completed_returns'])==(35,27,8,372)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',report)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('build-report','linked','image','qemu-runtime','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();result=run(args)
    print(json.dumps({k:result[k] for k in ('schema','status','guest_executions','completed_returns','prepared_campaign_complete','full_linux_acceptance')}))

if __name__=='__main__':main()
