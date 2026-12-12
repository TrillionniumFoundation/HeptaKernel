#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Externally qualify an unchanged fixed disk-init runtime against real disks.

QMP observes and stops the VM; the runtime has no result oracle, syscall cap,
completion interrupt or debug-exit device. Repeated syscalls retain one graph.
"""
from __future__ import annotations
import argparse,json,os,secrets,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')
import disk_init_runtime_support as support
import test_disk_boot_memory as memory_oracle
import ext2_fixture_support as base_fixture
from test_x86_virtio_blk_legacy import QEMU_SHA256,artifact_manifest,command,executable
ROOT,sha=support.ROOT,support.sha


def source_paths():
    selected=set(support.runtime.source_paths())|{Path(__file__).resolve(),support.disk.USER_PROGRAM_TEMPLATE}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():selected.add(path)
    return sorted(selected)


def run_case(output,case,args,built,frozen):
    output.mkdir();report=dict(case=case,status='FAIL',runtime_image=built['executable']['image'])
    def save():support.write_json(output/'report.json',report)
    try:
        variant=case['variant'];kind=case['kind']
        program=support.user_program(output/'program',frozen,variant,bad_magic=kind=='bad-elf',
            elf_kind=3 if kind=='bad-layout' else 2)
        fixture=support.make_disk(output/'disk',program,case['block_size'],frozen,missing_second=kind=='missing-second')
        initial=Path(fixture['image']).read_bytes();module=None
        if case.get('module_bytes'):
            module=output/'module.bin';module.write_bytes(secrets.token_bytes(case['module_bytes']))
        report.update(program=program,fixture=fixture,module=support.identity(module) if module else None,
            disk_before_sha256=sha(initial),created_after_runtime_and_observer_freeze=program['created_monotonic_ns']>frozen)
        save()
        machine=support.run_machine(output,case['board'],case['ram_mib'],args.qemu,built,fixture,module=module,readonly=args.readonly_media)
        report['machine']=machine;save()
        observations=support.observe(output,built,fixture,machine,kind,module)
        after=Path(fixture['image']).read_bytes();assert after==initial
        report.update(status='PASS',observations=observations,disk_unchanged=True,backing_disk_bytes_compared=len(initial),
            disk_after_sha256=sha(after),external_qmp_quit=True,guest_exit_service_used=False)
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    return report


def verify_inputs(report):
    support.runtime.verify_runtime(report['runtime_report']['path'])
    assert support.identity(report['runtime_report']['path'])==report['runtime_report']
    for name,row in report['source_inputs'].items():
        assert support.identity(ROOT/name)==row
        assert sha((Path(report['output'])/'inputs'/name).read_bytes())==row['sha256']
    for row in report['tools'].values():assert support.identity(row['path'])==row


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime-report','qemu','qemu-binary','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--smoke',action='store_true',help='Development-only PC/1KiB66-syscall case')
    parser.add_argument('--readonly-media',action='store_true',help='Attach an explicitly read-only file and raw backend for every case')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    built=support.runtime.verify_runtime(args.runtime_report)
    assert built['status']=='BUILT' and built['runtime_qualified'] is False
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-runtime-qualification.v1',status='FAIL',output=str(output),
        runtime_report=support.identity(args.runtime_report),runtime_image=built['executable']['image'],
        runtime_qualified=False,readonly_media=args.readonly_media,development_filtered=args.smoke,full_linux_acceptance='HOLD',results=[],
        independent_single_process_target=True,default_kernel_replacement=False,one_runtime_image_for_all_cases=True,
        runtime_result_oracle=False,syscall_call_limit=False,linux_exit_qualified=False,execve_qualified=False,
        generic_process_ownership_qualified=False,faultable_usercopy_qualified=False,per_read_ext2_backend=False,
        closed_ordinary_graphs=[built['native']['ordinary_object_count'],built['native']['boot_object_count']],unified_mixed_profile_gate_claimed=False,
        retained_pending_device_resources=True,external_qmp_observation_and_termination=True)
    def save():support.write_json(output/'report.json',report)
    try:
        sources={str(p.relative_to(ROOT)):support.identity(p) for p in source_paths()}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        tools={name:support.identity(executable(name)) for name in ('as','ld','objdump')}
        tools.update(python=support.identity(Path(sys.executable).resolve()),qemu=support.identity(args.qemu),qemu_binary=support.identity(args.qemu_binary))
        for name in ('mke2fs','debugfs','e2fsck'):tools[name]=support.identity(base_fixture.executable(name))
        assert tools['qemu_binary']['sha256']==QEMU_SHA256
        commands=[];version=command(output,'qemu-version',[args.qemu,'--version'],commands).decode();assert '10.0.13' in version
        frozen=time.monotonic_ns();assert frozen>built['image_frozen_monotonic_ns']
        report.update(source_inputs=sources,tools=tools,commands=commands,all_inputs_frozen_monotonic_ns=frozen,
            program_generation_after_runtime_and_observer_freeze=True)
        support.write_json(output/'runtime-build-reference.json',dict(report=report['runtime_report'],image=report['runtime_image'],
            manifest=built['artifact_manifest'],native_sources=len(built['native']['source_inputs']),
            external_native_artifacts_must_accompany_capsule=True))
        save()
        cases=[]
        for board in ('pc','q35'):
            for variant,block_size in (('a',1024),('b',4096)):
                cases.append(dict(name=board+'-'+variant,board=board,variant=variant,block_size=block_size,
                    kind='positive',ram_mib=64,module_bytes=1024 if variant=='b' else 0))
            for kind in ('missing-second','bad-elf','bad-layout'):
                cases.append(dict(name=board+'-'+kind,board=board,variant='a',block_size=1024,kind=kind,ram_mib=64))
        cases += [dict(name='pc-low-ram',board='pc',variant='a',block_size=1024,kind='low-ram',ram_mib=8),
            dict(name='q35-module-overlap',board='q35',variant='a',block_size=1024,kind='module-overlap',ram_mib=64,module_bytes=2*1024*1024)]
        if args.smoke:cases=cases[:1]
        for case in cases:
            result=run_case(output/case['name'],case,args,built,frozen);report['results'].append(result);save()
        verify_inputs(report)
        assert len({r['runtime_image']['sha256'] for r in report['results']})==1
        report.update(status='PASS',runtime_qualified=not args.smoke,boots=len(report['results']),
            actual_syscalls=sum(r['observations']['actual_syscalls'] for r in report['results']),
            completed_returns=sum(r['observations']['completed_returns'] for r in report['results']),
            successful_programs=sum(r['case']['kind']=='positive' for r in report['results']),
            native_layout_refusals=sum(r['observations']['native_fixed_layout_refused'] for r in report['results']),
            all_sources_tools_runtime_and_disks_reread=True,artifact_manifest=artifact_manifest(output))
        verify_inputs(report)
    except BaseException as error:report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],runtime_qualified=report['runtime_qualified'],boots=report['boots'],
        actual_syscalls=report['actual_syscalls'],native_layout_refusals=report['native_layout_refusals'],report=str(output/'report.json'))))
if __name__=='__main__':main()
