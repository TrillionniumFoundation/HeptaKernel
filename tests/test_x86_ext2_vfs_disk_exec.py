#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute disk-loaded /bin/init through the real native resident VFS bridge.

Both the ELF program and VFS files come from the same fresh virtio ext2 snapshot.
The boot image contains no user instructions. Native admission metadata, plans,
page fills and initial-stack receipts are checked before real CPL3 syscalls.
This bounded bootstrap is not execve, a dynamic linker or Linux exit.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native qualification requires Python assertions; disable -O and PYTHONOPTIMIZE')

import ext2_vfs_disk_exec_guest_support as support
import ext2_vfs_disk_exec_build_support as builder
import ext2_fixture_support as base_fixture
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable
from test_x86_pf_user import events

ROOT, sha = support.ROOT, support.sha


def source_paths():
    selected=set(builder.source_paths()) | {Path(__file__).resolve(),support.FIXTURE,support.LINKER,support.USER_PROGRAM_TEMPLATE}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                selected.add(path)
    return sorted(selected)


def build_images(output,native):
    output.mkdir(parents=True,exist_ok=False)
    variants={}
    for name,scenario in support.SCENARIOS.items():
        directory=output/name;directory.mkdir()
        inputs=support.prepare_inputs(directory/'inputs',scenario)
        observer=directory/'observer.o';commands=[]
        argv=['cc','-m64','-c','-nostdlib','-fno-pie','-DSCENARIO='+str(scenario),
              '-Wa,-I,'+str(directory/'inputs'),str(support.FIXTURE),'-o',str(observer)]
        command(directory,'assemble',argv,commands)
        disassembly=command(directory,'observer-disassembly',['objdump','-dr',observer],commands)
        assembly=disassembly.decode()
        assert not re.search(r'\b(?:swapgs|iretq?|iretl|sysretq?)\s*$',assembly,re.M)
        assert not re.search(r'\bsyscall\s*$',assembly,re.M), 'no embedded user SYSCALL instruction'
        undefined=command(directory,'observer-undefined',['nm','-u',observer],commands)
        expected_symbols={builder.EXPORTS[key] for key in ('capture','setup','gs','adapter','enter','snapshot','importer','bridge','parser','load','plan','fill','stack')}
        assert {line.split()[-1].decode() for line in undefined.splitlines()}==expected_symbols
        for symbol in expected_symbols-{'native_syscall_capture'}:
            assert len(re.findall(r'\bR_X86_64_PLT32\s+'+re.escape(symbol)+r'-',assembly))==1,(symbol,'real call site')
        linked=builder.link_native(directory,observer,support.LINKER,native)
        physical=support.physical_binding(linked['linked']['path'])
        calls=support.call_binding(linked['linked']['path'],linked['image']['path'],physical['symbols'])
        variants[name]=dict(**linked,physical_binding=physical,native_call_binding=calls,
                input_files=inputs,assembly_commands=commands,scenario=scenario,
                boot_syscall_instruction_sites=0,maximum_dynamic_syscalls=0 if scenario else len(support.stimulus()),
                no_assembly_syscall_number_routing=True,no_assembly_filesystem_implementation=True,
                assembly_packet_staging_dispatch_call_sites=0,assembly_native_bridge_call_sites=1,
                intermediate_native_staging_observed=False)
        support.write_json(directory/'build.json',variants[name])
    result=dict(native=native,variants=variants,image_frozen_monotonic_ns=time.monotonic_ns(),
                expected_file_contents_embedded=False,all_three_boot_images_frozen_before_disk_program_creation=True)
    support.write_json(output/'build.json',result)
    return result


def verify_build(built):
    builder.verify_build(built['native'])
    for variant in built['variants'].values():
        for name in ('linked','image','observer','linker'):
            assert support.identity(variant[name]['path'])==variant[name]
        for identity in variant['input_files']['files'].values():
            assert support.identity(identity['path'])==identity
        assert builder.linked_binding(built['native'],variant['linked']['path'],variant['image']['path'])==variant['executable_binding']
        assert support.physical_binding(variant['linked']['path'])==variant['physical_binding']
        assert support.call_binding(variant['linked']['path'],variant['image']['path'],variant['physical_binding']['symbols'])==variant['native_call_binding']


def run_board(output,board,block_size,scenario,qemu,built):
    output.mkdir()
    variant=built['variants'][next(n for n,v in support.SCENARIOS.items() if v==scenario)]
    report=dict(board=board,block_size=block_size,scenario=scenario,refusal=bool(scenario),status='FAIL',
                image_sha256=variant['image']['sha256'],guest_launch_attempted=False)
    def save():support.write_json(output/'board-report.json',report)
    try:
        verify_build(built)
        program=support.user_program(output/'program',built['image_frozen_monotonic_ns'],
                    bad_magic=scenario==2,entry_offset=0x100 if block_size==1024 else 0x180)
        fixture=support.executable_disk(output/'disk',program,block_size,built['image_frozen_monotonic_ns'])
        disk=Path(fixture['image']);initial=disk.read_bytes()
        assert len(initial)==support.IMAGE_BYTES and sha(initial)==fixture['image_sha256']
        expected=[] if scenario else support.expected_calls(fixture,variant['physical_binding']['symbols'])
        support.write_json(output/'expected-calls.json',dict(calls=[
            {key:value.hex() if isinstance(value,bytes) else value for key,value in row.items()} for row in expected]))
        debug,trace,hardware=output/'debug.log',output/'trace.bin',output/'hardware.log'
        assert all(',' not in str(p) for p in (debug,trace,hardware))
        bus='pci.0' if board=='pc' else 'pcie.0'
        argv=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','64M',
            '-nodefaults','-no-user-config','-display','none','-serial','none','-monitor','none',
            '-no-reboot','-kernel',variant['image']['path'],
            '-blockdev',json.dumps(dict(driver='file',filename=str(disk),**{'node-name':'ext2-file'})),
            '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2'})),
            '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
            '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
            '-chardev','file,id=trace,path='+str(trace),'-device','isa-debugcon,iobase=0xea,chardev=trace',
            '-device','isa-debug-exit,iobase=0xf4,iosize=4','-d','int','-D',str(hardware)]
        report.update(fixture=fixture,initial_disk_sha256=sha(initial),command=argv,timeout_seconds=180,
                      guest_started_monotonic_ns=time.monotonic_ns(),guest_launch_attempted=True)
        save();stdout=stderr=b''
        try:
            process=subprocess.run(argv,cwd=ROOT,capture_output=True,timeout=180)
            stdout,stderr=process.stdout,process.stderr;report['returncode']=process.returncode
        except subprocess.TimeoutExpired as error:
            stdout,stderr=error.stdout or b'',error.stderr or b''
            report.update(timed_out=True,returncode=None);raise
        finally:
            (output/'qemu.stdout').write_bytes(stdout);(output/'qemu.stderr').write_bytes(stderr)
            report.update(guest_finished_monotonic_ns=time.monotonic_ns(),
                final_disk_sha256=sha(disk.read_bytes()),disk_unchanged=disk.read_bytes()==initial,
                debug=debug.read_text(errors='replace') if debug.exists() else None)
        assert process.returncode==33,('guest completion',process.returncode,report['debug'])
        assert debug.read_bytes()=={0:b'DISKEXEC_PASS\n',1:b'IMPORT_REJECT\n',2:b'ELF_BADMAGIC!\n'}[scenario]
        observations=support.observe(trace.read_bytes(),initial,fixture,variant,events(hardware.read_text()),scenario)
        assert disk.read_bytes()==initial
        verify_build(built)
        report.update(status='PASS',observation=observations,backing_disk_bytes_compared=len(initial),
                      trace=support.identity(trace),hardware_trace=support.identity(hardware),
                      debug_sha256=sha(debug.read_bytes()))
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','kernel-compiler-dir','views-compiler-dir','subviews-compiler-dir',
                 'disjoint-compiler-dir','capture-compiler-dir','user-frame-compiler-dir',
                 'qemu','qemu-binary','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--smoke',action='store_true',help='Development PC/1KiB positive boot only')
    parser.add_argument('--reuse-native-build',type=Path,help='Development-only existing native report; requires --smoke')
    args=parser.parse_args()
    for name,value in vars(args).items():
        if isinstance(value,Path):setattr(args,name,value.resolve())
    assert not args.reuse_native_build or args.smoke,'external native build is development-only'
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.native-ext2-vfs-disk-exec-guest.v1',status='FAIL',runtime_qualified=False,
        full_linux_acceptance='HOLD',development_filtered=args.smoke,guest_results=[],
        real_cpl3_syscall_entry_return=True,native_linux_number_routing=True,
        native_resident_bridge_composed=True,private_resident_vfs=True,
        intermediate_staging_observed=False,internal_packet_staging_dispatch_call_counts_measured=False,
        ext2_mount=False,per_read_ext2_backend=False,default_kernel_integrated=False,
        file_exec_composed=True,execve_syscall_qualified=False,linux_exit_qualified=False,
        user_program_embedded_in_boot=False,native_admission_metadata_used=True,
        generic_process_ownership_qualified=False,
        syscall_fault_recovery_qualified=False,general_mixed_privilege_linker_qualified=False,
        required_preconditions=['one BSP and synchronous callbacks without scheduling or nested syscalls',
            'exclusive resident kernel roots and stable 4MiB disk snapshot',
            'fully mapped caller-owned user4096 page with separate physical backing',
            'context13536 owns namespace96, packet224, private arena4192 and canonical state9024',
            'the private reply96 arena tail remains supervisor-only',
            'two ET_EXEC PT_LOAD pages at code0x40000000 and data0x40004000 with complete PHDR table in the first file range',
            'native stack receipt owns initial RSP0x40002f80; stack guard0x40003000 remains absent',
            'IF0 DF0 CR0.WP1 and SMAP/FSGSBASE/LA57 disabled during native kernel calls'],
        assembly_role='bootstrap, bounded two-segment placement/AT_PHDR mapping, raw frame adapter calls, one native bridge call and byte observations',
        native_hia_role='virtio snapshot, ext2 importer and file reads, ELF admission metadata/plan/fill/stack, capture/return and resident bridge of existing VFS owners')
    def save():support.write_json(output/'report.json',report)
    try:
        assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
        qemu,qemu_binary=executable(args.qemu),executable(args.qemu_binary)
        assert sha(qemu_binary.read_bytes())==QEMU_SHA256
        paths=source_paths();sources={str(p.relative_to(ROOT)):p.read_bytes() for p in paths}
        for name,data in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
        tools=dict(python=Path(sys.executable).resolve(),qemu_launcher=qemu,qemu_binary=qemu_binary)
        tools.update({name:executable(name) for name in ('cc','as','ld','nm','objcopy','objdump')})
        tools.update({name:base_fixture.executable(name) for name in ('mke2fs','debugfs','e2fsck')})
        identities={name:support.identity(path) for name,path in tools.items()}
        report.update(source_inputs={name:sha(data) for name,data in sources.items()},tools=identities)
        save();commands=[]
        version=command(output,'qemu-version',[qemu,'--version'],commands)
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        if args.reuse_native_build:
            native=json.loads(args.reuse_native_build.read_bytes());builder.verify_build(native)
            report['external_development_native_build']=support.identity(args.reuse_native_build)
        else:
            native=builder.build(output/'native',args)
        built=build_images(output/'build',native)
        report.update(build=built,qemu_version=version.decode().strip(),metadata_commands=commands)
        save()
        cases=[('pc',1024,0)] if args.smoke else [(board,size,0) for size in (1024,4096) for board in ('pc','q35')]+[(board,1024,scenario) for scenario in (1,2) for board in ('pc','q35')]
        for board,size,scenario in cases:
            label=next(n for n,v in support.SCENARIOS.items() if v==scenario)
            directory=output/(board+'-'+str(size)+'-'+label)
            try:run_board(directory,board,size,scenario,qemu,built)
            finally:
                if (directory/'board-report.json').is_file():report['guest_results'].append(json.loads((directory/'board-report.json').read_bytes()))
                save()
            print(board,size,label,'PASS',flush=True)
        assert len(report['guest_results'])==len(cases) and all(row['status']=='PASS' for row in report['guest_results'])
        programs=[row['fixture']['program'] for row in report['guest_results']]
        assert len({p['sha256'] for p in programs})==len(programs)
        assert len({p['nonce'] for p in programs})==len(programs)
        assert len({p['token'] for p in programs})==len(programs)
        assert all(p['created_monotonic_ns']>built['image_frozen_monotonic_ns'] for p in programs)
        observations=[row['observation'] for row in report['guest_results']]
        totals={name:sum(row[name] for row in observations) for name in (
            'native_snapshot_calls','native_import_calls','native_sector_reads','native_polls',
            'native_exec_parser_calls','native_exec_admission_calls','native_exec_page_plan_calls',
            'native_exec_page_fill_calls','native_exec_stack_calls','native_exec_entry_calls',
            'actual_native_loader_calls','complete_exec_page_bytes_compared',
            'complete_exec_envelope_bytes_compared','actual_elf_file_bytes_compared',
            'actual_cpl3_syscalls','completed_cpl3_returns','actual_native_bridge_calls',
            'completed_native_bridge_returns','native_frame_adapter_calls',
            'complete_bridge_context_bytes_compared','complete_canonical_state_bytes_compared',
            'complete_user_and_neighbour_bytes_compared','complete_saved_bytes_compared',
            'complete_raw_frame_bytes_compared','complete_cpl3_result_bytes_compared',
            'complete_dma_bytes_compared','complete_snapshot_bytes_compared')}
        verify_build(built)
        assert {name:support.identity(path) for name,path in tools.items()}==identities
        assert {str(path.relative_to(ROOT)):path.read_bytes() for path in paths}==sources
        assert all((output/'inputs'/name).read_bytes()==data for name,data in sources.items())
        report.update(status='PASS',runtime_qualified=not args.smoke,successful_guests=len(cases),
            positive_guests=sum(r[2]==0 for r in cases),refusal_guests=sum(r[2]!=0 for r in cases),totals=totals,
            backing_disk_bytes_compared=len(cases)*support.IMAGE_BYTES,
            independent_disk_programs=len(programs),unique_code_tokens=True,unique_data_and_code_nonces=True,
            all_boot_variants_frozen_before_programs=True,
            all_sources_reread=True,all_tools_reread=True,artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error']=repr(error);raise
    finally:save()
    print(json.dumps(dict(status=report['status'],runtime_qualified=report['runtime_qualified'],
                         successful_guests=report.get('successful_guests',0))),flush=True)


if __name__=='__main__':
    main()
