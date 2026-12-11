#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify all ext2 pointer-tree levels through actual PC/Q35 virtio devices."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import ext2_indirect_fixture_support as fixtures
import ext2_fixture_support as base_fixture
import ext2_indirect_guest_support as support
from test_x86_virtio_blk_legacy import QEMU_SHA256, artifact_manifest, command, executable

ROOT = support.ROOT
sys.path.insert(0,str(ROOT/'tools'))
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_views as views
import build_hia_virtio_snapshot as snapshot
sha = support.sha


def build(output,compilers,tool_paths,sources):
    output.mkdir()
    commands,objects,variants = [],{},{}
    definitions = (
        ('snapshot',snapshot.compose_source(sources['src/x86_virtio_blk_snapshot.hepta'],sources['src/x86_virtio_blk_legacy_access.hepta']),
         'native_indirect_snapshot','kernel','snapshot_call_site','snapshot_return_site'),
        ('parser',sources['src/ext2_readonly.hepta'],'native_indirect_ext2','views','ext2_call_site','ext2_return_site'))
    for name,source,export,profile,callsite,returnsite in definitions:
        (output/(name+'.hepta')).write_bytes(source)
        raw = [command(output,name+'-compile-'+str(i),[compilers[profile]],commands,
                       input_=source,env={'PATH':''},timeout=120) for i in range(2)]
        assert raw[0]==raw[1] and raw[0].startswith(b'\x7fELF')
        native,renamed = output/(name+'.o'),output/(name+'-named.o')
        native.write_bytes(raw[0])
        command(output,name+'-rename',[tool_paths['objcopy'],'--redefine-sym','f0='+export,native,renamed],commands)
        binding = support.common.native_binding(raw[0],renamed.read_bytes(),export)
        objects[name] = dict(object=support.identity(native),named=support.identity(renamed),export=export,
            call_site=callsite,return_site=returnsite,binding=binding,source_sha256=sha(source),
            compiler_outputs_identical=True,empty_path_compiles=2)
    for block_size in (1024,2048,4096):
        target = output/str(block_size)
        target.mkdir()
        request_source = support.assembly_requests(block_size)
        (target/'request-data.inc').write_bytes(request_source)
        observer,linked,image = (target/name for name in ('observer.o','guest.elf','guest32.elf'))
        variant_commands = []
        command(target,'assemble',[tool_paths['as'],'--64','--defsym','BLOCK_SIZE='+str(block_size),
            '-I',target,'-o',observer,output.parent/'inputs/tests/fixtures/x86_ext2_indirect.S'],variant_commands)
        parsed = support.elf(observer.read_bytes())
        disassembly = command(target,'disassembly',[tool_paths['objdump'],'-d','-w',
            '--start-address='+str(parsed['symbols']['long_entry']['value']),
            '--stop-address='+str(parsed['sections']['.text.boot']['size']),observer],variant_commands)
        io = support.common.observer_io_binding(observer.read_bytes(),disassembly)
        command(target,'link',[tool_paths['ld'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
            '-T',output.parent/'inputs/tests/fixtures/x86_virtio_blk_legacy.ld','-o',linked,observer,
            *(row['named']['path'] for row in objects.values())],variant_commands)
        command(target,'convert',[tool_paths['objcopy'],'-O','elf32-i386',linked,image],variant_commands)
        binding = support.common.executable_binding(objects,linked.read_bytes(),image.read_bytes())
        physical = support.physical_binding(linked.read_bytes())
        assert physical==support.physical_binding(image.read_bytes())
        variants[str(block_size)] = dict(objects=objects,observer=support.identity(observer),linked=support.identity(linked),
            image=support.identity(image),executable_binding=binding,physical_binding=physical,
            observer_io_binding=io,commands=variant_commands,block_size=block_size,
            request_source=support.identity(target/'request-data.inc'))
    frozen = time.monotonic_ns()
    for row in variants.values():
        row['image_frozen_monotonic_ns'] = frozen
    return dict(objects=objects,variants=variants,commands=commands,image_frozen_monotonic_ns=frozen,
                request_tables_depend_only_on_geometry=True)


def verify_build(built):
    for row in built['objects'].values():
        for key in ('object','named'):
            assert support.identity(row[key]['path'])==row[key]
        assert support.common.native_binding(Path(row['object']['path']).read_bytes(),
            Path(row['named']['path']).read_bytes(),row['export'])==row['binding']
    for row in built['variants'].values():
        for key in ('observer','linked','image','request_source'):
            assert support.identity(row[key]['path'])==row[key]
        assert support.common.executable_binding(built['objects'],Path(row['linked']['path']).read_bytes(),
            Path(row['image']['path']).read_bytes())==row['executable_binding']
        assert support.physical_binding(Path(row['linked']['path']).read_bytes())==row['physical_binding']
        assert Path(row['request_source']['path']).read_bytes()==support.assembly_requests(row['block_size'])


def source_paths():
    selected = {Path(__file__).resolve(),support.FIXTURE,support.LINKER,
        ROOT/'src/ext2_readonly.hepta',snapshot.SOURCE,snapshot.DRIVER,
        ROOT/'compatibility/ext2-readonly-abi.json',kernel.LOCK,views.LOCK_PATH,
        ROOT/'compatibility/x86-virtio-blk-legacy-abi.json'}
    for module in tuple(sys.modules.values()):
        path = getattr(module,'__file__',None)
        if path:
            path = Path(path).resolve()
            if ROOT in path.parents and path.is_file():
                selected.add(path)
    return selected


def run_board(output,board,block_size,qemu,built):
    output.mkdir()
    variant = built['variants'][str(block_size)]
    report = dict(board=board,block_size=block_size,status='FAIL',
                  image_sha256=variant['image']['sha256'],guest_launch_attempted=False)
    def save():
        support.write_json(output/'board-report.json',report)
    try:
        verify_build(built)
        fixture = fixtures.generate(output/'disk',block_size,built['image_frozen_monotonic_ns'])
        disk = Path(fixture['image'])
        initial = disk.read_bytes()
        assert len(initial)==support.IMAGE_BYTES and sha(initial)==fixture['image_sha256']
        assert fixture['created_monotonic_ns']>built['image_frozen_monotonic_ns']
        expected = support.expected_requests(fixture)
        support.write_json(output/'expected-requests.json',{'requests':[
            {**{key:value for key,value in row.items() if key not in ('request','payload','output')},
             'request_hex':row['request'].hex(),'payload_sha256':sha(row['payload']),
             'output_sha256':sha(row['output'])} for row in expected]})
        debug,trace = output/'debug.log',output/'trace.bin'
        assert all(',' not in str(path) for path in (debug,trace))
        bus = 'pci.0' if board=='pc' else 'pcie.0'
        argv = [str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','32M',
            '-nodefaults','-no-user-config','-display','none','-serial','none','-monitor','none',
            '-no-reboot','-kernel',variant['image']['path'],
            '-blockdev',json.dumps(dict(driver='file',filename=str(disk),**{'node-name':'ext2-file'})),
            '-blockdev',json.dumps(dict(driver='raw',file='ext2-file',**{'node-name':'ext2'})),
            '-device','virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
            '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
            '-chardev','file,id=trace,path='+str(trace),'-device','isa-debugcon,iobase=0xea,chardev=trace',
            '-device','isa-debug-exit,iobase=0xf4,iosize=4']
        report.update(fixture=fixture,initial_disk_sha256=sha(initial),command=argv,
            timeout_seconds=180,guest_started_monotonic_ns=time.monotonic_ns(),guest_launch_attempted=True)
        save()
        stdout,stderr = b'',b''
        try:
            result = subprocess.run(argv,cwd=ROOT,capture_output=True,timeout=180)
            stdout,stderr = result.stdout,result.stderr
            report['returncode'] = result.returncode
        except subprocess.TimeoutExpired as error:
            stdout,stderr = error.stdout or b'',error.stderr or b''
            report.update(timed_out=True,returncode=None)
            raise
        finally:
            (output/'qemu.stdout').write_bytes(stdout)
            (output/'qemu.stderr').write_bytes(stderr)
            report['guest_finished_monotonic_ns'] = time.monotonic_ns()
            report['final_disk_sha256'] = sha(disk.read_bytes())
            report['disk_unchanged'] = disk.read_bytes()==initial
            report['debug'] = debug.read_text(errors='replace') if debug.exists() else None
        assert result.returncode==33,('guest completion',report)
        assert debug.read_bytes()==b'INDIRECT_PASS\n'
        observed = support.observe(trace.read_bytes(),initial,fixture,variant)
        assert disk.read_bytes()==initial
        verify_build(built)
        report.update(status='PASS',observation=observed,final_disk_bytes_compared=len(initial),
                      trace=support.identity(trace),debug_sha256=sha(debug.read_bytes()))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()
    return report


def main():
    if sys.flags.optimize or not __debug__:
        raise RuntimeError('Qualification requires Python assertions enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler-dir',type=Path,required=True)
    parser.add_argument('--views-compiler-dir',type=Path,required=True)
    parser.add_argument('--qemu',required=True)
    parser.add_argument('--qemu-binary',required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--build-only',action='store_true')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    report = dict(schema='heptakernel.native-ext2-indirect-guest.v1',status='FAIL',runtime_qualified=False,
        full_linux_acceptance='HOLD',build_only=args.build_only,guest_results=[],
        direct_native_cpl0_calls=True,real_syscall_entry=False,cpl3_qualified=False,
        linux_max_file_size_equivalence=False,structural_tree_capacity_only=True,
        ext2_mount=False,default_kernel_integrated=False,persistent_writes=False,
        assembly_role='boot, geometry-only request stimulus, ABI guards and complete byte observation',
        native_hia_role='virtio snapshot and ext2 direct/single/double/triple pointer traversal')
    try:
        assert not any(name.startswith('HEPTA_HIA_') for name in os.environ)
        directories = {'kernel':args.compiler_dir.resolve(),'views':args.views_compiler_dir.resolve()}
        profiles = {'kernel':kernel,'views':views}
        qualifications = {name:profiles[name].validate_compiler(path) for name,path in directories.items()}
        compilers = {name:path/'compiler-rebuilt-2' for name,path in directories.items()}
        qemu,qemu_binary = executable(args.qemu),executable(args.qemu_binary)
        assert sha(qemu_binary.read_bytes())==QEMU_SHA256
        paths = source_paths()
        sources = {str(path.relative_to(ROOT)):path.read_bytes() for path in paths}
        for name,data in sources.items():
            saved = output/'inputs'/name
            saved.parent.mkdir(parents=True,exist_ok=True)
            saved.write_bytes(data)
        tools = dict(python=Path(sys.executable).resolve(),qemu_launcher=qemu,qemu_binary=qemu_binary,
                     **{name+'_compiler':path for name,path in compilers.items()})
        tools.update({name:executable(name) for name in ('as','ld','objcopy','objdump')})
        tools.update({name:base_fixture.executable(name) for name in ('mke2fs','debugfs','e2fsck')})
        identities = {name:support.identity(path) for name,path in tools.items()}
        report.update(compiler_qualifications=qualifications,tools=identities,
                      source_inputs={name:sha(data) for name,data in sources.items()})
        support.write_json(output/'report.json',report)
        metadata_commands = []
        version = command(output,'qemu-version',[qemu,'--version'],metadata_commands)
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        built = build(output/'build',compilers,tools,sources)
        report.update(build=built,qemu_version=version.decode().strip(),metadata_commands=metadata_commands)
        support.write_json(output/'report.json',report)
        if not args.build_only:
            for size in (1024,2048,4096):
                for board in ('pc','q35'):
                    case = output/(board+'-'+str(size))
                    try:
                        run_board(case,board,size,qemu,built)
                    finally:
                        receipt = case/'board-report.json'
                        if receipt.is_file():
                            report['guest_results'].append(json.loads(receipt.read_bytes()))
                        support.write_json(output/'report.json',report)
                    print(board,size,'PASS',flush=True)
            assert len(report['guest_results'])==6 and all(r['status']=='PASS' for r in report['guest_results'])
            observations = [r['observation'] for r in report['guest_results']]
            totals = {key:sum(r[key] for r in observations) for key in (
                'parser_calls','native_snapshot_calls','native_sector_reads','native_polls',
                'returned_file_and_stat_bytes_compared','complete_output_bytes_compared',
                'request_storage_bytes_compared','full_native_snapshot_bytes_compared')}
            report.update(runtime_qualified=True,successful_guests=6,totals=totals,
                          backing_disk_bytes_compared=6*support.IMAGE_BYTES,
                          raw_tree_capacities={str(size):fixtures.layout(size) for size in (1024,2048,4096)})
        verify_build(built)
        assert {name:support.identity(path) for name,path in tools.items()}==identities
        assert {str(path.relative_to(ROOT)):path.read_bytes() for path in paths}==sources
        assert qualifications=={name:profiles[name].validate_compiler(path) for name,path in directories.items()}
        assert all((output/'inputs'/name).read_bytes()==data for name,data in sources.items())
        report.update(status='PASS',all_sources_reread=True,all_tools_reread=True,
                      artifact_manifest=artifact_manifest(output))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],runtime_qualified=report['runtime_qualified'],
                         successful_guests=report.get('successful_guests',0))),flush=True)


if __name__=='__main__':
    main()
