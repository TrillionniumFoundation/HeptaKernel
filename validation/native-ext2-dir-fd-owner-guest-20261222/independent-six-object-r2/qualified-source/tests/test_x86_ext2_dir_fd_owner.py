#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile fixed HIA owners, boot eight PC/Q35 ext2 guests, and replay saved bytes."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
import subprocess
import sys
import time

if not __debug__ or sys.flags.optimize:
    raise SystemExit('ext2 guest qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_fd_owner_guest_support as support
from test_x86_virtio_blk_legacy import QEMU_SHA256, executable
common = support.common
identity, sha, write_json = support.identity, support.sha, support.write_json
run_logged = common.run_logged
SCHEMA = 'heptakernel.native-ext2-dir-fd-owner-guest.v1'
QEMU_MANIFEST_SHA = '05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24'
QEMU_WRAPPER_SHA = 'ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'


def qemu_qualification(launcher, binary):
    launcher, binary = Path(launcher).resolve(), Path(binary).resolve()
    root = launcher.parent
    manifest = root / 'manifest.json'
    raw = manifest.read_bytes()
    assert sha(raw) == QEMU_MANIFEST_SHA and sha(launcher.read_bytes()) == QEMU_WRAPPER_SHA
    data = json.loads(raw)
    assert data['schema'] == 'heptakernel.qualified-qemu-runtime.v1'
    assert data['qemu_sha256'] == QEMU_SHA256 and data['wrapper_sha256'] == QEMU_WRAPPER_SHA
    assert binary == root / data['binary'] and sha(binary.read_bytes()) == QEMU_SHA256
    rows = {}
    for row in data['files']:
        relative = PurePosixPath(row['path'])
        assert not relative.is_absolute() and '..' not in relative.parts and row['path'] not in rows
        path = root / relative
        assert path.resolve().is_relative_to(root) and not path.is_symlink() and path.is_file()
        value = identity(path)
        assert value['bytes'] == row['bytes'] and value['sha256'] == row['sha256']
        assert stat.S_IMODE(path.stat().st_mode) == row['mode']
        rows[row['path']] = dict(bytes=value['bytes'], sha256=value['sha256'], mode=row['mode'])
    observed = {str(p.relative_to(root)) for p in root.rglob('*') if p.is_file()}
    assert observed == set(rows) | {'manifest.json', 'run-qemu'}
    assert all(not p.is_symlink() for p in root.rglob('*'))
    return dict(launcher=identity(launcher), binary=identity(binary), manifest=identity(manifest),
        complete_file_inventory=rows, archive_sha256='117532b8d9429314ed03f716689abad295965fbf2212a0a463e1b906c9df58d3',
        qualification='existing captured Debian 10.0.13 runtime; all members reread')


def qualifications(arguments):
    core, views, kernel, disjoint = (Path(arguments[n]).resolve() for n in
        ('core_compiler', 'views_compiler_dir', 'kernel_compiler_dir', 'disjoint_compiler_dir'))
    assert not any(n.startswith('HEPTA_HIA_') for n in os.environ)
    result = dict(ordinary=common.qualify(core, views), kernel=support.kernel.validate_compiler(kernel),
        disjoint=support.disjoint.validate_compiler(disjoint),
        kernel_binary=identity(kernel / 'compiler-rebuilt-2'),
        disjoint_binary=identity(disjoint / 'compiler-rebuilt-2'),
        qemu=qemu_qualification(arguments['qemu'], arguments['qemu_binary']))
    paths = set(support.source_paths())
    for directory in (views, disjoint):
        report = json.loads((directory / 'report.json').read_bytes())
        for name in report['source_inputs']:
            p = PurePosixPath(name)
            assert not p.is_absolute() and '..' not in p.parts
            paths.add(ROOT / p)
    result['host_tools'] = {name: identity(executable(name)) for name in ('as', 'ld', 'objcopy', 'objdump', 'nm')}
    result['python'] = dict(executable=identity(sys.executable), version=sys.version)
    result['source_paths'] = sorted(str(p.relative_to(ROOT)) for p in paths)
    return result


def freeze_sources(output, qualification):
    result = {}
    for name in qualification['source_paths']:
        path, target = ROOT / name, output / 'inputs' / name
        raw = path.read_bytes()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        assert path.read_bytes() == target.read_bytes() == raw
        result[name] = dict(bytes=len(raw), sha256=sha(raw))
    return result


def verify_sources(report):
    assert qualifications(report['arguments']) == report['qualifications']
    assert set(report['sources']) == set(report['qualifications']['source_paths'])
    output = Path(report['output'])
    for name, row in report['sources'].items():
        raw = (ROOT / name).read_bytes()
        assert len(raw) == row['bytes'] and sha(raw) == row['sha256']
        assert (output / 'inputs' / name).read_bytes() == raw


def compile_objects(output, arguments):
    output.mkdir()
    compilers = dict(snapshot=Path(arguments['kernel_compiler_dir'])/'compiler-rebuilt-2',
        linear=Path(arguments['views_compiler_dir'])/'compiler-rebuilt-2',
        directory=Path(arguments['views_compiler_dir'])/'compiler-rebuilt-2',
        dirent=Path(arguments['views_compiler_dir'])/'compiler-rebuilt-2',
        coordinator=Path(arguments['disjoint_compiler_dir'])/'compiler-rebuilt-2',
        owner=Path(arguments['disjoint_compiler_dir'])/'compiler-rebuilt-2')
    objects = {}
    for name in support.ORDER:
        directory = output / name
        directory.mkdir()
        source = support.snapshot_builder.compose_source() if name == 'snapshot' else (ROOT/support.SOURCES[name]).read_bytes()
        (directory/'source.hepta').write_bytes(source)
        raws = [run_logged(directory, 'compile-'+str(i), [compilers[name]], stdin=source,
                           env={'PATH':''}, timeout=120) for i in range(2)]
        assert raws[0] == raws[1] and raws[0].startswith(b'\x7fELF')
        obj = directory / (name+'.o'); obj.write_bytes(raws[0])
        linked_object = obj
        if name == 'snapshot':
            linked_object = directory/'snapshot-named.o'
            with common.sealed_objects([obj], [sha(raws[0])]) as sealed:
                run_logged(directory, 'rename', [executable('objcopy'), '--redefine-sym',
                    'f0='+support.EXPORTS[name], sealed['paths'][0], linked_object], pass_fds=sealed['descriptors'])
                common.verify_originals([obj], sealed['payloads'])
            binding = support.original_guest.native_binding(raws[0], linked_object.read_bytes(), support.EXPORTS[name])
        else:
            binding = support.ordinary_object(raws[0], name)
        objects[name] = dict(object=identity(obj), linked_object=identity(linked_object),
            source=identity(directory/'source.hepta'), compiler=identity(compilers[name]),
            compile_outputs=[identity(directory/('compile-'+str(i)+'.stdout')) for i in range(2)],
            binding=binding, identical_real_compilations=2)
        write_json(output/'objects.json', objects)
    return objects


def admit_objects(output, objects, gate):
    output.mkdir()
    write_json(output/'gate-call.json',dict(status='RUNNING',actual_native_gate_calls=None))
    paths = [Path(objects[n]['object']['path']) for n in support.ORDINARY]
    hashes = [objects[n]['object']['sha256'] for n in support.ORDINARY]
    with common.sealed_objects(paths, hashes) as sealed:
        payload = common.bundle(sealed['payloads'])
        (output/'bundle.bin').write_bytes(payload)
        code, result, scratch, memory = common.gate_call_guarded(gate, payload)
        write_json(output/'gate-call.json',dict(status='RETURNED',actual_native_gate_calls=1,code=code))
        (output/'gate-output.bin').write_bytes(result)
        (output/'gate-workspace.bin').write_bytes(scratch)
        common.verify_originals(paths, sealed['payloads'])
    assert code == 0
    topology = support.owner.gate_header(result)
    write_json(output/'gate-call.json',dict(status='PASS',actual_native_gate_calls=1,code=code))
    return dict(code=code, bundle=identity(output/'bundle.bin'),
        output=identity(output/'gate-output.bin'), workspace=identity(output/'gate-workspace.bin'),
        memory=memory, ordinary_objects=5, public_abi_records=12, resolved_import_edges=5,
        topology=topology, zero_output_padding_bytes=len(result)-72,
        privileged_snapshot_outside_ordinary_gate=True, actual_native_gate_calls=1)


def stack_proof(linked, disassembly):
    """Recompute the conservative debt from these exact final six-object bytes."""
    roots = [*support.reference.EXPORTS, support.EXPORTS['snapshot']]
    proven = support.stack.prove(linked, disassembly, roots, capacity=262144, reserve=4096,
        caller_debt=24, guard_bytes=64)
    # Preserve every proof field while using the same sequence representation
    # as the retained JSON report. The full proof is recomputed above.
    return json.loads(json.dumps(proven))


def link_case(output, case, objects):
    output.mkdir()
    include = output/'case.inc'; include.write_bytes(support.case_include(case))
    observer, linked, image = (output/name for name in ('observer.o','guest.elf','guest32.elf'))
    run_logged(output, 'assemble', [executable('as'), '--64', '-I', output, '-o', observer, support.FIXTURE])
    parsed = support.elf(observer.read_bytes())
    disassembly = run_logged(output, 'disassemble', [executable('objdump'), '-d', '-w',
        '--start-address='+str(parsed['symbols']['long_entry']['value']),
        '--stop-address='+str(parsed['sections']['.text.boot']['size']), observer])
    io = support.original_guest.observer_io_binding(observer.read_bytes(), disassembly)
    paths = [observer]+[Path(objects[n]['linked_object']['path']) for n in support.ORDER]
    hashes = [sha(p.read_bytes()) for p in paths]
    with common.sealed_objects(paths, hashes) as sealed:
        run_logged(output, 'link', [executable('ld'), '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', support.LINKER, '-o', linked, *sealed['paths']],
            pass_fds=sealed['descriptors'])
        common.verify_originals(paths, sealed['payloads'])
    run_logged(output, 'convert', [executable('objcopy'), '-O', 'elf32-i386', linked, image])
    binding = support.executable_binding(objects, linked.read_bytes(), image.read_bytes(), case['plan'])
    native_disassembly = run_logged(output, 'native-disassembly', [executable('objdump'), '-d', '-w', '-z', '-M', 'intel', '--insn-width=16',
        '--start-address='+str(binding['complete_native_text']['address']),
        '--stop-address='+str(binding['complete_native_text']['address']+binding['complete_native_text']['bytes']), linked])
    debt = stack_proof(linked, output/'native-disassembly.stdout')
    result = dict(observer=identity(observer), linked=identity(linked), image=identity(image),
        stack_proof=debt, native_disassembly=identity(output/'native-disassembly.stdout'),
        include=identity(include), binding=binding, observer_io_binding=io,
        image_input=dict(bytes=len(case['image']),sha256=sha(case['image'])), plan=case['plan'])
    write_json(output/'link-report.json', result)
    return result


def verify_objects(objects):
    assert set(objects) == set(support.ORDER)
    for name, row in objects.items():
        for field in ('object','linked_object','source','compiler'):
            assert identity(row[field]['path']) == row[field]
        source = support.snapshot_builder.compose_source() if name == 'snapshot' else (ROOT/support.SOURCES[name]).read_bytes()
        assert Path(row['source']['path']).read_bytes() == source
        assert row['identical_real_compilations'] == 2 and len(row['compile_outputs']) == 2
        raw = Path(row['object']['path']).read_bytes()
        for item in row['compile_outputs']:
            assert identity(item['path']) == item and Path(item['path']).read_bytes() == raw
        if name == 'snapshot':
            assert support.original_guest.native_binding(raw,Path(row['linked_object']['path']).read_bytes(),support.EXPORTS[name]) == row['binding']
        else:
            assert row['linked_object'] == row['object']
            assert support.ordinary_object(raw,name) == row['binding']


def verify_case_build(built, case, objects):
    verify_objects(objects)
    for field in ('observer','linked','image','include','native_disassembly'):
        assert identity(built[field]['path']) == built[field]
    assert stack_proof(Path(built['linked']['path']), Path(built['native_disassembly']['path'])) == built['stack_proof']
    assert Path(built['include']['path']).read_bytes() == support.case_include(case)
    assert built['plan'] == case['plan'] and built['image_input'] == dict(bytes=len(case['image']),sha256=sha(case['image']))
    assert support.executable_binding(objects,Path(built['linked']['path']).read_bytes(),
        Path(built['image']['path']).read_bytes(),case['plan']) == built['binding']
    disassembly = Path(built['observer']['path']).parent/'disassemble.stdout'
    assert support.original_guest.observer_io_binding(Path(built['observer']['path']).read_bytes(),
        disassembly.read_bytes()) == built['observer_io_binding']


def run_board(output, board, case, built, objects, arguments):
    output.mkdir()
    report = dict(schema='heptakernel.ext2-dir-fd-owner-guest-case.v1',status='FAIL',board=board,
        case=case['name'],kind=case['kind'],guest_launch_attempted=False,
        guest_process_started=False,guest_return_code=None,timed_out=False)
    disk, debug, trace = (output/name for name in ('filesystem.ext2','debug.log','trace.bin'))
    def save(): write_json(output/'report.json',report)
    try:
        verify_case_build(built,case,objects)
        disk.write_bytes(case['image']); disk.chmod(0o400)
        assert disk.read_bytes() == case['image']
        report.update(disk=identity(disk),image=built['image'],request_plan=case['plan'])
        bus = 'pci.0' if board == 'pc' else 'pcie.0'
        argv = [str(Path(arguments['qemu']).resolve()),'-machine',board,'-accel','tcg','-cpu','qemu64',
            '-smp','1','-m','32M','-nodefaults','-no-user-config','-display','none','-serial','none',
            '-monitor','none','-no-reboot','-kernel',built['image']['path'],
            '-blockdev',json.dumps(dict(driver='file',filename=str(disk),**{'node-name':'image-file','read-only':True})),
            '-blockdev',json.dumps(dict(driver='raw',file='image-file',**{'node-name':'image','read-only':True})),
            '-device','virtio-blk-pci-transitional,drive=image,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
            '-chardev','file,id=debug,path='+str(debug),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
            '-chardev','file,id=trace,path='+str(trace),'-device','isa-debugcon,iobase=0xea,chardev=trace',
            '-device','isa-debug-exit,iobase=0xf4,iosize=4']
        assert not any(',' in str(p) for p in (debug,trace))
        command = dict(argv=argv,cwd=str(ROOT),timeout_seconds=600,started_unix=time.time())
        write_json(output/'qemu.command.json',command)
        report.update(command=command,guest_launch_attempted=True,guest_process_started=None)
        save()
        stdout,stderr=b'',b''
        try:
            process=subprocess.Popen(argv,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            report['guest_process_started']=True;save()
            try:
                stdout,stderr=process.communicate(timeout=600)
            except BaseException as error:
                # This fixture owns only this direct QEMU child. Do not scan or
                # signal any unrelated job or process group.
                if process.poll() is None: process.kill()
                stdout,stderr=process.communicate()
                report.update(guest_return_code=process.returncode,
                    timed_out=isinstance(error,subprocess.TimeoutExpired))
                raise
            report['guest_return_code']=process.returncode
        finally:
            (output/'qemu.stdout').write_bytes(stdout);(output/'qemu.stderr').write_bytes(stderr)
            report['finished_unix']=time.time()
            report['final_disk']=identity(disk)
            report['disk_unchanged']=disk.read_bytes()==case['image']
            for name,p in (('debug',debug),('trace',trace)):
                if p.exists(): report[name]=identity(p)
            save()
        assert process.returncode==33,(board,case['name'],process.returncode,stderr.decode(errors='replace'))
        assert debug.read_bytes()==b'EXT2FDOWN_PASS\n',debug.read_bytes()
        observation=support.observe(trace.read_bytes(),case,built['binding'],Path(built['linked']['path']).read_bytes())
        assert disk.read_bytes()==case['image'] and report['final_disk']==report['disk']
        verify_case_build(built,case,objects)
        report.update(status='PASS',observation=observation)
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally: save()
    return report


def manifest(directory):
    return {str(p.relative_to(directory)):dict(bytes=p.stat().st_size,sha256=sha(p.read_bytes()),mode=stat.S_IMODE(p.stat().st_mode))
        for p in sorted(directory.rglob('*')) if p.is_file() and p != directory/'report.json'}


def execution_counts(directory):
    counts=dict(actual_subject_compilations=0,actual_core_gate_compilations=0,actual_guest_executions=0)
    compiler_rows=[]
    for command in sorted((directory/'objects').glob('*/*.command.json')):
        if not command.name.startswith('compile-'):continue
        status=command.with_name(command.name.replace('.command.json','.status.json'))
        row=json.loads(status.read_bytes()) if status.exists() else {}
        compiler_rows.append(dict(command=identity(command),status=identity(status) if status.exists() else None,
            process_started=row.get('process_started')))
    counts['actual_subject_compilations']=None if any(r['process_started'] is None for r in compiler_rows) else sum(r['process_started'] for r in compiler_rows)
    gate_status=directory/'gate/gate.compile.status.json'
    if (directory/'gate/gate.compile.command.json').exists():
        counts['actual_core_gate_compilations']=json.loads(gate_status.read_bytes()).get('process_started') if gate_status.exists() else None
        if counts['actual_core_gate_compilations'] is not None:counts['actual_core_gate_compilations']=int(counts['actual_core_gate_compilations'])
    guests=[]; qualified_owner_calls=0; qualified_snapshot_calls=0; qualified_records=0
    for report in sorted((directory/'guests').glob('*/report.json')):
        row=json.loads(report.read_bytes())
        guests.append(dict(report=identity(report),process_started=row.get('guest_process_started'),status=row['status']))
        if row['status']=='PASS':
            qualified_owner_calls+=row['observation']['owner_calls']
            qualified_snapshot_calls+=row['observation']['native_snapshot_calls']
            qualified_records+=row['observation']['full_walk_records']
    counts['actual_guest_executions']=None if any(r['process_started'] is None for r in guests) else sum(r['process_started'] for r in guests)
    counts.update(compilation_execution_records=compiler_rows,guest_execution_records=guests,
        qualified_guest_executions=sum(r['status']=='PASS' for r in guests))
    unfinished=any(r['status']!='PASS' and r['process_started'] is not False for r in guests)
    counts.update(qualified_owner_calls=qualified_owner_calls, qualified_snapshot_calls=qualified_snapshot_calls,
        qualified_complete_walk_records=qualified_records,
        actual_owner_calls=None if unfinished else qualified_owner_calls,
        actual_native_snapshot_calls=None if unfinished else qualified_snapshot_calls)
    return counts


def observer_controls(output, case, built, trace):
    """Refuse changed retained bytes; none of these checks launches a guest."""
    output.mkdir()
    frame = 192+48+support.CONTEXT_BYTES+support.OUTPUT_BYTES+4*support.GUARD_BYTES
    first_context = 192+48+support.GUARD_BYTES
    first_output = 192+48+support.CONTEXT_BYTES+2*support.GUARD_BYTES
    span = built['binding']['complete_native_text']
    native_at = len(trace)-support.GUARD_BYTES-len(support.plan_bytes(case['plan']))-span['bytes']
    mutations = [('return-value',48), ('owner-call-site',96),
        ('typed-directory-binding',frame+first_context+support.reference.ROWS),
        ('canonical-mirror',frame+first_context+support.reference.MIRROR),
        ('shared-ofd-cursor',4*frame+first_context+support.reference.STATE+384+16),
        ('output-canary',first_output), ('loaded-native-code',native_at)]
    rows = []
    linked = Path(built['linked']['path']).read_bytes()
    for name,offset in mutations:
        changed=bytearray(trace); changed[offset]^=1
        try:support.observe(bytes(changed),case,built['binding'],linked)
        except AssertionError:pass
        else:raise AssertionError('Observer accepted '+name)
        rows.append(dict(name=name,offset=offset,original=trace[offset],changed=changed[offset],rejected=True))
    try:support.observe(trace[:-1],case,built['binding'],linked)
    except AssertionError:pass
    else:raise AssertionError('Observer accepted truncated final guard')
    rows.append(dict(name='truncated-final-guard',removed_bytes=1,rejected=True))
    result=dict(schema='heptakernel.ext2-dir-fd-owner-guest-observer-controls.v1',status='PASS',
        original_trace=dict(bytes=len(trace),sha256=sha(trace)),controls=rows,
        actual_guest_executions=0,actual_native_owner_calls=0)
    write_json(output/'report.json',result)
    return result


def run(arguments, output):
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),arguments=arguments,
        runtime_qualified=False,default_runtime_integrated=False,full_linux_acceptance='HOLD',
        native_hia_role='virtio snapshot, typed directory FD owner, coordinator and three providers',
        assembly_role='Multiboot, one initial canonical state, bounded requests, ABI and complete byte observations',
        filesystem_writes=False,new_bootstraps=0,guest_results=[],builds={})
    save=lambda:write_json(output/'report.json',report)
    save()
    try:
        qualification=qualifications(arguments)
        report.update(qualifications=qualification,sources=freeze_sources(output,qualification),
            component_contract=support.owner.check_contract())
        save()
        version=run_logged(output,'qemu-version',[arguments['qemu'],'--version'])
        assert version.startswith(b'QEMU emulator version 10.0.13 ')
        report['qemu_version']=version.decode()
        selected=support.cases()
        report['planned_source_models']={c['name']:support.model_plan(c) for c in selected}
        assert 2*sum(v['planned_owner_calls'] for v in report['planned_source_models'].values())==172
        assert 2*sum(v['full_walk_records'] for v in report['planned_source_models'].values())==2550
        save()
        objects=compile_objects(output/'objects',arguments)
        report['objects']=objects;save()
        gate_library,gate,gate_report=common.make_gate(Path(arguments['core_compiler']),output/'gate')
        report['gate']=gate_report;save()
        report['admission']=admit_objects(output/'admission',objects,gate);save()
        (output/'builds').mkdir();(output/'guests').mkdir()
        report['cases']=[dict(name=c['name'],kind=c['kind'],block_bytes=c['block_bytes'],
            image=dict(bytes=len(c['image']),sha256=sha(c['image'])),plan=c['plan'],fixture_receipt=c['fixture_receipt']) for c in selected]
        for case in selected:
            built=link_case(output/'builds'/case['name'],case,objects)
            report['builds'][case['name']]=built;save()
            for board in ('pc','q35'):
                verify_sources(report)
                directory=output/'guests'/(case['name']+'-'+board)
                try:
                    run_board(directory,board,case,built,objects,arguments)
                finally:
                    receipt=directory/'report.json'
                    if receipt.exists(): report['guest_results'].append(json.loads(receipt.read_bytes()))
                    report.update(execution_counts(output));save()
                verify_sources(report)
                print(json.dumps(dict(case=case['name'],board=board,status='PASS',
                    owner_calls=report['guest_results'][-1]['observation']['owner_calls'])),flush=True)
        assert len(report['guest_results'])==8 and all(r['status']=='PASS' for r in report['guest_results'])
        assert sum(r['observation']['owner_calls'] for r in report['guest_results'])==172
        assert sum(r['observation']['full_walk_records'] for r in report['guest_results'])==2550
        first=selected[0];first_build=report['builds'][first['name']]
        report['observer_controls']=observer_controls(output/'observer-controls',first,first_build,
            (output/'guests'/(first['name']+'-pc')/'trace.bin').read_bytes())
        verify_sources(report);verify_objects(objects)
        report.update(execution_counts(output))
        assert (report['actual_subject_compilations'],report['actual_core_gate_compilations'],
            report['actual_guest_executions'],report['qualified_guest_executions'])== (12,1,8,8)
        report.update(status='PASS',runtime_qualified=True,
            actual_owner_calls=sum(r['observation']['owner_calls'] for r in report['guest_results']),
            actual_native_snapshot_calls=8,
            actual_native_sector_reads=sum(r['observation']['native_sector_reads'] for r in report['guest_results']))
    except BaseException as error:
        report.update(status='FAIL',runtime_qualified=False,error=repr(error))
        raise
    finally:
        report.update(execution_counts(output))
        call=output/'admission/gate-call.json'
        report['actual_native_gate_calls']=json.loads(call.read_bytes())['actual_native_gate_calls'] if call.exists() else 0
        report['artifacts']=manifest(output)
        save()
    return report


def saved_verify(original, output):
    original=Path(original).resolve()
    before=original.read_bytes();report=json.loads(before)
    result=dict(schema='heptakernel.native-ext2-dir-fd-owner-guest-saved.v1',status='FAIL',
        original_report=identity(original),actual_guest_executions=0,actual_native_owner_calls=0,
        actual_subject_compilations=0,actual_core_gate_compilations=0,
        default_runtime_integrated=False,full_linux_acceptance='HOLD')
    try:
        assert report['schema']==SCHEMA and report['status']=='PASS' and report['runtime_qualified'] is True
        assert not report['default_runtime_integrated'] and report['full_linux_acceptance']=='HOLD'
        assert Path(report['output'])==original.parent
        assert manifest(original.parent)==report['artifacts']
        verify_sources(report);verify_objects(report['objects'])
        assert report['component_contract']==support.owner.check_contract()
        gate=report['gate']
        for field in ('source','object','shared'):assert identity(gate[field]['path'])==gate[field]
        assert gate['source']==identity(common.GATE_SOURCE)
        library,function,binding=common.load_shared(Path(gate['shared']['path']),Path(gate['object']['path']),'f0',C.c_uint32)
        assert binding==gate['binding']
        admission=admit_objects(output/'admission',report['objects'],function)
        for field in ('bundle','output','workspace'):
            assert Path(admission[field]['path']).read_bytes()==Path(report['admission'][field]['path']).read_bytes()
        cases=support.cases();observations=[]
        assert report['planned_source_models']=={c['name']:support.model_plan(c) for c in cases}
        assert [r['case']+'-'+r['board'] for r in report['guest_results']]==[c['name']+'-'+b for c in cases for b in ('pc','q35')]
        for case in cases:
            built=report['builds'][case['name']]
            verify_case_build(built,case,report['objects'])
            for board in ('pc','q35'):
                directory=original.parent/'guests'/(case['name']+'-'+board)
                row=json.loads((directory/'report.json').read_bytes())
                assert row==report['guest_results'][len(observations)] and row['status']=='PASS'
                assert row['guest_process_started'] is True and row['guest_return_code']==33 and not row['timed_out']
                assert (directory/'debug.log').read_bytes()==b'EXT2FDOWN_PASS\n'
                assert (directory/'filesystem.ext2').read_bytes()==case['image']
                observed=support.observe((directory/'trace.bin').read_bytes(),case,built['binding'],Path(built['linked']['path']).read_bytes())
                assert observed==row['observation'];observations.append(observed)
        first=cases[0]
        controls=observer_controls(output/'observer-controls',first,report['builds'][first['name']],
            (original.parent/'guests'/(first['name']+'-pc')/'trace.bin').read_bytes())
        assert controls==report['observer_controls']
        assert execution_counts(original.parent)=={k:report[k] for k in execution_counts(original.parent)}
        assert (report['actual_subject_compilations'],report['actual_core_gate_compilations'],report['actual_guest_executions'])== (12,1,8)
        assert original.read_bytes()==before and manifest(original.parent)==report['artifacts']
        verify_sources(report)
        result.update(status='PASS',original_qualified_guests_reobserved=8,
            original_owner_calls_reobserved=sum(o['owner_calls'] for o in observations),
            actual_native_gate_calls=1,admission=admission,observations=observations,observer_controls=controls,
            artifact_inventory_rechecked=True,source_tool_image_and_all_dump_bytes_rechecked=True)
    except BaseException as error:
        result['error']=repr(error)
        raise
    finally:
        call=output/'admission/gate-call.json'
        result['actual_native_gate_calls']=json.loads(call.read_bytes())['actual_native_gate_calls'] if call.exists() else 0
        result['artifacts']=manifest(output);write_json(output/'report.json',result)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('core-compiler','views-compiler-dir','kernel-compiler-dir','disjoint-compiler-dir','qemu','qemu-binary'):
        parser.add_argument('--'+name,type=Path)
    parser.add_argument('--verify-only',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    names=('core_compiler','views_compiler_dir','kernel_compiler_dir','disjoint_compiler_dir','qemu','qemu_binary')
    if args.verify_only:
        if any(getattr(args,n) is not None for n in names):parser.error('Saved verification uses its original bound tools; omit compiler/emulator arguments')
    elif any(getattr(args,n) is None for n in names):parser.error('Fresh execution requires all four compiler paths and both emulator paths')
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    if args.verify_only:result=saved_verify(args.verify_only,output)
    else:result=run({n:str(getattr(args,n).resolve()) for n in names},output)
    print(json.dumps(dict(status=result['status'],output=str(output),actual_guest_executions=result['actual_guest_executions']),sort_keys=True))
    return 0


if __name__=='__main__':raise SystemExit(main())
