#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Boot six HIA objects with retained directory-FD state on PC and Q35."""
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
import test_x86_ext2_dir_emit as original_runner
from test_x86_virtio_blk_legacy import QEMU_SHA256, executable
common = support.common
identity, sha, write_json = support.identity, support.sha, support.write_json
run_logged = common.run_logged
SCHEMA = 'heptakernel.native-ext2-dir-fd-owner-guest.v2'
QEMU_MANIFEST_SHA = '05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24'
QEMU_WRAPPER_SHA = 'ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6'


qemu_qualification = original_runner.qemu_qualification

def qualifications(arguments):
    core, views, kernel, disjoint = (Path(arguments[n]).resolve() for n in
        ('core_compiler', 'views_compiler_dir', 'kernel_compiler_dir', 'disjoint_compiler_dir'))
    assert not any(n.startswith('HEPTA_HIA_') for n in os.environ)
    result = dict(ordinary=common.qualify(core, views), kernel=support.original.kernel.validate_compiler(kernel),
        disjoint=support.original.disjoint.validate_compiler(disjoint),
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
    # The original five-object builder and validators are retained unchanged.
    objects = original_runner.compile_objects(output, arguments)
    directory = output / 'owner'; directory.mkdir()
    source = support.owner.SOURCE.read_bytes()
    compiler = Path(arguments['disjoint_compiler_dir']) / 'compiler-rebuilt-2'
    (directory/'source.hepta').write_bytes(source)
    raws = [run_logged(directory, 'compile-'+str(i), [compiler], stdin=source,
        env={'PATH':''}, timeout=120) for i in range(2)]
    assert raws[0] == raws[1] and raws[0].startswith(b'\x7fELF')
    obj = directory/'owner.o'; obj.write_bytes(raws[0])
    objects['owner'] = dict(object=identity(obj),linked_object=identity(obj),
        source=identity(directory/'source.hepta'),compiler=identity(compiler),
        compile_outputs=[identity(directory/('compile-'+str(i)+'.stdout')) for i in range(2)],
        binding=support.owner_object(obj),identical_real_compilations=2)
    write_json(output/'objects.json',objects)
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
    assert code == 0 and result[:8] == b'HIALVO01'
    topology = support.owner.gate_header(result)
    write_json(output/'gate-call.json',dict(status='PASS',actual_native_gate_calls=1,code=code))
    return dict(code=code, bundle=identity(output/'bundle.bin'),
        output=identity(output/'gate-output.bin'), workspace=identity(output/'gate-workspace.bin'),
        memory=memory, ordinary_objects=5, public_abi_records=12, resolved_import_edges=5,
        topology=list(topology), zero_output_padding_bytes=len(result)-72,
        privileged_snapshot_outside_ordinary_gate=True, actual_native_gate_calls=1)


def stack_proof(linked, disassembly):
    """Recompute all reachable native stack debt from these exact six objects."""
    roots = [*support.ENTRIES, support.original.EXPORTS['snapshot']]
    proven = support.stack.prove(linked, disassembly, roots, capacity=262144, reserve=4096,
        caller_debt=24, guard_bytes=64)
    return json.loads(json.dumps(proven))


def link_case(output, case, objects):
    output.mkdir()
    include = output/'case.inc'; include.write_bytes(support.case_include(case))
    canonical = output/'canonical.bin'; canonical.write_bytes(support.canonical_for(case))
    observer, linked, image = (output/name for name in ('observer.o','guest.elf','guest32.elf'))
    run_logged(output, 'assemble', [executable('as'), '--64', '-I', output, '-o', observer, support.FIXTURE])
    parsed = support.elf(observer.read_bytes())
    disassembly = run_logged(output, 'disassemble', [executable('objdump'), '-d', '-w',
        '--start-address='+str(parsed['symbols']['long_entry']['value']),
        '--stop-address='+str(parsed['sections']['.text.boot']['size']), observer])
    io = support.original.original_guest.observer_io_binding(observer.read_bytes(), disassembly)
    paths = [observer]+[Path(objects[n]['linked_object']['path']) for n in support.ORDER]
    hashes = [sha(p.read_bytes()) for p in paths]
    with common.sealed_objects(paths, hashes) as sealed:
        run_logged(output, 'link', [executable('ld'), '-nostdlib', '-z', 'noexecstack',
            '-z', 'max-page-size=0x1000', '-T', support.LINKER, '-o', linked, *sealed['paths']],
            pass_fds=sealed['descriptors'])
        common.verify_originals(paths, sealed['payloads'])
    run_logged(output, 'convert', [executable('objcopy'), '-O', 'elf32-i386', linked, image])
    binding = support.executable_binding(objects, linked.read_bytes(), image.read_bytes(), case)
    extent = binding['complete_native_text']
    run_logged(output, 'native-disassemble', [executable('objdump'), '-d', '-w', '-z', '-M', 'intel',
        '--insn-width=16', '--start-address='+str(extent['address']),
        '--stop-address='+str(extent['address']+extent['bytes']), linked])
    native_disassembly = output/'native-disassemble.stdout'
    proof = stack_proof(linked, native_disassembly)
    result = dict(observer=identity(observer), linked=identity(linked), image=identity(image),
        include=identity(include), canonical=identity(canonical), binding=binding, observer_io_binding=io,
        native_disassembly=identity(native_disassembly),stack_proof=proof,
        image_input=dict(bytes=len(case['image']),sha256=sha(case['image'])), plan=case['plan'])
    write_json(output/'link-report.json', result)
    return result


def verify_objects(objects):
    assert set(objects) == set(support.ORDER)
    original_runner.verify_objects({n:objects[n] for n in support.original.ORDER})
    row = objects['owner']
    for field in ('object','linked_object','source','compiler'):
        assert identity(row[field]['path']) == row[field]
    assert row['object'] == row['linked_object']
    assert Path(row['source']['path']).read_bytes() == support.owner.SOURCE.read_bytes()
    assert row['identical_real_compilations'] == 2 and len(row['compile_outputs']) == 2
    raw = Path(row['object']['path']).read_bytes()
    for output in row['compile_outputs']:
        assert identity(output['path']) == output and Path(output['path']).read_bytes() == raw
    assert support.owner_object(row['object']['path']) == row['binding']


def verify_case_build(built, case, objects):
    verify_objects(objects)
    for field in ('observer','linked','image','include','canonical','native_disassembly'):
        assert identity(built[field]['path']) == built[field]
    assert Path(built['include']['path']).read_bytes() == support.case_include(case)
    assert Path(built['canonical']['path']).read_bytes() == support.canonical_for(case)
    assert built['plan'] == case['plan'] and built['image_input'] == dict(bytes=len(case['image']),sha256=sha(case['image']))
    assert support.executable_binding(objects,Path(built['linked']['path']).read_bytes(),
        Path(built['image']['path']).read_bytes(),case) == built['binding']
    assert stack_proof(Path(built['linked']['path']),Path(built['native_disassembly']['path'])) == built['stack_proof']
    disassembly = Path(built['observer']['path']).parent/'disassemble.stdout'
    assert support.original.original_guest.observer_io_binding(Path(built['observer']['path']).read_bytes(),
        disassembly.read_bytes()) == built['observer_io_binding']


def run_board(output, board, case, built, objects, arguments):
    output.mkdir()
    report = dict(schema='heptakernel.ext2-dir-fd-owner-guest-case.v2',status='FAIL',board=board,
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
        assert debug.read_bytes()==b'EXT2DIRFD_PASS\n',debug.read_bytes()
        observation=support.observe(trace.read_bytes(),case,built['binding'],Path(built['linked']['path']).read_bytes())
        assert disk.read_bytes()==case['image'] and report['final_disk']==report['disk']
        verify_case_build(built,case,objects)
        report.update(status='PASS',observation=observation)
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally: save()
    return report


manifest = original_runner.manifest
execution_counts = original_runner.execution_counts


def observer_controls(output, case, built, trace):
    """Refuse changes to actual retained guest bytes; this launches no guest."""
    output.mkdir()
    first_output=192+40+support.CONTEXT_BYTES+2*support.GUARD_BYTES
    span=built['binding']['complete_native_text']
    native_at=len(trace)-support.GUARD_BYTES-len(support.plan_bytes(case['plan']))-support.CANONICAL_BYTES-span['bytes']
    mutations=[('return-value',48),('typed-binding',192+40+support.GUARD_BYTES+support.reference.ROWS+3*64),
        ('canonical-cursor',192+40+support.GUARD_BYTES+support.reference.STATE+384+16),
        ('canonical-mirror',192+40+support.GUARD_BYTES+support.reference.MIRROR),
        ('output-canary',first_output),('loaded-native-code',native_at),('actual-call-site',96),
        ('shared-cursor',6*(192+40+support.CONTEXT_BYTES+support.OUTPUT_BYTES+4*support.GUARD_BYTES)
            +192+40+support.GUARD_BYTES+support.reference.STATE+384+16)]
    rows=[]
    linked=Path(built['linked']['path']).read_bytes()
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
        native_hia_role='virtio snapshot, typed directory FD/OFD lifetime, and original directory enumeration pipeline',
        assembly_role='Multiboot, one initial canonical graph, request words, ABI and byte observations',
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
        objects=compile_objects(output/'objects',arguments)
        report['objects']=objects;save()
        gate_library,gate,gate_report=common.make_gate(Path(arguments['core_compiler']),output/'gate')
        report['gate']=gate_report;save()
        report['admission']=admit_objects(output/'admission',objects,gate);save()
        (output/'builds').mkdir();(output/'guests').mkdir()
        selected=support.cases()
        assert len(selected)==6 and [c['profile'] for c in selected]==['lifecycle40']*2+['complete-walk']*4
        report['cases']=[dict(name=c['name'],kind=c['kind'],block_bytes=c['block_bytes'],profile=c['profile'],walks=c['walks'],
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
        assert len(report['guest_results'])==12 and all(r['status']=='PASS' for r in report['guest_results'])
        first=selected[0];first_build=report['builds'][first['name']]
        report['observer_controls']=observer_controls(output/'observer-controls',first,first_build,
            (output/'guests'/(first['name']+'-pc')/'trace.bin').read_bytes())
        verify_sources(report);verify_objects(objects)
        report.update(execution_counts(output))
        assert (report['actual_subject_compilations'],report['actual_core_gate_compilations'],
            report['actual_guest_executions'],report['qualified_guest_executions'])==(12,1,12,12)
        report.update(status='PASS',runtime_qualified=True,
            actual_owner_calls=sum(r['observation']['owner_calls'] for r in report['guest_results']),
            actual_native_snapshot_calls=sum(r['observation']['native_snapshot_calls'] for r in report['guest_results']),
            actual_full_walk_records=sum(r['observation']['full_walk_records'] for r in report['guest_results']),
            actual_lifecycle40_guests=sum(r['observation']['preserved_lifecycle40'] for r in report['guest_results']),
            all_linked_stack_proofs_passed=all(b['stack_proof']['status']=='PASS' for b in report['builds'].values()),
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
    result=dict(schema='heptakernel.native-ext2-dir-fd-owner-guest-saved.v2',status='FAIL',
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
        assert [r['case']+'-'+r['board'] for r in report['guest_results']]==[c['name']+'-'+b for c in cases for b in ('pc','q35')]
        for case in cases:
            built=report['builds'][case['name']]
            verify_case_build(built,case,report['objects'])
            for board in ('pc','q35'):
                directory=original.parent/'guests'/(case['name']+'-'+board)
                row=json.loads((directory/'report.json').read_bytes())
                assert row==report['guest_results'][len(observations)] and row['status']=='PASS'
                assert row['guest_process_started'] is True and row['guest_return_code']==33 and not row['timed_out']
                assert (directory/'debug.log').read_bytes()==b'EXT2DIRFD_PASS\n'
                assert (directory/'filesystem.ext2').read_bytes()==case['image']
                observed=support.observe((directory/'trace.bin').read_bytes(),case,built['binding'],Path(built['linked']['path']).read_bytes())
                assert observed==row['observation'];observations.append(observed)
        first=cases[0]
        controls=observer_controls(output/'observer-controls',first,report['builds'][first['name']],
            (original.parent/'guests'/(first['name']+'-pc')/'trace.bin').read_bytes())
        assert controls==report['observer_controls']
        assert execution_counts(original.parent)=={k:report[k] for k in execution_counts(original.parent)}
        assert (report['actual_subject_compilations'],report['actual_core_gate_compilations'],report['actual_guest_executions'])==(12,1,12)
        assert original.read_bytes()==before and manifest(original.parent)==report['artifacts']
        verify_sources(report)
        result.update(status='PASS',original_qualified_guests_reobserved=len(observations),
            original_full_walk_records_reobserved=sum(o['full_walk_records'] for o in observations),
            all_original_lifecycle40_guests_reobserved=sum(o['preserved_lifecycle40'] for o in observations),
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
