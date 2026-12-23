#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute fully mapped whole-call directory cases in isolated read-only PC/Q35 VMs."""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time
if not __debug__ or sys.flags.optimize:
    raise SystemExit('Functional qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'tools')]
import ext2_dir_whole_call_guest_support as build
import ext2_dir_whole_call_guest_observer as observer
import ext2_dir_whole_call_guest_stack as stack_review
identity, sha, write = build.identity, build.sha, build.write_json
SCHEMA = 'heptakernel.directory-whole-call-guest.v1'


def source_paths():
    return sorted(set(build.source_paths()) | set(stack_review.source_paths()) | {Path(__file__).resolve(),
        Path(observer.__file__).resolve(), Path(stack_review.__file__).resolve(),
        ROOT/'tools/ext2_dir_whole_call_guest.mk'})


def freeze_sources(output):
    rows = {}
    for path in source_paths():
        relative = path.relative_to(ROOT).as_posix()
        raw = path.read_bytes(); target = output/'inputs'/relative
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
        rows[relative] = identity(path)
        assert target.read_bytes() == path.read_bytes() == raw
    return rows


def verify_sources(report):
    assert set(report['sources']) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for relative, row in report['sources'].items():
        assert identity(ROOT/relative) == row
        assert (Path(report['output'])/'inputs'/relative).read_bytes() == (ROOT/relative).read_bytes()


def verify_build(built, case, graph):
    build.verify_graph(graph)
    for key in ('observer', 'linked', 'image'):
        assert identity(built[key]['path']) == built[key]
    for row in built['inputs']['input_files'].values():
        assert identity(row['path']) == row
    assert built['image_input'] == dict(bytes=len(case['image']), sha256=sha(case['image']))
    actual = build.executable_binding(graph['objects'], Path(built['linked']['path']).read_bytes(),
        Path(built['image']['path']).read_bytes(), case)
    assert actual == built['binding']


def read_stack_proof(graph, link_report, proof_report):
    """Bind a complete existing proof without decoding or running any code."""
    proof = json.loads(Path(proof_report).read_bytes())
    assert proof['schema'] == 'heptakernel.ext2-dir-whole-call-guest-stack.v1'
    assert proof['status'] == 'PASS'
    assert proof['source'] == identity(stack_review.__file__)
    assert proof['link_report'] == identity(link_report)
    assert proof['unchanged_analyzer'] == identity(stack_review.stack.__file__)
    assert proof['policy'] == identity(stack_review.stack.POLICY)
    snapshot = Path(proof['graph_snapshot']['path'])
    assert identity(snapshot) == proof['graph_snapshot']
    assert snapshot.read_bytes() == json.dumps(graph, sort_keys=True, indent=2).encode()+b'\n'
    assert proof['compiler_invocations'] == proof['native_entries'] == proof['guest_executions'] == 0
    policy = stack_review.stack.load_policy()
    numeric = ('allocation_bytes', 'bottom_guard_bytes', 'assembly_entry_debt',
        'native_stack_peak', 'total_peak_bytes', 'required_bytes',
        'minimum_capacity_multiple', 'additional_reserve_bytes')
    assert all(type(proof[key]) is int and proof[key] >= 0 for key in numeric)
    assert proof['allocation_bytes'] == policy['separate_stack_bytes']['syscall'] == stack_review.STACK_BYTES
    assert proof['bottom_guard_bytes'] == stack_review.BOTTOM_GUARD
    assert proof['assembly_entry_debt'] == stack_review.ENTRY_DEBT
    assert proof['total_peak_bytes'] == proof['native_stack_peak']+proof['assembly_entry_debt']
    assert proof['minimum_capacity_multiple'] == policy['minimum_capacity_multiple']
    assert proof['additional_reserve_bytes'] == policy['additional_reserve_bytes']
    assert proof['required_bytes'] == (proof['total_peak_bytes']*policy['minimum_capacity_multiple']
        +policy['additional_reserve_bytes'])
    assert proof['required_bytes'] <= proof['allocation_bytes']-proof['bottom_guard_bytes']
    linked = json.loads(Path(link_report).read_bytes())
    span = linked['binding']['complete_native_text']
    assert proof['complete_native_text'] == span
    assert proof['images'] == [linked[key] for key in ('linked', 'image')]
    assert all(identity(row['path']) == row for row in proof['images'])
    native = proof['native_text_snapshot']
    assert identity(native['path']) == native
    assert (native['bytes'], native['sha256']) == (span['bytes'], span['sha256'])
    parsed = build.elf(Path(linked['linked']['path']).read_bytes())
    assert Path(native['path']).read_bytes() == build.block.section_bytes_at(parsed, span['address'], span['bytes'])
    assert proof['all_original_relocations_and_loaded_text_bound'] is True
    assert proof['complete_allocated_sections_identical'] is True
    return proof


def isolated_stack_proof(graph_path, graph, link_report, proof_output, command_output):
    """Bound decoder allocation lifetime while preserving the complete proof."""
    command_output.mkdir(parents=True, exist_ok=False)
    build.run_logged(command_output, 'proof', [sys.executable, '-I', '-S', '-B',
        str(Path(stack_review.__file__).resolve()), '--graph-report', str(graph_path),
        '--link-report', str(link_report), '--output', str(proof_output)], timeout=600)
    return read_stack_proof(graph, link_report, proof_output/'report.json')


def qualifications(graph, arguments):
    objects = graph['objects']
    paths = dict(core_compiler=arguments['core_compiler'], qemu=arguments['qemu'],
        qemu_binary=arguments['qemu_binary'],
        views_compiler_dir=str(Path(objects['dirent']['compiler']['path']).parent),
        kernel_compiler_dir=str(Path(objects['snapshot']['compiler']['path']).parent),
        disjoint_compiler_dir=str(Path(objects['owner']['compiler']['path']).parent))
    return build.fd_runner.qualifications(paths)


def command_for(output, board, built, qemu):
    assert board in ('pc', 'q35')
    disk, debug, trace = (output/name for name in ('filesystem.ext2', 'debug.log', 'trace.bin'))
    bus = 'pci.0' if board == 'pc' else 'pcie.0'
    argv = [qemu, '-machine', board, '-accel', 'tcg', '-cpu', 'qemu64', '-smp', '1',
        '-m', '64M', '-nodefaults', '-no-user-config', '-display', 'none',
        '-serial', 'none', '-monitor', 'none', '-nic', 'none', '-no-reboot',
        '-kernel', built['image']['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=str(disk),
            **{'node-name':'image-file', 'read-only':True})),
        '-blockdev', json.dumps(dict(driver='raw', file='image-file',
            **{'node-name':'image', 'read-only':True})),
        '-device', 'virtio-blk-pci-transitional,drive=image,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
        '-chardev', 'file,id=debug,path='+str(debug), '-device', 'isa-debugcon,iobase=0xe9,chardev=debug',
        '-chardev', 'file,id=trace,path='+str(trace), '-device', 'isa-debugcon,iobase=0xea,chardev=trace',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=4']
    assert not any(',' in str(p) for p in (debug, trace))
    return argv


def run_board(output, board, case, built, graph, qemu):
    output.mkdir()
    disk, debug, trace = (output/name for name in ('filesystem.ext2', 'debug.log', 'trace.bin'))
    report = dict(status='FAIL', board=board, case=case['name'], guest_launch_attempted=False,
        guest_process_started=False, guest_return_code=None, timed_out=False,
        readonly_disk=True, networking_enabled=False, injected_providers=False)
    save = lambda: write(output/'report.json', report)
    try:
        verify_build(built, case, graph)
        disk.write_bytes(case['image']); disk.chmod(0o400)
        report['disk'] = identity(disk)
        argv = command_for(output, board, built, qemu)
        command = dict(argv=argv, cwd=str(ROOT), timeout_seconds=600, started_unix=time.time())
        write(output/'qemu.command.json', command)
        report.update(command=command, guest_launch_attempted=True, guest_process_started=None); save()
        stdout, stderr = b'', b''
        try:
            process = subprocess.Popen(argv, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            report['guest_process_started'] = True; save()
            try:
                stdout, stderr = process.communicate(timeout=600)
            except BaseException as error:
                if process.poll() is None: process.kill()
                stdout, stderr = process.communicate()
                report.update(guest_return_code=process.returncode,
                    timed_out=isinstance(error, subprocess.TimeoutExpired))
                raise
            report['guest_return_code'] = process.returncode
        finally:
            (output/'qemu.stdout').write_bytes(stdout); (output/'qemu.stderr').write_bytes(stderr)
            report.update(finished_unix=time.time(), final_disk=identity(disk),
                disk_unchanged=disk.read_bytes() == case['image'])
            for name, path in (('trace', trace), ('debug', debug)):
                if path.exists(): report[name] = identity(path)
            save()
        assert process.returncode == 33, (board, case['name'], process.returncode, stderr)
        assert debug.read_bytes() == b'DIROWNCPY_PASS\n', debug.read_bytes()
        result = observer.observe(trace.read_bytes(), case, built['binding'],
            Path(built['linked']['path']).read_bytes())
        assert report['disk'] == report['final_disk'] and report['disk_unchanged']
        verify_build(built, case, graph)
        report.update(status='PASS', observation=result)
    except BaseException as error:
        report['error'] = repr(error); raise
    finally: save()
    return report


def artifacts(output):
    return {p.relative_to(output).as_posix(): identity(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p != output/'report.json'}


def run(arguments, output):
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), arguments=arguments,
        sources={}, builds={}, guest_results=[], actual_subject_compilations=0,
        actual_core_gate_compilations=0, actual_native_gate_calls=0,
        default_runtime_integrated=False, cpl3_entry_qualified=False,
        full_linux_acceptance='HOLD', injected_provider_controls_executed=0)
    save = lambda: write(output/'report.json', report)
    save()
    try:
        graph_path = Path(arguments['graph_report'])
        graph = json.loads(graph_path.read_bytes())
        build.verify_graph(graph)
        report.update(graph_report=identity(graph_path), graph_original_compilations=24,
            qualifications=qualifications(graph, arguments),
            qemu_qualification=build.fd_runner.qemu_qualification(arguments['qemu'], arguments['qemu_binary']),
            sources=freeze_sources(output))
        selected = [c for c in observer.cases() if not arguments['cases'] or c['name'] in arguments['cases']]
        assert selected and (not arguments['cases'] or {c['name'] for c in selected} == set(arguments['cases']))
        report['cases'] = [dict(name=c['name'], image= dict(bytes=len(c['image']),sha256=sha(c['image'])),
            input_transactions=len(c['frames']), fixture_receipt=c['fixture_receipt'],
            preflight=observer.preflight(c)) for c in selected]
        save()
        gate_library, gate, gate_report = build.common.make_gate(Path(arguments['core_compiler']), output/'gate')
        report.update(gate=gate_report, actual_core_gate_compilations=1); save()
        report['admission'] = build.admit_ordinary(output/'admission', graph, gate)
        report['actual_native_gate_calls'] = 1; save()
        (output/'builds').mkdir(); (output/'guests').mkdir(); (output/'stack').mkdir()
        for case in selected:
            verify_sources(report)
            built = build.link_case(output/'builds'/case['name'], case, graph)
            proof = isolated_stack_proof(graph_path, graph,
                output/'builds'/case['name']/'report.json', output/'stack'/case['name'],
                output/'stack-commands'/case['name'])
            assert proof['status'] == 'PASS'
            report['builds'][case['name']] = built; save()
            with ThreadPoolExecutor(max_workers=len(arguments['boards'])) as executor:
                jobs = [executor.submit(run_board, output/'guests'/(case['name']+'-'+board),
                    board, case, built, graph, arguments['qemu']) for board in arguments['boards']]
                errors = []
                for future in jobs:
                    try: future.result()
                    except BaseException as error: errors.append(error)
            report['guest_results'] = [json.loads(p.read_bytes()) for p in sorted((output/'guests').glob('*/report.json'))]
            save()
            if errors: raise errors[0]
            verify_sources(report)
            print(json.dumps(dict(case=case['name'], boards=arguments['boards'], status='PASS')), flush=True)
        assert len(report['guest_results']) == len(selected)*len(arguments['boards'])
        assert all(r['status'] == 'PASS' for r in report['guest_results'])
        report.update(status='PASS', normal_functional_scope_qualified=True,
            complete_whole_call_matrix_qualified=len(selected)==len(observer.cases()) and set(arguments['boards'])=={'pc','q35'})
    except BaseException as error:
        report['error'] = repr(error); raise
    finally:
        gate_command, gate_status = output/'gate/gate.compile.command.json', output/'gate/gate.compile.status.json'
        if gate_command.exists():
            launched = json.loads(gate_status.read_bytes())['process_started'] if gate_status.exists() else None
            report['actual_core_gate_compilations'] = 1 if launched is True else 0 if launched is False else None
        gate_receipt = output/'admission/gate-call.json'
        if gate_receipt.exists():
            report['actual_native_gate_calls'] = json.loads(gate_receipt.read_bytes())['actual_native_gate_calls']
        if (output/'guests').exists():
            report['guest_results'] = [json.loads(p.read_bytes()) for p in sorted((output/'guests').glob('*/report.json'))]
        report['actual_guest_executions'] = sum(r.get('guest_process_started') is True for r in report['guest_results'])
        successful = [r['observation'] for r in report['guest_results'] if r['status'] == 'PASS']
        report['qualified_guest_executions'] = len(successful)
        report['qualified_native_returns'] = sum(r['native_returns'] for r in successful)
        report['qualified_native_sector_reads'] = sum(r['native_sector_reads'] for r in successful)
        report['artifacts'] = artifacts(output)
        save()
    return report


def saved_verify(path, output):
    original = identity(path); report = json.loads(Path(path).read_bytes())
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    verify_sources(report)
    assert artifacts(Path(report['output'])) == report['artifacts']
    assert identity(report['graph_report']['path']) == report['graph_report']
    graph = json.loads(Path(report['graph_report']['path']).read_bytes()); build.verify_graph(graph)
    args = report['arguments']
    assert qualifications(graph, args) == report['qualifications']
    assert build.fd_runner.qemu_qualification(args['qemu'], args['qemu_binary']) == report['qemu_qualification']
    cases = {c['name']:c for c in observer.cases()}
    selected = set(args['cases']) if args['cases'] else set(cases)
    assert selected and selected <= set(cases)
    boards = args['boards']
    assert boards and len(boards) == len(set(boards)) and set(boards) <= {'pc', 'q35'}
    expected_pairs = {(name, board) for name in selected for board in boards}
    seen_pairs = [(row['case'], row['board']) for row in report['guest_results']]
    assert len(seen_pairs) == len(expected_pairs) and set(seen_pairs) == expected_pairs
    assert set(report['builds']) == selected
    assert {c['name'] for c in report['cases']} == selected and len(report['cases']) == len(selected)
    for row in report['cases']:
        case = cases[row['name']]
        assert row == dict(name=case['name'], image=dict(bytes=len(case['image']),sha256=sha(case['image'])),
            input_transactions=len(case['frames']), fixture_receipt=case['fixture_receipt'],
            preflight=observer.preflight(case))
        link_report = Path(report['output'])/'builds'/case['name']/'report.json'
        assert json.loads(link_report.read_bytes()) == report['builds'][case['name']]
        read_stack_proof(graph, link_report,
            Path(report['output'])/'stack'/case['name']/'report.json')
    verified_returns = verified_sectors = 0
    for row in report['guest_results']:
        assert row['status'] == 'PASS' and row['guest_return_code'] == 33
        case, built = cases[row['case']], report['builds'][row['case']]
        directory = Path(report['output'])/'guests'/(case['name']+'-'+row['board'])
        assert json.loads((directory/'report.json').read_bytes()) == row
        assert row['guest_process_started'] is True and row['guest_launch_attempted'] is True
        assert row['timed_out'] is False and row['readonly_disk'] is True and row['disk_unchanged'] is True
        assert row['networking_enabled'] is False and row['injected_providers'] is False
        command = json.loads((directory/'qemu.command.json').read_bytes())
        assert command == row['command'] and command['cwd'] == str(ROOT) and command['timeout_seconds'] == 600
        assert command['argv'] == command_for(directory, row['board'], built, args['qemu'])
        assert identity(directory/'debug.log') == row['debug']
        assert (directory/'debug.log').read_bytes() == b'DIROWNCPY_PASS\n'
        assert identity(directory/'trace.bin') == row['trace']
        assert identity(directory/'filesystem.ext2') == row['disk']
        verify_build(built, case, graph)
        assert identity(row['disk']['path']) == row['disk'] == row['final_disk']
        assert Path(row['disk']['path']).read_bytes() == case['image']
        actual = observer.observe(Path(row['trace']['path']).read_bytes(), case, built['binding'],
            Path(built['linked']['path']).read_bytes())
        assert actual == row['observation']
        verified_returns += actual['native_returns']; verified_sectors += actual['native_sector_reads']
    assert report['actual_guest_executions'] == report['qualified_guest_executions'] == len(expected_pairs)
    assert report['qualified_native_returns'] == verified_returns
    assert report['qualified_native_sector_reads'] == verified_sectors
    assert report['actual_subject_compilations'] == 0 and report['graph_original_compilations'] == 24
    assert report['actual_core_gate_compilations'] == report['actual_native_gate_calls'] == 1
    assert report['injected_provider_controls_executed'] == 0
    assert report['default_runtime_integrated'] is False and report['cpl3_entry_qualified'] is False
    assert report['full_linux_acceptance'] == 'HOLD' and report['normal_functional_scope_qualified'] is True
    assert report['complete_whole_call_matrix_qualified'] == (len(selected)==len(observer.cases()) and set(boards)=={'pc','q35'})
    verify_sources(report); assert identity(path) == original
    result = dict(schema=SCHEMA+'.saved', status='PASS', original=original,
        checked_guest_records=len(report['guest_results']),
        checked_native_returns=verified_returns,
        actual_compiler_invocations=0, actual_native_gate_calls=0, actual_native_calls=0,
        actual_guest_executions=0, default_runtime_integrated=False, full_linux_acceptance='HOLD')
    write(output/'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('graph-report', 'core-compiler', 'qemu', 'qemu-binary', 'verify-only'):
        parser.add_argument('--'+name, type=Path)
    parser.add_argument('--boards', nargs='+', choices=('pc','q35'), default=['pc','q35'])
    parser.add_argument('--cases', nargs='+')
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(); output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    assert len(set(args.boards)) == len(args.boards)
    if args.verify_only:
        assert not any(getattr(args, n) for n in ('graph_report','core_compiler','qemu','qemu_binary'))
        result = saved_verify(args.verify_only.resolve(), output)
    else:
        names = ('graph_report','core_compiler','qemu','qemu_binary')
        assert all(getattr(args,n) for n in names)
        arguments = {n:str(getattr(args,n).resolve()) for n in names}
        arguments.update(boards=args.boards, cases=args.cases)
        result = run(arguments, output)
    print(json.dumps({k:v for k,v in result.items() if k in ('status','actual_guest_executions',
        'qualified_guest_executions','qualified_native_returns','qualified_native_sector_reads')},sort_keys=True))


if __name__ == '__main__': main()

