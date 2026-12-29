#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual range-CLOEXEC across failed exec and three native HIA publications.

The existing raw-frame reader runs unchanged with the new independent scenario
and continuation labels. Additional complete range records are checked before
being removed from that reader's original stream. Only copied fixtures change.
"""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import types

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT)]
import test_guest_native_raw_file_exec as raw
import vfs_reexec_close_range_scenario_v1 as scenario
from build_guest_open import compile_object, run, sha, symbols, text_section
from vfs_close_range_support import binding as range_binding

SCHEMA = 'heptakernel.native-vfs-reexec-close-range.v1'
SOURCE = 'src/x86_vfs_close_range_syscalls.hepta'
OBSERVER = 'tests/fixtures/vfs_reexec_close_range_observer_v1.inc.S'
ENTRY = 'native_vfs_close_range_syscalls'
CASES = ('ok', *raw.repeat_build.REFUSALS)
CONTROLS = ('range-omits-cloexec', 'second-exec-omits-close')
SIZES = dict(raw.SIZES, E=9152, F=9264)


def write_json(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def reread(record):
    data = Path(record['path']).read_bytes()
    assert len(data) == record['bytes'] and sha(data) == record['sha256'], record['path']
    return data


def frozen():
    names = set(raw.frozen())
    names.update((SOURCE, OBSERVER, 'tests/test_guest_native_vfs_reexec_close_range_v1.py',
        'tests/vfs_reexec_close_range_scenario_v1.py', 'tests/vfs_close_range_support.py',
        'tests/guest_file_reexec_close_range_common_v1.inc.S',
        'tests/guest_file_reexec_close_range_parent_v1.S', 'tests/guest_file_reexec_close_range_child_v1.S'))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    rows = raw.derive(out)
    name = 'arch/x86_64/vfs_guest_open.inc.S'
    path = ROOT / name
    before = path.read_bytes()
    old = b'    cmpq $257, %rax\n    je gopen_open\n'
    added = b'    cmpq $436, %rax\n    je gopen_reexec_range_v1\n'
    include = b'\n#include "../../' + OBSERVER.encode() + b'"\n'
    assert before.count(old) == 1 and before.count(b'\ngopen_open:\n') == 1
    after = before.replace(old, added + old).replace(b'\ngopen_open:\n', include + b'\ngopen_open:\n')
    assert after.replace(added, b'').replace(include, b'') == before
    path.write_bytes(after)
    directory = out / 'range-caller-derivation'
    directory.mkdir()
    (directory / 'original.S').write_bytes(before)
    (directory / 'derived.S').write_bytes(after)
    rows.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
        original=str(directory / 'original.S'), derived=str(directory / 'derived.S'), exact_inverse=True))
    return rows


def programs(refusal):
    prefix = 'guest-file-reexec-close-range'
    linker = Path('build', prefix + '.ld')
    linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    payloads, tables = {}, {}
    for stage in ('child', 'parent'):
        stem = Path('build', prefix + '-' + stage)
        flags = ['-DHEPTAKERNEL_REEXEC_FULL_GPRS=1']
        if refusal:
            flags.append('-DHEPTAKERNEL_REEXEC_REFUSE_' + ('SECOND' if refusal == 2 else 'THIRD') + '=1')
        run('cc', *flags, '-c', '-m64', '-nostdlib', '-fno-pie',
            'tests/guest_file_reexec_close_range_' + stage + '_v1.S', '-o', stem.with_suffix('.o'))
        run('ld', '-T', linker, '-o', stem.with_suffix('.elf'), stem.with_suffix('.o'))
        payloads[stage] = raw.initial.elf_image(text_section(stem.with_suffix('.elf'))[1])
        tables[stage] = symbols(stem.with_suffix('.elf'))
        stem.with_suffix('.bin').write_bytes(payloads[stage])
        site = tables[stage]['rex_syscall_site'] - 0x400000
        assert payloads[stage][site:site + 2] == b'\x0f\x05'
    child_at = tables['parent']['rex_child'] - 0x400000
    assert payloads['parent'][child_at:child_at + len(payloads['child'])] == payloads['child']
    return payloads, tables


def continuation_sites(record):
    sites = {stage: sorted(address for name, address in table.items() if name.startswith('rex_continuation_'))
             for stage, table in record['tables'].items()}
    first = len(scenario.parent_first(b'', record['refusal_generation'] == 2))
    child = len(scenario.child_calls(record['refusal_generation'] == 3))
    final = len(scenario.parent_final())
    assert len(sites['parent']) == first + final and len(sites['child']) == child
    return ([('parent', address, 0) for address in sites['parent'][:first]] +
            [('child', address, 0) for address in sites['child']] +
            [('parent', address, 1) for address in sites['parent'][first:]])


def prepare(case):
    refusal = raw.repeat_build.REFUSALS[case][0] if case in raw.repeat_build.REFUSALS else 0
    payloads, tables = programs(refusal)
    state, sequence = scenario.expected_state(payloads['parent'], payloads['child'], refusal)
    returns = [tables[stage]['rex_syscall_return'] for stage, _, _ in continuation_sites(dict(tables=tables, refusal_generation=refusal))]
    table = dict(exec_bad=tables['parent']['rex_bad'], exec_old_code_probe=tables['parent']['rex_bad'])
    table.update({f'exec_return_{i}': address for i, address in enumerate(returns)})
    sites = [(i, address - 2) for i, address in enumerate(returns)]
    prefix, total = raw.single_build.make_calls(payloads['parent'], table, sites)
    assert prefix == sequence[:len(prefix)] and len(prefix) == 24 and total == len(sequence)
    Path('build/guest-file-exec-program.bin').write_bytes(payloads['parent'])
    Path('build/guest-file-exec-initial-state.bin').write_bytes(raw.initial.encode(raw.initial.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(state)
    return dict(profile='repeat', case=case, payloads=payloads, tables=tables, sites=sites,
        old_calls=len(prefix), calls=total, rows=sequence, refusal_generation=refusal, expected_state=state)


def parse(data):
    at, result = 0, []
    while at < len(data):
        assert at + 9 <= len(data)
        kind, size = chr(data[at]), struct.unpack_from('<Q', data, at + 1)[0]
        assert kind in SIZES and size == SIZES[kind] and at + 9 + size <= len(data), (kind, size, at)
        result.append((kind, data[at + 9:at + 9 + size]))
        at += 9 + size
    return result


def check_records(data, record, prepared):
    rows = parse(data)
    history = scenario.history(prepared['payloads']['parent'], prepared['payloads']['child'], prepared['refusal_generation'])
    index, ranges, saved, pending = -1, [], None, None
    for kind, value in rows:
        if kind == 'A':
            assert pending is None
            index += 1
        if kind == 'B':
            saved = value
        if kind == 'E':
            assert pending is None and history[index]['case'][1] == 436
            assert value[:128] == saved and value[128:] == history[index]['before'], (index, 'range before')
            pending = value
        if kind == 'F':
            assert pending is not None and struct.unpack_from('<2Q', value) == (index + 1, 0)
            assert value[16:144] == saved and value[144:240] == bytes(96)
            assert value[240:] == history[index]['after'], (index, 'range after')
            assert pending[128 + 768:] == value[240 + 768:]
            ranges.append(dict(phase=index, result=0, arguments=list(history[index]['case'][2:5]),
                before_state_sha256=sha(pending[128:]), after_state_sha256=sha(value[240:]),
                saved128_sha256=sha(saved), complete_state_bytes=9024, unchanged_inode_and_exec_pin=True))
            pending = None
    assert pending is None

    def advance(model, item):
        after = scenario.advance(model, item)
        if after is not model:
            model.__dict__.update(after.__dict__)

    context = dict(raw.check_records.__globals__)
    context.update(parse=lambda _: [row for row in rows if row[0] not in ('E', 'F')],
        old_repeat=types.SimpleNamespace(publication=raw.old_repeat.publication, continuation_sites=continuation_sites),
        setter_scenario=types.SimpleNamespace(advance=advance))
    # Preserve the original verifier bytecode. Only the explicitly extended
    # independent scenario, continuation table and prevalidated record stream differ.
    reader = types.FunctionType(raw.check_records.__code__, context, raw.check_records.__name__, raw.check_records.__defaults__)
    result = reader(data, record, prepared)
    assert len(ranges) == 3
    result.update(ranges=ranges,
        new_path_failed_execs=sum(row[1] == 59 and row[6] < 0 for row in prepared['rows'][24:]),
        original_raw_reader_bytecode_unchanged=True, additional_range_bytes_checked_before_filtering=True)
    return result


def link(out, prepared, base, config):
    record = raw.link(out, prepared, base, config)
    table = symbols(record['elf'])
    spans = sorted(record['owned_spans'] + [(table[name], table[name] + size, name) for name, size in (
        ('reexec_range_before', 9152), ('reexec_range_after', 9264), ('reexec_range_reply', 96))])
    assert all(0x100000 <= start < end <= 0x400000 for start, end, _ in spans)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    record.update(range_owned_spans=spans, range_source_binding=range_binding(), default_runtime_adopted=False)
    return record


def execute(args, out, record, prepared, board, control=None):
    stem = record['case'] + '-' + board
    trace, frames, log, error = [out / (stem + suffix) for suffix in ('.trace', '.frames', '.log', '.stderr')]
    argv = [args.qemu, '-accel', 'tcg', '-machine', board, '-cpu', 'max', '-m', '128M', '-display', 'none',
        '-monitor', 'none', '-serial', 'stdio', '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
        '-kernel', record['image'], '-d', 'int', '-D', str(trace), '-debugcon', 'file:' + str(frames), '-global', 'isa-debugcon.iobase=0xe9']
    process = subprocess.run(argv, capture_output=True, timeout=40)
    log.write_bytes(process.stdout)
    error.write_bytes(process.stderr)
    receipt = out / (stem + '.process.json')
    write_json(receipt, dict(command=argv, returncode=process.returncode))
    assert not process.stderr
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    msrs = raw.raw_capture.msr_snapshot({'expected_lstar': symbols(record['elf'])['native_vfs_syscall_dispatch'] + raw.raw_capture.HIGH}, process.stdout.decode())
    result = dict(case=record['case'], board=board, exit_code=process.returncode, msrs=msrs, events=events,
        files={name: identity(path) for name, path in (('trace', trace), ('frames', frames), ('log', log), ('stderr', error), ('process', receipt))})
    if control is None:
        evidence = check_records(frames.read_bytes(), record, prepared)
        assert process.returncode == 45 and lines.count(raw.old_single.SUCCESS) == 1 and not events
        assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == evidence['raw_captures']
        assert lines.count(raw.old_single.PUBLISH) == 3
        assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == sum(row[1] == 59 and row[6] < 0 for row in prepared['rows'])
        result.update(status='PASS', evidence=evidence)
    else:
        try:
            check_records(frames.read_bytes(), record, prepared)
        except AssertionError as failure:
            rejection = str(failure)
        else:
            raise AssertionError('incorrect compiled graph passed')
        assert process.returncode == 35 and raw.old_single.SUCCESS not in lines
        captured = parse(frames.read_bytes())
        if control == 'range-omits-cloexec':
            assert len(events) == 1 and events[0]['vector'] == 6 and events[0]['cpl'] == 3
            assert events[0]['rip'] == prepared['tables']['parent']['rex_bad']
            assert lines.count(raw.old_single.PUBLISH) == 1
            before = next(value for kind, value in captured if kind == 'E')
            after = next(value for kind, value in captured if kind == 'F')
            assert before[128:] == after[240:] and after[144:240] == bytes(96)
            assert rejection == "(31, 'range after')"
        else:
            assert control == 'second-exec-omits-close'
            assert sum(kind == 'X' for kind, _ in captured) == 2
            assert sum(kind == 'E' for kind, _ in captured) == 1
        result.update(status='DETECTED', reader_rejection=rejection, control=control)
    print(record['case'] + '/' + board + ': ' + result['status'], flush=True)
    return result


def linux_reference(payloads, out):
    parent, child = payloads['parent'], payloads['child']
    syscall = C.CDLL(None, use_errno=True).syscall
    syscall.restype = C.c_long
    def call(number, *args):
        C.set_errno(0)
        value = syscall(C.c_long(number), *(C.c_ulonglong(x & raw.U64) for x in args))
        return -C.get_errno() if value == -1 else value
    with tempfile.TemporaryDirectory(prefix='heptakernel-range-exec-') as directory:
        root = Path(directory)
        (root / 'alpha').write_bytes(parent)
        (root / 'beta').write_bytes(b'UVWXYZ')
        for name in ('alpha', 'beta'):
            (root / name).chmod(0o700)
        reader, writer = os.pipe()
        report_fd = call(72, writer, 1030, 64)
        assert report_fd >= 64
        os.close(writer)
        strings = {raw.initial.PATH: C.create_string_buffer(b'alpha'), raw.initial.BETA: C.create_string_buffer(b'beta'), raw.initial.MISSING: C.create_string_buffer(b'alphb')}
        arg = C.create_string_buffer(b'alpha')
        argv = (C.c_void_p * 2)(C.addressof(arg), 0)
        pid = os.fork()
        if pid == 0:
            try:
                os.chdir(directory)
                for fd in range(64):
                    call(3, fd)
                rows = []
                for index, item in enumerate(raw.initial.prefix(parent)):
                    kind, nr, a, b, c, d, expected, payload = item
                    if kind == 'open':
                        actual = call(nr, a, C.addressof(strings[b]), c, d)
                    elif kind == 'pwrite':
                        data = C.create_string_buffer(payload)
                        actual = call(nr, a, C.addressof(data), c, d)
                    elif kind == 'exec':
                        actual = call(nr, C.addressof(strings[a]), -1 if b == -1 else C.addressof(argv), c)
                    else:
                        actual = call(nr, a, b, c, d)
                    assert actual == expected, (index, actual, expected)
                    rows.append(dict(phase=index, syscall=nr, result=actual))
                os.write(report_fd, json.dumps(dict(status='READY_FOR_EXEC', rows=rows)).encode())
                returned = call(59, C.addressof(strings[raw.initial.PATH]), C.addressof(argv), 0)
                raise AssertionError(('exec returned', returned))
            except BaseException as failure:
                os.write(report_fd, ('\nERROR ' + repr(failure)).encode())
                os._exit(111)
        os.close(report_fd)
        chunks = []
        while True:
            chunk = os.read(reader, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        os.close(reader)
        _, status = os.waitpid(pid, 0)
        output = b''.join(chunks)
        (out / 'linux-child.stdout').write_bytes(output)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (status, output)
        assert (root / 'alpha').read_bytes() == parent and (root / 'beta').read_bytes() == child
        observed = json.loads(output)
        assert observed['status'] == 'READY_FOR_EXEC' and len(observed['rows']) == 23
        record = dict(status='PASS', host_release=os.uname().release, pinned_kernel_executed=False,
            identical_elf_sequence=['alpha', 'beta', 'alpha'], exit_status=0,
            parent=identity(out / 'repeat-ok-parent.bin'), child=identity(out / 'repeat-ok-child.bin'),
            prefix_observations=observed['rows'], total_syscalls=68, real_range_syscalls=3,
            new_failed_execs=2, actual_successful_execs=3, raw_child_output=identity(out / 'linux-child.stdout'),
            final_parent_sha256=sha(parent), final_child_sha256=sha(child))
        write_json(out / 'linux-reference.json', record)
        return record


def compiled_control(args, out, base, name):
    records = {key: dict(value) for key, value in base.items()}
    if name == 'range-omits-cloexec':
        source, symbol, compiler = SOURCE, ENTRY, args.compiler
        old, new = b'  mark_one:u64 = const() {"value":1}', b'  mark_one:u64 = const() {"value":0}'
    else:
        source, symbol, compiler = 'src/vfs_exec_image.hepta', 'gexec_image_f0', args.kernel_compiler_dir / 'compiler-rebuilt-2'
        old = b'  published_size:u64 = const() {"value":768}'
        new = b'''  control_generation_at:u64 = const() {"value":40}
  control_generation:u64 = call(published_r,control_generation_at) {"function":"state_at"}
  control_first_generation:u64 = const() {"value":2}
  control_is_first:bool = compare.eq(control_generation,control_first_generation)
  control_complete:u64 = const() {"value":768}
  published_size:u64 = select(control_is_first,control_complete,published_zero)'''
    before = (ROOT / source).read_bytes()
    assert before.count(old) == 1
    changed = before.replace(old, new)
    path = out / (name + '.hepta')
    path.write_bytes(changed)
    _, meta = compile_object(str(compiler), name, changed, 'f0', symbol, 'range-exec-control')
    meta.update(source=str(path), compiler_sha256=sha(compiler.read_bytes()))
    assert meta['native_text_sha256'] != base[symbol]['native_text_sha256']
    records[symbol] = meta
    return records, dict(name=name, original_source=source, original_sha256=sha(before), changed=identity(path),
        original_text_sha256=base[symbol]['native_text_sha256'], changed_text_sha256=meta['native_text_sha256'])


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path('build').mkdir(exist_ok=True)
    report = dict(schema=SCHEMA, status='FAIL', workspace=str(ROOT), inputs=frozen(), builds=[], observations=[],
        controls=[], independent_models={}, full_linux_acceptance='HOLD', default_runtime_adopted=False,
        all_target_code_hia=False, range_and_exec_owners_unchanged=True)
    try:
        report['toolchains'] = dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir), capture=raw.raw_capture.validate_capture(args.capture_compiler_dir))
        report['execution_tools'] = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report['original_guard_refusal'] = raw.guard_refusal(out)
        report['fixture_derivations'] = derive(out)
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config = raw.compile_base(args)
        _, meta = compile_object(str(args.compiler), ENTRY, (ROOT / SOURCE).read_bytes(), 'f0', ENTRY, 'range-exec')
        meta.update(source=SOURCE, compiler_sha256=sha(args.compiler.read_bytes()))
        base[ENTRY] = meta
        report['native_entry'] = config
        for case in CASES:
            prepared = prepare(case)
            history = scenario.history(prepared['payloads']['parent'], prepared['payloads']['child'], prepared['refusal_generation'])
            path = out / (case + '-independent-history.bin')
            path.write_bytes(b''.join(row['before'] + row['after'] for row in history))
            report['independent_models'][case] = dict(file=identity(path), calls=len(history), state_bytes=9024, generated_before_guest_execution=True)
            record = link(out, prepared, base, config)
            report['builds'].append(record)
            for board in ('pc', 'q35'):
                report['observations'].append(execute(args, out, record, prepared, board))
            if case == 'ok':
                report['linux_reference'] = linux_reference(prepared['payloads'], out)
            write_json(out / 'report.json', report)
        for name in CONTROLS:
            selected, mutation = compiled_control(args, out, base, name)
            prepared = prepare(name)
            record = link(out, prepared, selected, config)
            observations = [execute(args, out, record, prepared, board, name) for board in ('pc', 'q35')]
            report['controls'].append(dict(mutation=mutation, build=record, observations=observations))
            write_json(out / 'report.json', report)
        altered = {row['path']: row['after_sha256'] for row in report['fixture_derivations']}
        for name, digest in report['inputs'].items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert report['execution_tools'] == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(status='PASS', all_inputs_reread=True, positive_guest_runs=len(report['observations']),
            compiled_control_guests=sum(len(row['observations']) for row in report['controls']),
            successful_exec_publications=sum(len(row['evidence']['publications']) for row in report['observations']),
            native_range_calls=sum(len(row['evidence']['ranges']) for row in report['observations']),
            raw_captures=sum(row['evidence']['raw_captures'] for row in report['observations']),
            selected_returns=sum(row['evidence']['selected_returns'] for row in report['observations']),
            new_path_failed_execs=sum(row['evidence']['new_path_failed_execs'] for row in report['observations']))
    except BaseException as failure:
        report['failure'] = dict(type=type(failure).__name__, detail=str(failure))
        raise
    finally:
        write_json(out / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    for name in ('compiler', 'kernel_compiler_dir', 'capture_compiler_dir', 'qemu_binary', 'output'):
        setattr(args, name, getattr(args, name).resolve())
    args.qemu = str(Path(args.qemu).resolve())
    if args.workspace_worker:
        result = worker(args)
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        workspace = args.output / 'workspace'
        workspace.mkdir()
        inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items():
            target = workspace / name
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            assert sha(target.read_bytes()) == digest, name
        argv = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_vfs_reexec_close_range_v1.py'), '--workspace-worker']
        for name in ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir', 'qemu', 'qemu-binary'):
            argv.extend(('--' + name, str(getattr(args, name.replace('-', '_')))))
        argv.extend(('--output', str(args.output / 'run')))
        completed = subprocess.run(argv, cwd=workspace)
        result = json.loads((args.output / 'run/report.json').read_bytes())
        assert result['inputs'] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ('live source changed', name)
        result.update(worker_exit=completed.returncode, live_inputs_reread=True)
        write_json(args.output / 'report.json', result)
        assert completed.returncode == 0 and result['status'] == 'PASS'
    print(json.dumps({key: result[key] for key in ('status', 'positive_guest_runs', 'compiled_control_guests', 'raw_captures', 'native_range_calls')}))


if __name__ == '__main__':
    main()
