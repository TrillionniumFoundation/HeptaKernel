#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Linux low32 snapshot -> unchanged mixed file-exec guest."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools'), str(ROOT)]
import test_guest_native_raw_file_exec as raw
import test_x86_linux_vfs_entry_snapshot as host
from hia_object_snapshot import sealed_objects, verify_originals
from build_guest_open import compile_object, run, sha, symbols, text_section

SOURCE = 'src/x86_linux_vfs_entry_snapshot.hepta'
EXPORT = 'native_linux_vfs_entry_snapshot'
PREFIX_HIGH = 0x13579bdf00000000
SUFFIX_HIGH = 0x8000000000000000
LEFT = 0xd739a02c65b8e14f
RIGHT = 0x8ac6f1037d4259be
U64, RAW, SAVED = raw.U64, raw.RAW, raw.SAVED
SIZES = dict(raw.SIZES, N=64)


def frozen():
    names = set(raw.frozen())
    names.update((SOURCE, 'tests/test_guest_native_linux_vfs_entry.py',
                  'tests/test_x86_linux_vfs_entry_snapshot.py', 'tools/linux_vfs_entry.mk',
                  'tools/hia_object_snapshot.py'))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_file() and path.is_relative_to(ROOT):
                names.add(str(path.relative_to(ROOT)))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    """Exact fixture-only edits inside the copied workspace; old profile intact."""
    records = raw.derive(out)
    def change(name, old, new):
        path = ROOT / name
        before = path.read_bytes()
        assert before.count(old) == 1, (name, old)
        after = before.replace(old, new)
        path.write_bytes(after)
        directory = out / 'entry-derivations' / str(len(records))
        directory.mkdir(parents=True)
        original, derived = directory / Path(name).name, directory / ('derived-' + Path(name).name)
        original.write_bytes(before)
        derived.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(original), derived=str(derived), old=old.decode(), new=new.decode()))

    old = b'''    leaq gopen_capture_request(%rip), %rdi
    movl $16, %esi
    leaq gopen_saved(%rip), %rdx
    movl $128, %ecx
    movq gopen_capture_frame(%rip), %r8
    movl $160, %r9d
    call native_vfs_syscall_frame
    testl %eax, %eax
'''
    new = b'''    /* Observe the saved128 canaries immediately around the native call. */
    movq gopen_phase(%rip), %rax
    incq %rax
    movq %rax, linux_entry_guard_record(%rip)
    leaq gopen_saved(%rip), %rax
    movq %rax, linux_entry_guard_record+8(%rip)
    movq linux_entry_left(%rip), %rax
    movq %rax, linux_entry_guard_record+16(%rip)
    movq linux_entry_right(%rip), %rax
    movq %rax, linux_entry_guard_record+24(%rip)
    movq gopen_capture_frame(%rip), %rdi
    movl $160, %esi
    leaq gopen_saved(%rip), %rdx
    movl $128, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    call native_linux_vfs_entry_snapshot
    movl %eax, %eax
    movq %rax, linux_entry_guard_record+48(%rip)
    movq linux_entry_left(%rip), %rax
    movq %rax, linux_entry_guard_record+32(%rip)
    movq linux_entry_right(%rip), %rax
    movq %rax, linux_entry_guard_record+40(%rip)
    movb $'N', %al
    leaq linux_entry_guard_record(%rip), %rdi
    movl $64, %esi
    call gopen_capture_emit
    cmpq $0, linux_entry_guard_record+48(%rip)
'''
    change(raw.FIXTURE, old, new)
    change('arch/x86_64/vfs_guest_open.inc.S',
           b'gopen_saved: .zero 120\n#ifdef HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE\n    .zero 8                  /* native adapter\'s captured user RSP */\n#endif\n',
           f'''linux_entry_left: .quad {LEFT}
gopen_saved: .zero 128
linux_entry_right: .quad {RIGHT}
linux_entry_guard_record: .zero 64
'''.encode())
    change('arch/x86_64/vfs_guest_file_exec_user.inc.S', b'    movl $\\nr, %eax\n',
           f'    movabsq $({PREFIX_HIGH} | \\nr), %rax\n'.encode())
    change('tests/guest_file_exec_program.S', b'    movl $\\nr, %eax\n',
           f'    movabsq $({SUFFIX_HIGH} | \\nr), %rax\n'.encode())
    return records


def compile_base(args):
    records, config = raw.compile_base(args)
    del records['native_vfs_syscall_frame']
    _, metadata = compile_object(str(args.compiler), EXPORT, (ROOT / SOURCE).read_bytes(),
                                 'f0', EXPORT, 'linux-vfs-entry')
    metadata.update(source=SOURCE, compiler_sha256=sha(args.compiler.read_bytes()))
    records[EXPORT] = metadata
    return records, config


def link(out, prepared, base, config):
    """Use the raw harness with all boot/native link inputs sealed and bound."""
    original_run = raw.run
    sealed_record = {}
    def sealed_run(*arguments):
        if str(arguments[0]) != 'ld':
            return original_run(*arguments)
        objects = [Path(item) for item in arguments if str(item).endswith('.o')]
        assert len(objects) == len(base) + 1 and objects[0].name.endswith('-boot.o')
        expected = [sha(objects[0].read_bytes()), *(item['object_sha256'] for item in base.values())]
        with sealed_objects(objects, expected_sha256=expected) as sealed:
            replacements = dict(zip(map(str, objects), map(str, sealed['paths'])))
            command = [replacements.get(str(item), str(item)) for item in arguments]
            subprocess.run(command, pass_fds=sealed['descriptors'], check=True)
            verify_originals(objects, sealed['payloads'])
            sealed_record.update(objects=len(objects), object_sha256=sealed['sha256'],
                                 linux_memfd_seals=sealed['seals'], compiler_outputs_bound=True,
                                 immutable_link_inputs=True, boot_object_sha256=expected[0])
    raw.run = sealed_run
    try:
        result = raw.link(out, prepared, base, config)
    finally:
        raw.run = original_run
    assert sealed_record
    table = symbols(result['elf'])
    assert 'native_vfs_syscall_frame' not in table and EXPORT in table
    assert table['linux_entry_left'] + 8 == table['gopen_saved']
    assert table['gopen_saved'] + 128 == table['linux_entry_right']
    additional = [(table[name], table[name] + size, name) for name, size in
                  (('linux_entry_left', 8), ('linux_entry_right', 8), ('linux_entry_guard_record', 64))]
    spans = sorted(result['owned_spans'] + additional)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    result.update(sealed_link=sealed_record, owned_spans=spans, source_entry=SOURCE,
                  linux_number_snapshot_only_adapter=True)
    return result


def parse(data):
    at, rows = 0, []
    while at < len(data):
        assert at + 9 <= len(data)
        kind, length = chr(data[at]), struct.unpack_from('<Q', data, at + 1)[0]
        assert kind in SIZES and length == SIZES[kind] and at + 9 + length <= len(data), (kind, length, at)
        rows.append((kind, data[at + 9:at + 9 + length]))
        at += 9 + length
    return rows


def check_records(data, record, prepared, control=None):
    rows, table, sequence = parse(data), symbols(record['elf']), prepared['rows']
    assert rows[0] == ('G', struct.pack('<3Q', 0, 0, table['gopen_capture_descriptor']))
    at, calls, publications, scalar, lifecycle = 1, [], [], [], []
    model, selected_start, witnesses, final = raw.initial.Model(), None, 0, None
    for index, item in enumerate(sequence):
        if at == len(rows):
            break
        kind, nr, a, b, c, d, wanted, _ = item
        assert [row[0] for row in rows[at:at + 2]] == ['A', 'H']
        original, context = rows[at][1], struct.unpack('<7Q', rows[at + 1][1])
        at += 2
        old_image = index < prepared['old_calls']
        rip = (0x400000 + table['gopen_return_' + str(index)] - table['gopen_user_start']) if old_image else \
              prepared['tables']['parent']['exec_return_' + str(index - prepared['old_calls'])]
        raw_number = (PREFIX_HIGH if old_image else SUFFIX_HIGH) | nr
        regs = dict(raw.raw_capture.SEEDS, rax=raw_number, rdi=a, rsi=b, rdx=c, r10=d,
                    rcx=rip, r11=0x202, rip=rip, flags=0x202, rsp=0x602000, cs=0x43, ss=0x3b)
        expected_raw = struct.pack('<20Q', *(regs[name] & U64 for name in RAW))
        assert original == expected_raw, (index, 'complete raw capture')
        assert context[:3] == (index + 1, table['stack_top'] - 160, table['stack_top'] - 224)
        assert context[3] & 0x600 == 0 and context[4:] == (table['gopen_capture_descriptor'], 0, table['stack_top'])
        if selected_start is not None:
            assert rows[at] == ('U', selected_start + struct.pack('<2Q', 0, 0x45584543534e4150)), (index, 'actual CPL3 exec entry')
            at += 1
            witnesses += 1
        assert rows[at] == ('N', struct.pack('<8Q', index + 1, table['gopen_saved'], LEFT, RIGHT, LEFT, RIGHT, 0, 0))
        at += 1
        target = bool(control and index == prepared['old_calls'])
        saved_number = control['saved_number'] if target else nr
        expected_regs = dict(regs, rax=saved_number)
        saved = struct.pack('<16Q', *(expected_regs[name] & U64 for name in SAVED))
        assert rows[at] == ('B', saved), (index, 'complete canonical saved128')
        at += 1
        observed_result = -38 if target else wanted
        if nr in (3, 32, 8, 72) and not target:
            label = 'L' if nr in (3, 32) else 'S'
            assert rows[at] == (label, struct.pack('<3Q', index + 1, 0, wanted & U64) + bytes(88)), index
            (lifecycle if label == 'L' else scalar).append(dict(phase=index + 1, syscall=nr, result=wanted))
            at += 1
        success = nr == 59 and wanted == 0
        if success:
            model, publication = raw.old_single.publication(rows, at, model, prepared['payloads']['parent'], table, 'ok')
            at += 4
            publication['call_sequence'] = index
            publications.append(publication)
            new_rip, new_rsp = publication['receipt_header'][6:8]
            assert new_rsp >= 0x601800 + 176
        else:
            new_rip, new_rsp = rip, 0x602000
            raw.setter_scenario.advance(model, item)
        call = dict(sequence=index, syscall=nr, raw_number=raw_number, saved_number=saved_number,
                    expected_result=wanted, result=observed_result, successful_exec=success,
                    raw_sha256=sha(original), saved_sha256=sha(saved), context=context,
                    snapshot_status=0, immediate_saved_canaries_checked=True)
        if nr == 60:
            assert not control and wanted == 0 and rows[at] == ('O', original)
            assert rows[at + 1] == ('Z', prepared['expected_state'])
            final = rows[at + 1][1]
            at += 2
            calls.append(call)
            assert at == len(rows)
            break
        assert [row[0] for row in rows[at:at + 5]] == ['O', 'C', 'V', 'R', 'K']
        assert rows[at] == ('O', expected_raw), (index, 'original raw modified after dispatch')
        return_saved = bytearray(saved)
        if success:
            struct.pack_into('<2Q', return_saved, 104, new_rip, 0x202)
        query = struct.pack('<2Q', observed_result & U64, new_rsp)
        assert rows[at + 1] == ('C', query) and rows[at + 2] == ('V', bytes(return_saved))
        # Build the entire selected frame independently, from named input registers.
        selected_regs = dict(regs, rax=observed_result & U64, rcx=new_rip, r11=0x202,
                             rip=new_rip, flags=0x202, rsp=new_rsp, cs=0x43, ss=0x3b)
        selected = struct.pack('<20Q', *(selected_regs[name] & U64 for name in RAW))
        assert rows[at + 3] == ('R', selected), (index, 'complete selected frame/full64 RAX/RCX-R11')
        assert rows[at + 4] == ('K', struct.pack('<4Q', table['gopen_exec_selected_frame'],
                                                table['gopen_capture_descriptor'], 0, table['stack_top']))
        call.update(selected_frame_sha256=sha(selected), selected_frame=list(struct.unpack('<20Q', selected)),
                    selected_frame_distinct=True, full_u64_result_checked=True)
        if success:
            selected_start = selected
        at += 5
        calls.append(call)
    assert at == len(rows)
    assert len(publications) == 1
    if control:
        assert len(calls) == prepared['old_calls'] + 1 and witnesses == 1 and final is None
        assert calls[-1]['result'] == -38 and calls[-1]['expected_result'] == -9
    else:
        assert len(calls) == len(sequence) and final == prepared['expected_state']
        assert witnesses == len(sequence) - prepared['old_calls']
    return dict(calls=calls, raw_captures=len(calls), selected_returns=sum('selected_frame' in row for row in calls),
                publications=publications, scalar_calls=scalar, lifecycle_calls=lifecycle,
                actual_cpl3_entry_witnesses=witnesses, final_state_sha256=sha(final) if final else None,
                original_capture_bytes_unchanged=True, all_numbers_have_nonzero_high32=True,
                exact_immediate_guard_records=len(calls), terminal_exit_without_return=final is not None,
                supported_numbers=sorted(set(row['syscall'] for row in calls)))


def observe(args, out, record, prepared, board, control=None):
    stem = record['case'] + '-' + board
    trace, frames, log = (out / (stem + suffix) for suffix in ('.trace', '.frames', '.log'))
    command = [args.qemu, '-accel', 'tcg', '-machine', board, '-cpu', 'max', '-m', '128M',
               '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
               '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', record['image'],
               '-d', 'int', '-D', str(trace), '-debugcon', 'file:' + str(frames),
               '-global', 'isa-debugcon.iobase=0xe9']
    process = subprocess.run(command, capture_output=True, timeout=30)
    log.write_bytes(process.stdout)
    (out / (stem + '.stderr')).write_bytes(process.stderr)
    (out / (stem + '.process.json')).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2) + '\n')
    assert not process.stderr, process.stderr
    evidence = check_records(frames.read_bytes(), record, prepared, control)
    lines, events = process.stdout.splitlines(), raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == evidence['raw_captures']
    assert lines.count(raw.old_single.PUBLISH) == 1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == sum(
        row[1] == 59 and row[6] < 0 for row in prepared['rows'][:evidence['raw_captures']])
    if control:
        assert process.returncode == 35 and len(events) == 1, (stem, process.returncode, events)
        event = events[0]
        assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'], event['ss'], event['rsp']) == \
               (6, 0, 3, 0x43, prepared['tables']['parent']['exec_bad'], 0x3b, 0x602000)
        selected = evidence['calls'][-1]['selected_frame']
        assert [event['registers'][name] for name in RAW[:15]] == selected[:15]
        assert re.search(r'GS =0000 0000000000000000\b', trace.read_text().split('v=06 e=')[-1])
    else:
        assert process.returncode == 45 and lines.count(raw.old_single.SUCCESS) == 1 and not events, (stem, process.returncode, events)
    table = symbols(record['elf'])
    msrs = raw.raw_capture.msr_snapshot({'expected_lstar': table['native_vfs_syscall_dispatch'] + raw.raw_capture.HIGH}, process.stdout.decode())
    assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
    assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
    return dict(case=record['case'], board=board, status='DETECTED' if control else 'PASS',
                exit_code=process.returncode, evidence=evidence, events=events, msrs=msrs,
                frames_sha256=sha(frames.read_bytes()), trace_sha256=sha(trace.read_bytes()),
                log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def control_source(source, kind):
    old = b'  result:u64 = bit.or(low,high)\n  ret(result)'
    bad = 'raw_value' if kind == 'suffix-preserve-high32' else 'all_high'
    new = f'''  canonical:u64 = bit.or(low,high)
  raw_high:u64 = bit.and(raw_value,high_mask)
  suffix_tag:u64 = const() {{"value":{SUFFIX_HIGH}}}
  suffix_hit:bool = compare.eq(raw_high,suffix_tag)
  all_high:u64 = bit.or(low,high_mask)
  result:u64 = select(suffix_hit,{bad},canonical)
  ret(result)'''.encode()
    assert source.count(old) == 1
    return source.replace(old, new)


def verify_control_return(out, metadata, saved_number):
    path = out / (Path(metadata['object']).stem + '.so')
    run('ld', '-shared', '-Bsymbolic', '-z', 'noexecstack', '-o', path, metadata['object'])
    assert text_section(metadata['object'])[1] == text_section(path)[1]
    library = C.CDLL(str(path))
    function = getattr(library, EXPORT)
    function.argtypes = [C.c_void_p, C.c_size_t] * 3
    function.restype = C.c_uint32
    observations = []
    for high in (PREFIX_HIGH, SUFFIX_HIGH):
        input_frame = host.changed(host.frame(), 'rax', high | 72)
        actual = host.invoke(function, input_frame, host.SENTINEL, b'')
        expected = host.model(input_frame, host.SENTINEL)
        assert actual[0] == 0 and actual[1] == input_frame and actual[3] == b''
        if high == PREFIX_HIGH:
            assert actual == expected
        else:
            assert actual != expected and int.from_bytes(actual[2][:8], 'little') == saved_number
            assert actual[2][8:] == expected[2][8:]
        observations.append(dict(raw_number=high | 72, actual_saved_hex=actual[2].hex(),
                                 canonical_saved_hex=expected[2].hex(), returned_status=actual[0]))
    return dict(normal_native_return=True, text_sha256=sha(text_section(path)[1]), observations=observations)


def linux_reference(image, path):
    """The identical high32 ELF; old-program raw calls also use nonzero high32."""
    factory = raw.setter_exec.raw_syscall
    def high_factory():
        syscall = factory()
        def high_call(number, *arguments):
            assert number in (3, 8, 18, 32, 59, 72, 77, 257)
            return syscall(PREFIX_HIGH | number, *arguments)
        return high_call
    raw.setter_exec.raw_syscall = high_factory
    try:
        result = raw.setter_exec.linux_reference(image, path)
    finally:
        raw.setter_exec.raw_syscall = factory
    result.update(prefix_high32=PREFIX_HIGH >> 32, identical_elf_high32=SUFFIX_HIGH >> 32,
                  matching_raw_prefix_calls_use_nonzero_high32=True)
    path.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    return result


def worker(args):
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    identities = dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
                      capture=raw.raw_capture.validate_capture(args.capture_compiler_dir),
                      core=sha(args.compiler.read_bytes()))
    execution = raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
    report = dict(schema='heptakernel.native-linux-vfs-entry-guest.v1', status='FAIL', inputs=inputs,
                  toolchains=identities, execution_tools=execution, builds=[], observations=[], controls=[],
                  full_linux_acceptance='HOLD', all_target_code_hia=False, new_syscall_implementations=0)
    try:
        report['original_guard_refusal'] = raw.guard_refusal(out)
        derivations = derive(out)
        report['fixture_derivations'] = derivations
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config = compile_base(args)
        report['native_entry'] = config
        prepared = raw.prepare_case('single', 'ok')
        record = link(out, prepared, base, config)
        report['builds'].append(record)
        for board in ('pc', 'q35'):
            report['observations'].append(observe(args, out, record, prepared, board))
            print('linux-vfs-entry/' + board + ': complete high32 raw/saved/return/file-exec PASS', flush=True)
        report['linux_reference'] = linux_reference(prepared['payloads']['parent'], out / 'linux-reference.json')
        source = (ROOT / SOURCE).read_bytes()
        for kind in ('suffix-preserve-high32', 'suffix-ones-extend'):
            altered = control_source(source, kind)
            source_path = out / (kind + '.hepta')
            source_path.write_bytes(altered)
            _, metadata = compile_object(str(args.compiler), kind, altered, 'f0', EXPORT, 'linux-vfs-entry-control')
            metadata.update(source=str(source_path), compiler_sha256=sha(args.compiler.read_bytes()))
            assert metadata['native_text_sha256'] != base[EXPORT]['native_text_sha256']
            saved_number = SUFFIX_HIGH | 72 if kind == 'suffix-preserve-high32' else 0xffffffff00000048
            normal_return = verify_control_return(out, metadata, saved_number)
            controlled_base = dict(base, **{EXPORT: metadata})
            prepared = raw.prepare_case('single', kind)
            record = link(out, prepared, controlled_base, config)
            spec = dict(saved_number=saved_number, expected_result=-9, actual_result=-38,
                        trigger_call=prepared['old_calls'], publications_before_divergence=1)
            runs = [observe(args, out, record, prepared, board, spec) for board in ('pc', 'q35')]
            report['controls'].append(dict(case=kind, specification=spec, host=normal_return,
                                           build=record, runs=runs, status='DETECTED'))
            print(kind + ': normal native return, real exec then exact CPL3 result-mismatch UD2 on PC/Q35', flush=True)
        changed = {row['path']: row['after_sha256'] for row in derivations}
        assert inputs.keys() == frozen().keys()
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == changed.get(name, digest), name
        assert identities == dict(kernel=raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
                                  capture=raw.raw_capture.validate_capture(args.capture_compiler_dir),
                                  core=sha(args.compiler.read_bytes()))
        assert execution == raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(status='PASS', guest_runs=6, all_inputs_reread=True)
    except Exception as error:
        report['error'] = repr(error)
        raise
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    args.compiler = args.compiler.resolve()
    args.kernel_compiler_dir = args.kernel_compiler_dir.resolve()
    args.capture_compiler_dir = args.capture_compiler_dir.resolve()
    if args.workspace_worker:
        report = worker(args)
    else:
        out = args.output.resolve()
        out.mkdir(parents=True, exist_ok=False)
        workspace = out / 'workspace'
        workspace.mkdir()
        inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        command = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_linux_vfs_entry.py'),
                   '--workspace-worker', '--compiler', str(args.compiler), '--kernel-compiler-dir', str(args.kernel_compiler_dir),
                   '--capture-compiler-dir', str(args.capture_compiler_dir), '--qemu', args.qemu, '--output', str(out / 'run')]
        if args.qemu_binary:
            command += ['--qemu-binary', str(args.qemu_binary.resolve())]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / 'run/report.json').read_text())
        assert report['inputs'] == inputs
        assert frozen() == inputs
        report.update(isolated_workspace=str(workspace), worker_exit=process.returncode, live_inputs_reread=True)
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    print(json.dumps({key: report[key] for key in ('status', 'guest_runs')}), flush=True)


if __name__ == '__main__':
    main()
