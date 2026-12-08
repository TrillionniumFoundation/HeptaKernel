#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify existing native openat and positional owners in one actual-exec guest."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests')); sys.path.insert(0, str(ROOT))
import test_guest_native_vfs_exec_pio_syscalls as pio
import vfs_exec_open_pio_scenario as scenario
import vfs_open_syscall_guest as opening
import vfs_open_syscall_support as open_support
from test_guest_open_native import namespace
from build_guest_open import compile_object, run, sha, symbols

CASES = ('ok', 'open-drop-append', 'pio-ignore-append')
RETIRED = ('gopen_install_f0', 'gopen_pram_f0', 'gopen_pio_admit_f0',
           'gopen_dup_f0', 'gopen_close_f0', 'gopen_flags_f0')


def frozen():
    names = set(pio.frozen())
    names.update((opening.SOURCE, opening.FIXTURE, 'tests/vfs_open_syscall_guest.py',
                  'tests/vfs_open_syscall_support.py', 'tests/vfs_exec_open_pio_scenario.py',
                  'tests/test_guest_native_vfs_exec_open_pio_syscalls.py',
                  'src/vfs_open_owner.hepta', 'src/vfs_open_existing_path.hepta'))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def prepare(case):
    # Reuse the exact previously qualified 3734-byte program and startup ABI.
    prepared = pio.prepare('ok')
    history = scenario.history(prepared['payloads']['parent'], case, prepared['tables']['parent'])
    prepared.update(case=case, mutant=None if case == 'ok' else case,
                    history=history, rows=[item['case'] for item in history])
    assert prepared['calls'] == 71 and len(prepared['payloads']['parent']) <= 3840
    return prepared


def compile_base(args):
    objects, config = pio.compile_base(args)
    assert 'gopen_install_f0' in objects
    del objects['gopen_install_f0']
    _, meta = compile_object(str(args.compiler), 'native_vfs_open_syscalls',
                             (ROOT / opening.SOURCE).read_bytes(), 'f0',
                             'native_vfs_open_syscalls', 'native-exec-open-pio')
    meta.update(source=opening.SOURCE, compiler_sha256=sha(args.compiler.read_bytes()))
    objects['native_vfs_open_syscalls'] = meta
    assert all(name not in objects for name in RETIRED)
    return objects, config


def control(args, out, case, base):
    if case == 'ok':
        return None
    if case == 'open-drop-append':
        source = (ROOT / opening.SOURCE).read_bytes()
        old = b'metadata_append:u64 = bit.and(metadata_flags,metadata_appbit)'
        assert source.count(old) == 1
        changed = source.replace(old, b'metadata_append:u64 = const() {"value":0}')
        symbol, subject = 'native_vfs_open_syscalls', 'native_vfs_open_syscalls'
    else:
        assert case == 'pio-ignore-append'
        changed, _, _ = pio.mutations((ROOT / pio.SOURCE).read_bytes())['ignore-append-publication']
        symbol, subject = 'native_vfs_exec_pio_control', 'native_vfs_exec_pio_syscalls'
    path = out / (case + '.hepta'); path.write_bytes(changed)
    _, meta = compile_object(str(args.compiler), case, changed, 'f0', symbol, 'native-exec-open-pio-control')
    meta.update(source=str(path), compiler_sha256=sha(args.compiler.read_bytes()))
    assert meta['native_text_sha256'] != base[subject]['native_text_sha256']
    return meta


def link(out, prepared, base, config, changed):
    objects = {name: dict(meta) for name, meta in base.items()}
    selected = None
    if prepared['case'] == 'open-drop-append':
        objects['native_vfs_open_syscalls'] = changed
    elif prepared['case'] == 'pio-ignore-append':
        selected = changed
    config = dict(config, flags=[*config['flags'], opening.FLAG])
    record = pio.link(out, prepared, objects, config, selected)
    table = symbols(record['elf'])
    assert all(name not in table for name in (*RETIRED, 'gopen_metadata', 'gopen_open_truncate', 'gopen_existing'))
    boot = out / (prepared['case'] + '-boot.o')
    assembly = subprocess.check_output(['objdump', '-dr', boot], text=True)
    active = assembly.split('<gopen_open>:', 1)[1].split('<gopen_dup>:', 1)[0]
    assert active.count('native_vfs_open_syscalls') == 1
    assert all(name not in active for name in ('gopen_path_f0', 'gopen_owner_f0', 'gexec_open_gate', 'gopen_plan', 'gopen_backend_q'))
    spans = record['owned_spans'] + [(table[n], table[n] + size, n) for n, size in (
        ('gopen_open_request', 224), ('gopen_open_record', 16), ('gopen_namespace', 96),
        ('gopen_capture_request', 16), ('gopen_exec_return_request', 16),
        ('gopen_exec_return_context', 32), ('gopen_native_exec_context', 56),
        ('gopen_scalar_record', 112), ('gopen_lifecycle_record', 112))]
    spans.sort()
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    record.update(owned_spans=spans, native_open_call_sites=1,
                  active_open_transport_sha256=sha(active.encode()), retired_exports_absent=list(RETIRED),
                  path_export_remaining_scope='execve pathname resolution only',
                  production_open_and_pio_sources_unchanged=True,
                  open_control_scope='all open calls; first append request is after exec at phase 59'
                  if prepared['case'] == 'open-drop-append' else None)
    return record


def check_opens(observed, ordinary, prepared):
    originals = [value for kind, value in pio.raw.parse(ordinary) if kind == 'A']
    indices = [i for i, row in enumerate(prepared['rows']) if row[1] == 257]
    assert [item['phase'] - 1 for item in observed] == indices
    joined, differences = [], []
    for index, item in zip(indices, observed):
        opening.request_matches_raw(item['request'], originals[index], namespace())
        entry, normal = prepared['history'][index], prepared['normal_history'][index]
        wanted = entry['case'][6]
        assert item['result'] == wanted & pio.U64
        assert item['before'] == entry['before'] and item['after'] == entry['after'], (prepared['case'], index, 'whole open state')
        assert item['before'][8992:] == item['after'][8992:]
        if wanted < 0:
            assert item['before'] == item['after']
        equal = (entry['before'], entry['after'], wanted) == (normal['before'], normal['after'], normal['case'][6])
        if not equal:
            differences.append(index)
        joined.append(opening.summarize(item) | dict(
            phase=index, syscall=257, result_signed=wanted, full_independent_state_equal=True,
            pin_before=list(struct.unpack_from('<4Q', item['before'], 8992)),
            pin_after=list(struct.unpack_from('<4Q', item['after'], 8992)), pin_bytes_unchanged=True,
            unchanged_production_model_equal=equal, after_actual_exec=index >= prepared['old_calls']))
    return joined, differences


def check_pio(observed, captured, record, prepared, table):
    indices = [i for i, row in enumerate(prepared['rows']) if row[1] in (17, 18)]
    assert len(indices) == len(observed)
    joined, differences = [], []
    for index, item in zip(indices, observed):
        _, nr, fd, address, count, offset, wanted, payload = prepared['rows'][index]
        assert item['input_before'] == item['input_after'] == bytes.fromhex(captured['calls'][index]['saved'])
        assert (item['qptr'], item['uptr'], item['sptr']) == (table['gopen_saved'], 0x600000, table['gopen_state'])
        assert item['result'] == wanted and item['raw_u32'] == wanted & 0xffffffff
        assert struct.unpack_from('<Q', item['input_before'], 64)[0] == offset & pio.U64
        entry = prepared['history'][index]
        before, after, user = entry['before'], entry['after'], bytearray(item['user_before'])
        if nr == 17 and wanted > 0:
            user[address - 0x600000:address - 0x600000 + wanted] = entry['read_bytes']
        if nr == 18 and wanted > 0:
            assert user[address - 0x600000:address - 0x600000 + count] == payload
        assert (item['state_before'], item['state_after'], item['user_after']) == (before, after, user), (prepared['case'], index, 'whole positional effects')
        assert item['state_after'][:768] == item['state_before'][:768]
        assert item['state_after'][8992:] == item['state_before'][8992:]
        if nr == 17:
            assert item['state_after'] == item['state_before']
        if wanted <= 0:
            assert item['state_after'] == item['state_before'] and item['user_after'] == item['user_before']
        normal = prepared['normal_history'][index]
        normal_user = bytearray(item['user_before']); normal_value = normal['case'][6]
        if nr == 17 and normal_value > 0:
            normal_user[address - 0x600000:address - 0x600000 + normal_value] = normal['read_bytes']
        equal = (before, after, wanted, bytes(user)) == (normal['before'], normal['after'], normal_value, bytes(normal_user))
        if not equal:
            differences.append(index)
        joined.append(dict(phase=index, nr=nr, fd=fd, result=wanted, raw_r10=offset & pio.U64,
            native_record=item['counter'], state_before_sha256=sha(before), state_after_sha256=sha(after),
            user_before_sha256=sha(item['user_before']), user_after_sha256=sha(bytes(user)),
            pin_before=list(struct.unpack_from('<4Q', before, 8992)), pin_after=list(struct.unpack_from('<4Q', after, 8992)),
            fd_ofd_prefix_unchanged=True, pin_bytes_unchanged=True, complete_state_and_user_match=True,
            unchanged_production_model_equal=equal, after_actual_exec=index >= record['old_program_syscalls']))
    return joined, differences, dict(zip(indices, observed))


def cross_owner_links(opens, positional, prepared):
    by_phase = {item['phase'] - 1: item for item in opens}
    joined = []
    for phase, item in positional.items():
        previous = by_phase.get(phase - 1)
        if previous is not None:
            assert previous['after'] == item['state_before']
            fd = prepared['rows'][phase][2] & 0xffffffff
            assert previous['result'] == fd
            obj = struct.unpack_from('<Q', item['state_before'], fd * 32 + 8)[0]
            assert 1 <= obj <= 8
            cursor, mode, flags, refs = struct.unpack_from('<4Q', item['state_before'], 384 + 48 * (obj - 1) + 16)
            joined.append(dict(open_phase=phase - 1, pio_phase=phase, fd=fd, ofd=obj,
                cursor=cursor, mode=mode, flags=flags, references=refs,
                complete_published_state_is_next_native_input=True,
                shared_state_sha256=sha(previous['after']), after_actual_exec=phase >= prepared['old_calls']))
        following = by_phase.get(phase + 1)
        if following is not None:
            assert item['state_after'] == following['before']
    assert any(item['open_phase'] == 59 and item['pio_phase'] == 60 for item in joined)
    return joined


def observe(args, out, record, prepared, board):
    case = prepared['case']; stem = case + '-' + board; table = symbols(record['elf'])
    trace, frames, states = (out / (stem + suffix) for suffix in ('.trace', '.frames', '.states'))
    command = [args.qemu, '-accel', 'tcg', '-machine', board, '-cpu', 'max', '-m', '128M',
        '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', record['image'], '-d', 'int', '-D', str(trace),
        '-chardev', 'file,id=capture,path=' + str(frames), '-device', 'isa-debugcon,iobase=0xe9,chardev=capture',
        '-chardev', 'file,id=states,path=' + str(states), '-device', 'isa-debugcon,iobase=0xe8,chardev=states']
    process = subprocess.run(command, capture_output=True, timeout=30)
    (out / (stem + '.log')).write_bytes(process.stdout); (out / (stem + '.stderr')).write_bytes(process.stderr)
    (out / (stem + '.process.json')).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2) + '\n')
    assert not process.stderr
    ordinary, opens = opening.split_records(frames.read_bytes(), 9024)
    captured = pio.capture_records(ordinary, record, prepared)
    open_records, open_differences = check_opens(opens, ordinary, prepared)
    pio_records, pio_differences, indexed_pio = check_pio(pio.io_records(states.read_bytes()), captured, record, prepared, table)
    transitions = cross_owner_links(opens, indexed_pio, prepared)
    differences = sorted(set(open_differences + pio_differences))
    lines = process.stdout.splitlines(); events = pio.raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == captured['raw_captures']
    assert lines.count(pio.raw.old_single.PUBLISH) == 1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == 5
    if case == 'ok':
        assert process.returncode == 45 and not events and not differences
        assert lines.count(pio.raw.old_single.SUCCESS) == 1
        assert captured['raw_captures'] == 71 and len(opens) == 8 and len(pio_records) == 18
        status = 'PASS'
    else:
        terminal, first = scenario.CONTROL_END[case]
        assert process.returncode == 35 and len(events) == 1 and captured['raw_captures'] == terminal + 1
        event = events[0]
        assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'], event['rsp']) == (
            6, 0, 3, 0x43, prepared['tables']['parent']['exec_bad'], 0x602000)
        assert lines.count(b'HIA GUEST OPEN USER MISMATCH') == 1
        assert differences and differences[0] == first
        status = 'DETECTED'
    msrs = pio.raw.raw_capture.msr_snapshot({'expected_lstar': table['native_vfs_syscall_dispatch'] + pio.raw.raw_capture.HIGH}, process.stdout.decode())
    pio.raw.single_build.verify_linked(Path(record['elf']), Path(record['image']), record['objects'],
                                     prepared['payloads']['parent'], prepared['sites'], prepared['old_calls'])
    assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
    assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
        raw_captures=captured['raw_captures'], selected_returns=captured['selected_returns'], raw_evidence=captured,
        native_open_calls=len(open_records), native_pio_calls=len(pio_records),
        native_open_after_exec=sum(item['after_actual_exec'] for item in open_records),
        native_pio_after_exec=sum(item['after_actual_exec'] for item in pio_records),
        open_records=open_records, pio_records=pio_records, shared_owner_transitions=transitions,
        first_production_model_disagreement=differences[0] if differences else None,
        events=events, msrs=msrs, frames_sha256=sha(frames.read_bytes()), states_sha256=sha(states.read_bytes()),
        trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False); Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    identity = dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
                    capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir))
    execution = pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
    report = dict(schema='heptakernel.native-vfs-exec-open-pio-guest.v1', status='FAIL', inputs=inputs,
        source_bindings=dict(open=open_support.binding(), pio=pio.support.binding()), toolchains=identity,
        execution_tools=execution, builds=[], observations=[], full_linux_acceptance='HOLD',
        all_target_code_hia=False, general_faultable_user_copy=False, sequential_io_path_is_original=True)
    try:
        report['original_raw_guard_refusal'] = pio.raw.guard_refusal(out)
        derivations = pio.derive(out); derivations.append(opening.derive(out)); report['fixture_derivations'] = derivations
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config = compile_base(args); report['native_entry'] = config
        report['production_owners'] = {name: base[name] for name in ('native_vfs_open_syscalls', 'native_vfs_exec_pio_syscalls')}
        for case in CASES:
            prepared = prepare(case); changed = control(args, out, case, base)
            record = link(out, prepared, base, config, changed); report['builds'].append(record)
            if case == 'ok':
                report['linux_reference'] = pio.linux_reference(prepared['payloads']['parent'], out / 'linux-reference.json')
            for board in ('pc', 'q35'):
                observed = observe(args, out, record, prepared, board); report['observations'].append(observed)
                print(case + '/' + board + ': combined native openat/PIO after actual exec ' + observed['status'], flush=True)
        altered = {item['path']: item['after_sha256'] for item in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
                                capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir))
        assert execution == pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positive = [row for row in report['observations'] if row['case'] == 'ok']
        report.update(status='PASS', all_inputs_reread=True, guest_runs=len(report['observations']),
            positive_raw_captures=sum(row['raw_captures'] for row in positive),
            positive_native_open_calls=sum(row['native_open_calls'] for row in positive),
            positive_native_pio_calls=sum(row['native_pio_calls'] for row in positive),
            positive_shared_owner_transitions=sum(len(row['shared_owner_transitions']) for row in positive),
            actual_exec_publications=len(report['observations']))
    except BaseException as error:
        report['failure'] = dict(type=type(error).__name__, detail=str(error)); raise
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--qemu', required=True); parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    args.compiler = args.compiler.resolve(); args.kernel_compiler_dir = args.kernel_compiler_dir.resolve()
    args.capture_compiler_dir = args.capture_compiler_dir.resolve()
    if args.workspace_worker:
        report = worker(args)
    else:
        out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
        workspace = out / 'workspace'; workspace.mkdir(); inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items():
            assert sha((workspace / name).read_bytes()) == digest, name
        command = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_vfs_exec_open_pio_syscalls.py'),
            '--workspace-worker', '--compiler', str(args.compiler), '--kernel-compiler-dir', str(args.kernel_compiler_dir),
            '--capture-compiler-dir', str(args.capture_compiler_dir), '--qemu', args.qemu, '--output', str(out / 'run')]
        if args.qemu_binary:
            command += ['--qemu-binary', str(args.qemu_binary.resolve())]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / 'run/report.json').read_bytes()); assert report['inputs'] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ('live input changed', name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    print(json.dumps({key: report[key] for key in ('status', 'guest_runs', 'positive_raw_captures',
        'positive_native_open_calls', 'positive_native_pio_calls', 'positive_shared_owner_transitions')}), flush=True)


if __name__ == '__main__':
    main()
