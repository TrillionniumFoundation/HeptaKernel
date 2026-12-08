#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native packet construction in the qualified openat/PIO actual-exec guest."""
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
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools'), str(ROOT)]
import test_guest_native_vfs_exec_open_pio_syscalls as combined
import test_guest_native_vfs_exec_pio_syscalls as pio
import test_x86_vfs_open_packet as packet
import vfs_open_syscall_guest as opening
from build_guest_open import run, sha, symbols
from test_guest_open_native import namespace

FIXTURE = 'tests/fixtures/vfs_open_packet_syscalls.inc.S'
CASES = ('ok', 'clear-saved-append', 'corrupt-namespace-tail')
CONTROL_END = {'clear-saved-append': 63, 'corrupt-namespace-tail': 59}
PACKET_SIZES = {'p': 128, 'n': 96, 't': 240, 'y': 64, 'a': 128, 'z': 96, 'x': 240}
CANARIES = (struct.pack('<Q', 0x4F50454E5041434B), struct.pack('<Q', 0x434F50594C494D54))


def frozen():
    names = set(combined.frozen()) | set(packet.dependencies())
    names.update((FIXTURE, 'tests/test_guest_native_vfs_open_packet_syscalls.py'))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    records = pio.derive(out)
    records.append(opening.derive(out))
    name = 'arch/x86_64/vfs_guest_open.inc.S'; path = ROOT / name
    before = path.read_bytes()
    old = ('#include "../../' + opening.FIXTURE + '"').encode()
    new = ('#include "../../' + FIXTURE + '"').encode()
    assert before.count(old) == 1
    after = before.replace(old, new)
    original = out / 'packet-derivation' / 'original' / name
    changed = out / 'packet-derivation' / 'derived' / name
    original.parent.mkdir(parents=True, exist_ok=True)
    changed.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(before); changed.write_bytes(after); path.write_bytes(after)
    records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
        original=str(original), derived=str(changed),
        reason='Select a separate fixture replacing saved/namespace rep-movsq construction with one admitted native HIA constructor; retain all original open/PIO observers.'))
    return records


def prepare(case):
    prepared = pio.prepare('ok')
    image = prepared['payloads']['parent']
    if case == 'clear-saved-append':
        history = combined.scenario.history(image, 'open-drop-append', prepared['tables']['parent'])
    elif case == 'corrupt-namespace-tail':
        # The unchanged complete namespace validator rejects a nonzero
        # trailing padding byte before any canonical publication.
        history = [dict(row) for row in prepared['normal_history'][:60]]
        old = history[-1]
        assert old['phase'] == 59 and old['case'][1] == 257
        history[-1] = dict(old, case=old['case'][:6] + (-5,) + old['case'][7:],
                           after=old['before'], read_bytes=b'')
    else:
        assert case == 'ok'
        history = prepared['normal_history']
    prepared.update(case=case, mutant=None if case == 'ok' else case,
                    history=history, rows=[row['case'] for row in history])
    return prepared


def split_packet_records(raw):
    at, current, packets, other = 0, [], [], []
    while at < len(raw):
        assert at + 9 <= len(raw)
        kind = chr(raw[at]); size = struct.unpack_from('<Q', raw, at + 1)[0]
        end = at + 9 + size
        assert end <= len(raw)
        if kind in PACKET_SIZES:
            assert kind == tuple(PACKET_SIZES)[len(current)] and size == PACKET_SIZES[kind]
            current.append(raw[at + 9:end])
            if kind == 'x':
                saved, catalog, before, header, after_saved, after_catalog, after = current
                assert saved == after_saved and catalog == after_catalog
                assert (before[:8], before[-8:], after[:8], after[-8:]) == CANARIES * 2
                phase, code, saved_ptr, saved_len, catalog_ptr, catalog_len, output_ptr, output_len = struct.unpack('<8Q', header)
                packets.append(dict(phase=phase - 1, code=code, saved=saved, namespace=catalog,
                    before=before[8:-8], after=after[8:-8], header=header,
                    pointers=(saved_ptr, catalog_ptr, output_ptr),
                    lengths=(saved_len, catalog_len, output_len), input_bytes_unchanged=True,
                    packet_canaries_unchanged=True))
                current = []
        else:
            assert not current, ('interleaved packet record', kind, len(current))
            other.append(raw[at:end])
        at = end
    assert not current
    return b''.join(other), packets


def expected_packet(saved, catalog, case, after_exec):
    result = bytearray(saved + catalog)
    if after_exec and case == 'clear-saved-append':
        result[41] &= 251
    elif after_exec and case == 'corrupt-namespace-tail':
        result[223] ^= 1
    return bytes(result)


def check_packets(observed, opens, ordinary, prepared, table):
    raw_frames = [value for kind, value in pio.raw.parse(ordinary) if kind == 'A']
    indices = [index for index, row in enumerate(prepared['rows']) if row[1] == 257]
    assert [row['phase'] for row in observed] == indices
    assert [row['phase'] - 1 for row in opens] == indices
    joined, differences, previous = [], [], bytes(224)
    for phase, item, opened in zip(indices, observed, opens):
        values = dict(zip(pio.raw.RAW, struct.unpack('<20Q', raw_frames[phase])))
        saved = struct.pack('<16Q', *(values[name] for name in pio.raw.SAVED))
        assert item['lengths'] == (128, 96, 224)
        assert item['pointers'] == (table['gopen_saved'], table['gopen_namespace'], table['gopen_open_request'])
        assert item['code'] == 0 and item['saved'] == saved and item['namespace'] == namespace()
        assert item['before'] == previous
        actual = expected_packet(saved, namespace(), prepared['case'], phase >= prepared['old_calls'])
        assert item['after'] == actual and opened['request'] == actual
        normal = saved + namespace()
        offsets = [i for i, (a, b) in enumerate(zip(actual, normal)) if a != b]
        if offsets:
            differences.append(phase)
            assert phase == 59 and offsets == ([41] if prepared['case'] == 'clear-saved-append' else [223])
        joined.append(dict(phase=phase, code=0, pointer_lengths=struct.unpack('<8Q', item['header'])[2:],
            full_saved_bound_to_raw_capture=True, saved_and_namespace_unchanged=True,
            complete_packet_matches_independent_concatenation=not offsets,
            complete_packet_matches_selected_constructor=True,
            packet_is_exact_open_owner_input=True, packet_canaries_unchanged=True,
            independent_expected_packet_sha256=sha(normal), actual_packet_sha256=sha(actual),
            differing_bytes=offsets, after_actual_exec=phase >= prepared['old_calls']))
        previous = actual
    assert differences == ([] if prepared['case'] == 'ok' else [59])
    return joined, differences


def check_opens(observed, prepared):
    joined, differences = [], []
    for item in observed:
        phase = item['phase'] - 1
        entry, normal = prepared['history'][phase], prepared['normal_history'][phase]
        wanted = entry['case'][6]
        assert item['result'] == wanted & pio.U64
        assert (item['before'], item['after']) == (entry['before'], entry['after'])
        assert item['before'][8992:] == item['after'][8992:]
        if wanted < 0:
            assert item['before'] == item['after']
        equal = (entry['before'], entry['after'], wanted) == (normal['before'], normal['after'], normal['case'][6])
        if not equal:
            differences.append(phase)
        joined.append(opening.summarize(item) | dict(phase=phase, result_signed=wanted,
            complete_state_matches_independent_history=True, original_open_owner=True,
            unchanged_production_model_equal=equal, pin_bytes_unchanged=True))
    return joined, differences


def cross_owner_links(opens, positional, prepared):
    by_phase = {item['phase'] - 1: item for item in opens}
    joined = []
    for phase, item in positional.items():
        previous = by_phase.get(phase - 1)
        if previous is not None:
            assert previous['after'] == item['state_before']
            fd = prepared['rows'][phase][2] & 0xffffffff
            assert previous['result'] == fd
            joined.append(dict(open_phase=phase - 1, pio_phase=phase, fd=fd,
                complete_published_state_is_next_native_input=True,
                shared_state_sha256=sha(previous['after']), after_actual_exec=phase >= prepared['old_calls']))
        following = by_phase.get(phase + 1)
        if following is not None:
            assert item['state_after'] == following['before']
    wanted = [(a, b) for a, b in ((0, 1), (30, 31), (34, 35), (59, 60)) if b < len(prepared['rows'])]
    assert [(row['open_phase'], row['pio_phase']) for row in joined] == wanted
    return joined


def link(out, prepared, base, config, control):
    selected = {name: dict(meta) for name, meta in base.items()}
    flags = list(config['flags'])
    if control:
        selected['native_vfs_open_packet_control'] = control
        flags.append('HEPTAKERNEL_OPEN_PACKET_CONTROL')
    record = combined.link(out, prepared, selected, dict(config, flags=flags), None)
    table = symbols(record['elf'])
    disassembly = subprocess.check_output(['objdump', '-dr', str(out / (prepared['case'] + '-boot.o'))], text=True)
    active = disassembly.split('<gopen_open>:', 1)[1].split('<gopen_dup>:', 1)[0]
    assert active.count('native_vfs_open_packet-') == 1
    assert active.count('native_vfs_open_packet_control-') == int(bool(control))
    assert 'rep movs' not in active and 'rep stos' not in active
    spans = [span for span in record['owned_spans'] if span[2] != 'gopen_open_request']
    spans += [(table['gopen_open_packet_guard'], table['gopen_open_packet_guard'] + 240, 'guarded_open_packet'),
              (table['gopen_packet_record'], table['gopen_packet_record'] + 64, 'packet_observation_header')]
    spans.sort()
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert table['gopen_open_request'] == table['gopen_open_packet_guard'] + 8
    assert table['gopen_open_packet_guard_after'] == table['gopen_open_request'] + 224
    record.update(owned_spans=spans, native_packet_constructor_call_sites=1,
        no_assembly_packet_copy=True, packet_control_only_after_actual_exec=bool(control),
        active_packet_transport_sha256=sha(active.encode()))
    return record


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
    previous, packets = split_packet_records(frames.read_bytes())
    ordinary, opens = opening.split_records(previous, 9024)
    captured = pio.capture_records(ordinary, record, prepared)
    packet_records, packet_differences = check_packets(packets, opens, ordinary, prepared, table)
    open_records, open_differences = check_opens(opens, prepared)
    pio_records, pio_differences, indexed = combined.check_pio(pio.io_records(states.read_bytes()), captured, record, prepared, table)
    transitions = cross_owner_links(opens, indexed, prepared)
    lines = process.stdout.splitlines(); events = pio.raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == captured['raw_captures']
    assert lines.count(pio.raw.old_single.PUBLISH) == 1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == 5
    if case == 'ok':
        assert process.returncode == 45 and not events
        assert not (packet_differences or open_differences or pio_differences)
        assert lines.count(pio.raw.old_single.SUCCESS) == 1
        assert (captured['raw_captures'], len(packets), len(opens), len(pio_records)) == (71, 8, 8, 18)
        status = 'PASS'
    else:
        terminal = CONTROL_END[case]
        assert process.returncode == 35 and len(events) == 1 and captured['raw_captures'] == terminal + 1
        event = events[0]
        assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'], event['rsp']) == (
            6, 0, 3, 0x43, prepared['tables']['parent']['exec_bad'], 0x602000)
        assert lines.count(b'HIA GUEST OPEN USER MISMATCH') == 1
        assert packet_differences == [59] and open_differences == [59]
        assert (pio_differences and pio_differences[0] == 60) if case == 'clear-saved-append' else not pio_differences
        status = 'DETECTED'
    msrs = pio.raw.raw_capture.msr_snapshot({'expected_lstar': table['native_vfs_syscall_dispatch'] + pio.raw.raw_capture.HIGH}, process.stdout.decode())
    pio.raw.single_build.verify_linked(Path(record['elf']), Path(record['image']), record['objects'],
                                     prepared['payloads']['parent'], prepared['sites'], prepared['old_calls'])
    assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
    assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
        raw_captures=captured['raw_captures'], selected_returns=captured['selected_returns'], raw_evidence=captured,
        native_packet_calls=len(packet_records), native_open_calls=len(open_records), native_pio_calls=len(pio_records),
        native_packet_after_exec=sum(item['after_actual_exec'] for item in packet_records),
        packet_records=packet_records, open_records=open_records, pio_records=pio_records,
        shared_owner_transitions=transitions, packet_difference_phases=packet_differences,
        open_difference_phases=open_differences, pio_difference_phases=pio_differences,
        events=events, msrs=msrs, frames_sha256=sha(frames.read_bytes()), states_sha256=sha(states.read_bytes()),
        trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    identities = dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
        capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir),
        views=packet.bootstrap.validate_compiler(args.views_compiler_dir))
    execution = pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
    tools = packet.identities(args)
    report = dict(schema='heptakernel.native-vfs-open-packet-guest.v1', status='FAIL',
        inputs=inputs, toolchains=identities, execution_tools=execution, build_tools=tools,
        builds=[], observations=[], full_linux_acceptance='HOLD', all_target_code_hia=False,
        general_ownership_proof=False, sequential_io_path_is_original=True,
        original_open_and_positional_owners_unchanged=True)
    try:
        report['original_raw_guard_refusal'] = pio.raw.guard_refusal(out)
        derivations = derive(out); report['fixture_derivations'] = derivations
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        gate_library, gate, report['native_prelink'] = packet.load_gate(out, ROOT / 'src/hia_view_prelink.hepta', args.compiler)
        base, config = combined.compile_base(args); report['native_entry'] = config
        source = (ROOT / packet.SOURCE).read_bytes()
        _, meta = packet.build_packet(args, out, 'packet', source, gate)
        meta['source'] = packet.SOURCE; base[packet.SYMBOL] = meta
        report['production_owners'] = {name: base[name] for name in (packet.SYMBOL, 'native_vfs_open_syscalls', 'native_vfs_exec_pio_syscalls')}
        for case in CASES:
            prepared = prepare(case); control = None
            if case != 'ok':
                altered = packet.mutations(source)[case].replace(packet.SYMBOL.encode(), b'native_vfs_open_packet_control')
                _, control = packet.build_packet(args, out, case, altered, gate, symbol='native_vfs_open_packet_control')
                assert control['native_text_sha256'] != meta['native_text_sha256']
                control['source'] = str(out / (case + '.hepta'))
            record = link(out, prepared, base, config, control); report['builds'].append(record)
            if case == 'ok':
                report['linux_reference'] = pio.linux_reference(prepared['payloads']['parent'], out / 'linux-reference.json')
            for board in ('pc', 'q35'):
                observed = observe(args, out, record, prepared, board); report['observations'].append(observed)
                print(case + '/' + board + ': native packet/openat/PIO actual exec ' + observed['status'], flush=True)
        altered = {row['path']: row['after_sha256'] for row in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identities == dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
            capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir),
            views=packet.bootstrap.validate_compiler(args.views_compiler_dir))
        assert execution == pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        assert tools == packet.identities(args)
        positive = [row for row in report['observations'] if row['case'] == 'ok']
        report.update(status='PASS', all_inputs_and_tools_reread=True,
            guest_runs=len(report['observations']), actual_exec_publications=len(report['observations']),
            positive_raw_captures=sum(row['raw_captures'] for row in positive),
            positive_native_packet_calls=sum(row['native_packet_calls'] for row in positive),
            positive_native_open_calls=sum(row['native_open_calls'] for row in positive),
            positive_native_pio_calls=sum(row['native_pio_calls'] for row in positive))
    except BaseException as error:
        report['failure'] = dict(type=type(error).__name__, detail=str(error)); raise
    finally:
        (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'views-compiler-dir', 'kernel-compiler-dir', 'capture-compiler-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    for name in ('compiler', 'views_compiler_dir', 'kernel_compiler_dir', 'capture_compiler_dir', 'output'):
        setattr(args, name, getattr(args, name).resolve())
    if args.workspace_worker:
        report = worker(args)
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        workspace = args.output / 'workspace'; workspace.mkdir(); inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items():
            assert sha((workspace / name).read_bytes()) == digest, name
        command = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_vfs_open_packet_syscalls.py'),
            '--workspace-worker', '--compiler', str(args.compiler), '--views-compiler-dir', str(args.views_compiler_dir),
            '--kernel-compiler-dir', str(args.kernel_compiler_dir), '--capture-compiler-dir', str(args.capture_compiler_dir),
            '--qemu', args.qemu, '--output', str(args.output / 'run')]
        if args.qemu_binary:
            command += ['--qemu-binary', str(args.qemu_binary.resolve())]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((args.output / 'run/report.json').read_bytes())
        assert report['inputs'] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ('live input changed', name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode,
                      invocation=command)
        (args.output / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    print(json.dumps({key: report[key] for key in ('status', 'guest_runs', 'positive_raw_captures',
        'positive_native_packet_calls', 'positive_native_open_calls', 'positive_native_pio_calls')}, sort_keys=True))


if __name__ == '__main__':
    main()
