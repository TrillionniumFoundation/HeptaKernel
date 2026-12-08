#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the admitted three-object I/O owner after real CPL3 file exec."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools'), str(ROOT)]
import test_guest_native_vfs_exec_pio_syscalls as pio
import vfs_linked_io_guest_scenario as scenario
import build_hia_vfs_linked_io as build
import vfs_linked_io_support as linked_support
from hia_link_scalar_support import elf as parse_elf
from hia_object_snapshot import sealed_objects, verify_originals
from build_guest_open import run, sha, symbols, text_section

OBSERVER = 'tests/fixtures/vfs_linked_io_observer.S'
CASES = ('ok', *scenario.CONTROL_END)
RETIRED = ('gopen_ram_f0', 'gopen_pram_f0', 'gopen_pio_admit_f0')


def frozen():
    names = set(pio.frozen())
    names.update((OBSERVER, 'src/x86_vfs_linked_io_dispatch.hepta', 'src/hia_view_prelink.hepta',
                  'compatibility/hia-link-views-toolchain-lock.json'))
    for module in tuple(sys.modules.values()):
        filename = getattr(module, '__file__', None)
        if filename:
            path = Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():
                names.add(str(path.relative_to(ROOT)))
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def derive(out):
    records = pio.derive(out)
    def replace(name, before, after, reason):
        path = ROOT / name
        assert path.read_bytes() == before
        stem = out / 'linked-derivations' / str(len(records))
        original, derived = stem / 'original' / name, stem / 'derived' / name
        original.parent.mkdir(parents=True, exist_ok=True)
        derived.parent.mkdir(parents=True, exist_ok=True)
        original.write_bytes(before); derived.write_bytes(after); path.write_bytes(after)
        records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
                            original=str(original), derived=str(derived), reason=reason))
    name = 'tests/guest_file_exec_program.S'; before = (ROOT / name).read_bytes()
    old = b'    exec_call 30, 17, 6, 6293504, 1, 0, 4096\n'
    new = b'    movb $0x59, 0x600800\n    exec_call 30, 1, 2, 6293504, 1, 1, 0\n'
    assert before.count(old) == 1
    replace(name, before, before.replace(old, new),
            'Replace the separate-owner EOF probe with a nonzero sequential write; retain the 33-call single-page ELF and all register/canary checks.')
    name = 'arch/x86_64/vfs_guest_open.inc.S'; before = (ROOT / name).read_bytes()
    a = before.index(b'gopen_io:\n'); b = before.index(b'#include "vfs_guest_open_otrunc.inc.S"', a)
    bridge = pio.BRIDGE.replace('gopen_pio:', 'gopen_io:').replace('native_vfs_exec_pio_syscalls', build.EXPORT)
    replace(name, before, before[:a] + bridge.encode() + before[b:],
            'One borrowed-view HIA call replaces the sequential assembly coordinator; the native router selects the production import.')
    name = 'arch/x86_64/vfs_guest_open_pio.inc.S'; before = (ROOT / name).read_bytes()
    assert before.count(pio.BRIDGE.encode()) == 1
    replace(name, before, before.replace(pio.BRIDGE.encode(), b'gopen_pio:\n    jmp gopen_io\n\n'),
            'Positional requests share the same native dispatcher and complete state as sequential requests.')
    return records


def prepare(case):
    image, table, sites = pio.program(None)
    previous = pio.raw.single_build.prefix
    try:
        pio.raw.single_build.prefix = scenario.positional.prefix
        old, total = pio.raw.single_build.make_calls(image, table, sites)
    finally:
        pio.raw.single_build.prefix = previous
    assert old + scenario.suffix() == scenario.sequence(image)
    assert len(old) == scenario.PREFIX_CALLS and total == 71 and len(image) <= 3840
    normal = scenario.history(image)
    history = scenario.history(image, None if case == 'ok' else case)
    expected = scenario.expected_state(image)
    Path('build/guest-file-exec-program.bin').write_bytes(image)
    Path('build/guest-file-exec-initial-state.bin').write_bytes(pio.raw.initial.encode(pio.raw.initial.Model()))
    Path('build/guest-file-exec-expected-state.bin').write_bytes(expected)
    return dict(profile='single', case=case, fault=None, mutant=None if case == 'ok' else case,
                payloads={'parent': image}, tables={'parent': table}, sites=sites,
                old_calls=len(old), calls=total, history=history, normal_history=normal,
                rows=[row['case'] for row in history], expected_state=expected, refusal_generation=0)


def compile_base(args, out):
    objects, config = pio.raw.compile_base(args)
    for alias in RETIRED:
        assert alias in objects
        del objects[alias]
    bundle = build.build_bundle(args.link_views_compiler_dir / 'compiler-rebuilt-2', args.compiler,
                                out / 'production-bundle')
    return objects, config, bundle


def compile_control(args, out, case, production):
    if case == 'ok':
        return None
    directory = out / (case + '-bundle'); directory.mkdir()
    source = linked_support.router_controls()[case]
    source = source.replace(build.EXPORT.encode(), (build.EXPORT + '_control').encode())
    row = build.compile_twice(args.link_views_compiler_dir / 'compiler-rebuilt-2', directory, 'router', source)
    row['exported'] = build.EXPORT + '_control'
    assert row['object_sha256'] != production['objects']['router']['object_sha256']
    objects = [Path(row['path']), *(Path(production['objects'][name]['path']) for name in ('sequential', 'positional'))]
    receipt = build.admit_and_link(args.compiler, directory, objects, row['exported'])
    return dict(router=row, object_paths=list(map(str, objects)), **receipt)


def bundle_binding(image, bundles, snapshots=None):
    """Bind every object byte, allowing only declared call displacement operands."""
    final = parse_elf(Path(image).read_bytes()); text = final['sections']['.text']; rows = []
    seen = set()
    for bundle in bundles:
        for object_path in bundle['object_paths']:
            if object_path in seen:
                continue
            seen.add(object_path)
            raw = Path(object_path).read_bytes() if snapshots is None else snapshots[object_path]
            original = parse_elf(raw)
            entry_name, entry = next((name, row) for name, row in original['symbols'].items()
                                     if row['info'] == 18 and row['section'] == 1)
            base = final['symbols'][entry_name]['value'] - entry['value']
            expected = bytearray(original['sections']['.text']['data']); relocations = []
            relocation_section = original['sections']['.rela.text']
            for at in range(0, relocation_section['size'], 24):
                offset, info, addend = struct.unpack_from('<QQq', relocation_section['data'], at)
                target_name = original['records'][info >> 32]['name']
                target = final['symbols'][target_name]['value']
                assert info & 0xffffffff == 4 and addend == -4 and expected[offset - 1] == 0xe8
                assert expected[offset:offset + 4] == bytes(4)
                displacement = target + addend - (base + offset)
                assert -(1 << 31) <= displacement < 1 << 31
                struct.pack_into('<i', expected, offset, displacement)
                relocations.append(dict(offset=offset, symbol=target_name, target=target, displacement=displacement))
            start = base - text['address']
            assert start >= 0 and text['data'][start:start + len(expected)] == expected
            admitted = [binding for binding in bundle['linked']['bindings'] if binding['object_sha256'] == sha(raw)]
            assert len(admitted) == 1
            rows.append(dict(path=object_path, exported=entry_name, object_sha256=sha(raw),
                original_text_sha256=sha(original['sections']['.text']['data']),
                linked_text_sha256=sha(bytes(expected)), bytes=len(expected), base=base,
                only_declared_rel32_changed=True, same_objects_as_native_prelink=True, relocations=relocations))
    assert sum(len(row['relocations']) for row in rows) == 2 * len(bundles)
    return rows


def verify_linked(record, prepared):
    core = pio.raw.single_build.verify_linked(Path(record['elf']), Path(record['image']), record['objects'],
        prepared['payloads']['parent'], prepared['sites'], prepared['old_calls'])
    assert text_section(record['elf']) == text_section(record['image'])
    bindings = bundle_binding(record['elf'], record['bundles'])
    assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
    assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
    return dict(core=core, cross_object_bindings=bindings)


def link(out, prepared, base, config, production, control):
    case = prepared['case']; objects = {name: dict(meta) for name, meta in base.items()}
    for meta in objects.values():
        meta['object'] = str(Path(meta['object']).resolve())
    flags = ['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK',
        'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_FILE_EXEC',
        'HEPTAKERNEL_NATIVE_SYSCALL_CAPTURE', 'HEPTAKERNEL_NATIVE_VFS_SCALAR_SYSCALLS',
        'HEPTAKERNEL_NATIVE_VFS_LIFECYCLE_SYSCALLS', pio.raw.FLAG, *config['flags']]
    boot, observer, image, kernel = (out / (case + suffix) for suffix in ('-boot.o', '-observer.o', '-multiboot.elf', '.elf'))
    run('cc', *['-D' + flag + '=1' for flag in flags], '-c', '-m64', '-nostdlib', '-fno-pie',
        '-o', boot, 'arch/x86_64/boot.S')
    privilege = pio.raw.raw_capture.boot_checks(boot)
    disassembly = subprocess.check_output(['objdump', '-dr', boot], text=True)
    assert all(name not in disassembly for name in (*RETIRED, 'native_vfs_exec_io_syscalls', 'native_vfs_exec_pio_syscalls'))
    assert disassembly.count(build.EXPORT + '-') == 1
    run('cc', *(['-DHEPTAKERNEL_LINKED_IO_CONTROL=1'] if control else []), '-c', '-m64', '-nostdlib',
        '-fno-pie', '-o', observer, OBSERVER)
    bundle_paths = list(production['object_paths'])
    if control:
        bundle_paths.append(control['router']['path'])
    expected = [production['objects'][name]['object_sha256'] for name in ('router', 'sequential', 'positional')]
    if control:
        expected.append(control['router']['object_sha256'])
    gate_directory = out / (case + '-guest-prelink'); gate_directory.mkdir()
    gate_library, gate, gate_receipt = build.load_gate(gate_directory, ROOT / 'src/hia_view_prelink.hepta',
                                                     Path(production['tools']['core']['path']))
    bundles = [production, *([control] if control else [])]
    with sealed_objects(bundle_paths, expected) as snapshot:
        gate_input = build.bundle(snapshot['payloads'])
        code, answer, workspace = build.gate_call(gate, gate_input)
        (gate_directory / 'bundle.bin').write_bytes(gate_input)
        (gate_directory / 'output.bin').write_bytes(answer)
        (gate_directory / 'workspace.bin').write_bytes(workspace)
        assert code == 0 and answer[:8] == b'HIALVO01'
        assert struct.unpack_from('<3Q', answer, 8) == (len(bundle_paths), 5 + 3 * int(bool(control)), 2 + 2 * int(bool(control)))
        command = ['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '--wrap=' + build.EXPORT,
            '-T', 'arch/x86_64/linker.ld', '-o', str(kernel), str(boot), str(observer),
            *[meta['object'] for meta in objects.values()], *map(str, snapshot['paths'])]
        process = subprocess.run(command, capture_output=True, timeout=30, pass_fds=snapshot['descriptors'])
        assert process.returncode == 0, process.stderr
        linked_binding = bundle_binding(kernel, bundles, dict(zip(bundle_paths, snapshot['payloads'])))
        verify_originals(bundle_paths, snapshot['payloads'])
        guest_prelink = dict(code=code, native_gate=gate_receipt, objects=len(bundle_paths),
            admitted_object_sha256=snapshot['sha256'], memfd_seals=snapshot['seals'],
            input_sha256=sha(gate_input), output_sha256=sha(answer), workspace_sha256=sha(workspace),
            gate_and_static_link_share_sealed_bytes=True, original_evidence_reread=True)
    assert not subprocess.check_output(['nm', '-u', kernel]).strip()
    run('objcopy', '-O', 'elf32-i386', kernel, image)
    table = symbols(kernel)
    assert all(name not in table for name in RETIRED)
    spans = sorted((table[name], table[name] + size, name) for name, size in (
        ('gopen_saved', 128), ('gopen_state', 9024), ('linked_io_observation_count', 8),
        ('linked_io_observation', 26560), ('gopen_capture_descriptor', 16), ('gopen_capture_frame', 8),
        ('gopen_capture_context', 56), ('gopen_exec_selected_frame', 160), ('gexec_tx', 13456),
        ('gexec_reply', 9024), ('gexec_tables_a', 12288), ('gexec_tables_b', 12288), ('stack_bottom', 262144)))
    assert all(0x100000 <= a < b <= 0x400000 for a, b, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    fixtures = {}
    for name in ('constants.inc.S', 'user-calls.inc.S', 'return-sites.inc.S', 'initial-state.bin', 'expected-state.bin', 'program.bin'):
        data = Path('build/guest-file-exec-' + name).read_bytes(); path = out / (case + '-' + name)
        path.write_bytes(data); fixtures[str(path)] = sha(data)
    record = dict(case=case, elf=str(kernel), image=str(image), objects=objects,
        bundles=bundles, guest_prelink=guest_prelink,
        elf_sha256=sha(kernel.read_bytes()), image_sha256=sha(image.read_bytes()), owned_spans=spans,
        assembly_privilege_sites=privilege, observer_object=str(observer), observer_sha256=sha(observer.read_bytes()),
        fixtures=fixtures, old_program_syscalls=prepared['old_calls'], tables=prepared['tables'], calls=prepared['calls'],
        retired_backends_absent=list(RETIRED), actual_state_bytes=9024, actual_user_window=[0x600000, 4096],
        one_native_dispatch_call_site=True, production_provider_bodies_unchanged=True,
        control_selected_only_after_exec=bool(control), raw_terminal_unchanged=True)
    record['binding'] = verify_linked(record, prepared)
    assert record['binding']['cross_object_bindings'] == linked_binding
    return record


def check_io(observed, captured, record, prepared, table):
    indices = [i for i, row in enumerate(prepared['rows']) if row[1] in (0, 1, 17, 18)]
    assert len(indices) == len(observed)
    results, differences, previous = [], [], None
    for phase, item in zip(indices, observed):
        row, normal = prepared['history'][phase], prepared['normal_history'][phase]
        _, nr, fd, address, count, offset, wanted, payload = row['case']
        assert item['input_before'] == item['input_after'] == bytes.fromhex(captured['calls'][phase]['saved'])
        assert (item['qptr'], item['uptr'], item['sptr']) == (table['gopen_saved'], 0x600000, table['gopen_state'])
        assert item['result'] == wanted and item['raw_u32'] == wanted & 0xffffffff
        assert struct.unpack_from('<Q', item['input_before'], 64)[0] == offset & pio.U64
        user = bytearray(item['user_before'])
        if nr in (0, 17) and row['read_bytes']:
            user[address - 0x600000:address - 0x600000 + len(row['read_bytes'])] = row['read_bytes']
        if nr in (1, 18) and wanted > 0:
            assert user[address - 0x600000:address - 0x600000 + count] == payload
        assert (item['state_before'], item['state_after'], item['user_after']) == (row['before'], row['after'], user), (prepared['case'], phase, 'complete native effects')
        assert item['state_before'][8992:] == item['state_after'][8992:]
        if nr in (17, 18):
            assert item['state_before'][:768] == item['state_after'][:768]
        normal_user = bytearray(item['user_before'])
        if nr in (0, 17) and normal['read_bytes']:
            normal_user[address - 0x600000:address - 0x600000 + len(normal['read_bytes'])] = normal['read_bytes']
        equal = (row['before'], row['after'], wanted, bytes(user)) == (normal['before'], normal['after'], normal['case'][6], bytes(normal_user))
        if not equal:
            differences.append(phase)
        prior = previous is not None and previous['phase'] == phase - 1
        if prior:
            assert previous['after'] == item['state_before']
        results.append(dict(phase=phase, nr=nr, fd=fd, result=wanted, native_record=item['counter'],
            native_provider='sequential' if nr in (0, 1) else 'positional',
            state_before_sha256=sha(row['before']), state_after_sha256=sha(row['after']),
            user_before_sha256=sha(item['user_before']), user_after_sha256=sha(bytes(user)),
            request_sha256=sha(item['input_before']), request_immutable=True, pin_bytes_unchanged=True,
            full_state_and_user_match=True, original_model_equal=equal, shared_state_from_previous_io=prior,
            after_actual_exec=phase >= record['old_program_syscalls']))
        previous = dict(phase=phase, after=item['state_after'])
    return results, differences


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
    captured = pio.capture_records(frames.read_bytes(), record, prepared)
    io, differences = check_io(pio.io_records(states.read_bytes()), captured, record, prepared, table)
    lines = process.stdout.splitlines(); events = pio.raw.trace_events(trace)
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == captured['raw_captures']
    assert lines.count(pio.raw.old_single.PUBLISH) == 1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == 5
    if case == 'ok':
        assert process.returncode == 45 and not events and not differences
        assert lines.count(pio.raw.old_single.SUCCESS) == 1
        assert captured['raw_captures'] == 71
        assert {row['nr'] for row in io if row['after_actual_exec']} == {0, 1, 17, 18}
        status = 'PASS'
    else:
        terminal = scenario.CONTROL_END[case]
        assert process.returncode == 35 and len(events) == 1 and captured['raw_captures'] == terminal + 1
        event = events[0]
        assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'], event['rsp']) == (
            6, 0, 3, 0x43, prepared['tables']['parent']['exec_bad'], 0x602000)
        assert lines.count(b'HIA GUEST OPEN USER MISMATCH') == 1 and differences == [terminal]
        status = 'DETECTED'
    msrs = pio.raw.raw_capture.msr_snapshot({'expected_lstar': table['native_vfs_syscall_dispatch'] + pio.raw.raw_capture.HIGH}, process.stdout.decode())
    assert verify_linked(record, prepared) == record['binding']
    return dict(case=case, board=board, status=status, exit_code=process.returncode,
        raw_captures=captured['raw_captures'], native_io_calls=len(io),
        native_io_after_exec=sum(row['after_actual_exec'] for row in io),
        sequential_calls=sum(row['nr'] in (0, 1) for row in io), positional_calls=sum(row['nr'] in (17, 18) for row in io),
        raw_evidence=captured, io_records=io, events=events, msrs=msrs,
        first_production_model_disagreement=differences[0] if differences else None,
        frames_sha256=sha(frames.read_bytes()), states_sha256=sha(states.read_bytes()),
        trace_sha256=sha(trace.read_bytes()), log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False); Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    identity = dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
        capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir),
        views=build.bootstrap.validate_compiler(args.link_views_compiler_dir))
    execution = pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
    report = dict(schema='heptakernel.native-vfs-linked-io-guest.v1', status='FAIL', inputs=inputs,
        toolchains=identity, execution_tools=execution, builds=[], observations=[], full_linux_acceptance='HOLD',
        all_target_code_hia=False, general_faultable_user_copy=False, original_full_width_syscall_contract=True)
    try:
        report['original_raw_guard_refusal'] = pio.raw.guard_refusal(out)
        derivations = derive(out); report['fixture_derivations'] = derivations
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config, production = compile_base(args, out); report['native_entry'] = config
        report['production_bundle'] = production
        for case in CASES:
            prepared = prepare(case); control = compile_control(args, out, case, production)
            record = link(out, prepared, base, config, production, control); report['builds'].append(record)
            if case == 'ok':
                report['linux_reference'] = pio.linux_reference(prepared['payloads']['parent'], out / 'linux-reference.json')
            for board in ('pc', 'q35'):
                observation = observe(args, out, record, prepared, board); report['observations'].append(observation)
                print(case + '/' + board + ': native cross-object I/O after actual exec ' + observation['status'], flush=True)
        altered = {item['path']: item['after_sha256'] for item in derivations}
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == dict(kernel=pio.raw.raw_capture.validate_kernel(args.kernel_compiler_dir),
            capture=pio.raw.raw_capture.validate_capture(args.capture_compiler_dir),
            views=build.bootstrap.validate_compiler(args.link_views_compiler_dir))
        assert execution == pio.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        positives = [row for row in report['observations'] if row['case'] == 'ok']
        report.update(status='PASS', all_inputs_reread=True, guest_runs=len(report['observations']),
            actual_exec_publications=len(report['observations']), positive_raw_captures=sum(row['raw_captures'] for row in positives),
            positive_native_io_calls=sum(row['native_io_calls'] for row in positives),
            positive_native_io_after_exec=sum(row['native_io_after_exec'] for row in positives),
            positive_sequential_calls=sum(row['sequential_calls'] for row in positives),
            positive_positional_calls=sum(row['positional_calls'] for row in positives))
    except BaseException as error:
        report['failure'] = dict(type=type(error).__name__, detail=str(error)); raise
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir', 'link-views-compiler-dir'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--qemu', required=True); parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    for name in ('compiler', 'kernel_compiler_dir', 'capture_compiler_dir', 'link_views_compiler_dir'):
        setattr(args, name, getattr(args, name).resolve())
    if args.workspace_worker:
        report = worker(args)
    else:
        out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False); workspace = out / 'workspace'; workspace.mkdir(); inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items():
            assert sha((workspace / name).read_bytes()) == digest, name
        command = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_vfs_linked_io.py'), '--workspace-worker',
            '--compiler', str(args.compiler), '--kernel-compiler-dir', str(args.kernel_compiler_dir),
            '--capture-compiler-dir', str(args.capture_compiler_dir), '--link-views-compiler-dir', str(args.link_views_compiler_dir),
            '--qemu', args.qemu, '--output', str(out / 'run')]
        if args.qemu_binary:
            command += ['--qemu-binary', str(args.qemu_binary.resolve())]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / 'run/report.json').read_bytes()); assert report['inputs'] == inputs
        for name, digest in inputs.items():
            assert sha((ROOT / name).read_bytes()) == digest, ('live input changed', name)
        report.update(isolated_workspace=str(workspace), live_inputs_reread=True, worker_exit=process.returncode)
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    keys = ('status', 'guest_runs', 'positive_raw_captures', 'positive_native_io_calls', 'positive_native_io_after_exec')
    print(json.dumps({key: report[key] for key in keys}), flush=True)


if __name__ == '__main__':
    main()
