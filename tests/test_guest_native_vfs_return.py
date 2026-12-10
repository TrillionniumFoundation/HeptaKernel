#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full canonical VFS/Linux regressions and exact native user-return records."""
from __future__ import annotations

import argparse
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
from build_guest_open import sha, symbols, text_section, compile_object
from native_guest_entry import FLAGS as ENTRY_FLAGS, SUBJECTS as ENTRY_SUBJECTS
from native_guest_return import FLAGS as RETURN_FLAGS, INPUTS as RETURN_INPUTS, check_boot
from test_x86_user_return_frame import model as frame_model, CAPTURE, U64
from test_guest_native_syscall_setup import msr_snapshot
from tools.bootstrap_hia_kernel import validate_compiler as validate_kernel
from tools.bootstrap_hia_user_frame import validate_compiler as validate_return

PREFIXES = ('guest-open', 'guest-open-pio', 'guest-open-seek',
            'guest-open-truncate', 'guest-open-replace', 'guest-open-otrunc')
HIGH = 0xFFFF800000000000
FRAME_MARKER = b'HIA GUEST OPEN FRAME ADMITTED'
PASS_MARKER = b'HIA CPL3 OPEN O_TRUNC INODE ALLOCATION ORDER PASS'
USER_FAIL = b'HIA GUEST OPEN USER MISMATCH'
STATE_FAIL = b'HIA GUEST OPEN STATE MISMATCH'
# This existing mutant is stopped by the full-state observer inside dispatch,
# after the 20th admitted entry but before constructing that call's return.
PRE_RETURN_STATE_REJECTIONS = {('guest-open-seek', 'accept-overflow')}
SEEDS = dict(rbx=0x1011121314151617, rbp=0x2021222324252627,
             r8=0x3031323334353637, r9=0x4041424344454647,
             r12=0x6061626364656667, r13=0x7071727374757677,
             r14=0x18191A1B1C1D1E1F, r15=0x28292A2B2C2D2E2F)
FAULT_SEEDS = dict(SEEDS, rax=0x9192939495969798, rcx=0x8182838485868788,
                   rdx=0x7172737475767778, rsi=0x6162636465666768,
                   rdi=0x5152535455565758, r8=0x4142434445464748,
                   r9=0x3132333435363738, r10=0x2122232425262728,
                   r11=0x1112131415161718)


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, capture_output=True,
                          timeout=300, **kwargs).stdout


def resolve_qemu(command):
    """Bind the same executable subprocess would select, including PATH names."""
    executable = shutil.which(str(command))
    if executable is None:
        raise FileNotFoundError('QEMU executable is unavailable: ' + str(command))
    return str(Path(executable).resolve(strict=True))


def retained(command, out, label, env=None):
    result = subprocess.run([str(x) for x in command], capture_output=True, timeout=600, env=env)
    (out / (label + '.stdout')).write_bytes(result.stdout)
    (out / (label + '.stderr')).write_bytes(result.stderr)
    assert result.returncode == 0, (label, result.returncode,
                                  result.stdout.decode(errors='replace')[-2000:],
                                  result.stderr.decode(errors='replace')[-2000:])
    return dict(command=[str(x) for x in command], returncode=result.returncode,
                stdout_sha256=sha(result.stdout), stderr_sha256=sha(result.stderr))


def module(prefix, kind):
    return importlib.import_module(kind + '_' + prefix.replace('-', '_'))


def parse(raw):
    at, records = 0, []
    sizes = {'C': 176, 'R': 160, 'H': 40, 'F': 64, 'I': 32, 'D': 40}
    while at < len(raw):
        assert at + 9 <= len(raw)
        kind = chr(raw[at]); size = struct.unpack_from('<Q', raw, at + 1)[0]
        assert kind in sizes and size == sizes[kind] and at + 9 + size <= len(raw)
        records.append((kind, raw[at + 9:at + 9 + size])); at += 9 + size
    return records


def trace_events(path):
    text = path.read_text()
    pattern = re.compile(r'^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+).*?SP=([0-9a-f]+):([0-9a-f]+)', re.M | re.I)
    found = list(pattern.finditer(text)); events = []
    for index, found_event in enumerate(found):
        values = [int(value, 16) for value in found_event.groups()]
        block = text[found_event.end():found[index + 1].start() if index + 1 < len(found) else len(text)]
        registers = {name.lower(): int(value, 16) for name, value in
                     re.findall(r'\b(R(?:AX|BX|CX|DX|SI|DI|BP|SP|[89]|1[0-5]))\s*=([0-9a-f]{16})', block, re.I)}
        events.append(dict(zip(('vector', 'error', 'cpl', 'cs', 'rip', 'ss', 'rsp'), values)) | {'registers': registers})
    return events


def linked(elf, image, objects, builder):
    bound = builder.verify_linked(elf, image, objects)
    table = symbols(elf)
    spans = [(table[name], table[name] + size, name) for name, size in
             (('gopen_native_request', 176), ('gopen_native_reply', 16),
              ('gopen_native_frame', 160), ('gopen_native_context', 40))]
    spans.sort()
    assert all(0x100000 <= start < end <= 0x400000 for start, end, _ in spans)
    assert all(first[1] <= second[0] for first, second in zip(spans, spans[1:]))
    assert table['gopen_native_frame'] % 16 == 0
    bound['owned_supervisor_return_spans'] = spans
    return table, bound


def gate(target):
    return ((target & 0xffff) | (8 << 16) | (0x8e << 40) |
            (((target >> 16) & 0xffff) << 48), target >> 32)


def check_records(raw, table, scenario, case='ok', *, fault_probe=False, handoff=False,
                  control=None, all_results=False):
    records = parse(raw)
    at, calls, faults, returns, native_traps = 0, [], [], [], []
    pending = None
    if fault_probe:
        assert records and records[0][0] == 'I'
        assert struct.unpack('<4Q', records[0][1]) == (*gate(table['exception64']), *gate(table['gopen_native_page_fault']))
        at += 1
    while at < len(records):
        kind, payload = records[at]
        if kind == 'D':
            assert control in ('deleted-terminal', 'null-ss-refused') and at + 1 == len(records)
            native_traps.append(struct.unpack('<5Q', payload)); at += 1; continue
        if kind == 'F':
            assert fault_probe and pending is None and len(faults) < 2
            address, sequence, error, rip, cs, flags, rsp, ss = struct.unpack('<8Q', payload)
            label = 'read' if not faults else 'write'
            assert sequence == len(faults)
            assert (address, error) == ((0x100000, 5) if label == 'read' else (0x400000, 7))
            assert rip == 0x400000 + table['gopen_native_fault_' + label] - table['gopen_user_start']
            assert (cs, rsp, ss) == (0x43, 0x602000, 0x3b) and flags & 0x10000
            faults.append(dict(address=address, sequence=sequence, error_code=error, rip=rip, flags=flags))
            pending = flags
            at += 1; continue
        assert kind == 'C' and at + 2 < len(records)
        assert records[at + 1][0] == 'R' and records[at + 2][0] == 'H'
        actual = records[at + 1][1]
        operation, result, target, cs, flags, rsp, ss, *captured = struct.unpack('<22Q', payload)
        phase, kernel_cs, kernel_ss, kernel_flags, kernel_rsp = struct.unpack('<5Q', records[at + 2][1])
        status, receipt, expected = frame_model(payload, 16, b'\xa9' * 160)
        assert status == 0 and receipt == struct.pack('<2Q', 0, 20)
        if case == 'corrupt-r10':
            frame = list(struct.unpack('<20Q', expected)); frame[5] ^= 1; expected = struct.pack('<20Q', *frame)
        if control == 'wrong-fault-r12' and operation == 2:
            frame = list(struct.unpack('<20Q', expected)); frame[3] = frame[2]; expected = struct.pack('<20Q', *frame)
        assert actual == expected
        assert (cs, ss) == (0x43, 0x3b) and kernel_cs == 8 and not kernel_flags & 0x200
        if operation == 1:
            assert pending is None and phase == len(calls) + 1
            inputs = scenario.abi(scenario.SCENARIO[len(calls)])
            if len(inputs) == 5:
                nr, arg1, arg2, arg3, wanted = inputs; arg4 = 0x5051525354555657
            else:
                nr, arg1, arg2, arg3, arg4, wanted = inputs
            redirected = handoff and not calls
            label = 'gopen_native_handoff_user' if redirected else 'gopen_return_' + str(len(calls))
            assert target == 0x400000 + table[label] - table['gopen_user_start']
            assert (flags, rsp) == ((0x246, 0x601f40) if redirected else (0x202, 0x602000))
            registers = dict(SEEDS, rax=nr, rdi=arg1, rsi=arg2, rdx=arg3, r10=arg4, rcx=target, r11=flags)
            assert captured == [registers[name] & U64 for name in CAPTURE], (case, len(calls), captured, registers)
            assert (kernel_ss, kernel_rsp) == (0x10, table['stack_top'] - 16)
            calls.append(dict(sequence=len(calls), syscall=nr, result=result if result < 1 << 63 else result - (1 << 64),
                              expected_result=wanted, rip=target, flags=flags, user_rsp=rsp,
                              alternate_user_context=redirected))
        else:
            assert operation == 2 and pending is not None and phase == 1
            label = 'read' if len(faults) == 1 else 'write'
            assert target == 0x400000 + table['gopen_native_after_' + label] - table['gopen_user_start']
            assert result == 0 and flags == pending and rsp == 0x602000
            assert captured == [FAULT_SEEDS[name] for name in CAPTURE]
            assert (kernel_ss, kernel_rsp) == (0, table['stack_top'] - 192)
            pending = None
        returns.append(dict(kind='syscall' if operation == 1 else 'page-fault',
                            frame_sha256=sha(actual), capture_sha256=sha(payload), rip=target,
                            user_rsp=rsp, flags=flags, current_cs=kernel_cs, current_ss=kernel_ss,
                            current_flags=kernel_flags, supervisor_rsp=kernel_rsp))
        at += 3
    assert pending is None and len(returns) == len(calls) + len(faults)
    for call in (calls if case == 'ok' or all_results else calls[:-1]):
        assert call['result'] == call['expected_result'], (case, call)
    return dict(calls=calls, faults=faults, returns=returns, native_traps=native_traps)


def verify_component(prefix, out, raw_directory):
    builder = module(prefix, 'build'); tester = module(prefix, 'test')
    scenario = importlib.import_module(prefix.replace('-', '_') + '_scenario')
    manifest = json.loads(Path('build', prefix + '-build-report.json').read_text())
    report = json.loads(Path('build', prefix + '-report.json').read_text())
    assert report['status'] == 'PASS' and manifest['native_return']['flags'] == RETURN_FLAGS
    for path, digest in manifest['inputs'].items(): assert sha(Path(path).read_bytes()) == digest, path
    directory = out / prefix; directory.mkdir()
    observations = []
    for row in report['qemu_runs']:
        case, machine = row['case'], row['machine']; record = manifest['cases'][case]
        elf, image = Path(record['elf']), Path(record['image'])
        assert sha(elf.read_bytes()) == record['elf_sha256'] and sha(image.read_bytes()) == record['image_sha256']
        table, binding = linked(elf, image, record['objects'], builder)
        counts = check_boot(Path('build', prefix + '-' + case + '-boot.o'))
        raw_path = raw_directory / (image.stem + '-' + machine + '.frames')
        evidence = check_records(raw_path.read_bytes(), table, scenario, case,
                                 all_results=case in getattr(tester, 'KERNEL_REFUSALS', set()))
        expected_returns = row['admitted_frames'] - int((prefix, case) in PRE_RETURN_STATE_REJECTIONS)
        assert len(evidence['calls']) == expected_returns, (prefix, case, len(evidence['calls']), expected_returns)
        assert not evidence['faults'] and not evidence['native_traps']
        log = Path('build', prefix + '-' + machine + '-' + case + '.log')
        snapshot = msr_snapshot({'expected_lstar': table['syscall_kernel_entry64'] + HIGH}, log.read_text())
        assert log.read_text().splitlines().count('HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
        retained_files = {}
        for path in (raw_path, log,
                     Path('build', prefix + '-' + machine + '-' + case + '.trace')):
            shutil.copyfile(path, directory / path.name)
            retained_files[str(directory / path.name)] = sha(path.read_bytes())
        assert retained_files[str(directory / log.name)] == row['log_sha256']
        assert retained_files[str(directory / (prefix + '-' + machine + '-' + case + '.trace'))] == row['trace_sha256']
        observations.append(dict(case=case, machine=machine, status='PASS', raw_sha256=sha(raw_path.read_bytes()),
                                 admitted_syscalls=row['admitted_frames'], prepared_returns=expected_returns,
                                 pre_return_state_rejection=(prefix, case) in PRE_RETURN_STATE_REJECTIONS,
                                 retained_files=retained_files, assembly_sites=counts,
                                 binding=binding, evidence=evidence, msr_snapshot=snapshot))
    for suffix in ('build-report.json', 'report.json', 'linux-oracle.json'):
        shutil.copyfile(Path('build', prefix + '-' + suffix), directory / suffix)
    return dict(status='PASS', observations=observations, linux_comparisons=report['linux_matching_raw_syscall_calls'],
                guest_syscall_sites=report['guest_syscall_sites'], compiler=manifest['native_return']['compiler'])


def controls(core, qemu, out):
    out.mkdir()
    builder = module('guest-open-otrunc', 'build')
    scenario = importlib.import_module('guest_open_otrunc_scenario')
    manifest = json.loads(Path('build/guest-open-otrunc-build-report.json').read_text())
    baseline = manifest['cases']['ok']
    original = baseline['objects']['native_restore_user_frame']
    native = text_section(original['object'])[1]
    pop_sequence = bytes.fromhex('415f415e415d415c415b415a415941585d5f5e5a595b5848cf0f0b')
    ss_sequence = bytes.fromhex('668cd26681e2efff6683fa0074020f0b')
    assert native.count(pop_sequence) == native.count(ss_sequence) == 1
    pop_at, ss_at = native.index(pop_sequence), native.index(ss_sequence)
    variants, definitions = {}, {
        'deleted-terminal': (pop_at + len(pop_sequence) - 4, b'\x48\xcf', b'\x90\x90'),
        'missing-r12': (pop_at + 6, b'\x41\x5c', b'\x58\x90'),
        'null-ss-refused': (ss_at, ss_sequence, bytes.fromhex('668cd290909090906683fa1074020f0b')),
    }
    for name, (offset, before, after) in definitions.items():
        assert len(before) == len(after) and native[offset:offset + len(before)] == before
        changed = native[:offset] + after + native[offset + len(before):]
        text, obj = out / (name + '.text'), out / (name + '.o')
        text.write_bytes(changed)
        run('objcopy', '--update-section', '.text=' + str(text), original['object'], obj)
        assert text_section(obj)[1] == changed and not run('nm', '-u', obj).strip()
        metadata = {**original, 'object': str(obj), 'object_sha256': sha(obj.read_bytes()),
                    'native_text_sha256': sha(changed), 'artifact_producer': 'controlled-native-object-mutation',
                    'mutation': dict(offset=offset, before=before.hex(), after=after.hex())}
        variants[name] = ('native_restore_user_frame', metadata)
    source_path = ROOT / 'src/x86_user_return_frame.hepta'
    source = source_path.read_bytes()
    before = b'  value_3:u64 = call(q12,source_3) {"function":"read_req"}'
    after = b'''  kind_at_3:usize = const() {"value":0}
  kind_3:u64 = call(q12,kind_at_3) {"function":"read_req"}
  fault_kind_3:u64 = const() {"value":2}
  is_fault_3:bool = compare.eq(kind_3,fault_kind_3)
  wrong_source_3:usize = const() {"value":152}
  selected_source_3:usize = select(is_fault_3,wrong_source_3,source_3)
  value_3:u64 = call(q12,selected_source_3) {"function":"read_req"}'''
    assert source.count(before) == 1
    edited = source.replace(before, after)
    mutation = out / 'wrong-fault-r12.hepta'; mutation.write_bytes(edited)
    obj, metadata = compile_object(str(core), 'wrong-fault-r12', edited, 'f0', 'native_user_return_frame', 'vfs-native-return')
    metadata.update(source=str(mutation), compiler_sha256=sha(core.read_bytes()),
                    artifact_producer='compiled-HIA-source-mutation')
    assert metadata['native_text_sha256'] != baseline['objects']['native_user_return_frame']['native_text_sha256']
    variants['wrong-fault-r12'] = ('native_user_return_frame', metadata)
    flags = ['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
             'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK',
             'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE',
             'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC', 'HEPTAKERNEL_TEST_GOPEN_NATIVE_PF',
             *ENTRY_FLAGS, *RETURN_FLAGS]
    images, observations = {}, []
    for case in ('fault-complete', 'handoff-fault-complete', *variants):
        records = dict(baseline['objects'])
        if case in variants:
            name, metadata = variants[case]; records[name] = metadata
        extra_flags = ['HEPTAKERNEL_TEST_GOPEN_NATIVE_HANDOFF'] if case == 'handoff-fault-complete' else []
        boot, elf, image = (out / (case + suffix) for suffix in ('-boot.o', '.elf', '-multiboot.elf'))
        run('cc', *('-D' + flag + '=1' for flag in flags + extra_flags), '-c', '-m64', '-nostdlib',
            '-fno-pie', '-o', boot, ROOT / 'arch/x86_64/boot.S')
        counts = check_boot(boot)
        run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T',
            ROOT / 'arch/x86_64/linker.ld', '-o', elf, boot, *(record['object'] for record in records.values()))
        assert not run('nm', '-u', elf).strip()
        run('objcopy', '-O', 'elf32-i386', elf, image)
        table, binding = linked(elf, image, records, builder)
        images[case] = dict(objects=records, elf=str(elf), image=str(image),
                            elf_sha256=sha(elf.read_bytes()), image_sha256=sha(image.read_bytes()),
                            observer_sha256=sha(boot.read_bytes()), assembly_sites=counts, binding=binding)
        for machine in ('pc', 'q35'):
            base = out / (case + '-' + machine)
            trace, raw_path = base.with_suffix('.trace'), base.with_suffix('.frames')
            command = [qemu, '-accel', 'tcg', '-machine', machine, '-cpu', 'max', '-m', '128M',
                       '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
                       '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', str(image),
                       '-d', 'int', '-D', str(trace), '-debugcon', 'file:' + str(raw_path)]
            result = subprocess.run(command, capture_output=True, timeout=25)
            base.with_suffix('.stdout').write_bytes(result.stdout)
            base.with_suffix('.stderr').write_bytes(result.stderr)
            positive = case.endswith('complete')
            assert result.returncode == (45 if positive else 35), (case, machine, result.returncode, result.stdout, result.stderr)
            evidence = check_records(raw_path.read_bytes(), table, scenario, fault_probe=True,
                                     handoff=case == 'handoff-fault-complete', control=None if positive else case)
            lines = result.stdout.splitlines()
            assert lines.count(FRAME_MARKER) == (89 if positive else 1)
            assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
            snapshot = msr_snapshot({'expected_lstar': table['syscall_kernel_entry64'] + HIGH}, result.stdout.decode())
            events = trace_events(trace)
            identities = [(event['vector'], event['cpl'], event['cs'], event['rip']) for event in events]
            expected_faults = [(14, 3, 0x43, fault['rip']) for fault in evidence['faults']]
            if positive:
                assert len(evidence['calls']) == 89 and len(evidence['faults']) == 2 and len(evidence['returns']) == 91
                assert not evidence['native_traps'] and lines.count(PASS_MARKER) == 1
                assert lines.count(b'HIA GUEST OPEN REFUSED UNCHANGED') == sum(scenario.abi(row)[-1] < 0 for row in scenario.SCENARIO)
                assert identities == expected_faults + [(6, 3, 0x43, binding['user_ok_rip'])]
                observation = 'All 89 original VFS syscalls complete after two exact native full-register page-fault returns.'
                if extra_flags:
                    assert evidence['calls'][0]['user_rsp'] == 0x601f40 and evidence['calls'][0]['flags'] == 0x246
                    observation += ' Actual alternate entry checks RSP=0x601f40 and RFLAGS=0x246 before resuming the original program.'
            elif case in ('deleted-terminal', 'null-ss-refused'):
                delta = (pop_at + len(pop_sequence) - 2 if case == 'deleted-terminal' else ss_at + len(ss_sequence) - 2) - original['entry_offset']
                expected_rip = table['native_restore_user_frame'] + delta + (HIGH if case == 'deleted-terminal' else 0)
                assert identities == expected_faults + [(6, 0, 8, expected_rip)]
                assert len(evidence['native_traps']) == 1 and lines.count(STATE_FAIL) == 1
                rip, cs, saved_flags, saved_rsp, ss = evidence['native_traps'][0]
                assert (rip, cs, ss) == (expected_rip, 8, 0x10 if case == 'deleted-terminal' else 0)
                assert not saved_flags & 0x200
                if case == 'deleted-terminal':
                    assert not evidence['faults'] and saved_rsp == table['gopen_native_frame'] + 120
                else:
                    # Real PF capture consumes 176 bytes. The qualified terminal's
                    # two call/push pairs and native frames consume 32+0x50+0x260.
                    assert len(evidence['faults']) == 1
                    assert table['stack_bottom'] <= saved_rsp == table['stack_top'] - 176 - 32 - 0x50 - 0x260
                observation = 'Exact native terminal sentinel.' if case == 'deleted-terminal' else 'Exact native caller-SS guard rejects the real null-SS page-fault entry.'
            else:
                assert identities == expected_faults + [(6, 3, 0x43, binding['user_bad_rip'])]
                assert not evidence['native_traps'] and lines.count(USER_FAIL) == 1
                value = 0xDECAFBAD12345678 if case == 'missing-r12' else FAULT_SEEDS['r13']
                assert events[-1]['registers']['r12'] == value
                assert len(evidence['faults']) == (0 if case == 'missing-r12' else 1)
                observation = 'Actual CPL3 R12 equals the exact omitted-restoration poison.' if case == 'missing-r12' else 'Actual CPL3 R12 contains captured R13 after the independently compiled fault-only frame mutation.'
            observations.append(dict(case=case, machine=machine, status='PASS', command=command,
                                     exit_code=result.returncode, observation=observation, events=events,
                                     msr_snapshot=snapshot, evidence=evidence,
                                     raw_sha256=sha(raw_path.read_bytes()), stdout_sha256=sha(result.stdout),
                                     stderr_sha256=sha(result.stderr), trace_sha256=sha(trace.read_bytes())))
            print(json.dumps(dict(case=case, machine=machine, status='PASS', syscalls=len(evidence['calls']), faults=len(evidence['faults']))), flush=True)
    return dict(images=images, observations=observations)


def frozen_inputs():
    paths = {ROOT / path for path in RETURN_INPUTS}
    paths.update(ROOT / source for _, source, _ in ENTRY_SUBJECTS)
    for prefix in PREFIXES:
        builder = module(prefix, 'build')
        paths.update(ROOT / source for source, _, _ in (*builder.OBJECTS[:-2], *builder.SUBJECTS))
    paths.update((ROOT / 'arch/x86_64').glob('vfs_guest_open*.inc.S'))
    paths.update((ROOT / 'tests').glob('*guest_open*.py'))
    paths.update(ROOT / path for path in (
        'arch/x86_64/boot.S', 'arch/x86_64/linker.ld', 'tests/native_guest_entry.py',
        'tests/test_guest_native_vfs_return.py', 'tests/qemu_native_return_capture.py',
        'tests/test_x86_user_return_frame.py', 'tests/test_guest_native_syscall_setup.py',
        'tests/test_guest_native_iret_user.py', 'tests/test_guest_fcntl.py', 'tests/build_guest_fcntl.py',
        'tests/build_guest_pwrite.py', 'tests/test_guest_pio_native.py', 'tests/test_guest_io_native.py',
        'tests/build_guest_io.py', 'tests/build_guest_pio.py', 'tests/test_guest_io.py',
        'tests/test_guest_pio.py', 'tests/test_boot.py', 'tests/test_pmm_multi_arena.py',
        'tests/boot-cases.json', 'tools/pack_boot_cases.py', 'tools/bootstrap_hia_kernel.py',
        'Makefile', 'tools/vfs_native_return.mk', '.github/workflows/vfs-native-return.yml',
        'compatibility/hia-toolchain-lock.json', 'compatibility/hia-kernel-toolchain-lock.json'))
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path, required=True)
    ap.add_argument('--kernel-compiler-dir', type=Path, required=True)
    ap.add_argument('--return-compiler-dir', type=Path, required=True)
    ap.add_argument('--qemu', required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    args.qemu = resolve_qemu(args.qemu)
    os.chdir(ROOT)
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    raw_directory = out / 'raw'; raw_directory.mkdir()
    core, kernel, terminal = args.compiler.resolve(), args.kernel_compiler_dir.resolve(), args.return_compiler_dir.resolve()
    core_sha = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
    assert sha(core.read_bytes()) == core_sha
    initial = frozen_inputs()
    report = dict(schema='heptakernel.native-vfs-user-return.v1', status='FAIL', full_linux_acceptance='HOLD',
                  source_commit=run('git', 'rev-parse', 'HEAD').decode().strip(), inputs=initial,
                  core_compiler_sha256=core_sha, kernel_compiler=validate_kernel(kernel),
                  return_compiler=validate_return(terminal), qemu=run(args.qemu, '--version').decode().splitlines()[0],
                  commands=[], components={}, native_sysret_claimed=False,
                  remaining_assembly=['32-bit bootstrap', 'raw register capture and coordination', 'independent observation'])
    env = dict(os.environ, HEPTAKERNEL_RETURN_QEMU=args.qemu,
               HEPTAKERNEL_RETURN_RECORDS=str(raw_directory))
    wrapper = ROOT / 'tests/qemu_native_return_capture.py'
    try:
        for prefix in PREFIXES:
            suffix = prefix.replace('-', '_')
            report['commands'].append(retained([sys.executable, '-I', '-S', '-B', 'tests/build_' + suffix + '.py',
                core, '--native-entry-compiler-dir', kernel, '--native-return-compiler-dir', terminal], out, prefix + '-build'))
            report['commands'].append(retained([sys.executable, '-I', '-S', '-B', 'tests/test_' + suffix + '.py', wrapper],
                                               out, prefix + '-test', env))
            report['components'][prefix] = verify_component(prefix, out, raw_directory)
            print(prefix + ': full unchanged VFS/Linux oracle plus exact native return records PASS', flush=True)
        report['controls'] = controls(core, args.qemu, out / 'controls')
        assert frozen_inputs() == initial
        assert sha(core.read_bytes()) == core_sha
        assert validate_kernel(kernel) == report['kernel_compiler']
        assert validate_return(terminal) == report['return_compiler']
        for prefix in PREFIXES:
            manifest = json.loads(Path('build', prefix + '-build-report.json').read_text())
            for record in manifest['cases'].values():
                assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
                assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
                for obj in record['objects'].values():
                    assert sha(Path(obj['object']).read_bytes()) == obj['object_sha256']
                    assert sha(Path(obj['source']).read_bytes()) == obj['source_sha256']
        for record in report['controls']['images'].values():
            assert sha(Path(record['elf']).read_bytes()) == record['elf_sha256']
            assert sha(Path(record['image']).read_bytes()) == record['image_sha256']
            for obj in record['objects'].values():
                assert sha(Path(obj['object']).read_bytes()) == obj['object_sha256']
                assert sha(Path(obj['source']).read_bytes()) == obj['source_sha256']
        for component in report['components'].values():
            for observation in component['observations']:
                for path, digest in observation['retained_files'].items():
                    assert sha(Path(path).read_bytes()) == digest
        for observation in report['controls']['observations']:
            base = out / 'controls' / (observation['case'] + '-' + observation['machine'])
            for suffix, field in (('.frames', 'raw_sha256'), ('.stdout', 'stdout_sha256'),
                                  ('.stderr', 'stderr_sha256'), ('.trace', 'trace_sha256')):
                assert sha(base.with_suffix(suffix).read_bytes()) == observation[field]
        report.update(status='PASS', frozen_inputs_unchanged=True, compilers_objects_images_revalidated=True,
                      raw_observations_revalidated=True, actual_original_vfs_linux_oracles_unchanged=True)
    finally:
        (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps(dict(status=report['status'], components=len(report['components']),
                          cases=sum(len(component['observations']) for component in report['components'].values()),
                          additional_cases=len(report['controls']['observations']), report=str(out / 'report.json'))))


if __name__ == '__main__':
    main()
