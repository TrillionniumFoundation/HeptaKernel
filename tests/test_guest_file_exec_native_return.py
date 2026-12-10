#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real file-backed exec publication, exact native return and Linux execution."""
from __future__ import annotations

import argparse
import copy
import gzip
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))
import build_guest_file_exec as builder
import guest_file_exec_scenario as scenario
from build_guest_open import sha, symbols, text_section, compile_object
from native_guest_return import check_boot
from test_x86_user_return_frame import model as frame_model, CAPTURE, RESTORED, U64
from test_guest_native_vfs_return import (SEEDS, HIGH, retained, trace_events, resolve_qemu,
                                        frozen_inputs as vfs_inputs)
from test_guest_native_syscall_setup import msr_snapshot
from tools.bootstrap_hia_kernel import validate_compiler as validate_kernel
from tools.bootstrap_hia_user_frame import validate_compiler as validate_return

PUBLISH = b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED'
ADMITTED = b'HIA GUEST OPEN FRAME ADMITTED'
SUCCESS = b'HIA CPL3 CANONICAL FILE EXECVE PASS'
STATE_FAIL = b'HIA GUEST OPEN STATE MISMATCH'
SCHEMA = 'heptakernel.native-file-exec-user-return.v2'


def run(*command):
    return subprocess.check_output([str(value) for value in command], timeout=120)


def write_report(output, report):
    """Retain completed stages before a later stage or executor failure."""
    target = output / 'report.json'
    temporary = output / 'report.json.tmp'
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    temporary.replace(target)


def parse(raw):
    sizes = {'C':176, 'R':160, 'H':40, 'D':40,
             'X':9024, 'P':9024, 'M':12288, 'T':56}
    at, records = 0, []
    while at < len(raw):
        assert at + 9 <= len(raw)
        kind = chr(raw[at]); size = struct.unpack_from('<Q', raw, at + 1)[0]
        assert kind in sizes and size == sizes[kind] and at + 9 + size <= len(raw)
        records.append((kind, raw[at + 9:at + 9 + size])); at += 9 + size
    return records


def initial_stack():
    data = bytearray(4096)
    words = (1, 0x601fc0, 0, 0, 3, 0x400040, 4, 56, 5, 2,
             6, 4096, 9, 0x4000b0, 0, 0)
    struct.pack_into('<16Q', data, 3904, *words)
    data[4032:4038] = b'alpha\0'
    return bytes(data)


def startup(vectors=False, case='ok'):
    if vectors and case != 'omit-writer-textbusy':
        from guest_file_exec_vectors_scenario import ARGS, ENV
        from test_vfs_exec_vectors_native import stack_model
        return stack_model(ARGS, ENV)
    return 0x601f40, initial_stack()


def publication(records, at, model, payload, table, case, vectors=False):
    assert [kind for kind, _ in records[at:at + 4]] == ['X', 'P', 'M', 'T']
    canonical, receipt, physical, context = [data for _, data in records[at:at + 4]]
    expected_model = copy.deepcopy(model); scenario.close_exec(expected_model)
    epoch = model.inodes[0][0]
    stack_pointer, stack = startup(vectors, case)
    header = (0, 0, 1, epoch, len(payload), 2, 0x4000b0, stack_pointer)
    assert struct.unpack_from('<8Q', receipt) == header
    assert receipt[64:832] == expected_model.encode()[:768]
    assert receipt[832:4928] == bytes(model.inodes[0][2])
    assert receipt[4928:] == stack
    published_model = model if case == 'omit-cloexec-publication' else expected_model
    expected_state = published_model.encode() + struct.pack('<4Q', scenario.PIN_MAGIC, 2, 1, epoch)
    assert canonical == expected_state
    expected_memory = bytearray(payload + bytes(4096 - len(payload)) + bytes(4096) + stack)
    if case == 'omit-page-validation': expected_memory[12096] ^= 1
    assert physical == bytes(expected_memory)
    cr3, parent, directory, backing, code, data, user_stack = struct.unpack('<7Q', context)
    assert cr3 == table['pml4'] and directory == table['gexec_tables_a']
    assert parent & ~0x60 == directory | 7 and backing == 0x800000
    assert (code, data, user_stack) == (backing | 5, (backing + 4096) | 0x8000000000000007,
                                      (backing + 8192) | 0x8000000000000007)
    return expected_model, dict(canonical_state_sha256=sha(canonical), receipt_sha256=sha(receipt),
                               physical_bytes_sha256=sha(physical), receipt_header=header,
                               current_cr3=cr3, actual_parent=parent, directory=directory,
                               backing=backing, actual_leaf_entries=[code, data, user_stack],
                               actual_canonical_pin=list(struct.unpack_from('<4Q', canonical, 8992)),
                               original_file_bytes_sha256=sha(payload),
                               deliberate_cloexec_omission=case == 'omit-cloexec-publication',
                               deliberate_stack_byte_corruption=case == 'omit-page-validation')


def check_records(raw, record, table, payload, case, control=None, *, vectors=False):
    records = parse(raw)
    old_rows = list(scenario.prefix(payload))
    argv, envp = scenario.ARGV, 0
    if vectors:
        from guest_file_exec_vectors_scenario import ARGV, ENVP
        argv, envp = ARGV, ENVP
    if case in builder.REFUSALS or case == 'omit-page-validation':
        old_rows.append(('exec', 59, scenario.PATH, argv, envp, 0, -5, b''))
    old_rows.append(('exec', 59, scenario.PATH, argv, envp, 0, 0, b''))
    assert len(old_rows) == record['old_program_syscalls']
    new_rows = scenario.suffix()
    new_sites = dict(record['program_sites'])
    old_index = new_index = 0
    model = scenario.Model()
    launched, pending, at = False, None, 0
    calls, publications, mismatches = [], [], []
    while at < len(records):
        kind, request = records[at]
        if kind == 'X':
            assert not launched and pending is None
            updated, pending = publication(records, at, model, payload, table, case, vectors)
            model = updated; at += 4; continue
        assert kind == 'C' and [key for key, _ in records[at:at + 3]] == ['C', 'R', 'H']
        actual = records[at + 1][1]
        operation, result, rip, cs, flags, rsp, ss, *captured = struct.unpack('<22Q', request)
        phase, current_cs, current_ss, current_flags, current_rsp = struct.unpack('<5Q', records[at + 2][1])
        status, receipt, expected = frame_model(request, 16, b'\xa9' * 160)
        assert status == 0 and receipt == struct.pack('<2Q', 0, 20)
        row = new_rows[new_index] if launched else old_rows[old_index]
        label, nr, first, second, third, fourth, wanted, _ = row
        successful_exec = nr == 59 and result == 0
        assert operation == 1 and phase == len(calls) + 1
        assert (cs, flags, ss, current_cs, current_ss) == (0x43, 0x202, 0x3b, 8, 0x10)
        assert not current_flags & 0x200 and current_rsp == table['stack_top'] - 16
        if successful_exec:
            assert pending is not None and not launched
            assert (rip, rsp) == (0x4000b0, startup(vectors, case)[0])
            assert (rip, rsp) == tuple(pending['receipt_header'][6:8])
            pending['call_sequence'] = len(calls); publications.append(pending); pending = None
            if control is not None:
                values = list(struct.unpack('<20Q', expected))
                if control == 'old-stack': values[18] = 0x602000
                elif control == 'stale-rip':
                    values[15] = 0x400000 + table['gopen_return_' + str(old_index)] - table['gopen_user_start']
                else: raise AssertionError(control)
                expected = struct.pack('<20Q', *values)
        else:
            assert pending is None
            target = (new_sites[new_index] + 2 if launched else
                      0x400000 + table['gopen_return_' + str(old_index)] - table['gopen_user_start'])
            assert (rip, rsp) == (target, 0x602000)
        assert actual == expected, (case, phase)
        registers = dict(SEEDS, rax=nr, rdi=first, rsi=second, rdx=third,
                         r10=fourth, rcx=rip, r11=flags)
        assert captured == [registers[name] & U64 for name in CAPTURE], (case, phase, captured, registers)
        signed = result if result < 1 << 63 else result - (1 << 64)
        if signed != wanted:
            mismatches.append((len(calls), nr, wanted, signed))
        elif not successful_exec:
            scenario.advance(model, row)
        frame_values = struct.unpack('<20Q', actual)
        calls.append(dict(sequence=len(calls), syscall=nr, result=signed, expected_result=wanted,
                          new_program=launched, successful_exec=successful_exec,
                          requested_rip=rip, requested_rsp=rsp,
                          actual_frame_rip=frame_values[15], actual_frame_rsp=frame_values[18],
                          frame_sha256=sha(actual), capture_sha256=sha(request),
                          current_cs=current_cs, current_ss=current_ss,
                          supervisor_rsp=current_rsp, current_flags=current_flags))
        if launched: new_index += 1
        else: old_index += 1
        if successful_exec: launched = True
        at += 3
    assert pending is None and len(publications) == 1 and launched
    wanted_mismatch = {
        'omit-cloexec-publication': (24, 72, -9, 1),
        'omit-page-validation': (23, 59, -5, 0),
        'omit-open-textbusy': (35, 257, -26, 0),
        'omit-writer-textbusy': (11, 59, -26, 0),
    }
    assert mismatches == ([wanted_mismatch[case]] if case in wanted_mismatch else []), (case, mismatches)
    if mismatches: assert mismatches[-1][0] == len(calls) - 1
    if control is not None: assert len(calls) == 24 and not any(row['new_program'] for row in calls)
    return dict(calls=calls, publications=publications, intentional_mutant_results=mismatches)


def bound(record, payload):
    elf, image = Path(record['elf']), Path(record['image'])
    assert sha(elf.read_bytes()) == record['elf_sha256'] and sha(image.read_bytes()) == record['image_sha256']
    for path, digest in record['fixtures'].items(): assert sha(Path(path).read_bytes()) == digest
    for metadata in record['objects'].values():
        assert sha(Path(metadata['object']).read_bytes()) == metadata['object_sha256']
        assert sha(Path(metadata['source']).read_bytes()) == metadata['source_sha256']
    binding = builder.verify_linked(elf, image, record['objects'], payload,
                                    record['program_sites'], record['old_program_syscalls'])
    table = symbols(elf)
    spans = [(table[name], table[name] + size, name) for name, size in (
        ('gopen_native_request',176), ('gopen_native_reply',16), ('gopen_native_frame',160),
        ('gopen_native_context',40), ('gopen_native_exec_context',56))]
    spans.sort()
    assert all(0x100000 <= begin < end <= 0x400000 for begin, end, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert table['gopen_native_frame'] % 16 == 0
    return table, binding | {'owned_return_observer_spans':spans}


def original_runs(out, raw_directory):
    manifest = json.loads(Path('build/guest-file-exec-build-report.json').read_text())
    guest = json.loads(Path('build/guest-file-exec-validation.json').read_text())
    assert guest['status'] == 'PASS' and guest['runs'] == 18 and 'native_return' in manifest
    observations = []
    for row in guest['observations']:
        case, machine = row['case'], row['machine']; record = manifest['cases'][case]
        payload = Path('build/guest-file-exec-' + case + '-program.bin').read_bytes()
        table, binding = bound(record, payload)
        counts = check_boot(Path('build/guest-file-exec-' + case + '-boot.o'))
        raw_path = raw_directory / (Path(record['image']).stem + '-' + machine + '.frames')
        evidence = check_records(raw_path.read_bytes(), record, table, payload, case,
                                 vectors='vector_workload' in manifest)
        terminal_exit = case in ('ok', *builder.REFUSALS)
        assert len(evidence['calls']) == row['frames'] - int(terminal_exit)
        base = Path('build/guest-file-exec-' + machine + '-' + case)
        log, trace = base.with_suffix('.log'), base.with_suffix('.trace')
        assert sha(log.read_bytes()) == row['log_sha256'] and sha(trace.read_bytes()) == row['trace_sha256']
        snapshot = msr_snapshot({'expected_lstar':table['syscall_kernel_entry64'] + HIGH}, log.read_text())
        events = trace_events(trace)
        identities = [(event['vector'], event['error'], event['cpl'], event['cs'], event['rip']) for event in events]
        if case == 'old-code-fault':
            assert identities == [(14, 4, 3, 0x43, record['old_code_probe_rip'])]
            assert 'CR2=0000000000500000' in trace.read_text()
        elif (case in ('omit-cloexec-publication','omit-page-validation','omit-open-textbusy') or
              ('vector_workload' in manifest and case == 'omit-writer-textbusy')):
            assert identities == [(6, 0, 3, 0x43, record['new_user_bad_rip'])]
        else: assert not events
        files = {str(path):sha(path.read_bytes()) for path in (raw_path, log, trace)}
        observations.append(dict(case=case, machine=machine, status='PASS',
                                 admitted_syscalls=row['frames'], prepared_returns=len(evidence['calls']),
                                 terminal_exit_without_return=terminal_exit, retained_files=files,
                                 evidence=evidence, events=events, msr_snapshot=snapshot,
                                 binding=binding, assembly_sites=counts))
    return dict(manifest=manifest, unchanged_guest_report=guest, observations=observations,
                linux_oracle=json.loads(Path('build/guest-file-exec-linux-oracle.json').read_text()))


def controls(core, qemu, out, manifest):
    out.mkdir()
    baseline = manifest['cases']['ok']
    payload = Path('build/guest-file-exec-ok-program.bin').read_bytes()
    baseline_table = symbols(baseline['elf'])
    stale = 0x400000 + baseline_table['gopen_return_23'] - baseline_table['gopen_user_start']
    assert stale >= 0x401000
    source = (ROOT / 'src/x86_user_return_frame.hepta').read_bytes()
    images, observations = {}, []
    for name, index, replacement in (('old-stack', 18, 0x602000), ('stale-rip', 15, stale)):
        anchor = ('  value_' + str(index) + ':u64 = call(q12,source_' + str(index) +
                  ') {"function":"read_req"}').encode()
        replacement_source = f'''  original_{index}:u64 = call(q12,source_{index}) {{"function":"read_req"}}
  number_{index}:u64 = const() {{"value":59}}
  zero_{index}:u64 = const() {{"value":0}}
  exec_{index}:bool = compare.eq(rax12,number_{index})
  success_{index}:bool = compare.eq(result12,zero_{index})
  call_exec_{index}:bool = bool.and(syscall12,exec_{index})
  handoff_{index}:bool = bool.and(call_exec_{index},success_{index})
  replacement_{index}:u64 = const() {{"value":{replacement}}}
  value_{index}:u64 = select(handoff_{index},replacement_{index},original_{index})'''.encode()
        assert source.count(anchor) == 1
        edited = source.replace(anchor, replacement_source)
        source_path = out / (name + '.hepta'); source_path.write_bytes(edited)
        obj, metadata = compile_object(str(core), name, edited, 'f0', 'native_user_return_frame',
                                       'guest-file-exec-native-return')
        metadata.update(source=str(source_path), compiler_sha256=sha(core.read_bytes()),
                        artifact_producer='independently-compiled-HIA-source-control')
        assert metadata['native_text_sha256'] != baseline['objects']['native_user_return_frame']['native_text_sha256']
        objects = dict(baseline['objects']); objects['native_user_return_frame'] = metadata
        elf, image = out / (name + '.elf'), out / (name + '-multiboot.elf')
        run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '-T', ROOT / 'arch/x86_64/linker.ld', '-o', elf,
            'build/guest-file-exec-ok-boot.o', *(value['object'] for value in objects.values()))
        assert not run('nm', '-u', elf).strip()
        run('objcopy', '-O', 'elf32-i386', elf, image)
        record = {**baseline, 'elf':str(elf), 'image':str(image), 'objects':objects,
                  'elf_sha256':sha(elf.read_bytes()), 'image_sha256':sha(image.read_bytes())}
        table, binding = bound(record, payload)
        assert stale == 0x400000 + table['gopen_return_23'] - table['gopen_user_start']
        images[name] = record | {'binding':binding}
        for machine in ('pc','q35'):
            base = out / (name + '-' + machine)
            raw_path, trace = base.with_suffix('.frames'), base.with_suffix('.trace')
            command = [qemu, '-accel', 'tcg', '-machine', machine, '-cpu', 'max', '-m', '128M',
                       '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
                       '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', str(image),
                       '-d', 'int', '-D', str(trace), '-debugcon', 'file:' + str(raw_path)]
            result = subprocess.run(command, capture_output=True, timeout=25)
            base.with_suffix('.stdout').write_bytes(result.stdout)
            base.with_suffix('.stderr').write_bytes(result.stderr)
            lines = result.stdout.splitlines()
            assert result.returncode == 35 and lines.count(STATE_FAIL) == 1 and SUCCESS not in lines
            assert lines.count(ADMITTED) == 24 and lines.count(PUBLISH) == 1
            assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
            vectors = 'vector_workload' in manifest
            evidence = check_records(raw_path.read_bytes(), record, table, payload, 'ok', name, vectors=vectors)
            events = trace_events(trace)
            assert len(events) == 1
            event = events[0]
            rip, rsp, address, error = ((0x4000b0, 0x602000, 0x602000, 4) if name == 'old-stack'
                                        else (stale, startup(vectors)[0], stale, 20))
            assert (event['vector'], event['error'], event['cpl'], event['cs'], event['rip'],
                    event['ss'], event['rsp']) == (14, error, 3, 0x43, rip, 0x3b, rsp)
            assert 'CR2=' + format(address, '016x') in trace.read_text()
            final_frame = [data for kind, data in parse(raw_path.read_bytes()) if kind == 'R'][-1]
            values = struct.unpack('<20Q', final_frame)
            assert [event['registers'][name] for name in RESTORED] == list(values[:15])
            assert (values[15], values[18]) == (rip, rsp)
            snapshot = msr_snapshot({'expected_lstar':table['syscall_kernel_entry64'] + HIGH}, result.stdout.decode())
            files = {str(path):sha(path.read_bytes()) for path in
                     (raw_path, trace, base.with_suffix('.stdout'), base.with_suffix('.stderr'))}
            observations.append(dict(case=name, machine=machine, status='PASS', command=command,
                                     exit_code=result.returncode, exact_fault_address=address,
                                     event=event, evidence=evidence, msr_snapshot=snapshot, retained_files=files,
                                     all_15_fault_gprs_match_native_frame=True))
            print(name, machine, 'exact post-publication CPL3 fault and all 15 GPRs PASS', flush=True)
    return dict(images=images, observations=observations)


def frozen_inputs():
    result = vfs_inputs()
    paths = {
        'tests/build_guest_file_exec.py', 'tests/test_guest_file_exec.py',
        'tests/guest_file_exec_program.S', 'tests/guest_file_exec_scenario.py',
        'tests/test_vfs_exec_image_native.py', 'tests/test_guest_file_exec_native_return.py',
        'arch/x86_64/vfs_guest_file_exec.inc.S', 'arch/x86_64/vfs_guest_file_exec_user.inc.S',
        'src/vfs_exec_image.hepta', 'tools/vfs_native_exec_return.mk',
        'tests/test_vfs_exec_vectors_native.py', 'tests/guest_file_exec_vectors_scenario.py',
        'tests/fixtures/vfs_exec_image_f847f43.hepta.gz',
        '.github/workflows/vfs-native-exec-return.yml',
        'validation/native-guest-file-exec-20261205/guest-build-report.json.gz',
        'validation/native-vfs-user-return-20261205/component-reports.json.gz',
    }
    paths.update(source for source, _, _ in builder.SUBJECTS)
    result.update({path:sha((ROOT / path).read_bytes()) for path in sorted(paths)})
    return dict(sorted(result.items()))


def source_changes(old):
    """Historical machine bytes are only required for identical source inputs."""
    inputs = dict(old['inputs'])
    for record in old['cases'].values():
        for metadata in record['objects'].values():
            path = metadata['source']
            if not path.startswith('build/'):
                inputs[path] = metadata['source_sha256']
    return {path: {'historical_sha256': digest, 'current_sha256': sha((ROOT / path).read_bytes())}
            for path, digest in inputs.items() if sha((ROOT / path).read_bytes()) != digest}


def preserve_component(prefix, manifest, out):
    """Keep actual objects/images/logs before a later configuration overwrites build/."""
    paths = set(manifest['inputs'])
    for record in manifest['cases'].values():
        paths.update(record[field] for field in ('elf', 'image'))
        paths.update(record.get('fixtures', {}))
        for metadata in record['objects'].values():
            paths.update((metadata['object'], metadata['source']))
    paths.update(str(path.relative_to(ROOT)) for path in (ROOT / 'build').glob(prefix + '-*') if path.is_file())
    archive = out / (prefix + '-current-artifacts.tar.xz')
    with tarfile.open(archive, 'w:xz', preset=6) as retained_archive:
        for path in sorted(paths):
            retained_archive.add(ROOT / path, arcname=path, recursive=False)
    return dict(path=str(archive), sha256=sha(archive.read_bytes()), files=len(paths))


def old_exec_images(core, kernel, qemu, out):
    command = retained([sys.executable, '-I', '-S', '-B', 'tests/build_guest_file_exec.py', core, kernel],
                       out, 'legacy-build')
    old = json.loads(gzip.decompress((ROOT / 'validation/native-guest-file-exec-20261205/guest-build-report.json.gz').read_bytes()))
    current = json.loads(Path('build/guest-file-exec-build-report.json').read_text())
    assert 'native_return' not in current
    matches = {}
    for case, record in current['cases'].items():
        matches[case] = all(record[field] == old['cases'][case][field]
                            for field in ('elf_sha256','image_sha256'))
    changes = source_changes(old)
    assert len(matches) == 9
    if not changes:
        assert all(matches.values())
    execution = retained([sys.executable, '-I', '-S', '-B', 'tests/test_guest_file_exec.py', qemu],
                         out, 'legacy-test')
    observed = json.loads(Path('build/guest-file-exec-validation.json').read_text())
    assert observed['status'] == 'PASS' and observed['runs'] == 18
    artifact = preserve_component('guest-file-exec', current, out)
    return dict(command=command, execution=execution, historical_elf_and_image_comparison=matches,
                changed_historical_source_inputs=changes, current_guest_observations=observed,
                retained_current_artifacts=artifact,
                manifest=current, baseline='validation/native-guest-file-exec-20261205/guest-build-report.json.gz',
                baseline_sha256=sha((ROOT / 'validation/native-guest-file-exec-20261205/guest-build-report.json.gz').read_bytes()))


def old_nonexec_images(core, kernel, terminal, qemu, out):
    command = retained([sys.executable, '-I', '-S', '-B', 'tests/build_guest_open_otrunc.py', core,
                        '--native-entry-compiler-dir', kernel, '--native-return-compiler-dir', terminal],
                       out, 'nonexec-build')
    previous = json.loads(gzip.decompress((ROOT / 'validation/native-vfs-user-return-20261205/component-reports.json.gz').read_bytes()))
    old = previous['guest-open-otrunc']['build-report.json']
    current = json.loads(Path('build/guest-open-otrunc-build-report.json').read_text())
    matches = {case:all(record[field] == old['cases'][case][field] for field in ('elf_sha256','image_sha256'))
               for case, record in current['cases'].items() if case in old['cases']}
    added = sorted(current['cases'].keys() - old['cases'].keys())
    removed = sorted(old['cases'].keys() - current['cases'].keys())
    changes = source_changes(old)
    assert len(current['cases']) == 11
    if not changes:
        assert not added and not removed and all(matches.values())
    execution = retained([sys.executable, '-I', '-S', '-B', 'tests/test_guest_open_otrunc.py', qemu],
                         out, 'nonexec-test')
    observed = json.loads(Path('build/guest-open-otrunc-report.json').read_text())
    assert observed['status'] == 'PASS' and len(observed['qemu_runs']) == 22
    artifact = preserve_component('guest-open-otrunc', current, out)
    return dict(command=command, execution=execution, historical_elf_and_image_comparison=matches,
                added_historical_cases=added, removed_historical_cases=removed,
                changed_historical_source_inputs=changes, current_guest_observations=observed,
                retained_current_artifacts=artifact,
                manifest=current, baseline='validation/native-vfs-user-return-20261205/component-reports.json.gz',
                baseline_sha256=sha((ROOT / 'validation/native-vfs-user-return-20261205/component-reports.json.gz').read_bytes()))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler', type=Path, required=True)
    ap.add_argument('--kernel-compiler-dir', type=Path, required=True)
    ap.add_argument('--return-compiler-dir', type=Path, required=True)
    ap.add_argument('--qemu', required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--vectors', action='store_true')
    args = ap.parse_args()
    args.qemu = resolve_qemu(args.qemu)
    os.chdir(ROOT)
    core, kernel, terminal = args.compiler.resolve(), args.kernel_compiler_dir.resolve(), args.return_compiler_dir.resolve()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    raw = output / 'raw'; raw.mkdir()
    expected_core = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_text())['compiler_sha256']
    assert sha(core.read_bytes()) == expected_core
    inputs = frozen_inputs()
    report = dict(schema=SCHEMA, status='FAIL', full_linux_acceptance='HOLD', inputs=inputs,
                  source_parent_during_validation=run('git','rev-parse','HEAD').decode().strip(),
                  core_compiler_sha256=expected_core, kernel_compiler=validate_kernel(kernel),
                  return_compiler=validate_return(terminal), qemu=run(args.qemu,'--version').decode().splitlines()[0],
                  commands=[], native_sysret_claimed=False,
                  remaining_assembly='bootstrap, capture/layout adapter, bounded loader coordination and independent observations')
    env = dict(os.environ, HEPTAKERNEL_RETURN_QEMU=args.qemu,
               HEPTAKERNEL_RETURN_RECORDS=str(raw))
    try:
        report['legacy_exec_regression'] = old_exec_images(core, kernel, args.qemu, output)
        write_report(output, report)
        report['commands'].append(retained([sys.executable, '-I', '-S', '-B', 'tests/build_guest_file_exec.py',
            core, kernel, '--native-return-compiler-dir', terminal] + (['--vectors'] if args.vectors else []), output, 'native-build'))
        report['commands'].append(retained([sys.executable, '-I', '-S', '-B', 'tests/test_guest_file_exec.py',
            ROOT / 'tests/qemu_native_return_capture.py'], output, 'native-test', env))
        report['original'] = original_runs(output, raw)
        write_report(output, report)
        report['controls'] = controls(core, args.qemu, output / 'controls', report['original']['manifest'])
        write_report(output, report)
        report['nonexec_regression'] = old_nonexec_images(core, kernel, terminal, args.qemu, output)
        write_report(output, report)
        assert frozen_inputs() == inputs
        assert sha(core.read_bytes()) == expected_core
        assert validate_kernel(kernel) == report['kernel_compiler']
        assert validate_return(terminal) == report['return_compiler']
        for record in (*report['original']['manifest']['cases'].values(), *report['controls']['images'].values(),
                       *report['nonexec_regression']['manifest']['cases'].values()):
            for field, digest in (('elf','elf_sha256'),('image','image_sha256')):
                assert sha(Path(record[field]).read_bytes()) == record[digest]
            for metadata in record['objects'].values():
                assert sha(Path(metadata['object']).read_bytes()) == metadata['object_sha256']
                assert sha(Path(metadata['source']).read_bytes()) == metadata['source_sha256']
        for observation in (*report['original']['observations'], *report['controls']['observations']):
            for path, digest in observation['retained_files'].items():
                assert sha(Path(path).read_bytes()) == digest
        for section in ('legacy_exec_regression', 'nonexec_regression'):
            artifact = report[section]['retained_current_artifacts']
            assert sha(Path(artifact['path']).read_bytes()) == artifact['sha256']
        normal = Path('build/guest-file-exec-ok-program.bin').read_bytes()
        assert sha(normal) == report['original']['linux_oracle']['file_sha256']
        assert report['original']['linux_oracle']['actual_execve_entered_identical_elf'] is True
        report.update(status='PASS', frozen_inputs_unchanged=True, compilers_objects_images_revalidated=True,
                      raw_observations_revalidated=True, current_linux_and_guest_oracles_executed=True,
                      guest_runs=22, regression_guest_runs=40, vectors=args.vectors,
                      actual_linux_exec_of_identical_guest_file=True)
    finally:
        write_report(output, report)
    print(json.dumps(dict(status=report['status'], guest_runs=report['guest_runs'],
                          original_cases=len(report['original']['observations']),
                          return_controls=len(report['controls']['observations']), report=str(output / 'report.json'))))


if __name__ == '__main__':
    main()
