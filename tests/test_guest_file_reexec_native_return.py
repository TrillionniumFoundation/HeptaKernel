#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Three file exec publications, complete native returns and A/B/A reuse."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT))

import build_guest_file_reexec as builder
import guest_file_exec_scenario as initial
import guest_file_reexec_scenario as scenario
from build_guest_open import sha, symbols, compile_object
from native_guest_return import check_boot
from test_guest_file_exec_native_return import parse, preserve_component, source_changes, write_report
from test_guest_native_vfs_return import SEEDS, HIGH, retained, trace_events
from test_guest_native_syscall_setup import msr_snapshot
from test_vfs_exec_vectors_native import stack_model
from test_x86_user_return_frame import model as frame_model, CAPTURE, RESTORED, U64
from tools.bootstrap_hia_kernel import validate_compiler as validate_kernel
from tools.bootstrap_hia_user_frame import validate_compiler as validate_return

SCHEMA = 'heptakernel.native-file-reexec-user-return.v1'
PREFIX = builder.PREFIX
PUBLISH = b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED'
ADMITTED = b'HIA GUEST OPEN FRAME ADMITTED'
SUCCESS = b'HIA CPL3 CANONICAL FILE EXECVE PASS'


def run(*command):
    return subprocess.check_output([str(value) for value in command], timeout=120)


def continuation_sites(record):
    """Labels bind actual R15 continuations without adding fixture instructions."""
    tables = record['tables']
    sites = {stage: sorted(address for name, address in table.items()
                           if name.startswith('rex_continuation_'))
             for stage, table in tables.items()}
    first = len(scenario.parent_first(b'', record['refusal_generation'] == 2))
    child = len(scenario.child_calls(record['refusal_generation'] == 3))
    final = len(scenario.parent_final())
    assert len(sites['parent']) == first + final and len(sites['child']) == child
    return ([('parent', address, 0) for address in sites['parent'][:first]] +
            [('child', address, 0) for address in sites['child']] +
            [('parent', address, 1) for address in sites['parent'][first:]])


def bound(record, payloads):
    elf, image = Path(record['elf']), Path(record['image'])
    assert sha(elf.read_bytes()) == record['elf_sha256']
    assert sha(image.read_bytes()) == record['image_sha256']
    for path, digest in record['fixtures'].items():
        assert sha(Path(path).read_bytes()) == digest, path
    for metadata in record['objects'].values():
        assert sha(Path(metadata['object']).read_bytes()) == metadata['object_sha256']
        assert sha(Path(metadata['source']).read_bytes()) == metadata['source_sha256']
    binding = builder.verify_linked(elf, image, record['objects'], payloads,
                                    record['tables'], record['old_program_syscalls'])
    table = symbols(elf)
    spans = sorted((table[name], table[name] + size, name) for name, size in (
        ('gopen_native_request', 176), ('gopen_native_reply', 16),
        ('gopen_native_frame', 160), ('gopen_native_context', 40),
        ('gopen_native_exec_context', 56)))
    assert all(0x100000 <= begin < end <= 0x400000 for begin, end, _ in spans)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert table['gopen_native_frame'] % 16 == 0
    assert record['full_register_user_checks'] is True
    return table, binding | {'owned_return_observer_spans': spans}


def publication(records, at, model, payloads, table, generation, case):
    assert [kind for kind, _ in records[at:at + 4]] == ['X', 'P', 'M', 'T']
    canonical, receipt, physical, context = [data for _, data in records[at:at + 4]]
    next_generation = generation + 1
    launch = next_generation - 2
    assert launch in (0, 1, 2)
    inode, stage, argument = ((1, 'parent', b'alpha'), (2, 'child', b'beta'),
                              (1, 'parent', b'done'))[launch]
    payload = payloads[stage]
    epoch, size, contents = model.inodes[inode - 1]
    assert size == len(payload) and bytes(contents) == payload + bytes(4096 - len(payload))
    updated = copy.deepcopy(model)
    initial.close_exec(updated)
    stack_pointer, stack = stack_model((argument,), ())
    header = (0, 0, inode, epoch, len(payload), next_generation, 0x4000b0, stack_pointer)
    assert struct.unpack_from('<8Q', receipt) == header
    assert receipt[64:832] == updated.encode()[:768]
    assert receipt[832:4928] == bytes(contents) and receipt[4928:] == stack
    pinned = 1 if case == 'stale-executable-pin' else inode
    expected = initial.encode(updated, next_generation, pinned)
    assert canonical == expected
    assert physical == payload + bytes(4096 - len(payload)) + bytes(4096) + stack
    cr3, parent, directory, backing, code, data, user_stack = struct.unpack('<7Q', context)
    bank = 'b' if launch == 1 else 'a'
    expected_backing = 0x803000 if launch == 1 else 0x800000
    assert cr3 == table['pml4'] and directory == table['gexec_tables_' + bank]
    assert parent & ~0x60 == directory | 7 and backing == expected_backing
    assert (code, data, user_stack) == (
        backing | 5, (backing + 4096) | 0x8000000000000007,
        (backing + 8192) | 0x8000000000000007)
    return updated, dict(receipt_header=header, generation=next_generation, inode=inode,
                         pinned_inode=pinned, argument_hex=argument.hex(), stage=stage,
                         canonical_state_sha256=sha(canonical), receipt_sha256=sha(receipt),
                         physical_bytes_sha256=sha(physical), current_cr3=cr3,
                         actual_parent=parent, directory=directory, backing=backing,
                         actual_leaf_entries=[code, data, user_stack],
                         actual_canonical_pin=list(struct.unpack_from('<4Q', canonical, 8992)),
                         file_sha256=sha(payload), deliberate_stale_pin=pinned != inode)


def check_records(raw, record, table, payloads, case, control=None):
    records = parse(raw)
    _, rows = scenario.expected_state(payloads['parent'], payloads['child'],
                                      record['refusal_generation'])
    assert len(rows) == record['calls']
    old_count = record['old_program_syscalls']
    assert old_count == 24
    sites = continuation_sites(record)
    model, generation, pending, at = initial.Model(), 1, None, 0
    calls, publications, mismatches = [], [], []
    while at < len(records):
        kind, request = records[at]
        if kind == 'X':
            assert pending is None and rows[len(calls)][0] == 'exec'
            model, pending = publication(records, at, model, payloads, table, generation, case)
            generation += 1
            at += 4
            continue
        assert kind == 'C' and [key for key, _ in records[at:at + 3]] == ['C', 'R', 'H']
        actual = records[at + 1][1]
        operation, result, rip, cs, flags, rsp, ss, *captured = struct.unpack('<22Q', request)
        phase, current_cs, current_ss, current_flags, current_rsp = struct.unpack('<5Q', records[at + 2][1])
        status, receipt, expected = frame_model(request, 16, b'\xa9' * 160)
        assert status == 0 and receipt == struct.pack('<2Q', 0, 20)
        index = len(calls)
        label, nr, first, second, third, fourth, wanted, _ = rows[index]
        successful_exec = nr == 59 and result == 0
        assert operation == 1 and phase == index + 1
        assert (cs, flags, ss, current_cs, current_ss) == (0x43, 0x202, 0x3b, 8, 0x10)
        assert not current_flags & 0x200 and current_rsp == table['stack_top'] - 16
        if successful_exec:
            assert pending is not None and wanted == 0
            assert (rip, rsp) == tuple(pending['receipt_header'][6:8])
            pending['call_sequence'] = index
            publications.append(pending)
            pending = None
        else:
            assert pending is None
            target = (0x400000 + table['gopen_return_' + str(index)] - table['gopen_user_start']
                      if index < old_count else record['tables'][sites[index - old_count][0]]['rex_syscall_return'])
            assert (rip, rsp) == (target, 0x602000)
        registers = dict(SEEDS, rax=nr, rdi=first, rsi=second, rdx=third,
                         r10=fourth, rcx=rip, r11=flags)
        if index >= old_count:
            _, continuation, final = sites[index - old_count]
            registers.update(rbx=0x601fc0, r12=wanted & U64, r13=final, r15=continuation)
        assert captured == [registers[name] & U64 for name in CAPTURE], (case, phase, captured, registers)
        if control is not None and index == control['call_sequence']:
            values = list(struct.unpack('<20Q', expected))
            values[control['frame_word']] = control['replacement']
            expected = struct.pack('<20Q', *values)
        assert actual == expected, (case, phase)
        signed = result if result < 1 << 63 else result - (1 << 64)
        if signed != wanted:
            mismatches.append((index, nr, wanted, signed))
        elif not successful_exec:
            initial.advance(model, rows[index])
        values = struct.unpack('<20Q', actual)
        calls.append(dict(sequence=index, syscall=nr, result=signed, expected_result=wanted,
                          successful_exec=successful_exec, live_exec_generation=generation,
                          requested_rip=rip, requested_rsp=rsp,
                          actual_frame_rip=values[15], actual_frame_rsp=values[18],
                          frame_sha256=sha(actual), capture_sha256=sha(request),
                          current_cs=current_cs, current_ss=current_ss,
                          supervisor_rsp=current_rsp, current_flags=current_flags))
        at += 3
    assert pending is None
    if control is not None:
        assert len(calls) == control['call_sequence'] + 1 and not mismatches
        assert len(publications) == control['publications']
    elif case == 'stale-executable-pin':
        assert len(calls) == 42 and len(publications) == 2
        assert mismatches == [(41, 257, -26, 0)]
    elif case == 'stale-exec-generation':
        assert len(calls) == 36 and len(publications) == 1 and not mismatches
    else:
        assert len(calls) == len(rows) - 1 and rows[-1][0] == 'exit'
        assert len(publications) == 3 and not mismatches
        expected, _ = scenario.expected_state(payloads['parent'], payloads['child'], record['refusal_generation'])
        assert initial.encode(model, generation, 1) == expected
    return dict(calls=calls, publications=publications, intentional_mutant_results=mismatches,
                prepared_return_frames=len(calls), final_model_sha256=sha(initial.encode(model, generation,
                    1 if case == 'stale-executable-pin' else (publications[-1]['inode']))))


def original_runs(raw_directory):
    manifest = json.loads(Path('build/' + PREFIX + '-build-report.json').read_text())
    guest = json.loads(Path('build/' + PREFIX + '-validation.json').read_text())
    assert guest['status'] == 'PASS' and guest['runs'] == 16 and 'native_return' in manifest
    observations = []
    for row in guest['observations']:
        case, machine = row['case'], row['machine']
        record = manifest['cases'][case]
        payloads = {stage: Path('build', PREFIX + '-' + case + '-' + stage + '.bin').read_bytes()
                    for stage in ('parent', 'child')}
        table, binding = bound(record, payloads)
        raw_path = raw_directory / (Path(record['image']).stem + '-' + machine + '.frames')
        evidence = check_records(raw_path.read_bytes(), record, table, payloads, case)
        prefix = Path('build', PREFIX + '-' + machine + '-' + case)
        log, trace = prefix.with_suffix('.log'), prefix.with_suffix('.trace')
        assert sha(log.read_bytes()) == row['log_sha256'] and sha(trace.read_bytes()) == row['trace_sha256']
        events = trace_events(trace)
        if case == 'stale-executable-pin':
            assert [(e['vector'], e['error'], e['cpl'], e['cs'], e['rip']) for e in events] == [
                (6, 0, 3, 0x43, record['tables']['child']['rex_bad'])]
        else:
            assert not events
        observations.append(dict(case=case, machine=machine, status='PASS',
            admitted_syscalls=row['frames'], evidence=evidence, events=events,
            msr_snapshot=msr_snapshot({'expected_lstar':table['syscall_kernel_entry64'] + HIGH}, log.read_text()),
            binding=binding, assembly_sites=check_boot(Path('build', PREFIX + '-' + case + '-boot.o')),
            retained_files={str(path):sha(path.read_bytes()) for path in (raw_path, log, trace)}))
    return dict(manifest=manifest, unchanged_guest_report=guest, observations=observations,
                linux_oracle=json.loads(Path('build/' + PREFIX + '-linux-oracle.json').read_text()))


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--inspect-records':
        os.chdir(ROOT)
        report = original_runs(Path(sys.argv[2]).resolve())
        print(json.dumps(dict(status='PASS', observations=len(report['observations']),
            prepared_return_frames=sum(o['evidence']['prepared_return_frames'] for o in report['observations']))))
    else:
        raise SystemExit('qualification driver under construction; use --inspect-records DIR')
