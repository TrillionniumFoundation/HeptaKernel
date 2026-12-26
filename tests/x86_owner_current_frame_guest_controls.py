#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied real-evidence controls for the qualified fixed-BSP owner IRQ guest.

Each changed file is retained with a refreshed identity. No control invokes a
compiler or guest, and an expected rejection must name the specific failed gate.
"""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--campaign', type=Path, required=True)
    parser.add_argument('--repository-root', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    driver_path = Path(__file__).with_name('test_x86_owner_current_frame_qemu.py')
    spec = importlib.util.spec_from_file_location('owner_real_evidence_driver', driver_path)
    driver = importlib.util.module_from_spec(spec); spec.loader.exec_module(driver)
    driver.load(args.repository_root.resolve())
    e = driver.evidence
    campaign = driver.protocol.strict_json(args.campaign.read_bytes())
    result = dict(schema='heptakernel.owner-current-frame-real-evidence-controls.v1', status='FAIL',
        inputs={str(p.resolve()):e.identity(p) for p in
            (Path(__file__), driver_path, Path(e.__file__), args.campaign)},
        guest_executions=0, compiler_executions=0, native_target_executions=0,
        original_evidence_modified=False, controls=[])
    try:
        result['baseline_saved_replay'] = driver.verify(campaign, args.repository_root.resolve())
        machine = campaign['machines'][0]
        build = campaign['build']['binding']; symbols = build['symbols']; points = build['points']
        observed = campaign['observations'][0]['execution']
        hardware = observed['hardware']
        raw_trace = e.match_identity(machine['hardware_log']).decode()
        count = machine['snapshots'][-1]['polled_generation']

        def reject(name, expected, operation, changed):
            try:
                operation()
            except ValueError as error:
                message = str(error)
                if not re.search(expected, message):
                    raise AssertionError(name + ': wrong rejection: ' + message) from error
            else:
                raise AssertionError(name + ': modified evidence was accepted')
            result['controls'].append(dict(name=name, status='REJECTED_AS_EXPECTED',
                rejection=message, expected_rejection=expected, changed_files=changed))
            print(name + ' REJECTED', flush=True)

        def trace_control(name, boundary, register, transform, expected):
            matches = list(e.TRACE.finditer(raw_trace))
            match = next(m for m in matches if int(m[3], 16) == points[boundary])
            stop = next((m.start() for m in matches if m.start() > match.start()), len(raw_trace))
            block = raw_trace[match.end():stop]
            pattern = re.compile(r'\b' + register + r'\s*=([0-9a-f]+)', re.I)
            values = list(pattern.finditer(block))
            if len(values) != 1: raise AssertionError('Ambiguous control source register')
            hit = values[0]; value = transform(int(hit[1], 16))
            changed = block[:hit.start(1)] + '%016x' % value + block[hit.end(1):]
            path = out / (name + '.trace')
            path.write_text(raw_trace[:match.end()] + changed + raw_trace[stop:])
            row = e.identity(path)
            reject(name, expected, lambda:e.execution(e.match_identity(row), points, symbols,
                machine['snapshots'][-1]['cpu'], count), [row])

        trace_control('capture-rf-cleared', 'irq-capture-flags', 'rdx', lambda v:v ^ 0x10000,
                      'Authentic saved RFLAGS')
        trace_control('capture-condition-flags-changed', 'irq-capture-flags', 'rdx', lambda v:v ^ 1,
                      'Authentic saved RFLAGS')
        trace_control('first-selected-rf-invented', 'irq-selected-flags', 'rdx', lambda v:v | 0x10000,
                      'Selected saved RFLAGS')
        trace_control('generation-high-word-changed', 'select-enter', 'rsi', lambda v:v + (1 << 32),
                      'full generation')
        trace_control('current-predicate-false', 'current-return', 'rax', lambda v:0,
                      'predicate did not accept')
        trace_control('selected-slot-is-not-frame', 'select-return', 'rax', lambda v:symbols['task1_frame'],
                      'selected physical frame')
        trace_control('native-eoi-failed', 'eoi-return', 'rax', lambda v:11, 'timer EOI')

        def physical_control(name, address, transform, expected, dump='bss'):
            snapshot = copy.deepcopy(machine['snapshots'][0])
            row = next(r for r in snapshot['dumps'] if r['name'] == dump)
            data = bytearray(e.match_identity(row['file'])); offset = address - row['address']
            if not 0 <= offset <= len(data) - 8: raise AssertionError('Control out of retained dump')
            old = struct.unpack_from('<Q', data, offset)[0]
            struct.pack_into('<Q', data, offset, transform(old))
            path = out / (name + '.bin'); path.write_bytes(data); row['file'] = e.identity(path)
            reject(name, expected, lambda:e.snapshot_state(snapshot, symbols,
                build['immutable_sections'], hardware=hardware), [row['file']])

        frame = symbols['task0_stack_top'] - 160
        physical_control('physical-frame-rf-cleared', frame + 136, lambda v:v ^ 0x10000,
                         'Complete retained task frame')
        physical_control('physical-frame-condition-flag-changed', frame + 136, lambda v:v ^ 1,
                         'not the last authentic capture')
        physical_control('physical-frame-gpr-changed', frame, lambda v:v ^ 1, 'Complete retained task frame')
        physical_control('registration-magic-changed', symbols['owner_registration'], lambda v:v ^ 1,
                         'Complete permanent owner registration')
        physical_control('held-epoch-cleared', symbols['owner_epoch'], lambda v:2, 'held lifetime')
        physical_control('selected-slot-changed', symbols['owner_lease_selected_cell'], lambda v:v + 8,
                         'selected frame relationship')
        physical_control('gdt-data-dpl-changed', symbols['gdt'] + 16, lambda v:v ^ (1 << 45),
                         'Complete loaded immutable section', dump='image')
        physical_control('gdt-data-accessed-bit-cleared', symbols['gdt'] + 16, lambda v:v ^ (1 << 40),
                         'Complete loaded immutable section', dump='image')
        physical_control('idt-irq-target-changed', symbols['idt'] + 0x51 * 16, lambda v:v ^ 1,
                         'Actual complete IDT')
        physical_control('page-table-write-permission-changed', symbols['pml4'], lambda v:v ^ 2,
                         'page-table entry')

        wire = [driver.protocol.strict_json(line) for line in e.match_identity(machine['qmp_wire']).splitlines()]
        journal = [driver.protocol.strict_json(line) for line in e.match_identity(machine['qmp_journal']).splitlines()]
        response_index = next(i for i, row in enumerate(journal)
                              if row['kind'] == 'response' and 'return' in row['value'])
        for name, kind, expected in (
            ('wire-duplicate-id', 'duplicate', 'Repeated JSON member: id'),
            ('wire-unmatched-id', 'unmatched', 'unmatched|unknown|request'),
            ('wire-error-response', 'error', 'error|return')):
            copied_wire, copied_journal = copy.deepcopy(wire), copy.deepcopy(journal)
            raw = copied_wire[response_index]['raw']
            if kind == 'duplicate':
                raw, changes = re.subn(r'"id"\s*:\s*([0-9]+)', r'"id": \1, "id": \1', raw, count=1)
                if changes != 1: raise AssertionError('QMP control lacked an integer id')
            else:
                value = driver.protocol.strict_json(raw)
                if kind == 'unmatched': value['id'] += 1 << 32
                else:
                    value.pop('return'); value['error'] = dict(**{'class':'GenericError'}, desc='control')
                copied_journal[response_index]['value'] = value
                raw = json.dumps(value) + '\r\n'
            copied_wire[response_index]['raw'] = raw
            altered = copy.deepcopy(machine); changed = []
            for key, rows in (('qmp_wire', copied_wire), ('qmp_journal', copied_journal)):
                path = out / (name + '-' + key + '.jsonl')
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
                altered[key] = e.identity(path); changed.append(altered[key])
            reject(name, expected, lambda:e.qmp_binding(altered), changed)

        for name, mutate, expected in (
            ('report-release-claim', lambda r:r.update(epoch_release_proved=True), 'scope was broadened'),
            ('report-missing-tool', lambda r:r['tools'].pop('cc'), 'Tool inventory')):
            changed = copy.deepcopy(campaign); mutate(changed)
            path = out / (name + '.json'); write_json(path, changed)
            reject(name, expected, lambda:driver.verify(changed, args.repository_root.resolve()), [e.identity(path)])
        if {p:e.identity(p) for p in result['inputs']} != result['inputs']:
            raise AssertionError('Read-only control inputs changed')
        result.update(status='PASS', rejected_controls=len(result['controls']))
    finally:
        write_json(out / 'report.json', result)
    print(json.dumps(dict(status=result['status'], rejected_controls=result['rejected_controls'],
                         report=e.identity(out / 'report.json')), sort_keys=True))


if __name__ == '__main__': main()
