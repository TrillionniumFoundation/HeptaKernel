#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret terminal tables with the complete current pending/gate/owner sources.

The positive cases continue the original admission VM, allocations and current
return. The privileged prepare boundary remains the original explicit model.
No native subject, physical frame, hardware publication or guest is executed.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit('Terminal-table functional checks require assertions')
ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value


pending = module('terminal_pending_fixture', ROOT / 'tests/test_disk_init_current_mm_pending_source_v1.py')
author = module('terminal_tables_author', ROOT / 'tools/author_disk_init_exec_terminal_tables_v1.py')
admission, base, model = pending.admission, pending.base, pending.model
word, put, NEG, U64 = pending.word, pending.put, pending.NEG, pending.U64
SOURCE = author.SOURCE.read_bytes()
sha = lambda value: hashlib.sha256(value).hexdigest()
OUTPUT, END = author.OUTPUT, author.OUTPUT + author.OUTPUT_BYTES


def write(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


class VM(pending.VM):
    def __init__(self, buffers, source=SOURCE, **kwargs):
        super().__init__(buffers, pending_source=pending.SOURCE + source, **kwargs)
        self.terminal_source = source


def prepare(output, kind):
    """Run the unchanged admission over the same roots used by the terminal."""
    buffers, origin = pending.original_roots(kind)
    model.WRITE_CLOCK = 0
    vm = VM(buffers)
    before = pending.make_snapshot(buffers)
    directory = output / ('producer-' + kind)
    directory.mkdir()
    pending.write_roots(directory, buffers, before, 'before')
    status, failure = None, None
    try:
        status = vm.run(admission.author.EXPORT, buffers)
        admission.verify(vm, buffers, before, origin, status, 0, 'success', {})
        assert vm.instructions < 4096 and vm.completed_admission_status == status == 0
        # Independent stale private outputs exercise clearing, with setup writes
        # retained separately. They establish no new allocation authority.
        buffers[2].write(pending.CANDIDATE, bytes([0xa5]) * (END - pending.CANDIDATE))
    except BaseException as error:
        failure = repr(error)
        raise
    finally:
        pending.write_roots(directory, buffers, pending.make_snapshot(buffers), 'after')
        for name, raw in vm.snapshots.items():
            (directory / name).write_bytes(raw)
        write(directory / 'trace.json', dict(kind=kind, status=status, failure=failure,
            admission_phase_ledger=vm.phase_ledger, wrapper_instructions=vm.instructions,
            actual_pmm_source_calls=vm.provider_calls, actual_shadow_source_calls=vm.shadow_calls,
            actual_bound_source_calls=vm.gate_records, events=vm.events,
            admission_events=vm.admission_events,
            roots=[dict(name=r.storage.name, reads=r.storage.reads,
                        writes=r.storage.writes, remaining_loans=len(r.storage.loans)) for r in buffers],
            privileged_prepare='Original synthetic current-root packet boundary model',
            native_subject_executions=0, guest_executions=0, hardware_publications=0))
        (directory / 'independent-pmm-after.bin').write_bytes(origin['after'])
        write(directory / 'independent-frame-choices.json', origin['choices'])
    return buffers, vm


def expected_output(context, work):
    """Independent exact-byte expectation from already observed owner inputs."""
    value = bytearray(author.OUTPUT_BYTES)
    generation = word(context, 8208) + 1
    active = (generation - 1) & 1
    target = word(context, 80 + active * 8)
    fields = [author.MAGIC, 1, 16384, 4096,
              word(context, 32), word(context, 40), word(context, 56),
              word(work, 176), word(work, 184), word(context, 64),
              word(context, 80), word(context, 88), word(context, 8208), generation,
              word(context, 280), active, target, word(work, 176) | 7, target | 7,
              65600, 71744, 49152, 4096, 8192, 12288, 8, 1]
    for index, field in enumerate(fields):
        put(value, index * 8, field)
    value[4096:12288] = work[49152:57344]
    put(value, 4104, target | 7)
    return bytes(value)


def copies(snapshot, context_delta=0, work_delta=0):
    def resized(raw, delta):
        return raw[:len(raw) + delta] if delta < 0 else raw + bytes(delta)
    return [model.root(snapshot[0], 'raw', False),
            model.root(resized(snapshot[1], context_delta), 'context', True),
            model.root(resized(snapshot[2], work_delta), 'workspace', True)]


def check_case(output, label, buffers, vm=None, current=0, expected=0,
               source=SOURCE, shape=False, geometry_refusal=False, control=None,
               pending_gate_status=None, pending_owner_status=None):
    if shape:
        expected = NEG(22)
    same_vm = vm is not None
    if vm is None:
        model.WRITE_CLOCK = 0
        vm = VM(buffers, source, pending_gate_status=pending_gate_status,
                pending_owner_status=pending_owner_status)
    else:
        assert current == vm.completed_admission_status == 0
        assert vm.terminal_source == source
    assert not any(root.storage.loans for root in buffers)
    before = pending.make_snapshot(buffers)
    counts = dict(reads=[r.storage.reads for r in buffers],
                  writes=[len(r.storage.writes) for r in buffers],
                  pmm=len(vm.provider_calls), phases=len(vm.phase_ledger), instructions=vm.instructions)
    identities = [(r, r.storage, r.storage.data, r.storage.loans, r.storage.writes) for r in buffers]
    directory = output / label
    directory.mkdir()
    pending.write_roots(directory, buffers, before, 'before')
    status, failure, detected = None, None, False
    view = buffers[1].borrow(0, buffers[1].size, False)
    try:
        status = vm.run(author.EXPORT, [current, view, buffers[2]])
        view.end()
        assert all(all(a is b for a, b in zip((r, r.storage, r.storage.data, r.storage.loans, r.storage.writes), saved, strict=True))
                   for r, saved in zip(buffers, identities, strict=True)), 'replaced root identity'
        assert not any(r.storage.loans for r in buffers), 'unended terminal loan'
        after = pending.make_snapshot(buffers)
        assert after[:2] == before[:2], 'changed raw or live context'
        assert all(len(buffers[i].storage.writes) == counts['writes'][i] for i in (0, 1)), 'live write event'
        assert len(vm.provider_calls) == counts['pmm'], 'terminal performed a PMM operation'
        assert len(vm.phase_ledger) == counts['phases'], 'terminal introduced an admission phase reset'
        assert vm.instructions < 20000000, 'original complete-entry budget exceeded'
        writes = buffers[2].storage.writes[counts['writes'][2]:]
        assert after[2][:pending.CANDIDATE] == before[2][:pending.CANDIDATE]
        assert after[2][END:] == before[2][END:], 'changed bytes outside private outputs'
        assert all(pending.CANDIDATE <= at and at + size <= END for at, size, _, _ in writes)
        if shape:
            assert status == NEG(22) and after == before and not writes
            assert [r.storage.reads for r in buffers] == counts['reads'], 'bad extent payload access'
            assert vm.pending_entries == 0 and not vm.pending_records
        else:
            assert vm.pending_entries == 1, 'missing complete pending provider'
            assert len(vm.pending_counter_boundaries) == 1
            assert vm.pending_counter_boundaries[0]['counter_reset'] is False
            if expected is None:
                assert vm.pending_records and vm.pending_records[-1]['returned_status'] != 0
                expected = vm.pending_records[-1]['returned_status']
            assert status == expected, 'current terminal return mismatch'
            if status != 0:
                assert after[2][OUTPUT:END] == bytes(16384), 'refusal retained terminal bytes'
                if geometry_refusal:
                    assert len(vm.pending_records) == 2 and all(r['actual_status'] == r['returned_status'] == 0 for r in vm.pending_records)
                    assert after[2][pending.CANDIDATE:pending.STAGING] == pending.expected_state(before[1], before[2])
            else:
                assert len(vm.pending_records) == 2 and all(r['actual_status'] == r['returned_status'] == 0 for r in vm.pending_records)
                assert after[2][pending.CANDIDATE:pending.STAGING] == pending.expected_state(before[1], before[2])
                assert after[2][pending.STAGING:OUTPUT] == bytes(8192)
                assert after[2][OUTPUT:END] == expected_output(before[1], before[2]), 'terminal table bytes mismatch'
                assert word(after[2], OUTPUT + 120) == (word(before[1], 280) ^ 1)
                assert [row[0] for row in writes[-8:]] == list(range(OUTPUT, OUTPUT + 8)), 'terminal magic was not last'
                assert bytes.fromhex(''.join(row[2] for row in writes[-8:])) == model.words(author.MAGIC)
        if control:
            raise RuntimeError('Weakening control was not detected: ' + control)
    except AssertionError as error:
        failure = str(error)
        if control:
            assert failure == control, (failure, control)
            detected = True
        else:
            raise
    except BaseException as error:
        failure = repr(error)
        raise
    finally:
        pending.write_roots(directory, buffers, pending.make_snapshot(buffers), 'after')
        for name, raw in vm.pending_snapshots.items():
            (directory / name).write_bytes(raw)
        (directory / 'terminal-source.hepta').write_bytes(source)
        record = dict(label=label, status=status, expected=expected, current_status=current,
            source_sha256=sha(source), assertion=failure, source_control=control,
            control_detected=detected, shape=shape, geometry_refusal=geometry_refusal,
            same_vm_current_admission_return=vm.completed_admission_status if same_vm else None,
            provenance='Same current admission VM and original allocations' if same_vm else 'Copied comparison bytes; no allocation authority',
            pending_entries=vm.pending_entries, pending_source_calls=vm.pending_records,
            pending_counter_boundaries=vm.pending_counter_boundaries,
            entry_instructions=vm.instructions - counts['instructions'], original_instruction_limit=20000000,
            helper_counter_resets=0, new_pmm_calls=len(vm.provider_calls) - counts['pmm'],
            roots=[dict(name=r.storage.name, bytes=r.size, before_sha256=sha(before[i]),
                        after_sha256=sha(bytes(r.storage.data)), reads=r.storage.reads-counts['reads'][i],
                        writes=r.storage.writes[counts['writes'][i]:], remaining_loans=len(r.storage.loans))
                   for i, r in enumerate(buffers)],
            native_subject_executions=0, guest_executions=0, hardware_publications=0)
        write(directory / 'trace.json', record)
    row = {name: record[name] for name in ('label', 'status', 'expected', 'entry_instructions', 'pending_entries', 'source_control', 'control_detected')}
    print(json.dumps(row, sort_keys=True), flush=True)
    return row


def mutate_context(buffers, offset, payload):
    return pending.mutate(buffers, 'context', offset, payload, coherent=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--smoke', action='store_true')
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    frozen = pending.freeze_inputs(output)
    for name in ('tests/test_disk_init_exec_terminal_tables_source_v1.py',
                 'tools/author_disk_init_exec_terminal_tables_v1.py',
                 'src/disk_init_exec_terminal_tables_v1.hepta',
                 'compatibility/disk-init-exec-terminal-tables-v1-abi.json',
                 'src/disk_init_usercopy_plan.hepta'):
        raw = (ROOT / name).read_bytes()
        target = output / 'inputs' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        frozen[name] = dict(bytes=len(raw), sha256=sha(raw))
    write(output / 'source-inputs.json', frozen)
    generated, abi = author.compose()
    assert generated == SOURCE and abi == author.ABI.read_bytes()
    cases, fixtures, failure = [], {}, None
    try:
        for kind in ('saved',) if args.smoke else ('saved', 'two-arenas', 'anonymous'):
            buffers, vm = prepare(output, kind)
            fixtures[kind] = pending.make_snapshot(buffers)
            cases.append(check_case(output, 'same-allocation-' + kind, buffers, vm=vm,
                                    current=vm.completed_admission_status))
        if not args.smoke:
            snapshot = fixtures['saved']
            for target in ('context', 'work'):
                for delta in (-1, 1):
                    cases.append(check_case(output, 'extent-' + target + '-' + str(delta),
                        copies(snapshot, context_delta=delta if target == 'context' else 0,
                               work_delta=delta if target == 'work' else 0), shape=True))
            for index, status in enumerate((1, 1 << 32, NEG(5), NEG(0x100000005), U64)):
                cases.append(check_case(output, 'current-status-' + str(index), copies(snapshot),
                                        current=status, expected=status))
            for label, offset, payload in (
                    ('old-active-table-tail', 32768 + 4088, model.words(7)),
                    ('old-publication-result', 320, model.words(1)),
                    ('old-publication-active', 280, model.words(1)),
                    ('configured-pool-not-embedded', 128, model.words(word(snapshot[1], 128) + 4096))):
                cases.append(check_case(output, label, mutate_context(copies(snapshot), offset, payload),
                                        expected=NEG(22), geometry_refusal=True))
            for provider in ('gate', 'owner'):
                status = 1 << 32
                cases.append(check_case(output, provider + '-full-u64-refusal', copies(snapshot),
                    expected=status, **{'pending_' + provider + '_status':status}))
            clear = b'  _ = buffer.fill_range(work1,xtt_v10,xtt_v11,xtt_v12)\n'
            assert SOURCE.count(clear) == 1
            cases.append(check_case(output, 'control-omit-terminal-clear', copies(snapshot),
                current=NEG(5), expected=NEG(5), source=SOURCE.replace(clear, b'', 1),
                control='refusal retained terminal bytes'))
            provider = b'  xtt_v13:u64 = call(current1,context1,work1) {"function":"native_disk_init_current_mm_pending_v1"}\n'
            assert SOURCE.count(provider) == 1
            cases.append(check_case(output, 'control-skip-complete-pending', copies(snapshot),
                source=SOURCE.replace(provider, b'  xtt_v13:u64 = const() {"value":0}\n', 1),
                control='missing complete pending provider'))
            parent = b'  xtt_v114:u64 = call(output_work,xtt_v113,xtt_v105) {"function":"xtt_write"}\n'
            assert SOURCE.count(parent) == 1
            cases.append(check_case(output, 'control-omit-anonymous-parent', copies(snapshot),
                source=SOURCE.replace(parent, b'', 1), control='terminal table bytes mismatch'))
            geometry = b'  xtt_v16:bool = call(context2) {"function":"xtt_old_mm"}\n'
            assert SOURCE.count(geometry) == 1
            cases.append(check_case(output, 'control-skip-old-active-table',
                mutate_context(copies(snapshot), 32768 + 4088, model.words(7)), expected=NEG(22),
                source=SOURCE.replace(geometry, b'  xtt_v16:bool = const() {"value":true}\n', 1),
                control='current terminal return mismatch'))
            comparison = b'  xtt_v15:bool = compare.eq(xtt_v13,xtt_v14)\n'
            assert SOURCE.count(comparison) == 1
            truncated = (b'  xtt_control32:u32 = int.cast(xtt_v13) {"mode":"wrap"}\n'
                         b'  xtt_control64:u64 = int.cast(xtt_control32) {"mode":"wrap"}\n'
                         b'  xtt_v15:bool = compare.eq(xtt_control64,xtt_v14)\n')
            cases.append(check_case(output, 'control-truncate-current-status', copies(snapshot),
                current=1 << 32, expected=1 << 32, source=SOURCE.replace(comparison, truncated, 1),
                control='current terminal return mismatch'))
    except BaseException as error:
        failure = repr(error)
        raise
    finally:
        for name, identity in frozen.items():
            assert sha((ROOT / name).read_bytes()) == identity['sha256'], ('source changed', name)
        report = dict(schema='heptakernel.exec-terminal-tables-source-data.v1',
            status='PASS' if failure is None else 'FAIL', failure=failure, smoke=args.smoke,
            source_sha256=sha(SOURCE), source_input_count=len(frozen), complete_input_readback=True,
            cases=cases, case_count=len(cases), same_vm_positive_cases=len(fixtures),
            fixed_cases=sum(row['source_control'] is None for row in cases),
            rejected_source_controls=sum(row['control_detected'] for row in cases),
            original_instruction_limit=20000000, helper_or_provider_counter_resets=0,
            scope='Owned-byte HIA functional semantics with original privileged prepare boundary model',
            new_native_subject_executions=0, new_guest_executions=0, hardware_publications=0,
            default_runtime_integrated=False, full_linux_acceptance='HOLD')
        write(output / 'report.json', report)
        print(json.dumps({k:v for k,v in report.items() if k != 'cases'}, sort_keys=True), flush=True)


if __name__ == '__main__':
    main()
