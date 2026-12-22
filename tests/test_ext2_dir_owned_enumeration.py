#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual retained native calls and no-call saved readback for directory replay."""
from __future__ import annotations
import argparse, ctypes as C, json, lzma, platform, struct, sys, time
from pathlib import Path
if not __debug__ or sys.flags.optimize:
    raise SystemExit('directory transaction tests require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import ext2_dir_owned_enumeration_support as native
import ext2_dir_owned_enumeration_reference as reference
from test_ext2_dir_linear import artifact_inventory
fd, MASK = reference.fd, reference.MASK
SCHEMA = 'heptakernel.native-ext2-dir-owned-enumeration.v1'

class RetainedFixture:
    """One fixed allocation triple for the whole actual owner lifetime."""
    def __init__(self, image, payload, functions, verify_loaded, report, store, log, name):
        self.image, self.payload = image, payload
        self.functions, self.verify_loaded = functions, verify_loaded
        self.report, self.store, self.log, self.name = report, store, log, name
        self.views, self.calls = [], 0
        initial = [image, reference.with_protocol_zero(fd.context()), reference.system()]
        for data, readonly, salt in zip(initial, (True, False, False), (137, 151, 173)):
            self.views.append(native.common.GuardedView(data, readonly=readonly, salt=salt, guard_end=True))
        self.allocations = [(view.address, view.length) for view in self.views]
    def close(self):
        for view in self.views:
            view.close()
    def bytes(self):
        return [C.string_at(view.address, view.length) for view in self.views]
    def update(self, *, owner=None, system=None, reason):
        before = self.bytes(); after = [before[0], before[1] if owner is None else owner,
                                       before[2] if system is None else system]
        for index in (1, 2):
            assert len(after[index]) == self.views[index].length
            C.memmove(self.views[index].address, after[index], len(after[index]))
        assert self.bytes() == after
        self.log.write(json.dumps(dict(kind='transport', scenario=self.name, after_call=self.calls,
            reason=reason, before=[self.store.put(raw) for raw in before],
            after=[self.store.put(raw) for raw in after]), sort_keys=True) + '\n'); self.log.flush()
    def call(self, exported, label):
        before = self.bytes()
        if exported in native.EXPORTS:
            expected = reference.expected(exported, *before, linear_return=len(self.payload), linear_payload=self.payload)
            arguments = [value for view in self.views for value in (view.address, view.length)]
            category = 'transaction'
        else:
            result, owner, stage = fd.oracle(exported, before[0], before[1],
                before[2][reference.TRANSFER:reference.TRANSFER + 4096],
                linear_return=len(self.payload), linear_payload=self.payload)
            system = bytearray(before[2]); system[reference.TRANSFER:reference.TRANSFER + 4096] = stage
            expected = result, owner, bytes(system)
            arguments = [self.views[0].address, self.views[0].length, self.views[1].address, self.views[1].length,
                         self.views[2].address + reference.TRANSFER, 4096]
            category = 'provider_setup'
        self.verify_loaded(); self.report[category + '_call_attempts'] += 1
        self.report['entry_call_attempts'][exported] += 1
        result = int(self.functions[exported](*arguments))
        self.report[category + '_calls_completed'] += 1; self.report['entry_calls_completed'][exported] += 1
        self.calls += 1; after = self.bytes(); self.verify_loaded()
        assert [(view.address, view.length) for view in self.views] == self.allocations
        memory = []
        for view, raw in zip(self.views, after):
            row = view.check(raw); row.pop('payload_hex'); memory.append(row)
        matched = result == expected[0] and after == [before[0], expected[1], expected[2]]
        record = dict(kind='call', scenario=self.name, call=self.calls, label=label, exported=exported,
            category=category, image=self.store.put(before[0]), payload=self.store.put(self.payload),
            owner_before=self.store.put(before[1]), system_before=self.store.put(before[2]),
            expected_return=expected[0], expected_owner=self.store.put(expected[1]), expected_system=self.store.put(expected[2]),
            actual_return=result, owner_after=self.store.put(after[1]), system_after=self.store.put(after[2]),
            image_unchanged=after[0] == before[0], full_buffers_match=matched,
            guarded_memory=memory, retained_addresses=[address for address, _ in self.allocations],
            complete_loaded_text_unchanged=True)
        self.log.write(json.dumps(record, sort_keys=True) + '\n'); self.log.flush()
        assert matched, (self.name, label, result, expected[0],
            [next((i for i, (a, b) in enumerate(zip(actual, wanted)) if a != b), None)
             for actual, wanted in zip(after[1:], expected[1:])])
        return result, after[1], after[2]
    def request(self, *, nr=217, descriptor=0, argument=0, count=4096):
        self.update(owner=fd.request(self.bytes()[1], nr, descriptor, argument, count), reason='request')
    def initialize(self, *, shared=False):
        assert self.call(fd.INIT, 'initialize')[0] == 0
        self.request(nr=0, descriptor=2, argument=524288, count=0)
        assert self.call(fd.OPEN, 'open-inode-two')[0] == 0
        if shared:
            self.request(nr=32, descriptor=0, count=0)
            assert self.call(fd.DISPATCH, 'duplicate-shared-ofd')[0] == 1

def fixture_cases():
    data = fd.coordinator.tombstone_payload()
    for name, capacity, complete, fault in [
        ('all-records', 4096, 80, 0), ('exact-count', 80, 80, 0),
        ('high-count-word', (0xfeed << 32) | 4096, 80, 0),
        ('first-record-fault', 4096, 0, 1), ('one-record-prefix', 4096, 24, 1),
        ('two-record-prefix', 4096, 56, 1), ('one-record-candidate', 24, 24, 0),
        ('count-zero-advances-tombstone', 0, None, None),
        ('count-too-small-advances-tombstone', 23, None, None),
        ('count-too-large', 4097, None, None)]:
        yield dict(name=name, data=data, count=capacity, completed=complete, fault=fault)
    for name in (b'', b'/', b'a\0/b', b'a\0b', b'\xff\xfe', b'L' * 255):
        for prefix in (False, True):
            data = fd.coordinator.model.one_block(1024,
                ([(11, b'valid', 1)] if prefix else [(0, b'', 0)]) + [(11, name, 1), (0, b'tail', 0)])
            yield dict(name='name-%s-prefix-%d' % (name.hex(), prefix), data=data, count=4096,
                       completed='all', fault=0)
    deleted = fd.coordinator.model.one_block(1024, [(0, b'', 0)])
    for cursor in (0, 1024):
        yield dict(name='deleted-eof-' + str(cursor), data=deleted, cursor=cursor, count=0,
                   completed=None, fault=None)
    data = fd.coordinator.tombstone_payload()
    for cursor in (1, len(data) - 1, len(data), len(data) + 1):
        yield dict(name='cursor-' + str(cursor), data=data, cursor=cursor, count=4096,
                   completed=None, fault=None)
    for cursor, generation in ((0, MASK), (0, MASK - 1), (len(data), MASK)):
        yield dict(name='generation-%d-%d' % (cursor, generation), data=data, cursor=cursor,
                   generation=generation, count=4096, completed='all', fault=0)
    for descriptor in (7, 0xffffffff, 1 << 32):
        yield dict(name='descriptor-' + str(descriptor), data=data, descriptor=descriptor, count=4096,
                   completed='all', fault=0)

def run_case(spec, functions, verify_loaded, report, store, log):
    payload = spec['data']; image = fd.coordinator.with_payload(payload)
    fixture = RetainedFixture(image, payload, functions, verify_loaded, report, store, log, spec['name'])
    try:
        fixture.initialize(shared=True)
        if 'cursor' in spec or 'generation' in spec:
            def alter(state):
                state['ofd'][0][2] = spec.get('cursor', 0)
                state['ofd'][0][0] = spec.get('generation', state['ofd'][0][0])
            fixture.update(owner=fd.changed_state(fixture.bytes()[1], alter), reason='explicit-bounded-state-fixture')
        fixture.request(descriptor=spec.get('descriptor', 0), count=spec['count']); original = fixture.bytes()[1]
        code, after, _ = fixture.call(reference.PROBE, 'probe')
        if code == 1:
            assert after[128:18688] == original[128:18688], 'positive probe must restore complete authority'
            complete = reference.pget(after, 'candidate_result') if spec['completed'] == 'all' else spec['completed']
            assert complete is not None
            fixture.update(owner=reference.copy_result(after, complete, spec['fault']), reason='reported-complete-copy-prefix')
            assert fixture.call(reference.REPLAY, 'replay')[0] == 0
            final = fixture.bytes()[1]; index, cursor, generation = reference.selected(final)
            assert index == 0 and fd.decode(final[fd.STATE:fd.STATE + fd.STATE_BYTES])['fd'][1][1] == 1
            assert generation == reference.pget(final, 'original_generation') + int(cursor != reference.pget(final, 'original_cursor'))
        else:
            assert code == 0 and reference.pget(after, 'phase') == reference.DONE
        return dict(name=spec['name'], direct_native_calls=fixture.calls,
                    result=reference.pget(fixture.bytes()[1], 'linux_result'),
                    cursor=reference.at_index(fixture.bytes()[1], 0)[0],
                    retained_allocation=True, actual_output_feeds_continuation=True)
    finally:
        fixture.close()

def protocol_controls(functions, verify_loaded, report, store, log):
    payload = fd.coordinator.tombstone_payload(); image = fd.coordinator.with_payload(payload)
    fixture = RetainedFixture(image, payload, functions, verify_loaded, report, store, log, 'protocol-controls')
    outcomes = []
    def check(label, exported, raw, system, expected):
        fixture.update(owner=raw, system=system, reason='explicit-protocol-control:' + label)
        before = fixture.bytes(); result, _, _ = fixture.call(exported, label)
        assert result == expected & MASK and fixture.bytes() == before, label
        outcomes.append(dict(name=label, expected=result, all_roots_unchanged=True))
    try:
        fixture.initialize(shared=True); fixture.request()
        fresh_owner, fresh_system = fixture.bytes()[1:]
        check('replay-before-probe', reference.REPLAY, fresh_owner, fresh_system, -22)
        for value in (0, (1 << 32) | 217, 217 | (1 << 30), MASK):
            check('internal-number-' + str(value), reference.PROBE,
                  fd.changed_word(fresh_owner, 0, value), fresh_system, -22)
        for at in (reference.PROTOCOL, reference.PROTOCOL + 168, reference.PROTOCOL + 415):
            bad = bytearray(fresh_owner); bad[at] = 1
            check('fresh-protocol-corruption-' + str(at), reference.PROBE, bytes(bad), fresh_system, -22)
        fixture.update(owner=fresh_owner, system=fresh_system, reason='restore-fresh-after-controls')
        assert fixture.call(reference.PROBE, 'positive-probe')[0] == 1
        ready_owner, ready_system = fixture.bytes()[1:]
        check('probe-reentry', reference.PROBE, ready_owner, ready_system, -16)
        for complete, fault in ((1, 1), (23, 1), (25, 1), (55, 1), (79, 1), (81, 1),
                                (0, 0), (24, 0), (80, 1), (80, 2), (MASK, 1)):
            check('copy-prefix-%d-%d' % (complete, fault), reference.REPLAY,
                  reference.copy_result(ready_owner, complete, fault), ready_system, -22)
        valid = reference.copy_result(ready_owner, 80, 0)
        for offset in (8, 127):
            bad = bytearray(valid); bad[offset] ^= 1
            check('changed-request-' + str(offset), reference.REPLAY, bytes(bad), ready_system, -22)
        for name in ('candidate_result', 'candidate_cursor', 'candidate_generation',
                     'emitted_record_count', 'first_live_cursor', 'image_length', 'original_generation',
                     'expected_cursor', 'replay_result', 'replay_cursor', 'linux_result', 'fatal_reason'):
            bad = bytearray(valid); reference.pput(bad, **{name: reference.pget(bad, name) ^ 1})
            check('changed-' + name, reference.REPLAY, bytes(bad), ready_system, -22)
        for at in (128, 703, 704, 9695, 9696, 18687):
            bad = bytearray(valid); bad[at] ^= 1
            check('changed-authority-' + str(at), reference.REPLAY, bytes(bad), ready_system, -5)
        for at in (reference.BACKUP, reference.BACKUP + reference.AUTHORITY_BYTES - 1):
            bad = bytearray(ready_system); bad[at] ^= 1
            check('changed-backup-' + str(at), reference.REPLAY, valid, bytes(bad), -5)
        for at in (reference.STAGE, reference.STAGE + 16, reference.STAGE + 19,
                   reference.SLOTS, reference.SLOTS + 8, reference.SLOTS + 16, reference.SLOTS + 32):
            bad = bytearray(valid); bad[at] ^= 1
            check('changed-candidate-bytes-' + str(at), reference.REPLAY, bytes(bad), ready_system, -22)
        for name, at, mask in (('snapshot-nul', reference.SLOTS + 33, 1),
                               ('snapshot-dtype-bit4', reference.SLOTS + 20, 16)):
            bad = bytearray(valid); bad[at] ^= mask
            check(name, reference.REPLAY, bytes(bad), ready_system, -22)
        fixture.update(owner=valid, system=ready_system, reason='valid-prefix-after-refusals')
        assert fixture.call(reference.REPLAY, 'successful-replay-after-controls')[0] == 0
        done_owner, done_system = fixture.bytes()[1:]
        check('replay-after-done', reference.REPLAY, done_owner, done_system, -16)
        bad = bytearray(done_owner); reference.pput(bad, sequence=MASK)
        check('sequence-exhaustion', reference.PROBE, bytes(bad), done_system, -75)
        fixture.update(owner=done_owner, system=done_system, reason='reuse-completed-protocol')
        fixture.request(descriptor=1, count=0)
        assert fixture.call(reference.PROBE, 'second-sequence-at-eof')[0] == 0
        assert reference.pget(fixture.bytes()[1], 'sequence') == 2
        return outcomes
    finally:
        fixture.close()

def initial_report(output, mode):
    return dict(schema=SCHEMA, status='RUNNING', mode=mode, output=str(output),
        started_unix=time.time(), actual_guest_executions=0, default_runtime_integrated=False,
        full_linux_acceptance='HOLD', transaction_call_attempts=0, transaction_calls_completed=0,
        provider_setup_call_attempts=0, provider_setup_calls_completed=0,
        native_gate_call_attempts=0, actual_native_gate_calls=0,
        entry_call_attempts={name: 0 for name in [*native.EXPORTS, *native.owner.EXPORTS]},
        entry_calls_completed={name: 0 for name in [*native.EXPORTS, *native.owner.EXPORTS]},
        native_counts_finalized=False, actual_usercopy_calls=0, final_d_off_patch_qualified=False,
        python=sys.version, host=list(platform.uname()))

def compilation_counts(output):
    records = []
    for path in sorted(output.rglob('*.command.json')):
        stem = path.name.removesuffix('.command.json')
        if '.compile' not in stem:
            continue
        status = path.with_name(stem + '.status.json')
        data = json.loads(status.read_bytes()) if status.is_file() else {}
        started = data.get('process_started'); assert started is None or type(started) is bool
        records.append(dict(command=native.identity(path), status=native.identity(status) if status.is_file() else None,
                            process_started=started, exit_code=data.get('exit_code')))
    return dict(compilation_execution_records=records, actual_native_compilations=(
        None if any(row['process_started'] is None for row in records) else sum(row['process_started'] for row in records)))

def finish(report, output, journal=None):
    if journal is not None and journal.is_file():
        report['case_journal'] = native.identity(journal)
    report.update(compilation_counts(output)); report['artifacts'] = artifact_inventory(output)
    report.update(finished_unix=time.time(), seconds=time.time() - report['started_unix'], native_counts_finalized=True)
    native.write_json(output / 'report.json', report)

def campaign(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = initial_report(output, 'new-native-campaign'); native.write_json(output / 'report.json', report)
    journal = output / 'native-cases.jsonl.xz'
    try:
        built, subject, provider_handles = native.build(args.core_compiler.resolve(), args.views_compiler_dir.resolve(),
            args.disjoint_compiler_dir.resolve(), output / 'build', report)
        report['build_report'] = native.identity(output / 'build/build-report.json')
        _, functions, verify_loaded = subject; store = native.BufferStore(output)
        with lzma.open(journal, 'wt', encoding='utf-8', preset=3) as log:
            report['scenarios'] = []
            for case in fixture_cases():
                native.assert_sources(built['sources'])
                report['scenarios'].append(run_case(case, functions, verify_loaded, report, store, log))
            report['protocol_controls'] = protocol_controls(functions, verify_loaded, report, store, log)
        native.verify_build(built)
        for name in ('transaction', 'provider_setup'):
            assert report[name + '_call_attempts'] == report[name + '_calls_completed']
        assert report['entry_call_attempts'] == report['entry_calls_completed']
        assert report['actual_native_gate_calls'] == report['native_gate_call_attempts'] == 2
        assert compilation_counts(output)['actual_native_compilations'] == 13
        report.update(status='PASS', source_compiler_pipeline='original-five-object-plus-new-two-pass',
            complete_owner_and_system_compared_every_call=True, full_image_unchanged_every_call=True,
            complete_loaded_text_checked_every_call=True, actual_provider_setup=True, retained_allocations=True)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        finish(report, output, journal)
    return report

def read_saved_journal(original):
    """Regenerate all independent predictions; no native entry is called."""
    store = native.BufferStore(original['output']); last, addresses, counts, initial = {}, {}, {}, {}
    observed = {'transaction': 0, 'provider_setup': 0}; calls = 0
    with lzma.open(original['case_journal']['path'], 'rt', encoding='utf-8') as source:
        for line in source:
            row = json.loads(line); scenario = row['scenario']
            if row['kind'] == 'transport':
                before, after = [[store.get(item) for item in row[field]] for field in ('before', 'after')]
                assert before == last[scenario] and before[0] == after[0]
                assert row['after_call'] == counts[scenario]
                assert all(len(a) == len(b) for a, b in zip(before, after))
                last[scenario] = after
                continue
            assert row['kind'] == 'call'
            image, payload = store.get(row['image']), store.get(row['payload'])
            before = [image, store.get(row['owner_before']), store.get(row['system_before'])]
            if scenario in last:
                assert before == last[scenario]
                assert row['retained_addresses'] == addresses[scenario]
            else:
                assert row['exported'] == fd.INIT and row['call'] == 1
                assert image == fd.coordinator.with_payload(payload)
                assert before[1:] == [reference.with_protocol_zero(fd.context()), reference.system()]
                addresses[scenario] = row['retained_addresses']; counts[scenario] = 0; initial[scenario] = before
            counts[scenario] += 1; assert row['call'] == counts[scenario]
            if row['exported'] in native.EXPORTS:
                assert row['category'] == 'transaction'
                expected = reference.expected(row['exported'], *before, linear_return=len(payload), linear_payload=payload)
            else:
                assert row['exported'] in fd.EXPORTS and row['category'] == 'provider_setup'
                result, owner, stage = fd.oracle(row['exported'], image, before[1],
                    before[2][reference.TRANSFER:reference.TRANSFER + 4096],
                    linear_return=len(payload), linear_payload=payload)
                system = bytearray(before[2]); system[reference.TRANSFER:reference.TRANSFER + 4096] = stage
                expected = result, owner, bytes(system)
            assert type(row['actual_return']) is int and row['actual_return'] == row['expected_return'] == expected[0]
            assert store.get(row['expected_owner']) == store.get(row['owner_after']) == expected[1]
            assert store.get(row['expected_system']) == store.get(row['system_after']) == expected[2]
            assert row['image_unchanged'] is row['full_buffers_match'] is row['complete_loaded_text_unchanged'] is True
            assert len(row['guarded_memory']) == 3
            for index, (original_raw, after_raw, salt, readonly) in enumerate(zip(
                    initial[scenario], [image, expected[1], expected[2]], (137, 151, 173), (True, False, False))):
                verify_guarded_row(row['guarded_memory'][index], original_raw, after_raw, salt, readonly)
            last[scenario] = [image, expected[1], expected[2]]; observed[row['category']] += 1; calls += 1
    assert [row['name'] for row in original['scenarios']] == [row['name'] for row in fixture_cases()]
    assert set(last) == {row['name'] for row in original['scenarios']} | {'protocol-controls'}
    assert all(observed[name] == original[name + '_calls_completed'] for name in observed)
    assert all(row['direct_native_calls'] == counts[row['name']] for row in original['scenarios'])
    return dict(historical_calls_rechecked=calls, historical_transaction_entries=observed['transaction'],
                historical_provider_setup_entries=observed['provider_setup'], scenarios=len(last),
                full_buffers_and_native_continuation_rechecked=True,
                all_initial_and_observed_mapping_hashes_recomputed=True, new_native_calls=0)

def verify_guarded_row(row, original, after, salt, readonly):
    """Rebuild both complete accessible mappings, including all canary bytes."""
    assert len(original) == len(after)
    mapped = ((len(after) + 64 + 4095) // 4096) * 4096
    prefix = bytes([salt]) * (mapped - len(after))
    assert type(row['logical_bytes']) is int and row['logical_bytes'] == len(after)
    assert type(row['mapped_bytes']) is int and row['mapped_bytes'] == mapped
    assert row['readonly_mapping'] is readonly
    assert row['initial_complete_mapping_sha256'] == native.sha(prefix + original)
    assert row['observed_complete_mapping_sha256'] == row['expected_complete_mapping_sha256'] == native.sha(prefix + after)
    assert row['complete_mapping_matches'] is row['canaries_unchanged'] is row['exact_logical_end_has_prot_none_page'] is True

def saved_verify(args):
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    report = initial_report(output, 'saved-no-call-readback')
    try:
        path = args.verify_only.resolve(); receipt = native.identity(path)
        original = json.loads(path.read_bytes())
        assert original['schema'] == SCHEMA and original['status'] == 'PASS' and original['mode'] == 'new-native-campaign'
        assert original['native_counts_finalized'] is True and original['actual_native_compilations'] == 13
        assert original['artifacts'] == artifact_inventory(original['output'])
        assert native.identity(original['build_report']['path']) == original['build_report']
        built = json.loads(Path(original['build_report']['path']).read_bytes()); native.verify_build(built)
        assert native.identity(original['case_journal']['path']) == original['case_journal']
        report['historical_readback'] = read_saved_journal(original)
        assert native.identity(path) == receipt and original['artifacts'] == artifact_inventory(original['output'])
        native.verify_build(built)
        report.update(status='PASS', original=receipt, complete_saved_readback=True,
                      actual_native_calls=0, actual_guest_executions=0)
    except BaseException as error:
        report.update(status='FAIL', error=repr(error)); raise
    finally:
        finish(report, output)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler', type=Path)
    parser.add_argument('--views-compiler-dir', type=Path)
    parser.add_argument('--disjoint-compiler-dir', type=Path)
    parser.add_argument('--verify-only', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.verify_only:
        if args.core_compiler or args.views_compiler_dir or args.disjoint_compiler_dir:
            parser.error('saved readback uses the recorded build and makes no native calls')
        report = saved_verify(args)
    else:
        if not args.core_compiler or not args.views_compiler_dir or not args.disjoint_compiler_dir:
            parser.error('native campaign needs Core, Views, and Disjoint compiler paths')
        report = campaign(args)
    print(json.dumps({key: report[key] for key in ('status', 'mode', 'transaction_calls_completed',
        'provider_setup_calls_completed', 'actual_native_gate_calls', 'actual_native_compilations', 'actual_guest_executions')}, sort_keys=True))

if __name__ == '__main__':
    main()
