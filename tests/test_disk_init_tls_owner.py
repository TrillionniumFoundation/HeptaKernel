#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise native TLS lifecycle transitions over legal, fully allocated roots."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
import secrets
import struct
import sys
from collections import Counter
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS owner observations require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_tls_owner_build_support as native

MASK = (1 << 64) - 1
LIMIT = (1 << 47) - 4096
GUARD = 64
SIZES = dict(initialize=(64, 32, 320), begin=(64, 208, 320),
             validate=(64, 208, 320), complete=(200, 208, 320))
EXPORTS = dict(zip(SIZES, native.EXPORTS))
OPTIONS = {0x1002: 1, 0x1001: 2, 0x1003: 3, 0x1004: 4}
sha, identity = native.sha, native.identity


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def unpack(raw, count):
    return list(struct.unpack('<' + 'Q' * count, raw[:8 * count]))


def plan(option, value, snapshot):
    """Independent Linux-subset integer model, separate from the HIA author."""
    operation = option & 0xffffffff
    action = OPTIONS[operation]
    proposed = list(snapshot)
    result = destination = copied = size = msr = apply = copyout = 0
    if action <= 2:
        if value >= LIMIT:
            result = MASK
        else:
            selected = action - 1
            proposed[selected] = value
            proposed[selected + 2] = 0
            msr = 0xc0000100 + 2 * selected
            apply = 1
    else:
        destination = value
        copied = snapshot[action - 3]
        size = 8
        copyout = 1
    return [1, operation, action, result, option, value, *snapshot, *proposed,
            destination, copied, size, msr, apply, copyout]


def material(option, value, snapshot):
    original_plan = plan(option, value, snapshot) if option & 0xffffffff in OPTIONS else [0] * 20
    return words(option, value, *snapshot, *original_plan)


def binding(generation=0, *, task=1, incarnation=7, cpu=0, epoch=11, gs=0xffff800000001000):
    return words(1, task, incarnation, cpu, epoch, generation, gs, 0)


def initialized(bound, snapshot):
    b = unpack(bound, 8)
    return words(1, 0, b[1], b[2], b[3], b[4], 0, b[6], *snapshot, *([0] * 28))


def receipt(bound, mat):
    b, m = unpack(bound, 8), unpack(mat, 26)
    p = m[6:]
    return words(1, 2, p[1], p[17], m[1], *m[2:6], b[6], *p[10:14], b[6], 0)


def evidence(bound, mat, result=0):
    return bound[:64] + receipt(bound, mat) + words(result)


def valid_binding(b):
    return b[0] == 1 and b[7] == 0 and all(b[index] != 0 for index in (1, 2, 4))


def identity_status(b, o):
    if not valid_binding(b) or o[0] != 1 or o[39] != 0 or o[10] > 65535 or o[11] > 65535:
        return -22
    if b[1:7] != [o[2], o[3], o[4], o[5], o[6], o[7]]:
        return -116
    return 0


def material_status(m):
    option, value = m[:2]
    operation = option & 0xffffffff
    if operation not in OPTIONS:
        return 1
    snapshot = m[2:6]
    if snapshot[2] > 65535 or snapshot[3] > 65535:
        return -22
    expected = plan(option, value, snapshot)
    if m[6:] != expected:
        return -116
    if operation in (0x1003, 0x1004):
        return -95
    if expected[3] != 0:
        return -1
    assert expected[18:] == [1, 0]
    return 0


def pending_status(b, m, o):
    status = identity_status(b, o)
    if status:
        return status
    if o[1] != 1 or o[6] == 0 or o[38] != (-115 & MASK):
        return -116
    status = material_status(m)
    if status:
        return status
    if o[12:38] != m or o[8:12] != m[2:6]:
        return -116
    return 0


def prediction(operation, before, lengths):
    after = list(map(bytes, before))
    if tuple(lengths) != SIZES[operation]:
        return -22 & MASK, after
    b, o = unpack(before[0], 8), unpack(before[2], 40)
    if operation == 'initialize':
        snapshot = unpack(before[1], 4)
        if not valid_binding(b) or b[5] != 0 or snapshot[2] > 65535 or snapshot[3] > 65535:
            return -22 & MASK, after
        if any(o):
            return -16 & MASK, after
        after[2] = initialized(before[0], snapshot) + before[2][320:]
        return 0, after
    m = unpack(before[1], 26)
    if operation == 'begin':
        status = identity_status(b, o)
        if status:
            return status & MASK, after
        if o[1] == 1:
            return -16 & MASK, after
        if o[1] == 3:
            return -5 & MASK, after
        allowed = (o[1] == 0 and o[6] == 0) or (o[1] == 2 and o[6] > 0)
        if not allowed or o[38] != 0:
            return -22 & MASK, after
        if o[6] == MASK:
            return -75 & MASK, after
        status = material_status(m)
        if status:
            return status & MASK, after
        if o[8:12] != m[2:6]:
            return -116 & MASK, after
        o[1] = 1
        o[6] += 1
        o[12:38] = m
        o[38] = -115 & MASK
    else:
        status = pending_status(b, m, o)
        if status:
            return status & MASK, after
        if operation == 'validate':
            return 0, after
        assert operation == 'complete'
        returned = int.from_bytes(before[0][192:200], 'little')
        if returned:
            o[1], o[38] = 3, returned
        elif before[0][64:192] != receipt(before[0][:64], before[1]):
            o[1], o[38], returned = 3, -5 & MASK, -5 & MASK
        else:
            o[1], o[38] = 2, 0
            o[8:12] = m[16:20]
        after[2] = words(*o) + before[2][320:]
        return returned, after
    after[2] = words(*o) + before[2][320:]
    return 0, after


def replace_word(raw, index, value):
    changed = bytearray(raw)
    struct.pack_into('<Q', changed, index * 8, value & MASK)
    return bytes(changed)


def flip(raw, bit):
    changed = bytearray(raw)
    changed[bit // 8] ^= 1 << (bit % 8)
    return bytes(changed)


def campaign(seed):
    rows = []

    def add(name, operation, category, roots, *, lengths=None, reuse=None):
        lengths = list(SIZES[operation] if lengths is None else lengths)
        roots = list(map(bytes, roots))
        for i, declared in enumerate(lengths):
            needed = max(SIZES[operation][i], declared) + 16
            if len(roots[i]) < needed:
                tail = hashlib.shake_256(seed + name.encode() + bytes([i])).digest(needed - len(roots[i]))
                roots[i] += tail
        row = dict(name=name, operation=operation, category=category, roots=roots,
                   lengths=lengths, reuse={} if reuse is None else reuse)
        rows.append(row)
        status, after = prediction(operation, roots, lengths)
        return row, status, after

    snapshots = ((0, 0, 0, 0), (MASK, 1 << 63, 16, 16),
                 (0x123456789abcdef, MASK, 65535, 0), (1 << 32, LIMIT - 1, 0, 65535))
    high_options = (0, 1 << 32, 1 << 63, 0xffffffff00000000, 0x13579bdf00000000)
    values = (0, 1, 4095, 1 << 32, LIMIT - 1, LIMIT, LIMIT + 1, MASK)
    for si, snapshot in enumerate(snapshots):
        for bi, bound in enumerate((binding(), binding(task=MASK, incarnation=MASK, cpu=MASK, epoch=MASK, gs=MASK))):
            name = f'init-{si}-{bi}'
            first, status, after = add(name, 'initialize', 'initialization', [bound, words(*snapshot), bytes(320)])
            assert status == 0
            add(name + '-again', 'initialize', 'initialization-reuse', after, reuse={2: (name, 2)})
    for si, snapshot in enumerate(snapshots):
        for option in (0x1001, 0x1002):
            for hi, high in enumerate(high_options):
                for vi, value in enumerate(values):
                    name = f'matrix-{si}-{option}-{hi}-{vi}'
                    bound = binding()
                    mat = material(high | option, value, snapshot)
                    row, status, after = add(name, 'begin', 'SET-boundary', [bound, mat, initialized(bound, snapshot)])
                    if status:
                        assert value >= LIMIT and status == MASK
                        continue
                    current = binding(1)
                    validation, got, seen = add(name + '-validate', 'validate', 'current-pending',
                                               [current, after[1], after[2]],
                                               reuse={1: (name, 1), 2: (name, 2)})
                    assert got == 0
                    finished, got, final = add(name + '-complete', 'complete', 'successful-SET',
                                               [evidence(current, mat), seen[1], seen[2]],
                                               reuse={1: (name + '-validate', 1), 2: (name + '-validate', 2)})
                    assert got == 0
                    add(name + '-twice', 'complete', 'consumed-generation', final,
                        reuse={0: (name + '-complete', 0), 1: (name + '-complete', 1),
                               2: (name + '-complete', 2)})

    bound = binding()
    snapshot = snapshots[1]
    mat = material(0x13579bdf00001002, 0x1122334455, snapshot)
    initial = initialized(bound, snapshot)
    _, pending = prediction('begin', [bound, mat, initial], SIZES['begin'])
    current = binding(1)
    pending_owner = pending[2]
    current_evidence = evidence(current, mat)
    original = dict(initialize=[bound, words(*snapshot), bytes(320)],
                    begin=[bound, mat, initial], validate=[current, mat, pending_owner],
                    complete=[current_evidence, mat, pending_owner])

    for operation, sizes in SIZES.items():
        for index, size in enumerate(sizes):
            for bad in (0, 1, size - 1, size + 1, size + 8):
                lengths = list(sizes)
                lengths[index] = bad
                add(f'shape-{operation}-{index}-{bad}', operation, 'allocated-shape-refusal',
                    original[operation], lengths=lengths)
        add(f'shape-all-zero-{operation}', operation, 'allocated-shape-refusal', original[operation], lengths=(0, 0, 0))

    for word in range(40):
        for bit in (0, 31, 63):
            dirty = replace_word(bytes(320), word, 1 << bit)
            add(f'initialize-dirty-{word}-{bit}', 'initialize', 'whole-owner-zero-check',
                [bound, words(*snapshot), dirty])
    for word in (0, 1, 2, 4, 5, 7):
        for value in (0, 1, MASK):
            changed = replace_word(bound, word, value)
            add(f'initialize-binding-{word}-{value}', 'initialize', 'binding-format',
                [changed, words(*snapshot), bytes(320)])
    for which in (2, 3):
        for value in (65536, 1 << 63, MASK):
            changed = list(snapshot)
            changed[which] = value
            add(f'initialize-selector-{which}-{value}', 'initialize', 'snapshot-format',
                [bound, words(*changed), bytes(320)])

    for bit in range(208 * 8):
        add(f'changed-material-{bit}', 'validate', 'complete-material-freshness',
            [current, flip(mat, bit), pending_owner])
        add(f'changed-frozen-{bit}', 'validate', 'frozen-owner-freshness',
            [current, mat, flip(pending_owner, 96 * 8 + bit)])
    for bit in range(64 * 8):
        changed = flip(current, bit)
        add(f'changed-binding-{bit}', 'validate', 'task-cpu-generation-binding', [changed, mat, pending_owner])
        changed_evidence = changed + current_evidence[64:]
        add(f'changed-completion-binding-{bit}', 'complete', 'completion-identity',
            [changed_evidence, mat, pending_owner])
    for bit in range(96 * 8):
        add(f'changed-owner-header-{bit}', 'complete', 'owner-identity-and-cache',
            [current_evidence, mat, flip(pending_owner, bit)])
    for bit in range(64):
        add(f'changed-pending-status-{bit}', 'validate', 'pending-status',
            [current, mat, flip(pending_owner, 304 * 8 + bit)])
        add(f'changed-reserved-{bit}', 'validate', 'reserved-owner',
            [current, mat, flip(pending_owner, 312 * 8 + bit)])
    for bit in range(128 * 8):
        add(f'changed-receipt-{bit}', 'complete', 'complete-receipt-binding',
            [flip(current_evidence, 64 * 8 + bit), mat, pending_owner])
    for value in (1, 1 << 32, 1 << 63, MASK, -5 & MASK, -22 & MASK, -95 & MASK, -116 & MASK):
        name = f'current-provider-failure-{value}'
        changed = replace_word(current_evidence, 24, value)
        _, result, after = add(name, 'complete', 'old-APPLIED-current-failure', [changed, mat, pending_owner])
        assert result == value and after[2][64:96] == pending_owner[64:96]
        add(name + '-retry', 'complete', 'failed-consumption', [current_evidence, after[1], after[2]],
            reuse={1: (name, 1), 2: (name, 2)})
        add(name + '-begin', 'begin', 'failed-owner-blocked', [current, mat, after[2]],
            reuse={2: (name, 2)})

    for operation in (0, 0x1003, 0x1004, 0x1005, 0xffffffff):
        for high in high_options:
            unsupported = material(high | operation, MASK, snapshot)
            add(f'unsupported-{operation}-{high}', 'begin', 'unsupported-operation', [bound, unsupported, initial])
    add('already-pending', 'begin', 'pending-owner-blocked', [current, mat, pending_owner])
    for changed_word in (2, 3, 4, 5):
        changed = replace_word(mat, changed_word, unpack(mat, 26)[changed_word] ^ 1)
        m = unpack(changed, 26)
        changed = material(m[0], m[1], m[2:6])
        add(f'fresh-plan-other-snapshot-{changed_word}', 'begin', 'cached-snapshot-binding',
            [bound, changed, initial])

    for phase in (4, MASK):
        add(f'unknown-phase-{phase}', 'begin', 'owner-phase-format',
            [bound, mat, replace_word(initial, 1, phase)])
    near_end = replace_word(replace_word(initial, 1, 2), 6, MASK - 1)
    name = 'last-generation-begin'
    _, status, after = add(name, 'begin', 'generation-boundary', [binding(MASK - 1), mat, near_end])
    assert status == 0
    add('old-generation-after-advance', 'validate', 'generation-advance',
        [binding(MASK - 1), mat, after[2]], reuse={2: (name, 2)})
    _, status, final = add('last-generation-complete', 'complete', 'generation-boundary',
                         [evidence(binding(MASK), mat), mat, after[2]], reuse={2: (name, 2)})
    assert status == 0
    next_snapshot = unpack(final[2], 40)[8:12]
    next_mat = material(0x1001, 1, next_snapshot)
    add('generation-exhausted', 'begin', 'generation-exhaustion', [binding(MASK), next_mat, final[2]],
        reuse={2: ('last-generation-complete', 2)})

    _, _, after = add('sequence-init', 'initialize', 'sequential-owner', [bound, words(*snapshots[0]), bytes(320)])
    previous = 'sequence-init'
    for index in range(64):
        old = unpack(after[2], 40)[8:12]
        operation = (0x1002, 0x1001)[index % 2]
        desired = (index * 0x1122334455) % LIMIT
        mat_sequence = material(operation | high_options[index % len(high_options)], desired, old)
        begin_name = f'sequence-{index}-begin'
        _, status, begun = add(begin_name, 'begin', 'sequential-owner',
                              [binding(index), mat_sequence, after[2]], reuse={2: (previous, 2)})
        assert status == 0
        done_name = f'sequence-{index}-complete'
        _, status, after = add(done_name, 'complete', 'sequential-owner',
                              [evidence(binding(index + 1), mat_sequence), begun[1], begun[2]],
                              reuse={1: (begin_name, 1), 2: (begin_name, 2)})
        assert status == 0
        previous = done_name

    for index in range(64):
        random_words = unpack(hashlib.shake_256(seed + b'random' + str(index).encode()).digest(64), 8)
        random_snapshot = (random_words[0], random_words[1], random_words[2] & 65535, random_words[3] & 65535)
        random_bound = binding(task=random_words[4] or 1, incarnation=random_words[5] or 1,
                               cpu=random_words[6], epoch=random_words[7] or 1, gs=random_words[0])
        op = (0x1001, 0x1002)[index % 2] | (random_words[5] & 0xffffffff00000000)
        mat_random = material(op, random_words[6] % LIMIT, random_snapshot)
        name = f'random-{index}-begin'
        _, status, begun = add(name, 'begin', 'seeded-full-width',
                              [random_bound, mat_random, initialized(random_bound, random_snapshot)])
        assert status == 0
        random_current = replace_word(random_bound, 5, 1)
        add(f'random-{index}-complete', 'complete', 'seeded-full-width',
            [evidence(random_current, mat_random), begun[1], begun[2]],
            reuse={1: (name, 1), 2: (name, 2)})
    names = [row['name'] for row in rows]
    assert len(names) == len(set(names))
    return rows


def inventory(cases):
    return [dict(name=row['name'], operation=row['operation'], category=row['category'],
                 lengths=row['lengths'], root_sha256=list(map(sha, row['roots'])),
                 reuse={str(k): list(v) for k, v in row['reuse'].items()}) for row in cases]


class Root:
    @staticmethod
    def guarded(data):
        return b'\x69' * GUARD + bytes(data) + b'\xb7' * GUARD

    def __init__(self, data):
        raw = self.guarded(data)
        self.owner = C.create_string_buffer(raw, len(raw))
        self.pointer = C.addressof(self.owner) + GUARD

    def read(self):
        return self.owner.raw


def load(path):
    path = Path(path)
    data = path.read_bytes()
    parsed = native.elf(data)
    section = parsed['sections']['.text']
    library = C.CDLL(str(path))
    functions = {}
    for operation, name in EXPORTS.items():
        function = getattr(library, name)
        function.argtypes = [C.c_void_p, C.c_uint64] * 3
        function.restype = C.c_uint64
        functions[operation] = function
    base = C.cast(functions['initialize'], C.c_void_p).value - parsed['symbols'][EXPORTS['initialize']]['value']
    for operation, name in EXPORTS.items():
        assert C.cast(functions[operation], C.c_void_p).value == base + parsed['symbols'][name]['value']

    def reread():
        assert path.read_bytes() == data
        assert C.string_at(base + section['address'], section['size']) == section['data']

    reread()
    return library, functions, reread


def verify_saved(output):
    output = Path(output).resolve()
    seed = (output / 'seed.bin').read_bytes()
    assert len(seed) == 32
    cases = campaign(seed)
    assert json.loads((output / 'case-inventory.json').read_bytes()) == inventory(cases)
    previous, addresses = {}, {}
    counts, returns = Counter(), Counter()
    payload_bytes = guard_bytes = reused = 0
    with gzip.open(output / 'calls.jsonl.gz', 'rt') as records, (output / 'attempts.jsonl').open() as attempts:
        for case in cases:
            row = json.loads(next(records))
            assert row['name'] == case['name'] and row['operation'] == case['operation']
            assert row['lengths'] == case['lengths']
            before = list(map(bytes.fromhex, row['before']))
            after = list(map(bytes.fromhex, row['after']))
            assert before == [Root.guarded(raw) for raw in case['roots']]
            for index, (prior_name, prior_index) in case['reuse'].items():
                assert row['pointers'][index] == addresses[prior_name][prior_index]
                assert before[index] == previous[prior_name][prior_index]
                reused += 1
            result, expected = prediction(case['operation'], case['roots'], case['lengths'])
            assert row['result'] == result
            assert after == [Root.guarded(raw) for raw in expected]
            attempted = json.loads(next(attempts))
            returned = json.loads(next(attempts))
            assert attempted == dict(name=case['name'], event='attempt', pointers=row['pointers'], lengths=row['lengths'])
            assert returned == dict(name=case['name'], event='returned', result=result)
            previous[case['name']] = after
            addresses[case['name']] = row['pointers']
            counts[case['operation']] += 1
            returns[str(result)] += 1
            payload_bytes += sum(len(raw) for raw in expected)
            guard_bytes += 6 * GUARD
        assert next(records, None) is None and next(attempts, None) is None
    return dict(calls=sum(counts.values()), entries=dict(counts), return_counts=dict(returns),
                complete_payload_bytes=payload_bytes, complete_guard_bytes=guard_bytes,
                reused_root_observations=reused, independent_replay_adds_calls=0)


def run(native_report, output):
    native_report = Path(native_report).resolve()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-tls-owner-host.v1', status='FAIL',
                  output=str(output), guest_executions=0, privileged_provider_calls=0,
                  physical_task_authentication=False, runtime_qualified=False,
                  full_linux_acceptance='HOLD')
    try:
        build = json.loads(native_report.read_bytes())
        native.verify(build)
        inputs = dict(native_report=identity(native_report), test_source=identity(Path(__file__).resolve()))
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        cases = campaign(seed)
        native.planner.write_json(output / 'case-inventory.json', inventory(cases))
        library, functions, reread = load(build['shared_library']['path'])
        live = {}
        with gzip.open(output / 'calls.jsonl.gz', 'wt') as records, (output / 'attempts.jsonl').open('w') as attempts:
            for case in cases:
                roots = []
                for index, data in enumerate(case['roots']):
                    if index in case['reuse']:
                        prior_name, prior_index = case['reuse'][index]
                        root = live[prior_name][prior_index]
                        assert root.read() == Root.guarded(data), case['name']
                    else:
                        root = Root(data)
                    roots.append(root)
                before = [root.read() for root in roots]
                pointers = [root.pointer for root in roots]
                assert len(set(pointers)) == 3
                arguments = [value for root, length in zip(roots, case['lengths']) for value in (root.pointer, length)]
                attempts.write(json.dumps(dict(name=case['name'], event='attempt', pointers=pointers,
                                                lengths=case['lengths'])) + '\n')
                attempts.flush()
                result = functions[case['operation']](*arguments)
                attempts.write(json.dumps(dict(name=case['name'], event='returned', result=result)) + '\n')
                attempts.flush()
                after = [root.read() for root in roots]
                records.write(json.dumps(dict(name=case['name'], operation=case['operation'], lengths=case['lengths'],
                                               pointers=pointers, before=[raw.hex() for raw in before],
                                               after=[raw.hex() for raw in after], result=result)) + '\n')
                expected_status, expected_roots = prediction(case['operation'], case['roots'], case['lengths'])
                assert result == expected_status, (case['name'], result, expected_status)
                assert after == [Root.guarded(raw) for raw in expected_roots], case['name']
                live[case['name']] = roots
        reread()
        observed = verify_saved(output)
        native.verify(build)
        assert identity(native_report) == inputs['native_report']
        assert identity(Path(__file__).resolve()) == inputs['test_source']
        report.update(status='PASS', source=inputs, observations=observed,
                      native_component=dict(owner_object=build['objects']['owner']['object_sha256'],
                                            planner_object=build['objects']['planner']['object_sha256'],
                                            shared_library=build['shared_library'], stack=build['stack']),
                      loaded_text_reread=True, complete_owned_roots_compared=True,
                      no_invalid_addresses_executed=True,
                      artifacts={p.name: identity(p) for p in sorted(output.iterdir()) if p.is_file()})
        assert library is not None
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.planner.write_json(output / 'report.json', report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--verify-saved', action='store_true')
    args = parser.parse_args()
    if args.verify_saved:
        result = verify_saved(args.output)
    else:
        if args.native_report is None:
            parser.error('--native-report is required for native calls')
        report = run(args.native_report, args.output)
        result = dict(status=report['status'], **report['observations'])
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
