#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native, independently modeled acceptance of a current task's fresh TLS snapshot."""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import hashlib
import json
import os
import re
import resource
import secrets
import signal
import struct
import sys
from collections import Counter
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('TLS snapshot observations require assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import disk_init_tls_owner_build_support as native
import test_disk_init_tls_owner as original

MASK = (1 << 64) - 1
GUARD = 64
REFRESH = 'accept_user_snapshot'
EXPORT = 'native_disk_init_tls_accept_user_snapshot'
SIZES = dict(original.SIZES, accept_user_snapshot=(64, 32, 320))
EXPORTS = dict(original.EXPORTS, accept_user_snapshot=EXPORT)
sha, identity = native.sha, native.identity
words, unpack = original.words, original.unpack
replace_word, flip = original.replace_word, original.flip


def prediction(operation, before, lengths):
    """Independent integer/byte oracle; no HIA text or generated ABI is consulted."""
    if operation != REFRESH:
        return original.prediction(operation, before, lengths)
    after = list(map(bytes, before))
    if tuple(lengths) != (64, 32, 320):
        return -22 & MASK, after
    b = struct.unpack('<8Q', before[0][:64])
    s = struct.unpack('<4Q', before[1][:32])
    o = struct.unpack('<40Q', before[2][:320])
    if b[0] != 1 or b[7] or not b[1] or not b[2] or not b[4]:
        return -22 & MASK, after
    if o[0] != 1 or o[39] or o[10] > 65535 or o[11] > 65535:
        return -22 & MASK, after
    if b[1:7] != (o[2], o[3], o[4], o[5], o[6], o[7]):
        return -116 & MASK, after
    if o[1] == 1:
        return -16 & MASK, after
    if o[1] == 3:
        return -5 & MASK, after
    if not ((o[1] == 0 and o[6] == 0) or (o[1] == 2 and o[6] != 0)) or o[38]:
        return -22 & MASK, after
    if s[2] > 65535 or s[3] > 65535:
        return -22 & MASK, after
    after[2] = before[2][:64] + before[1][:32] + before[2][96:]
    return 0, after


def owner(bound, snapshot, *, phase=2, generation=None, status=0, frozen=None):
    b = unpack(bound, 8)
    if generation is None:
        generation = b[5]
    if frozen is None:
        frozen = bytes(208)
    assert len(frozen) == 208
    return (words(1, phase, b[1], b[2], b[3], b[4], generation, b[6], *snapshot) +
            frozen + words(status, 0))


def campaign(seed):
    rows = []

    def add(name, category, roots, *, operation=REFRESH, lengths=None, reuse=None):
        lengths = list(SIZES[operation] if lengths is None else lengths)
        roots = list(map(bytes, roots))
        for i, declared in enumerate(lengths):
            needed = max(SIZES[operation][i], declared) + 16
            assert needed <= 8192
            if len(roots[i]) < needed:
                roots[i] += hashlib.shake_256(seed + name.encode() + bytes([i])).digest(needed - len(roots[i]))
        row = dict(name=name, operation=operation, category=category, roots=roots,
                   lengths=lengths, reuse={} if reuse is None else reuse)
        rows.append(row)
        result, after = prediction(operation, roots, lengths)
        return row, result, after

    snapshots = ((0, 0, 0, 0), (MASK, 1 << 63, 16, 16),
                 (0x123456789abcdef, MASK, 65535, 0), (1 << 32, MASK - 1, 0, 65535))
    frozen = hashlib.shake_256(seed + b'frozen').digest(208)
    for phase, gen in ((0, 0), (2, 1), (2, 7), (2, 1 << 32), (2, 1 << 63), (2, MASK)):
        for full in (False, True):
            b = original.binding(gen, task=MASK if full else 1, incarnation=MASK if full else 7,
                                 cpu=MASK if full else 0, epoch=MASK if full else 11,
                                 gs=MASK if full else 0xffff800000001000)
            for old_i, old in enumerate(snapshots):
                for new_i, fresh in enumerate(snapshots):
                    name = f'accepted-{phase}-{gen}-{full}-{old_i}-{new_i}'
                    _, result, after = add(name, 'cache-only-accepted',
                        [b, words(*fresh), owner(b, old, phase=phase, frozen=frozen)])
                    assert result == 0
                    add(name + '-again', 'same-allocation-idempotence', after,
                        reuse={0: (name, 0), 1: (name, 1), 2: (name, 2)})

    bound = original.binding(7)
    old, fresh = snapshots[1], snapshots[2]
    good = owner(bound, old, frozen=frozen)
    roots = [bound, words(*fresh), good]
    for phase in (0, 1, 2, 3, 4, 1 << 32, 1 << 63, MASK):
        for gen in (0, 1, 1 << 32, 1 << 63, MASK):
            b = original.binding(gen)
            for status in (0, 1, -115 & MASK, -5 & MASK, 1 << 32, 1 << 63, MASK):
                add(f'phase-{phase}-{gen}-{status}', 'phase-generation-status',
                    [b, words(*fresh), owner(b, old, phase=phase, status=status, frozen=frozen)])
    for bit in range(64 * 8):
        add(f'binding-bit-{bit}', 'complete-binding', [flip(bound, bit), roots[1], good])
    for index in (*range(8), 38, 39):
        for bit in range(64):
            add(f'owner-header-{index}-{bit}', 'complete-owner-identity-phase',
                [bound, roots[1], flip(good, index * 64 + bit)])
    for index in (10, 11):
        for value in (0, 16, 65535, 65536, (1 << 32) + 16, 1 << 63, MASK):
            add(f'old-selector-{index}-{value}', 'old-cache-format',
                [bound, roots[1], replace_word(good, index, value)])
    for bit in range(32 * 8):
        add(f'snapshot-bit-{bit}', 'complete-fresh-snapshot', [bound, flip(roots[1], bit), good])
    for index in (2, 3):
        for value in (0, 16, 65535, 65536, 1 << 32, (1 << 32) + 16, 1 << 63, MASK):
            add(f'new-selector-{index}-{value}', 'full-width-fresh-selector',
                [bound, replace_word(roots[1], index, value), good])
    for bit in range(208 * 8):
        add(f'frozen-bit-{bit}', 'frozen-material-preserved',
            [bound, roots[1], flip(good, 96 * 8 + bit)])
    for index, size in enumerate((64, 32, 320)):
        for value in (0, 1, size - 1, size + 1, size + 8, 4096):
            lengths = [64, 32, 320]
            lengths[index] = value
            add(f'shape-{index}-{value}', 'accessible-shape-refusal', roots, lengths=lengths)
    add('shape-all-zero', 'accessible-shape-refusal', roots, lengths=(0, 0, 0))
    for index in range(64):
        raw = hashlib.shake_256(seed + b'random/' + str(index).encode()).digest(96)
        data = unpack(raw, 12)
        gen = data[0] or 1
        b = original.binding(gen, task=data[1] or 1, incarnation=data[2] or 1,
                             cpu=data[3], epoch=data[4] or 1, gs=data[5])
        old_random = (data[6], data[7], data[8] & 65535, data[9] & 65535)
        new_random = (data[10], data[11], data[0] & 65535, data[1] & 65535)
        add(f'random-{index}', 'seeded-full-width',
            [b, words(*new_random), owner(b, old_random, frozen=frozen)])

    first = 'sequence-initialize'
    _, status, state = add(first, 'sequential-lifecycle',
        [original.binding(), words(*snapshots[0]), bytes(320)], operation='initialize')
    assert status == 0
    previous = first
    for iteration in range(16):
        fresh_sequence = snapshots[(iteration + 1) % 4]
        bound_sequence = original.binding(iteration)
        name = f'sequence-{iteration}-accept'
        _, status, accepted = add(name, 'sequential-lifecycle',
            [bound_sequence, words(*fresh_sequence), state[2]], reuse={2: (previous, 2)})
        assert status == 0
        mat = original.material((0x1002, 0x1001)[iteration % 2], iteration + 1, fresh_sequence)
        begin_name = f'sequence-{iteration}-begin'
        _, status, begun = add(begin_name, 'sequential-lifecycle',
            [bound_sequence, mat, accepted[2]], operation='begin', reuse={2: (name, 2)})
        assert status == 0
        pending_name = f'sequence-{iteration}-pending-refusal'
        _, status, blocked = add(pending_name, 'sequential-pending-not-reset',
            [original.binding(iteration + 1), words(*snapshots[(iteration + 2) % 4]), begun[2]],
            reuse={2: (begin_name, 2)})
        assert status == (-16 & MASK)
        done_name = f'sequence-{iteration}-complete'
        _, status, state = add(done_name, 'sequential-lifecycle',
            [original.evidence(original.binding(iteration + 1), mat), begun[1], blocked[2]],
            operation='complete', reuse={1: (begin_name, 1), 2: (pending_name, 2)})
        assert status == 0
        previous = done_name

    b = original.binding(16)
    snapshot = unpack(state[2], 40)[8:12]
    mat = original.material(0x1002, 0x1122, snapshot)
    _, result, begun = add('failure-begin', 'sequential-lifecycle', [b, mat, state[2]],
                          operation='begin', reuse={2: (previous, 2)})
    assert result == 0
    _, result, failed = add('failure-complete', 'sequential-lifecycle',
        [original.evidence(original.binding(17), mat, 1 << 32), begun[1], begun[2]],
        operation='complete', reuse={1: ('failure-begin', 1), 2: ('failure-begin', 2)})
    assert result == 1 << 32
    add('failure-refresh', 'sequential-failed-not-reset',
        [original.binding(17), words(*fresh), failed[2]], reuse={2: ('failure-complete', 2)})
    add('failure-reinitialize', 'sequential-failed-not-reset',
        [original.binding(), words(*fresh), failed[2]], operation='initialize',
        reuse={2: ('failure-refresh', 2)})

    b = original.binding(MASK)
    _, result, exhausted = add('exhaustion-refresh', 'generation-exhaustion-retained',
        [b, words(*fresh), owner(b, old, frozen=frozen)])
    assert result == 0
    _, result, _ = add('exhaustion-begin', 'generation-exhaustion-retained',
        [b, original.material(0x1001, 1, fresh), exhausted[2]], operation='begin',
        reuse={2: ('exhaustion-refresh', 2)})
    assert result == (-75 & MASK)
    stale = original.material(0x1002, 1, old)
    _, result, _ = add('new-cache-rejects-old-plan', 'post-refresh-cache-binding',
        [bound, stale, prediction(REFRESH, roots, (64, 32, 320))[1][2]], operation='begin')
    assert result == (-116 & MASK)
    names = [row['name'] for row in rows]
    assert len(names) == len(set(names))
    return rows


def controls():
    """Each control changes one source behavior and has an independent witness."""
    return [
        dict(name='success-without-publication', replacement='nop', witness='accepted'),
        dict(name='bypass-current-identity', old='tls_v36:bool = compare.eq(tls_v34,tls_v35)',
             new='tls_v36:bool = compare.eq(tls_v35,tls_v35)', witness='stale'),
        dict(name='pending-as-success', old='tls_v73:u64 = const() {"value":18446744073709551600}',
             new='tls_v73:u64 = const() {"value":0}', witness='pending'),
        dict(name='failed-as-success', old='tls_v74:u64 = const() {"value":18446744073709551611}',
             new='tls_v74:u64 = const() {"value":0}', witness='failed'),
        dict(name='ignore-current-status', old='branch tls_v62 snapshot_format(ss) invalid()',
             new='branch tls_v57 snapshot_format(ss) invalid()', witness='status'),
        dict(name='ignore-full-selector', old='tls_v71:bool = bool.and(tls_v66,tls_v70)',
             new='tls_v71:bool = bool.or(tls_v66,tls_v70)', witness='selector'),
        dict(name='reset-generation', old='  ret(tls_v32)',
             new='  reset_at:usize = const() {"value":48}\n  reset_value:u64 = const() {"value":0}\n'
                 '  reset_written:u32 = call(po,reset_at,reset_value) {"function":"tls_write"}\n  ret(tls_v32)',
             witness='accepted'),
        dict(name='reset-complete-phase', old='  ret(tls_v32)',
             new='  reset_at:usize = const() {"value":8}\n  reset_value:u64 = const() {"value":0}\n'
                 '  reset_written:u32 = call(po,reset_at,reset_value) {"function":"tls_write"}\n  ret(tls_v32)',
             witness='accepted'),
        dict(name='overwrite-frozen-material', old='tls_v18:usize = const() {"value":64}',
             new='tls_v18:usize = const() {"value":96}', witness='accepted'),
        dict(name='swap-base-source', old='tls_v16:usize = const() {"value":0}',
             new='tls_v16:usize = const() {"value":8}', witness='accepted'),
        dict(name='truncate-full-base', old='tls_v17:u64 = call(ps,tls_v16) {"function":"tls_read"}',
             new='full_base:u64 = call(ps,tls_v16) {"function":"tls_read"}\n'
                 '  low_base:u32 = int.cast(full_base) {"mode":"wrap"}\n'
                 '  tls_v17:u64 = int.cast(low_base) {"mode":"wrap"}', witness='accepted'),
    ]


def variant(control):
    raw = native.SOURCE.read_bytes()
    start = raw.index(('fn ' + EXPORT + '(').encode())
    prefix, tail = raw[:start], raw[start:]
    if control.get('replacement') == 'nop':
        end = tail.index(b'\nend\n') + len(b'\nend\n')
        changed = (f'fn {EXPORT}(binding:readbuf,snapshot:readbuf,owner:mutbuf) -> (u64) '
                   'effects(read,write,trap) entry(start)\n'
                   'block start(binding:readbuf,snapshot:readbuf,owner:mutbuf)\n'
                   '  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n').encode()
        return prefix + changed + tail[end:]
    old, new = control['old'].encode(), control['new'].encode()
    assert tail.count(old) == 1, control['name']
    return prefix + tail.replace(old, new)


def control_case(name):
    b = original.binding(7)
    old = (MASK, 1 << 63, 16, 16)
    fresh = (0xabcdef0144556677, 0x1122334455667788, 0, 65535)
    o = owner(b, old, frozen=bytes(range(208)))
    if name == 'stale':
        b = replace_word(b, 1, 2)
    elif name == 'pending':
        o = replace_word(replace_word(o, 1, 1), 38, -115 & MASK)
    elif name == 'failed':
        o = replace_word(replace_word(o, 1, 3), 38, 1 << 32)
    elif name == 'status':
        o = replace_word(o, 38, 1 << 32)
    elif name == 'selector':
        fresh = (*fresh[:2], (1 << 32) + 16, fresh[3])
    else:
        assert name == 'accepted'
    return dict(name=name, operation=REFRESH, category='source-control-witness',
                roots=[b + bytes(16), words(*fresh) + bytes(16), o + bytes(16)],
                lengths=[64, 32, 320], reuse={})


def inventory(cases):
    return [dict(name=row['name'], operation=row['operation'], category=row['category'],
                 lengths=row['lengths'], root_sha256=list(map(sha, row['roots'])),
                 reuse={str(k): list(v) for k, v in row['reuse'].items()}) for row in cases]


def load(path):
    path = Path(path)
    raw = path.read_bytes()
    parsed = native.elf(raw)
    section = parsed['sections']['.text']
    library = C.CDLL(str(path))
    functions = {}
    for operation, name in EXPORTS.items():
        fn = getattr(library, name)
        fn.argtypes = [C.c_void_p, C.c_uint64] * 3
        fn.restype = C.c_uint64
        functions[operation] = fn
    base = C.cast(functions[REFRESH], C.c_void_p).value - parsed['symbols'][EXPORT]['value']
    for operation, name in EXPORTS.items():
        assert C.cast(functions[operation], C.c_void_p).value == base + parsed['symbols'][name]['value']

    def reread():
        assert path.read_bytes() == raw
        assert C.string_at(base + section['address'], section['size']) == section['data']
    reread()
    return library, functions, reread


def compile_control(build, output, name, source):
    output = Path(output) / name
    output.mkdir()
    objects_dir = output / 'objects'
    objects_dir.mkdir()
    caller = native.unified.strict.compile_twice(Path(build['compilers']['disjoint']['path']),
                                                objects_dir, 'owner', source)
    native.inspect(caller, 'owner')
    objects = dict(owner=caller, planner=build['objects']['planner'])
    admission = output / 'admission'
    admission.mkdir()
    paths = [Path(objects[role]['path']) for role in ('owner', 'planner')]
    hashes = [objects[role]['object_sha256'] for role in ('owner', 'planner')]
    graph = native.unified.admit_and_link(Path(build['compilers']['core']['path']), admission, paths,
                                        exported=EXPORT, expected_object_sha256=hashes)
    gate = graph['prelink']
    assert (gate['objects'], gate['records'], gate['relocations'], gate['code']) == (2, 8, 1, 0)
    bound = native.text_bindings(objects, graph['linked']['path'])
    assert bound['provider_complete_object_preserved'] is True
    report = dict(name=name, source_sha256=sha(source), objects=objects, graph=graph, binding=bound)
    native.planner.write_json(output / 'report.json', report)
    return report


def protected_cases():
    rows = []
    for index, size in enumerate((64, 32, 320)):
        for length in (0, 1, size - 1, size + 1, (1 << 32) + size, (1 << 40) + size):
            lengths = [64, 32, 320]
            lengths[index] = length
            rows.append(dict(name=f'protected-{index}-{length}', lengths=lengths))
    return rows


def protected_call(function, lengths):
    """Map complete virtual extents PROT_NONE; only an early refusal can return."""
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(reader)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            libc = C.CDLL(None, use_errno=True)
            libc.mmap.argtypes = [C.c_void_p, C.c_size_t, C.c_int, C.c_int, C.c_int, C.c_long]
            libc.mmap.restype = C.c_void_p
            mappings = []
            for length in lengths:
                size = ((max(length, 1) + 4095) // 4096) * 4096
                address = libc.mmap(None, size, 0, 0x22 | 0x4000, -1, 0)
                if address in (None, MASK):
                    raise OSError(C.get_errno(), 'mmap PROT_NONE')
                mappings.append((address, size))
            intervals = sorted((address, address + size) for address, size in mappings)
            assert all(a[1] <= b[0] for a, b in zip(intervals, intervals[1:]))
            os.write(writer, (json.dumps(dict(event='attempt', mappings=mappings, lengths=lengths)) + '\n').encode())
            args = [value for (address, size), length in zip(mappings, lengths) for value in (address, length)]
            result = function(*args)
            os.write(writer, (json.dumps(dict(event='returned', result=result)) + '\n').encode())
            os._exit(0)
        except BaseException as error:
            os.write(writer, (json.dumps(dict(event='setup-error', error=repr(error))) + '\n').encode())
            os._exit(120)
    os.close(writer)
    with os.fdopen(reader, 'rb') as stream:
        raw = stream.read()
    _, status = os.waitpid(pid, 0)
    records = [json.loads(line) for line in raw.splitlines()]
    assert records and records[0]['event'] == 'attempt', records
    code = os.waitstatus_to_exitcode(status)
    return dict(exit_code=code, journal=records, fully_mapped_virtual_extents=True,
                backing_permission='PROT_NONE', semantic_valid_shape_executed=False)


def source_paths():
    return sorted(set(native.source_paths()) | {Path(__file__).resolve(), Path(original.__file__).resolve()})


def verify_saved(output):
    output = Path(output)
    seed = (output / 'seed.bin').read_bytes()
    assert len(seed) == 32
    cases = campaign(seed)
    assert json.loads((output / 'case-inventory.json').read_bytes()) == inventory(cases)
    controls_by_name = {row['name']: row for row in controls()}
    rows = [(case, 'original', case['name']) for case in cases]
    for control in controls():
        case = control_case(control['witness'])
        rows.extend(((case, 'witness', control['name']), (case, 'control', control['name'])))
    previous, addresses = {}, {}
    counts, categories, returns = Counter(), Counter(), Counter()
    payload = guard_bytes = reused = 0
    with gzip.open(output / 'calls.jsonl.gz', 'rt') as stream, (output / 'attempts.jsonl').open() as journal:
        for case, kind, name in rows:
            row = json.loads(next(stream))
            assert (row['name'], row['kind'], row['operation'], row['lengths']) == (name, kind, case['operation'], case['lengths'])
            before = list(map(bytes.fromhex, row['before']))
            after = list(map(bytes.fromhex, row['after']))
            assert before == [original.Root.guarded(raw) for raw in case['roots']]
            for raw, body in zip(after, case['roots']):
                assert len(raw) == len(body) + 2 * GUARD
                assert raw[:GUARD] == b'\x69' * GUARD and raw[-GUARD:] == b'\xb7' * GUARD
            expected_status, expected = prediction(case['operation'], case['roots'], case['lengths'])
            equal = row['result'] == expected_status and after == [original.Root.guarded(raw) for raw in expected]
            assert equal is (kind != 'control'), (name, row['result'], expected_status)
            assert row['expected_result'] == expected_status
            attempted, returned = json.loads(next(journal)), json.loads(next(journal))
            assert attempted == dict(name=name, kind=kind, event='attempt', pointers=row['pointers'], lengths=row['lengths'])
            assert returned == dict(name=name, kind=kind, event='returned', result=row['result'])
            ranges = sorted((address - GUARD, address + len(raw) + GUARD)
                            for address, raw in zip(row['pointers'], case['roots']))
            assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
            if kind == 'original':
                for index, (old_name, old_index) in case['reuse'].items():
                    assert before[index] == previous[old_name][old_index]
                    assert row['pointers'][index] == addresses[old_name][old_index]
                    reused += 1
                previous[name], addresses[name] = after, row['pointers']
                categories[case['category']] += 1
                if case['operation'] == REFRESH:
                    if expected_status:
                        assert before == after
                    else:
                        assert before[:2] == after[:2]
                        assert before[2][:GUARD + 64] == after[2][:GUARD + 64]
                        assert before[2][GUARD + 96:] == after[2][GUARD + 96:]
            else:
                assert name in controls_by_name
            counts[kind] += 1
            returns[str(row['result'])] += 1
            payload += sum(len(raw) for raw in case['roots'])
            guard_bytes += 6 * GUARD
        assert next(stream, None) is None and next(journal, None) is None
    protected = json.loads((output / 'protected-calls.json').read_bytes())
    expected = protected_cases()
    assert len(protected['original']) == len(expected) == 18
    for spec, row in zip(expected, protected['original']):
        assert row['name'] == spec['name'] and row['lengths'] == spec['lengths']
        assert row['observation']['exit_code'] == 0
        assert row['observation']['journal'][-1] == dict(event='returned', result=-22 & MASK)
    assert len(protected['controls']) == 4
    for row in protected['controls']:
        assert row['observation']['exit_code'] in (-signal.SIGSEGV, -signal.SIGBUS)
        assert len(row['observation']['journal']) == 1
    return dict(guarded_native_normal_returns=sum(counts.values()),
                protected_original_normal_returns=18, controlled_fault_entries=4,
                total_native_normal_returns=sum(counts.values()) + 18,
                total_native_entries=sum(counts.values()) + 22,
                original_guarded_calls=counts['original'], original_control_witnesses=counts['witness'],
                rejected_compiled_source_controls=counts['control'], compiled_source_variants=len(controls()) + 2,
                categories=dict(categories), return_counts=dict(returns),
                complete_payload_bytes=payload, complete_guard_bytes=guard_bytes,
                reused_root_observations=reused, independent_replay_adds_calls=0)


def run(native_report, output):
    native_report, output = Path(native_report).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    result = dict(schema='heptakernel.disk-init-tls-accept-user-snapshot-host.v1', status='FAIL',
                  output=str(output), guest_executions=0, privileged_provider_calls=0,
                  physical_task_authentication=False, hardware_snapshot_calls=0,
                  runtime_qualified=False, full_linux_acceptance='HOLD')
    try:
        build = json.loads(native_report.read_bytes())
        native.verify(build)
        inputs = {str(path.relative_to(ROOT)): identity(path) for path in source_paths()}
        for name, row in inputs.items():
            destination = output / 'inputs' / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            raw = (ROOT / name).read_bytes()
            assert sha(raw) == row['sha256']
            destination.write_bytes(raw)
        native_identity = identity(native_report)
        seed = secrets.token_bytes(32)
        (output / 'seed.bin').write_bytes(seed)
        cases = campaign(seed)
        native.planner.write_json(output / 'case-inventory.json', inventory(cases))
        library, functions, reread = load(build['shared_library']['path'])
        libraries = [library]
        rereads = [reread]
        live = {}
        controls_dir = output / 'controls'
        controls_dir.mkdir()
        compiled = []
        with gzip.open(output / 'calls.jsonl.gz', 'wt') as stream, (output / 'attempts.jsonl').open('w') as journal:
            def execute(case, kind, name, function):
                roots = []
                for index, raw in enumerate(case['roots']):
                    if kind == 'original' and index in case['reuse']:
                        old_name, old_index = case['reuse'][index]
                        root = live[old_name][old_index]
                        assert root.read() == original.Root.guarded(raw), name
                    else:
                        root = original.Root(raw)
                    roots.append(root)
                before = [root.read() for root in roots]
                pointers = [root.pointer for root in roots]
                ranges = sorted((p - GUARD, p + len(raw) + GUARD) for p, raw in zip(pointers, case['roots']))
                assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
                journal.write(json.dumps(dict(name=name, kind=kind, event='attempt', pointers=pointers,
                                               lengths=case['lengths'])) + '\n')
                journal.flush()
                args = [value for root, length in zip(roots, case['lengths']) for value in (root.pointer, length)]
                returned = function(*args)
                journal.write(json.dumps(dict(name=name, kind=kind, event='returned', result=returned)) + '\n')
                journal.flush()
                after = [root.read() for root in roots]
                expected_status, expected = prediction(case['operation'], case['roots'], case['lengths'])
                equal = returned == expected_status and after == [original.Root.guarded(raw) for raw in expected]
                assert equal is (kind != 'control'), (name, returned, expected_status)
                assert all(raw[:GUARD] == b'\x69' * GUARD and raw[-GUARD:] == b'\xb7' * GUARD for raw in after)
                stream.write(json.dumps(dict(name=name, kind=kind, operation=case['operation'], lengths=case['lengths'],
                    pointers=pointers, before=[raw.hex() for raw in before], after=[raw.hex() for raw in after],
                    expected_result=expected_status, result=returned)) + '\n')
                stream.flush()
                if kind == 'original':
                    live[name] = roots

            for case in cases:
                execute(case, 'original', case['name'], functions[case['operation']])
            for control in controls():
                part = compile_control(build, controls_dir, control['name'], variant(control))
                controlled_library, controlled_functions, controlled_reread = load(part['graph']['linked']['path'])
                libraries.append(controlled_library)
                rereads.append(controlled_reread)
                case = control_case(control['witness'])
                execute(case, 'witness', control['name'], functions[REFRESH])
                execute(case, 'control', control['name'], controlled_functions[REFRESH])
                compiled.append(part)

        protected = dict(original=[], controls=[])
        for spec in protected_cases():
            observation = protected_call(functions[REFRESH], spec['lengths'])
            protected['original'].append(dict(spec, observation=observation))
            native.planner.write_json(output / 'protected-calls.json', protected)
            assert observation['exit_code'] == 0 and observation['journal'][-1] == dict(event='returned', result=-22 & MASK)
        first = 'block start(binding:readbuf,snapshot:readbuf,owner:mutbuf)\n'
        early = dict(name='early-payload-read', old=first,
                     new=first + '  early_at:usize = const() {"value":0}\n'
                         '  early_byte:u8 = buffer.load(binding,early_at)\n')
        truncation = native.SOURCE.read_bytes()
        start = truncation.index(('fn ' + EXPORT + '(').encode())
        prefix, tail = truncation[:start], truncation[start:]
        for index, root in ((1, 'binding'), (4, 'snapshot'), (7, 'owner')):
            old = f'  tls_v{index}:usize = buffer.len({root})'.encode()
            new = (f'  full_{root}:usize = buffer.len({root})\n'
                   f'  low_{root}:u32 = int.cast(full_{root}) {{"mode":"wrap"}}\n'
                   f'  tls_v{index}:usize = int.cast(low_{root}) {{"mode":"wrap"}}').encode()
            assert tail.count(old) == 1
            tail = tail.replace(old, new)
        for name, source, lengths_list in (
                ('early-payload-read', variant(early), [[63, 32, 320]]),
                ('truncate-shape-lengths', prefix + tail,
                 [[(1 << 32) + 64, 32, 320], [64, (1 << 32) + 32, 320], [64, 32, (1 << 32) + 320]])):
            part = compile_control(build, controls_dir, name, source)
            controlled_library, controlled_functions, controlled_reread = load(part['graph']['linked']['path'])
            libraries.append(controlled_library)
            rereads.append(controlled_reread)
            for lengths in lengths_list:
                observation = protected_call(controlled_functions[REFRESH], lengths)
                protected['controls'].append(dict(name=name, lengths=lengths, observation=observation))
                native.planner.write_json(output / 'protected-calls.json', protected)
                assert observation['exit_code'] in (-signal.SIGSEGV, -signal.SIGBUS)
                assert len(observation['journal']) == 1
            compiled.append(part)
        observed = verify_saved(output)
        for check in rereads:
            check()
        native.verify(build)
        assert identity(native_report) == native_identity
        for name, row in inputs.items():
            assert identity(ROOT / name) == row
            assert sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        result.update(status='PASS', native_report=native_identity, source_inputs=inputs, observations=observed,
            component=dict(owner_object=build['objects']['owner'], planner_object=build['objects']['planner'],
                           shared_library=build['shared_library'], stack=build['stack']),
            compiled_controls=compiled, loaded_text_reread=True, complete_owned_roots_compared=True,
            original_lifecycle_oracle_source=identity(Path(original.__file__).resolve()),
            accepted_refresh_mutates_exact_cache32_only=True, pending_failed_recovery_claimed=False,
            protected_probes_have_complete_virtual_extents=True,
            protected_probes_are_extra_shape_refusal_observations=True,
            artifacts={str(p.relative_to(output)): identity(p) for p in sorted(output.rglob('*')) if p.is_file()})
        assert libraries
    except BaseException as error:
        result.update(status='FAIL', error=repr(error))
        raise
    finally:
        native.planner.write_json(output / 'report.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--verify-saved', action='store_true')
    parser.add_argument('--inventory-only', action='store_true')
    args = parser.parse_args()
    if args.inventory_only:
        cases = campaign(bytes(32))
        print(json.dumps(dict(cases=len(cases), controls=len(controls()), protected=len(protected_cases()),
                              categories=dict(Counter(row['category'] for row in cases))), sort_keys=True))
        return
    if args.output is None:
        parser.error('--output is required')
    if args.verify_saved:
        report = verify_saved(args.output)
    else:
        if args.native_report is None:
            parser.error('--native-report is required')
        report = run(args.native_report, args.output)
        report = dict(status=report['status'], **report['observations'])
    print(json.dumps(report, sort_keys=True))


if __name__ == '__main__':
    main()
