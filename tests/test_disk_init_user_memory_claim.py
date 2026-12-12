#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the actual native PMM-to-initial-user-memory ownership transition.

Owned host buffers exercise ordinary allocation, one-shot lifetime and public
ABI admission. Independent interval/set models determine all expected bytes.
No guest memory or physical page is modified by this campaign.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Native user-memory claim qualification requires Python assertions')

import disk_init_user_memory_claim_build_support as support
import test_disk_init_pmm_reference as pmm_reference
import test_disk_init_user_memory_claim_reference as reference
import test_pmm_multi_arena as allocator_model

ROOT = support.ROOT
MASK, PAGE = (1 << 64) - 1, 4096
LOW, HIGH = 0xc01000, 0x4000000
SEED = 2026121206


class Buffer:
    def __init__(self, data, marker):
        self.length = len(data)
        self.guard = bytes([marker]) * 32
        value = self.guard + bytes(data) + self.guard
        self.storage = C.create_string_buffer(value, len(value))
        self.address = C.addressof(self.storage) + 32

    def read(self):
        value = self.storage.raw
        assert value[:32] == value[-32:] == self.guard
        return value[32:32 + self.length]


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *values)


def setword(data, at, value):
    result = bytearray(data)
    struct.pack_into('<Q', result, at, value)
    return bytes(result)


def scratch(size, fill, receipt_bytes=128):
    return bytes(receipt_bytes) + bytes((index * 37 + fill) % 256 for index in range(size - receipt_bytes))


def trace_row(stream, row):
    stream.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')


def checked_call(native, before):
    roots = [Buffer(value, marker) for value, marker in zip(before, (0x91, 0xa7, 0xb3))]
    spans = [(root.address, root.address + root.length) for root in roots]
    assert all(b <= c or d <= a for i, (a, b) in enumerate(spans) for c, d in spans[i + 1:])
    status = native(*[part for root in roots for part in (root.address, root.length)])
    return status, roots, [root.read() for root in roots]


def pool_cases():
    yield 'ordinary-64m', pmm_reference.boot_fixture(), 0, 0
    for megabytes in (16, 24, 32, 48, 64, 128):
        rows = [(0, 0xa0000, 1, 1), (0x100000, megabytes * 1024 * 1024 - 0x100000, 1, 1)]
        yield f'ram-{megabytes}m', pmm_reference.boot_fixture(rows), 0xa5, 0x83
    maps = {
        'one-page': [(LOW, PAGE, 1, 1)],
        'one-page-at-window-end': [(HIGH - PAGE, PAGE, 1, 1)],
        'exactly-six-contiguous': [(LOW, 6 * PAGE, 1, 1)],
        'exactly-six-fragmented': [(LOW + 3 * i * PAGE, PAGE, 1, 1) for i in range(6)],
        'six-at-window-end': [(HIGH - 6 * PAGE, 6 * PAGE, 1, 1)],
        'capacity-two': [(LOW, 2 * PAGE, 1, 1)],
        'capacity-three': [(LOW, 3 * PAGE, 1, 1)],
        'capacity-four': [(LOW, 4 * PAGE, 1, 1)],
        'capacity-five': [(LOW, 5 * PAGE, 1, 1)],
        'mixed-small-arenas': [(LOW, PAGE, 1, 1), (LOW + 3 * PAGE, 2 * PAGE, 1, 1), (LOW + 8 * PAGE, 3 * PAGE, 1, 1)],
        'nine-pages': [(LOW, 9 * PAGE, 1, 1)],
        'adjacent-partial-pages': [(LOW, 2000, 1, 1), (LOW + 2000, PAGE - 2000, 1, 1)],
        'unusable-partial-byte': [(LOW, 5 * PAGE, 1, 1), (LOW + PAGE - 1, 2, 2, 1)],
        'disabled-row': [(LOW, 8 * PAGE, 1, 1), (LOW, PAGE, 2, 0)],
        'nonvolatile-row': [(LOW, 8 * PAGE, 1, 1), (LOW + 2 * PAGE, PAGE, 1, 3)],
        'unknown-enabled-type': [(LOW, 8 * PAGE, 1, 1), (LOW + 3 * PAGE, PAGE, 0x1234, 1)],
        'overlapping-usable-union': [(LOW, 7 * PAGE, 1, 1), (LOW + 3 * PAGE, 8 * PAGE, 1, 1)],
        'window-clipping': [(LOW - PAGE, 2 * PAGE, 1, 1), (HIGH - PAGE, 2 * PAGE, 1, 1)],
        'maximum-32-arenas': [(LOW + 2 * i * PAGE, PAGE, 1, 1) for i in range(32)],
        'maximum-128-canonical-rows': [(LOW, 16 * PAGE, 1, 1)] * 128,
    }
    for name, rows in maps.items():
        yield name, pmm_reference.boot_fixture(rows), 0x6b, 0x49
    modules = {
        'first-pages-held-by-module': [(LOW, LOW + 3 * PAGE + 1)],
        'middle-module': [(LOW + 4 * PAGE, LOW + 7 * PAGE)],
        'overlapping-modules': [(LOW + PAGE - 1, LOW + 3 * PAGE), (LOW + 2 * PAGE, LOW + 4 * PAGE + 1)],
        'module-crosses-lower-window': [(LOW - PAGE, LOW + 1)],
        'module-crosses-upper-window': [(HIGH - 1, HIGH + PAGE)],
        'outside-window-modules': [(0x40a000, 0x40b000), (HIGH + PAGE, HIGH + 2 * PAGE)],
        'maximum-64-module-records': [(LOW + 4 * PAGE + i, LOW + 5 * PAGE + i) for i in range(64)],
    }
    for name, ranges in modules.items():
        yield name, pmm_reference.boot_fixture(modules=ranges), 0xd1, 0x79
    rng = random.Random(SEED)
    for case in range(48):
        rows = [(LOW, 1024 * PAGE, 1, 1)]
        for _ in range(rng.randrange(2, 13)):
            start = LOW + rng.randrange(1024) * PAGE + rng.randrange(16)
            length = rng.randrange(1, 16) * PAGE - rng.randrange(16)
            rows.append((start, length, rng.choice([1, 2, 3]), rng.choice([0, 1, 1, 3])))
        rng.shuffle(rows)
        modules = []
        for _ in range(rng.randrange(8)):
            first = LOW + rng.randrange(1024) * PAGE + rng.randrange(32)
            modules.append((first, first + rng.randrange(1, 4) * PAGE))
        yield f'ordinary-map-{case:02}', pmm_reference.boot_fixture(rows, modules, fill=rng.randrange(256)), rng.randrange(256), rng.randrange(256)


def admit_pool(native, label, boot, fill, trace):
    initial = bytes(12288) if fill == 0 else scratch(12288, fill)
    before = [boot, initial, bytes(4096)]
    expected = pmm_reference.model(*before)
    assert expected['status'] == 0, (label, 'fixture must admit', expected['signed_status'])
    status, roots, after = checked_call(native, before)
    trace_row(trace, dict(kind='pool', label=label, status=status, expected_status=0,
        addresses=[root.address for root in roots], before=[value.hex() for value in before],
        after=[value.hex() for value in after]))
    assert status == 0 and after == [boot, expected['work'], expected['metadata']], (label, 'native pool differs')
    return after[1], after[2], expected, dict(label=label, status=status,
        full_roots_compared_bytes=sum(map(len, after)), used_metadata_bytes=expected['used_metadata_bytes'],
        arena_count=expected['arena_count'], free_pages=expected['free_pages'])


def claim(native, label, pool, metadata, work, expected, trace):
    before = [pool, metadata, work]
    status, roots, after = checked_call(native, before)
    trace_row(trace, dict(kind='claim', label=label, status=status, expected_status=expected['status'],
        addresses=[root.address for root in roots], before=[value.hex() for value in before],
        after=[value.hex() for value in after]))
    assert status == expected['status'], (label, status, expected['status'])
    wanted = [pool, expected['metadata'], expected['work']]
    for index, (actual, predicted) in enumerate(zip(after, wanted)):
        assert actual == predicted, (label, 'complete root differs', index,
            next((i for i, (a, b) in enumerate(zip(actual, predicted)) if a != b), None))
    assert after[2][:256] == expected['receipt']
    return roots, dict(label=label, status=status, signed_status=expected['signed_status'],
        full_roots_compared_bytes=sum(map(len, after)), complete_work_compared=True,
        metadata_sha256=support.sha(after[1]), work_sha256=support.sha(after[2]),
        receipt_sha256=support.sha(after[2][:256]), physical_pages=expected.get('physical_pages'),
        free_before=expected.get('free_before'), free_after=expected.get('free_after'))


def early_refusal(status, metadata, work):
    return dict(status=status & MASK, signed_status=status, metadata=metadata,
                work=work, receipt=work[:256])


def admission_cases(pool, metadata, used):
    initial_work = scratch(12288, 0x45, 256)
    baseline = [pool, metadata, initial_work]
    for index, original in enumerate(baseline):
        for size in sorted({0, 1, 31, len(original) - 1, len(original) + 1}):
            values = list(baseline)
            values[index] = original[:size] + bytes(max(0, size - len(original)))
            yield f'root-{index}-length-{size}', *values, -22
    for at in (0, 7, 8, 40, 127, 128, 223, 255):
        work = bytearray(initial_work);work[at] = 1
        yield f'occupied-receipt-byte-{at}', pool, metadata, bytes(work), -16
    for at in sorted({0, 8, 40, used - 1, used, 4095}):
        changed = bytearray(metadata);changed[at] ^= 1
        yield f'stale-metadata-byte-{at}', pool, bytes(changed), initial_work, -16
    for name, at, value in (
        ('missing-pool-receipt', 0, 0), ('unsupported-pool-version', 8, 2),
        ('wrong-pool-low', 16, LOW + PAGE), ('wrong-pool-high', 24, HIGH - PAGE),
        ('empty-used-metadata', 32, 0), ('oversized-used-metadata', 32, 4097),
        ('empty-arena-count', 40, 0), ('oversized-arena-count', 40, 33),
        ('empty-initial-free-count', 48, 0), ('oversized-initial-free-count', 48, 13312),
        ('wrong-page-size', 80, 8192), ('unsupported-boot-version', 88, 1),
        ('reserved-pool-word-0', 96, 1), ('reserved-pool-word-1', 104, 1),
        ('reserved-pool-word-2', 112, 1), ('reserved-pool-word-3', 120, 1),
        ('missing-init-operation', 128, 0), ('wrong-init-window', 144, LOW + PAGE),
        ('unsuccessful-init-reply', 4320, 1), ('wrong-count-operation', 4352, 0),
        ('unsuccessful-count-reply', 4384, 1), ('wrong-count-sentinel', 4400, 0),
        ('missing-layout-magic', 4416, 0), ('unsupported-layout-version', 4424, 2)):
        yield name, setword(pool, at, value), metadata, initial_work, -22


def lifetime(native, label, roots, expected, trace):
    pool, state, work = roots
    initial_pool, initial, initial_work = pool.read(), state.read(), work.read()
    used = expected['used_metadata_bytes']
    current = initial[:used]
    calls = []
    held = set(expected['physical_pages'])
    assert len(held) == 6

    def operation(op, argument=0):
        nonlocal current
        request = words(op, argument, 0, 0)
        predicted, reply, next_state = allocator_model.model(request, 24, current)
        req, out = Buffer(request, 0xe7), Buffer(bytes([0x39]) * 24, 0xea)
        before = state.read()
        status = native(req.address, 32, out.address, 24, state.address, used)
        after = state.read()
        trace_row(trace, dict(kind='lifetime', label=label, operation=op, argument=argument,
            status=status, expected_status=predicted, request=request.hex(), reply=out.read().hex(),
            metadata_before=before.hex(), metadata_after=after.hex(), exact_state_bytes=used,
            pool=pool.read().hex(), claim_work=work.read().hex(), claimed_pages=sorted(held)))
        assert status == predicted and out.read() == reply, (label, 'allocator reply', op, argument)
        assert req.read() == request and after == next_state + initial[used:]
        assert pool.read() == initial_pool and work.read() == initial_work
        for transition in expected['transitions']:
            assert after[transition['bitmap_byte_offset']] & transition['bitmap_bit_mask']
        current = next_state
        calls.append(dict(operation=op, argument=argument, status=status,
            value=struct.unpack('<3Q', reply)[1], full_roots_compared_bytes=32 + 24 + 4096 + 12288 + 12288))
        return status, struct.unpack('<3Q', reply)[1]

    assert operation(2) == (0, expected['free_after'])
    for alignment in (1, 2, 16):
        status, page = operation(0, alignment)
        if status == 0:
            assert page not in held and LOW <= page < HIGH and page % (PAGE * alignment) == 0
            assert operation(2) == (0, expected['free_after'] - 1)
            assert operation(1, page)[0] == 0
        else:
            assert status == 5
        assert operation(2) == (0, expected['free_after'])
    assert state.read() == initial and pool.read() == initial_pool and work.read() == initial_work
    return dict(label=label, calls=calls, retained_pages=sorted(held),
        claimed_pages_never_freed_or_reallocated=True, official_metadata_restored_to_claimed_state=True,
        pool_and_claim_receipt_unchanged=True, exact_state_bytes=used)


def main():
    parser = argparse.ArgumentParser()
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--runtime-report', type=Path)
    inputs.add_argument('--build-report', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve();output.mkdir(parents=True, exist_ok=False)
    report = dict(schema='heptakernel.disk-init-user-memory-claim-host.v1', status='FAIL', output=str(output),
        seed=SEED, pools=[], cases=[], lifetimes=[], native_guest_executions=0,
        physical_page_contents_accessed=False, host_physical_provenance_claimed=False,
        dynamic_vm_qualified=False, scheduler_qualified=False, full_linux_acceptance='HOLD')
    try:
        if args.runtime_report:
            import disk_init_runtime_support as runtime
            container = runtime.runtime.verify_runtime(args.runtime_report.resolve())
            built = container['native']['user_memory_claim']
            report['runtime_report'] = support.identity(args.runtime_report)
            report['actual_runtime_graph'] = True
            assert container['native']['pmm_graph'] == built['graph']
        else:
            built = json.loads(args.build_report.read_bytes())
            report['build_report'] = support.identity(args.build_report)
            report['actual_runtime_graph'] = False
        support.verify(built)
        report['native_graph'] = built['graph']
        source_paths = set(support.source_paths()) | {Path(__file__).resolve(),
            Path(reference.__file__).resolve(), Path(pmm_reference.__file__).resolve(),
            Path(allocator_model.__file__).resolve()}
        report['source_inputs'] = {str(path.relative_to(ROOT)): support.identity(path) for path in sorted(source_paths)}
        for name, row in report['source_inputs'].items():
            target = output / 'inputs' / name;target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(Path(row['path']).read_bytes())
        library = C.CDLL(built['shared_library']['path'])
        native = getattr(library, support.EXPORT)
        pool_native = library.native_disk_init_pmm
        pages = library.native_disk_init_pmm_pages
        for function in (native, pool_native, pages):
            function.argtypes = [C.c_void_p, C.c_uint64] * 3
            function.restype = C.c_uint64 if function is not pages else C.c_uint32
        parsed = support.pmm.object_support.elf(Path(built['shared_library']['path']).read_bytes())
        text = parsed['sections']['.text']
        base = C.cast(native, C.c_void_p).value - parsed['symbols'][support.EXPORT]['value']
        text_address = base + text['address']
        loaded = C.string_at(text_address, text['size'])
        assert loaded == text['data']
        report['loaded_native_text'] = dict(address=text_address, bytes=len(loaded), sha256=support.sha(loaded))
        with gzip.open(output / 'trace.jsonl.gz', 'wt', encoding='utf-8') as trace:
            lifecycle_labels = {'ordinary-64m', 'exactly-six-fragmented', 'six-at-window-end', 'nine-pages',
                'maximum-32-arenas', 'first-pages-held-by-module', 'maximum-64-module-records', 'ordinary-map-00'}
            baseline = None
            for label, boot, pool_fill, claim_fill in pool_cases():
                pool, metadata, expected_pool, pool_row = admit_pool(pool_native, label, boot, pool_fill, trace)
                report['pools'].append(pool_row)
                work = bytes(12288) if claim_fill == 0 else scratch(12288, claim_fill, 256)
                expected = reference.reference(expected_pool, initial_work=work, initial_metadata=metadata)
                roots, row = claim(native, label, pool, metadata, work, expected, trace)
                report['cases'].append(row)
                if baseline is None:
                    baseline = pool, metadata, expected_pool
                if expected['status'] == 0:
                    replay = reference.reference(expected_pool, initial_work=roots[2].read(), initial_metadata=roots[1].read())
                    _, row = claim(native, label + '-already-published', pool, roots[1].read(), roots[2].read(), replay, trace)
                    assert row['signed_status'] == -16
                    report['cases'].append(row)
                    stale = reference.reference(expected_pool, initial_work=work, initial_metadata=roots[1].read())
                    _, row = claim(native, label + '-already-claimed-metadata', pool, roots[1].read(), work, stale, trace)
                    assert row['signed_status'] == -16
                    report['cases'].append(row)
                    if label in lifecycle_labels:
                        report['lifetimes'].append(lifetime(pages, label, roots, expected, trace))
            pool, metadata, expected_pool = baseline
            for label, pool_value, metadata_value, work, status in admission_cases(pool, metadata, expected_pool['used_metadata_bytes']):
                expected = early_refusal(status, metadata_value, work)
                _, row = claim(native, label, pool_value, metadata_value, work, expected, trace)
                report['cases'].append(row)
        assert C.string_at(text_address, text['size']) == loaded
        support.verify(built)
        for name, row in report['source_inputs'].items():
            assert support.identity(row['path']) == row
            assert support.sha((output / 'inputs' / name).read_bytes()) == row['sha256']
        for key in ('runtime_report', 'build_report'):
            if key in report:
                assert support.identity(report[key]['path']) == report[key]
        report['pool_initializations'] = len(report['pools'])
        report['claim_calls'] = len(report['cases'])
        report['accepted'] = sum(row['status'] == 0 for row in report['cases'])
        report['refused'] = report['claim_calls'] - report['accepted']
        report['allocator_lifetime_calls'] = sum(len(row['calls']) for row in report['lifetimes'])
        report['whole_root_bytes_compared'] = sum(row['full_roots_compared_bytes'] for row in report['pools'] + report['cases']) + sum(call['full_roots_compared_bytes'] for row in report['lifetimes'] for call in row['calls'])
        report['partial_work_bytes_compared'] = 0
        report['allowed_refusal_scratch_bytes_not_counted'] = 0
        report['capacity_refusals'] = sum(row['signed_status'] == -12 for row in report['cases'])
        assert report['accepted'] >= 64 and report['capacity_refusals'] >= 5 and len(report['lifetimes']) == 8
        report.update(status='PASS', complete_loaded_native_text_unchanged=True,
            every_source_and_tool_reread=True, reference_independently_authored=True,
            every_tested_refusal_preserved_complete_metadata_receipt_and_private_work=True,
            receipt_bound_to_exact_native_allocation=True, claimed_pages_retained_during_lifetime_checks=True,
            trace=support.identity(output / 'trace.jsonl.gz'))
        print(json.dumps({key: report[key] for key in ('status', 'pool_initializations', 'claim_calls', 'accepted', 'refused', 'allocator_lifetime_calls', 'capacity_refusals', 'whole_root_bytes_compared')}, sort_keys=True))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        support.write_json(output / 'report.json', report)


if __name__ == '__main__':
    main()
