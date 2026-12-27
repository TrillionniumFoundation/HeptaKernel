# SPDX-License-Identifier: GPL-2.0-only
"""Complete input catalog and saved descriptor-payload oracle; no native calls."""
import gzip
import hashlib
import io
import random
import struct
import disk_init_fault_controls_matrix_support as roles

SEED = 0x4849414445534331
ROOT_BYTES = (2128, 4200, 72)
MASK = (1 << 64) - 1
require = roles.require
sha = lambda raw: hashlib.sha256(raw).hexdigest()
CONTROLS = (
    ('idt-fault-ist0', 'fault__bits:u64 = const() {"value":156134947684352}',
     'fault__bits:u64 = const() {"value":156130652717056}'),
    ('idt-irq-ist1', 'irq__bits:u64 = const() {"value":156130652717056}',
     'irq__bits:u64 = const() {"value":156134947684352}'),
    ('idt-wrong-irq-vector', 'start__irq_vector:usize = const() {"value":32}',
     'start__irq_vector:usize = const() {"value":33}'),
    ('tss-rsp0-fault-stack', 'state__irq_top_at:usize = const() {"value":72}',
     'state__irq_top_at:usize = const() {"value":56}'),
    ('tss-stack-bottom', 'state__top_at:usize = const() {"value":56}',
     'state__top_at:usize = const() {"value":48}'),
    ('tss-iomap', 'state__iomap:u64 = const() {"value":104}',
     'state__iomap:u64 = const() {"value":103}'),
)


def control_roots(oracle, name):
    query = oracle.request()
    before = (query, bytes(4200), oracle.bootstrap_gdt(7))
    expected = oracle.expected_roots(before[0], before[2])
    table = bytearray(expected[1])
    if name == 'idt-fault-ist0':
        for vector in range(256):
            if vector != 32:
                table[16*vector+4] = 0
    elif name == 'idt-irq-ist1':
        table[16*32+4] = 1
    elif name == 'idt-wrong-irq-vector':
        table[16*32+4], table[16*33+4] = 1, 0
    elif name == 'tss-rsp0-fault-stack':
        struct.pack_into('<Q', table, 4100, struct.unpack_from('<Q', query, 56)[0])
    elif name == 'tss-stack-bottom':
        struct.pack_into('<Q', table, 4132, struct.unpack_from('<Q', query, 48)[0])
    elif name == 'tss-iomap':
        struct.pack_into('<H', table, 4198, 103)
    else:
        raise ValueError('Unknown descriptor source mutation')
    after = expected[0], bytes(table), expected[2]
    require(after != expected, 'Descriptor control has no changed field')
    return before, after


def catalog(oracle):
    require(tuple(oracle.ROOT_BYTES) == ROOT_BYTES and oracle.MASK == MASK,
            'Descriptor root geometry changed')
    def case(label, query, table=bytes(4200), gdt=None, wanted=0, lengths=None):
        return (label, (query, table, oracle.bootstrap_gdt() if gdt is None else gdt),
                wanted, list(ROOT_BYTES) if lengths is None else lengths)
    layouts = [(0x200000, 0x210000, 0x220000, 0x280000),
        (0x100000, 0x101000, 0x103000, 0x120000), (0x3fefb0, 0x100000, 0x102000, 0x300000),
        (0x108000, 0x106000, 0x102000, 0x200000), (0x200000, 0x210000, 0x220000, 0x3bf000),
        (0x200000, 0x210000, 0x220000, 0x224000), (0x100000, 0x101000, 0x220000, 0x1e0000),
        (0x180000, 0x190000, 0x1a0000, 0x100000), (0x400000, 0x410000, 0x420000, 0x480000),
        (0x5defb0, 0x510000, 0x520000, 0x540000)]
    for ordinal, (gdt, idt, stack, irq) in enumerate(layouts):
        targets = [0x100000, 0x3fefff] + [0x101000 + i * 11 for i in range(254)]
        for accessed in range(8):
            yield case(f'layout-{ordinal}-accessed-{accessed}',
                oracle.request(gdt, idt, stack, targets, irq_stack=irq), gdt=oracle.bootstrap_gdt(accessed))
    rng = random.Random(SEED)
    for ordinal in range(32):
        shift = rng.randrange(0, 64) * 4096
        targets = [rng.randrange(0x100000, 0x5df000) for _ in range(256)]
        yield case(f'random-layout-{ordinal}', oracle.request(0x180000 + shift, 0x200000 + shift,
            0x300000 + shift, targets, irq_stack=0x260000 + shift), gdt=oracle.bootstrap_gdt(rng.randrange(8)))
    query = oracle.request()
    for root, size in enumerate(ROOT_BYTES):
        for length in (0, size - 1, size + 1, MASK):
            lengths = list(ROOT_BYTES); lengths[root] = length
            yield case(f'shape-{root}-{length}', query, wanted=1, lengths=lengths)
    invalid = ((0, (0, 1, 3, MASK)), (1, (0, 0x101000, MASK)),
        (2, (0, 0x100000, 0x5df001, 0x5e0000, MASK)),
        (3, (0, 0xffff0, 0x200001, 0x5df000, MASK - 71, MASK)),
        (4, (0, 0xff000, 0x210001, 0x5de000, MASK - 4095)), (5, (0, 0x210000, 0x211001, MASK)),
        (6, (0, 0xffff0, 0x220001, 0x5db010, MASK - 16383)), (7, (0, 0x220000, 0x224001, MASK)),
        (8, (0, 0xffff0, 0x280001, 0x59f010, MASK - 262143, MASK)), (9, (0, 0x280000, 0x2c0001, MASK)))
    for field, values in invalid:
        for value in values:
            changed = bytearray(query); struct.pack_into('<Q', changed, field * 8, value)
            yield case(f'header-{field}-{value}', bytes(changed), wanted=2)
    for ordinal, layout in enumerate(((0x210000, 0x210000, 0x220000), (0x211000, 0x210000, 0x220000),
            (0x220000, 0x210000, 0x220000), (0x200000, 0x220000, 0x220000),
            (0x200000, 0x210000, 0x211000), (0x223ff0, 0x210000, 0x220000))):
        yield case(f'physical-overlap-{ordinal}', oracle.request(*layout), wanted=2)
    for ordinal, layout in enumerate((dict(gdt=0x280000), dict(gdt=0x2bfff0), dict(idt=0x280000),
            dict(idt=0x27f000), dict(stack=0x280000), dict(stack=0x27c010), dict(irq_stack=0x1fff00))):
        yield case(f'irq-stack-overlap-{ordinal}', oracle.request(**layout), wanted=2)
    for address in (0, 0xffff0, 0x280001, 0x59f010, MASK - 262143, MASK - 15):
        yield case(f'irq-stack-extent-{address}', oracle.request(irq_stack=address), wanted=2)
    yield case('legacy-request-length', query, wanted=1, lengths=[2112, 4200, 72])
    for index in range(256):
        for address in (0, 0x5df000):
            changed = bytearray(query); struct.pack_into('<Q', changed, 80 + index * 8, address)
            yield case(f'target-{index}-{address}', bytes(changed), wanted=4)
    for address in (0xfffff, 1 << 47, 0xffff800000100000, MASK):
        yield case(f'last-target-boundary-{address}', query[:-8] + oracle.words(address), wanted=4)
    for index in range(4200):
        table = bytearray(4200); table[index] = 1
        yield case(f'initial-table-byte-{index}', query, bytes(table), wanted=3)
    original = oracle.bootstrap_gdt()
    for bit in range(72 * 8):
        if bit in (8 * 8 + 40, 16 * 8 + 40, 24 * 8 + 40):
            continue
        changed = bytearray(original); changed[bit // 8] ^= 1 << (bit % 8)
        yield case(f'initial-gdt-bit-{bit}', query, gdt=bytes(changed), wanted=3)
    yield case('published-state', query)
    after = oracle.expected_roots(query, original)
    yield case('repeated-publication', query, after[1], after[2], wanted=3)
    yield case('gdt-replay-after-clearing-tables', query, gdt=after[2], wanted=3)


def trace_row(oracle, row, expected):
    label, before, wanted, lengths = expected
    after = oracle.expected_roots(before[0], before[2]) if wanted == 0 else before
    if wanted == 0:
        oracle.assert_descriptor_fields(*after)
    summary = dict(label=label, status=wanted, root_lengths=lengths,
                   inputs_sha256=[sha(v) for v in before], outputs_sha256=[sha(v) for v in after])
    require(set(row) == set(summary) | {'before_hex', 'after_hex', 'allocation_ranges'} and
            all(row[key] == value for key, value in summary.items()) and
            type(row['status']) is int and all(type(v) is int for v in row['root_lengths']),
            'Descriptor ordered case, status, lengths or root hashes differ')
    require(row['before_hex'] == [v.hex() for v in before] and row['after_hex'] == [v.hex() for v in after],
            'Descriptor complete source or destination bytes differ')
    allocation_ranges(row['allocation_ranges'])
    return summary


def allocation_ranges(ranges):
    require(type(ranges) is list and len(ranges) == 3 and all(type(r) is list and len(r) == 2 and
            all(type(v) is int for v in r) and 0 < r[0] < r[1] <= MASK for r in ranges) and
            ranges == sorted(ranges) and all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:])) and
            sorted(b - a for a, b in ranges) == sorted(n + 64 for n in ROOT_BYTES),
            'Descriptor guarded allocation ranges differ')


def readback(oracle, report, directory):
    require(report['trace']['path'] == str(directory / 'calls.jsonl.gz'), 'Descriptor trace path role differs')
    count = accepted = 0
    names = set()
    with gzip.GzipFile(fileobj=io.BytesIO(roles.read_receipt(report['trace']))) as stream:
        for expected, raw, saved in zip(catalog(oracle), stream, report['cases'], strict=True):
            summary = trace_row(oracle, roles.strict_json(raw), expected)
            require(saved == summary and summary['label'] not in names, 'Descriptor saved case catalog differs')
            names.add(summary['label']); count += 1; accepted += summary['status'] == 0
    require((count, accepted) == (5482, 113) and
            all(type(report[k]) is int for k in ('native_calls', 'accepted_calls', 'refusal_calls', 'complete_root_bytes_compared')) and
            report['native_calls'] == count and report['accepted_calls'] == accepted and
            report['refusal_calls'] == count - accepted and report['complete_root_bytes_compared'] == count * sum(ROOT_BYTES),
            'Descriptor complete call counts differ')
    return dict(status='PASS', ordered_cases=count, accepted_calls=accepted, refusal_calls=count-accepted,
        complete_payload_bytes_replayed=count*sum(ROOT_BYTES), all256_descriptor_fields_replayed=True,
        all4200_initial_table_bytes_replayed=True, full_gdt_bit_catalog_replayed=True,
        saved_canary_bytes=0, guarded_child_calls_reexecuted=0, compiled_mutation_calls_reexecuted=0,
        new_native_calls=0, new_guest_executions=0)
