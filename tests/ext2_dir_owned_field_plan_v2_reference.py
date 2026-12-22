# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte model for DIRFLD02; no author, compiler, or native imports."""
from __future__ import annotations
import hashlib
import json
import struct

MASK = (1 << 64) - 1
LIMIT = 1 << 47
MAGIC = int.from_bytes(b'DIRFLD02', 'little')
ROOT_LENGTHS = (4096, 264192, 320)
EINVAL, EIO, EFAULT = ((-n) & MASK for n in (22, 5, 14))


def word(raw, at):
    return struct.unpack_from('<Q', raw, at)[0]


def put(raw, at, *values):
    struct.pack_into('<' + 'Q' * len(values), raw, at, *(v & MASK for v in values))


def oracle(stage, slots, plan):
    """Return the unsigned result and complete resulting plan, without mutation."""
    if tuple(map(len, (stage, slots, plan))) != ROOT_LENGTHS:
        return EINVAL, plan
    selected, total, count, first, base, external, preceding, continuation = struct.unpack_from('<8Q', plan)
    if not (selected < count <= 64 and 0 < total <= 4096 and first < 1048576 and continuation in (0, 1)):
        return EINVAL, plan
    if continuation == 0:
        if external or preceding:
            return EINVAL, plan
    elif not (24 <= preceding <= 280 and preceding % 8 == 0 and external + preceding <= MASK
              and external + preceding == base):
        return EINVAL, plan
    parsed = []
    used, current = 0, first
    for index in range(count):
        if used + 24 > total:
            return EIO, plan
        inode, following, length, flags, reserved = struct.unpack_from('<QQIIQ', slots, index * 4128)
        width = ((19 + length + 1 + 7) // 8) * 8
        if not (0 < length <= 255 and 0 < inode <= 0xffffffff and current < following <= 1048576
                and flags <= 15 and reserved == 0 and used + width <= total):
            return EIO, plan
        name = slots[index * 4128 + 32:index * 4128 + 32 + length]
        if (b'/' in name or slots[index * 4128 + 32 + length] != 0
                or stage[used + 19 + length] != 0
                or stage[used + 19:used + 19 + length] != name):
            return EIO, plan
        if struct.unpack_from('<QQHB', stage, used) != (inode, following, width, flags):
            return EIO, plan
        parsed.append((used, width, length, current))
        used += width
        current = following
    if used != total:
        return EIO, plan
    start, width, length, current = parsed[selected]
    record_address = base + start
    record_end = record_address + width
    if base >= LIMIT or record_end > LIMIT:
        return EFAULT, plan
    if selected:
        previous_address = base + parsed[selected - 1][0]
    else:
        previous_address = external if continuation else base
    assert 0 <= previous_address <= record_address < record_end <= LIMIT
    output = bytearray(plan)
    put(output, 64, start, width, length, previous_address, current,
        previous_address, record_end - previous_address, MAGIC)
    descriptors = (
        (previous_address + 8, 8, 0, current),
        (record_address, 8, 1, start),
        (record_address + 16, 2, 1, start + 16),
        (record_address + 18, 1, 1, start + 18),
        (record_address + 19 + length, 1, 0, 0),
        (record_address + 19, length, 1, start + 19),
    )
    for index, descriptor in enumerate(descriptors):
        put(output, 128 + 32 * index, *descriptor)
    return 0, bytes(output)


def expected(values):
    code, plan = oracle(*values)
    return code, (values[0], values[1], plan)


def fixture(names=(b'a', b'b\0c', b'last'), selected=0, base=0x40004080, first=12,
            previous=None, records=None):
    """Independent encoded candidate, with conspicuous padding and unused bytes."""
    if records is None:
        records = []
        cookie = first
        for index, name in enumerate(names):
            cookie += (20, 1024, 36)[index % 3]
            records.append((0xffffff00 + index, cookie, bytes(name), (0, 1, 2, 4, 6, 8, 10, 12, 15)[index % 9]))
    assert 1 <= len(records) <= 64
    stage, slots, plan = bytearray(b'\xd3' * 4096), bytearray(b'\xa7' * 264192), bytearray(b'\xe9' * 320)
    used = 0
    for index, (inode, cookie, name, flags) in enumerate(records):
        assert 0 < len(name) <= 255
        width = ((20 + len(name) + 7) // 8) * 8
        assert used + width <= 4096
        struct.pack_into('<QQIIQ', slots, index * 4128, inode, cookie, len(name), flags, 0)
        slots[index * 4128 + 32:index * 4128 + 33 + len(name)] = name + b'\0'
        struct.pack_into('<QQHB', stage, used, inode, cookie, width, flags)
        stage[used + 19:used + 20 + len(name)] = name + b'\0'
        used += width
    external, preceding, flag = (0, 0, 0) if previous is None else (previous[0], previous[1], 1)
    put(plan, 0, selected, used, len(records), first, base, external, preceding, flag)
    return bytes(stage), bytes(slots), bytes(plan)


def header(values, **words):
    positions = dict(selected=0, total=8, count=16, first=24, base=32, previous=40, reclen=48, flag=56)
    plan = bytearray(values[2])
    for name, value in words.items():
        put(plan, positions[name], value)
    return values[0], values[1], bytes(plan)


def change(values, root, offset, data):
    roots = list(values)
    raw = bytearray(roots[root])
    raw[offset:offset + len(data)] = data
    roots[root] = bytes(raw)
    return tuple(roots)


def retained_histories():
    """Only ordinary plan calls; prior observed plans supply next predecessor."""
    return [
        dict(name='short-65', lengths=[1] * 65, batches=[64, 1], base=0x40004000 - 13,
             steps=[dict(batch=0, selected=63, previous=None), dict(batch=1, selected=0, previous=0)]),
        dict(name='short-129', lengths=[1] * 129, batches=[64, 64, 1], base=0x40004ff9,
             steps=[dict(batch=0, selected=63, previous=None), dict(batch=1, selected=0, previous=0),
                    dict(batch=1, selected=63, previous=0), dict(batch=2, selected=0, previous=2)]),
        dict(name='previous-280', lengths=[255, 1, 255], batches=[1, 2], base=0x40004ff3,
             steps=[dict(batch=0, selected=0, previous=None), dict(batch=1, selected=0, previous=0)]),
    ]


def retained_case(history, index, actual_after):
    assert len(actual_after) == index
    step = history['steps'][index]
    records, cookie = [], 12
    for ordinal, length in enumerate(history['lengths']):
        cookie += (12, 32, 1024, 16)[ordinal % 4]
        name = bytes((0 if j % 17 == 0 else 97 + (j + ordinal) % 23) for j in range(length))
        records.append((100 + ordinal, cookie, name, ordinal % 16))
    start = sum(history['batches'][:step['batch']])
    stop = start + history['batches'][step['batch']]
    base = history['base'] + sum(((20 + n + 7) // 8) * 8 for n in history['lengths'][:start])
    first = records[start - 1][1] if start else 12
    previous = None
    if step['previous'] is not None:
        prior = actual_after[step['previous']]
        assert tuple(map(len, prior)) == ROOT_LENGTHS and word(prior[2], 120) == MAGIC
        selected_start, selected_width = word(prior[2], 64), word(prior[2], 72)
        previous_address = word(prior[2], 32) + selected_start
        observed_next_base = previous_address + selected_width
        observed_first = word(prior[0], selected_start + 8)
        assert observed_next_base == base and observed_first == first
        base, first = observed_next_base, observed_first
        previous = (previous_address, selected_width)
    return fixture(selected=step['selected'], base=base, first=first, previous=previous, records=records[start:stop])


def cases():
    """Focused ordinary native cases; exhaustive seam geometry stays model-only."""
    for length in (1, 5, 6, 13, 14, 253, 254, 255):
        name = bytes(0 if i % 17 == 0 else 97 + i % 23 for i in range(length))
        for selected in (0, 1):
            yield 'initial-length-%d-selected-%d' % (length, selected), fixture((name, b'last'), selected)
    for preceding in (24, 280):
        for selected in (0, 1, 2):
            yield 'continuation-%d-selected-%d' % (preceding, selected), fixture(
                selected=selected, previous=(0x40004080 - preceding, preceding))
        for base in (preceding, 4096 - 13, 4096, LIMIT - 24, LIMIT - 23, LIMIT, MASK - preceding):
            for selected in (0, 2):
                yield 'envelope-%d-%d-%d' % (preceding, base, selected), fixture(
                    base=base, selected=selected, previous=(base - preceding, preceding))
    valid = fixture(previous=(0x40004080 - 24, 24))
    for root, length in ((0, 0), (0, 4095), (0, 4097), (1, 0), (1, 264191), (1, 264193), (2, 0), (2, 319), (2, 321)):
        roots = list(valid)
        roots[root] = (roots[root] + b'\xa5')[:length]
        yield 'shape-%d-%d' % (root, length), tuple(roots)
    for key, value in (('selected', 3), ('selected', MASK), ('total', 0), ('total', 4097), ('total', 23),
                       ('total', word(valid[2], 8) - 1), ('total', word(valid[2], 8) + 1),
                       ('count', 0), ('count', 65), ('first', 1048576), ('first', MASK),
                       ('flag', 2), ('flag', MASK), ('flag', 0)):
        yield 'request-%s-%d' % (key, value), header(valid, **{key: value})
    for preceding in (0, 1, 8, 16, 23, 25, 279, 281, 288, MASK):
        yield 'bad-preceding-length-%d' % preceding, header(valid, reclen=preceding)
    for delta in (-8, -1, 1, 8):
        yield 'predecessor-gap-%d' % delta, header(valid, previous=word(valid[2], 40) + delta)
    yield 'overflow-wrap-to-eight', header(valid, previous=MASK - 15, reclen=24, base=8)
    yield 'overflow-wrap-to-twentythree', header(valid, previous=MASK, reclen=24, base=23)
    yield 'later-record-bad-external', header(valid, selected=2, previous=word(valid[2], 40) + 8)
    yield 'initial-dirty-address', header(fixture(), previous=1)
    yield 'initial-dirty-length', header(fixture(), reclen=24)
    for root, offset in ((0, 0), (0, 8), (0, 16), (0, 18), (0, 19), (0, 20),
                         (1, 0), (1, 8), (1, 16), (1, 20), (1, 24), (1, 32), (1, 33),
                         (0, 48 + 19), (0, 48 + 23), (1, 2 * 4128 + 32), (1, 2 * 4128 + 36)):
        yield 'candidate-byte-%d-%d' % (root, offset), change(valid, root, offset, bytes([valid[root][offset] ^ 1]))
    for value in (0, 256, 0xffffffff):
        yield 'snapshot-name-length-%d' % value, change(valid, 1, 16, struct.pack('<I', value))
    for value in (16, 0x80000000, 0xffffffff):
        yield 'snapshot-type-flags-%d' % value, change(valid, 1, 20, struct.pack('<I', value))
    for value in (0, 1 << 32):
        yield 'snapshot-inode-%d' % value, change(valid, 1, 0, struct.pack('<Q', value))
    for value in (12, 1048577):
        yield 'snapshot-cookie-%d' % value, change(valid, 1, 8, struct.pack('<Q', value))
    yield 'embedded-slash', fixture((b'a\0/b',), previous=(0x40004080 - 24, 24))
    malformed = change(valid, 0, 0, b'\0' * 8)
    yield 'geometry-precedes-malformed', header(malformed, previous=word(valid[2], 40) + 1)
    yield 'malformed-precedes-address', header(malformed, base=LIMIT, previous=LIMIT - 24)
    yield 'zero-flag-precedes-malformed', header(malformed, flag=0)
    for root, offset in ((0, 21), (0, 4095), (1, 3 * 4128 + 32), (1, 264191)):
        yield 'unused-byte-%d-%d' % (root, offset), change(valid, root, offset, bytes([valid[root][offset] ^ 0xff]))
    yield 'zero-response-poison', (valid[0], valid[1], valid[2][:64] + bytes(256))


def model_checks():
    """Exhaustive seam grid and v1 relations; this performs no native calls."""
    import ext2_dir_owned_field_plan_reference as legacy_reference
    digest = hashlib.sha256()
    counts = dict(initial_v1_cases=0, seam_geometry_cases=0, preceding_length_cases=0,
                  focused_case_predictions=0, retained_history_predictions=0)

    def retain(name, result):
        code, plan = result
        digest.update(json.dumps([name, code, hashlib.sha256(plan).hexdigest()], separators=(',', ':')).encode() + b'\n')

    for name, values in legacy_reference.cases():
        code, old = legacy_reference.oracle(*values)
        transformed = bytearray(old)
        if code == 0:
            put(transformed, 88, word(old, 32) + word(old, 88))
            put(transformed, 120, MAGIC)
        actual = oracle(*values)
        assert actual == (code, bytes(transformed)), ('v1 relation', name)
        if code == 0:
            assert actual[1][128:] == old[128:] and actual[1][:64] == values[2][:64]
        else:
            assert actual[1] == values[2]
        retain('v1/' + name, actual)
        counts['initial_v1_cases'] += 1

    for length in range(1, 256):
        name = bytes(0 if i % 17 == 0 else 97 + i % 23 for i in range(length))
        original = fixture((name,))
        width = ((20 + length + 7) // 8) * 8
        for preceding in range(24, 281, 8):
            for base in (preceding, 4096 - 17, 4096, LIMIT - width):
                values = header(original, base=base, previous=base - preceding, reclen=preceding, flag=1)
                code, output = oracle(*values)
                assert code == 0 and output[:64] == values[2][:64]
                assert word(output, 88) == word(output, 104) == base - preceding
                assert word(output, 112) == preceding + width
                assert struct.unpack_from('<4Q', output, 128) == (base - preceding + 8, 8, 0, 12)
                initial = header(values, previous=0, reclen=0, flag=0)
                initial_code, initial_output = oracle(*initial)
                assert initial_code == 0 and output[160:] == initial_output[160:]
                retain('seam/%d/%d/%d' % (length, preceding, base), (code, output))
                counts['seam_geometry_cases'] += 1

    original = fixture((b'x',))
    for preceding in range(301):
        values = header(original, previous=0x40004080 - preceding, reclen=preceding, flag=1)
        code, output = oracle(*values)
        admitted = 24 <= preceding <= 280 and preceding % 8 == 0
        assert code == (0 if admitted else EINVAL)
        if not admitted:
            assert output == values[2]
        retain('length/%d' % preceding, (code, output))
        counts['preceding_length_cases'] += 1

    names = set()
    focused_results = {'success': 0, 'EINVAL': 0, 'EIO': 0, 'EFAULT': 0}
    result_names = {0: 'success', EINVAL: 'EINVAL', EIO: 'EIO', EFAULT: 'EFAULT'}
    for name, values in cases():
        assert name not in names
        names.add(name)
        result = oracle(*values)
        if result[0]:
            assert result[1] == values[2]
        else:
            assert result[1][:64] == values[2][:64]
        focused_results[result_names[result[0]]] += 1
        retain('focused/' + name, result)
        counts['focused_case_predictions'] += 1
    histories = []
    for history in retained_histories():
        after = []
        for index in range(len(history['steps'])):
            values = retained_case(history, index, after)
            code, observed = expected(values)
            assert code == 0
            after.append(observed)
            retain(history['name'] + '/' + str(index), (code, observed[2]))
            counts['retained_history_predictions'] += 1
        histories.append(dict(name=history['name'], directory_records=len(history['lengths']),
                              batch_records=history['batches'], predicted_calls=len(after)))
    return dict(schema='heptakernel.field-plan-v2-model.v1', status='PASS', counts=counts,
                total_model_cases=sum(counts.values()), ledger_sha256=digest.hexdigest(),
                focused_results=focused_results, histories=histories,
                unchanged_v1_reference_used_only_for_initial_mode_relation=True,
                author_imported=False, actual_compiler_invocations=0, actual_native_calls=0,
                actual_guest_executions=0, full_linux_acceptance='HOLD')
