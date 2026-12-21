"""Independent byte-level normal x86-64 uname model and authored finite fixtures."""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
import struct

MASK = (1 << 64) - 1
BASE, PAGE, RECORD, FIELD = 0x600000, 4096, 390, 65
FIELDS = ('sysname', 'nodename', 'release', 'version', 'machine', 'domainname')
DIRTY = bytes((i * 37 + 19) & 255 for i in range(PAGE))


def identity_record():
    # Test-owned inputs. These strings are not a running kernel identity claim.
    fields = (b'Linux', b'ordinary-fixture', b'fixture-release',
              b'fixture version', b'x86_64', b'example.invalid')
    return b''.join(value + bytes(FIELD - len(value)) for value in fields)


def saved(number=63, pointer=BASE):
    result = bytearray((i * 29 + 11) & 255 for i in range(128))
    struct.pack_into('<Q', result, 0, number & MASK)
    struct.pack_into('<Q', result, 24, pointer & MASK)
    return bytes(result)


def signed(value):
    return value if value < (1 << 63) else value - (1 << 64)


@dataclass(frozen=True)
class Case:
    group: str
    label: str
    before: tuple[bytes, bytes, bytes]
    known_status: int
    declared: tuple[int, int, int] | None = None

    @property
    def lengths(self):
        return self.declared if self.declared is not None else tuple(map(len, self.before))


@dataclass(frozen=True)
class Outcome:
    status: int
    phase: str
    after: tuple[bytes, bytes, bytes]

    @property
    def raw(self):
        return self.status & MASK


def expected(before, lengths=None):
    """No HIA parser, generated ABI, native output, or native helper is consulted."""
    request, uts, user = before
    lengths = tuple(map(len, before)) if lengths is None else tuple(lengths)
    if lengths != (128, RECORD, PAGE) or tuple(map(len, before)) != (128, RECORD, PAGE):
        return Outcome(-22, 'root-extents', before)
    number, = struct.unpack_from('<Q', request, 0)
    if number & 0xffffffff != 63:
        return Outcome(-38, 'number', before)
    if any(uts[index * FIELD + 64] != 0 for index in range(6)):
        return Outcome(-22, 'field-termination', before)
    if uts[:65] != b'Linux' + bytes(60) or uts[260:325] != b'x86_64' + bytes(59):
        return Outcome(-22, 'normal-identity', before)
    pointer, = struct.unpack_from('<Q', request, 24)
    if not BASE <= pointer <= BASE + PAGE - RECORD:
        return Outcome(-14, 'output-range', before)
    offset = pointer - BASE
    result = bytearray(user)
    result[offset:offset + RECORD] = uts
    return Outcome(0, 'publish-six-fields', (request, uts, bytes(result)))


def cases(uts=None):
    uts = identity_record() if uts is None else bytes(uts)
    assert expected((saved(), uts, DIRTY)).status == 0
    for offset in range(PAGE - RECORD + 1):
        yield Case('all-valid-offsets', str(offset), (saved(pointer=BASE + offset), uts, DIRTY), 0)
    for field in (1, 2, 3, 5):
        for length in range(65):
            data = bytearray(uts)
            value = bytes(33 + (index * 17 + field) % 90 for index in range(length))
            data[field * 65:(field + 1) * 65] = value + bytes(65 - length)
            offset = (field * 997 + length * 37) % (PAGE - RECORD + 1)
            yield Case('field-lengths', f'{FIELDS[field]}-{length}',
                       (saved(pointer=BASE + offset), bytes(data), DIRTY), 0)
        for nul_at in range(63):
            data = bytearray(uts)
            value = bytearray([0x5a] * 64 + [0])
            value[nul_at] = 0
            data[field * 65:(field + 1) * 65] = value
            yield Case('embedded-nul-tail', f'{FIELDS[field]}-{nul_at}',
                       (saved(pointer=BASE + (PAGE - RECORD if nul_at & 1 else 0)), bytes(data), DIRTY), 0)
    for index in range(RECORD):
        data = bytearray(uts)
        data[index] ^= 0x80
        field, offset = divmod(index, FIELD)
        status = -22 if field in (0, 4) or offset == 64 else 0
        yield Case('every-snapshot-byte', str(index),
                   (saved(pointer=BASE + PAGE - RECORD), bytes(data), DIRTY), status)
    pointers = {0, 1, BASE - 1, BASE + PAGE - RECORD + 1, BASE + PAGE - 1, BASE + PAGE,
                MASK, MASK - RECORD + 1, (1 << 47) | BASE, (1 << 48) | BASE,
                (1 << 63) | BASE}
    for high in (1, 2, 0x1234, 0x7fffffff, 0xffffffff):
        for low in (BASE, BASE + 1, BASE + PAGE - RECORD):
            pointers.add((high << 32) | low)
    for pointer in sorted(pointers):
        yield Case('full64-pointer-refusal', hex(pointer), (saved(pointer=pointer), uts, DIRTY), -14)
    for high in (1, 0x7fffffff, 0x80000000, 0xffffffff):
        for offset in (0, PAGE - RECORD):
            yield Case('low32-number-admission', f'{high}-{offset}',
                       (saved(number=(high << 32) | 63, pointer=BASE + offset), uts, DIRTY), 0)
    for low in (0, 1, 5, 62, 64, 0x4000003f, 0xffffffff):
        for high in (0, 1, 0xffffffff):
            yield Case('number-refusal', f'{high}-{low}',
                       (saved(number=(high << 32) | low, pointer=0), uts, DIRTY), -38)
    for root, lengths in enumerate(((0, 1, 127, 129), (0, 1, 389, 391), (0, 1, 4095, 4097))):
        for length in lengths:
            before = [saved(), uts, DIRTY]
            before[root] = (before[root] + bytes([0xa5]) * max(0, length - len(before[root])))[:length]
            yield Case('root-extents', f'{root}-{length}', tuple(before), -22)
    for root, correct in enumerate((128, 390, 4096)):
        for length in ((1 << 32) | correct, (1 << 63) | correct, MASK):
            declared = [128, 390, 4096]
            declared[root] = length
            yield Case('full64-declared-extents', f'{root}-{length}',
                       (saved(), uts, DIRTY), -22, tuple(declared))
    bad_uts = bytearray(uts)
    bad_uts[389] = 1
    yield Case('precedence', 'invalid-uts-before-bad-pointer', (saved(pointer=0), bytes(bad_uts), DIRTY), -22)
    yield Case('precedence', 'number-before-invalid-uts', (saved(number=62, pointer=0), bytes(bad_uts), DIRTY), -38)
    yield Case('precedence', 'extents-before-number', (saved(number=62)[:-1], uts, DIRTY), -22)
    for offset in range(0, 128, 8):
        if offset in (0, 24):
            continue
        for value in (0, 1, MASK):
            request = bytearray(saved(pointer=BASE + PAGE - RECORD))
            struct.pack_into('<Q', request, offset, value)
            yield Case('unused-registers', f'{offset}-{value}', (bytes(request), uts, DIRTY), 0)


def pure_preflight(uts=None):
    counts, groups, phases = {}, {}, {}
    fingerprint = hashlib.sha256()
    count = publications = refusals = compared = 0
    for index, case in enumerate(cases(uts)):
        result = expected(case.before, case.lengths)
        assert result.status == case.known_status, (case.group, case.label, result.status, case.known_status)
        assert result.after[:2] == case.before[:2]
        if result.status:
            assert result.after == case.before
            refusals += 1
        else:
            publications += 1
            pointer = struct.unpack_from('<Q', case.before[0], 24)[0]
            position = pointer - BASE
            assert result.after[2][position:position + 390] == case.before[1]
            assert result.after[2][:position] == case.before[2][:position]
            assert result.after[2][position + 390:] == case.before[2][position + 390:]
        counts[str(result.status)] = counts.get(str(result.status), 0) + 1
        groups[case.group] = groups.get(case.group, 0) + 1
        phases[result.phase] = phases.get(result.phase, 0) + 1
        row = dict(index=index, group=case.group, label=case.label,
                   before=[value.hex() for value in case.before], lengths=case.lengths,
                   known_status=case.known_status, phase=result.phase)
        fingerprint.update((json.dumps(row,sort_keys=True,separators=(',',':'))+'\n').encode())
        compared += sum(map(len, case.before))
        count += 1
    return dict(status='PASS', cases=count, publications=publications, refusals=refusals,
                statuses=counts, groups=groups, phases=phases, fixture_sha256=fingerprint.hexdigest(),
                exact_root_bytes_compared=compared, native_calls=0)
