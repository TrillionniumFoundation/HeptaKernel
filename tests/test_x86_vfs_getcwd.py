"""Independent fixed-cwd oracle and finite fixtures; default execution is offline."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import struct
import unittest

BASE = 0x600000
PAGE_BYTES = 4096
WORD_MASK = (1 << 64) - 1
DIRTY = bytes((37 * index + 19) % 255 + 1 for index in range(PAGE_BYTES))
HIGH_WORDS = (0, 1, 0x7fffffff, 0x80000000, 0xaabbccdd, 0xffffffff)
LARGE_SIZES = (2, 3, 4095, 4096, 4097, (1 << 31) - 1, 1 << 31,
               (1 << 32) - 1, 1 << 32, (1 << 32) + 1, (1 << 32) + 2,
               (1 << 63) - 1, 1 << 63, (1 << 63) + 1, WORD_MASK - 1, WORD_MASK)
INVALID_OUTPUTS = (0, 1, BASE - 2, BASE - 1, BASE + 4095, BASE + 4096, BASE + 4097,
                   (1 << 32) | BASE, (1 << 32) | (BASE + 4094), 1 << 47,
                   1 << 63, WORD_MASK - 1, WORD_MASK)
EXPECTED_GROUPS = {
    'all-output-offsets': 4095,
    'full-width-capacities': 96,
    'invalid-output': 52,
    'small-size-precedence': 102,
    'supported-number-high-words': 18,
    'unsupported-number-precedence': 144,
    'exact-root-shapes': 60,
    'ignored-registers': 52,
    'output-existing-bytes': 32,
}
EXPECTED_STATUSES = {'2': 4281, '-14': 58, '-34': 108, '-38': 144, '-22': 60}
EXPECTED_FIXTURE_SHA256 = '85d258c916294beb31a078289bbc3f498a0424dfdeb8b3427f6bfe91f899487a'


@dataclass(frozen=True)
class Outcome:
    status: int
    signed_status: int
    after: tuple[bytes, bytes]
    phase: str


@dataclass(frozen=True)
class Case:
    group: str
    label: str
    before: tuple[bytes, bytes]
    known_status: int
    known_phase: str


def request(number=79, output=BASE + 17, size=2, seed=0):
    saved = bytearray((29 * index + seed * 17 + 11) % 256 for index in range(128))
    for offset, value in ((0, number), (24, output), (32, size)):
        struct.pack_into('<Q', saved, offset, value)
    return bytes(saved)


def expected(saved_root, user_root):
    """Mathematical byte-array contract, independent of HIA text and ABI JSON."""
    before = (bytes(saved_root), bytes(user_root))

    def refuse(code, phase):
        return Outcome(code % (1 << 64), code, before, phase)

    if tuple(map(len, before)) != (128, 4096):
        return refuse(-22, 'roots')
    number = int.from_bytes(before[0][0:8], 'little')
    if number % (1 << 32) != 79:
        return refuse(-38, 'number')
    capacity = int.from_bytes(before[0][32:40], 'little')
    if capacity < 2:
        return refuse(-34, 'size')
    address = int.from_bytes(before[0][24:32], 'little')
    offset = address - 0x600000
    if offset < 0 or offset + len(b'/\0') > len(before[1]):
        return refuse(-14, 'output')
    after_user = before[1][:offset] + b'/\0' + before[1][offset + 2:]
    return Outcome(2, 2, (before[0], after_user), 'publish')


def fixture(group, label, *, number=79, output=BASE + 17, size=2, seed=0,
            user=DIRTY, known_status=2, known_phase='publish'):
    return Case(group, label, (request(number, output, size, seed), bytes(user)),
                known_status, known_phase)


def cases():
    for offset in range(PAGE_BYTES - 1):
        yield fixture('all-output-offsets', str(offset), output=BASE + offset,
                      number=(HIGH_WORDS[offset % len(HIGH_WORDS)] << 32) | 79, seed=offset)
    for size in LARGE_SIZES:
        for offset in (0, 1, 17, 2047, 4093, 4094):
            yield fixture('full-width-capacities', f'{size}-{offset}',
                          size=size, output=BASE + offset)
    for output in INVALID_OUTPUTS:
        for size in (2, 1 << 32, 1 << 63, WORD_MASK):
            yield fixture('invalid-output', f'{output}-{size}', size=size, output=output,
                          known_status=-14, known_phase='output')
    for size in (0, 1):
        for output in INVALID_OUTPUTS + (BASE, BASE + 1, BASE + 17, BASE + 4094):
            for high in (0, 1, 0xffffffff):
                yield fixture('small-size-precedence', f'{size}-{output}-{high}',
                              number=(high << 32) | 79, size=size, output=output,
                              known_status=-34, known_phase='size')
    for high in HIGH_WORDS:
        for size, output, status, phase in (
                (2, BASE, 2, 'publish'), (1, WORD_MASK, -34, 'size'),
                (WORD_MASK, WORD_MASK, -14, 'output')):
            yield fixture('supported-number-high-words', f'{high}-{phase}',
                          number=(high << 32) | 79, size=size, output=output,
                          known_status=status, known_phase=phase)
        for low in (0, 4, 5, 78, 80, 262, 0x4000004f, 0xffffffff):
            for size, output in ((2, BASE), (1, WORD_MASK), (WORD_MASK, WORD_MASK)):
                yield fixture('unsupported-number-precedence', f'{high}-{low}-{size}',
                              number=(high << 32) | low, size=size, output=output,
                              known_status=-38, known_phase='number')
    shapes = [(length, PAGE_BYTES) for length in (0, 1, 7, 24, 32, 39, 127, 129, 224, 4096)]
    shapes += [(128, length) for length in (0, 1, 2, 4095, 4097, 8192)]
    shapes += [(0, 0), (127, 4095), (129, 4097), (224, 8192)]
    for saved_length, user_length in shapes:
        for number, size, output in ((79, 2, BASE), (80, 0, WORD_MASK), (79, 1, 0)):
            saved = request(number, output, size)[:saved_length].ljust(saved_length, b'\x93')
            user = DIRTY[:user_length].ljust(user_length, b'\xa7')
            yield Case('exact-root-shapes', f'{saved_length}-{user_length}-{number}-{size}',
                       (saved, user), -22, 'roots')
    for register in range(0, 128, 8):
        if register in (0, 24, 32):
            continue
        for value in (0, WORD_MASK, 1 << 63, 0x0123456789abcdef):
            saved = bytearray(request(output=BASE + 32, size=WORD_MASK))
            struct.pack_into('<Q', saved, register, value)
            yield Case('ignored-registers', f'{register}-{value}', (bytes(saved), DIRTY), 2, 'publish')
    for offset in (0, 1, 24, 32, 40, 127, 128, 4094):
        for payload in (b'/\0', b'XY', b'\0/', b'\xff\xff'):
            user = bytearray(DIRTY)
            user[:128] = request(output=BASE + offset)
            user[offset:offset + 2] = payload
            yield fixture('output-existing-bytes', f'{offset}-{payload.hex()}',
                          output=BASE + offset, user=user)


def pure_preflight():
    groups = Counter()
    statuses = Counter()
    digest = hashlib.sha256()
    labels = set()
    for case in cases():
        identity = (case.group, case.label)
        if identity in labels:
            raise AssertionError(f'duplicate fixture: {identity}')
        labels.add(identity)
        outcome = expected(*case.before)
        if (outcome.signed_status, outcome.phase) != (case.known_status, case.known_phase):
            raise AssertionError((identity, outcome, case.known_status, case.known_phase))
        if outcome.after[0] != case.before[0]:
            raise AssertionError(f'request changed: {identity}')
        if outcome.signed_status < 0 and outcome.after != case.before:
            raise AssertionError(f'refusal changed bytes: {identity}')
        groups[case.group] += 1
        statuses[str(outcome.signed_status)] += 1
        digest.update(json.dumps([case.group, case.label, case.known_status,
                                  case.known_phase], separators=(',', ':')).encode() + b'\n')
        for root in case.before:
            digest.update(struct.pack('<Q', len(root)))
            digest.update(root)
    return dict(cases=sum(groups.values()), groups=dict(groups), statuses=dict(statuses),
                fixture_sha256=digest.hexdigest(), native_owner_calls=0, runtime_qualified=False)


class GetcwdOracleTests(unittest.TestCase):
    def test_raw_length_includes_nul(self):
        outcome = expected(request(), DIRTY)
        self.assertEqual((outcome.status, outcome.signed_status), (2, 2))
        self.assertEqual(outcome.after[1][17:19], b'/\0')
        self.assertEqual(outcome.after[1][:17], DIRTY[:17])
        self.assertEqual(outcome.after[1][19:], DIRTY[19:])

    def test_full_width_unsigned_sizes(self):
        for size in LARGE_SIZES:
            with self.subTest(size=size):
                self.assertEqual(expected(request(size=size), DIRTY).status, 2)

    def test_actual_copy_interval_and_requested_capacity_overflow(self):
        for size in (2, PAGE_BYTES + 1, WORD_MASK):
            self.assertEqual(expected(request(output=BASE + 4094, size=size), DIRTY).status, 2)
            self.assertEqual(expected(request(output=BASE + 4095, size=size), DIRTY).signed_status, -14)
        self.assertGreater(BASE + WORD_MASK, WORD_MASK)
        self.assertEqual(expected(request(size=WORD_MASK), DIRTY).status, 2)

    def test_small_sizes_precede_every_invalid_output(self):
        for size in (0, 1):
            for output in INVALID_OUTPUTS:
                with self.subTest(size=size, output=output):
                    before = (request(size=size, output=output), DIRTY)
                    outcome = expected(*before)
                    self.assertEqual((outcome.signed_status, outcome.phase), (-34, 'size'))
                    self.assertEqual(outcome.after, before)

    def test_root_shape_and_number_precedence(self):
        saved = request(number=80, output=WORD_MASK, size=0)
        self.assertEqual(expected(saved + bytes(96), DIRTY).signed_status, -22)
        self.assertEqual(expected(saved, DIRTY[:-1]).signed_status, -22)
        self.assertEqual(expected(saved, DIRTY).signed_status, -38)
        self.assertEqual(expected(request(output=WORD_MASK, size=0), DIRTY).signed_status, -34)
        self.assertEqual(expected(request(output=WORD_MASK, size=2), DIRTY).signed_status, -14)

    def test_number_high_words_and_full_width_pointer(self):
        for high in HIGH_WORDS:
            self.assertEqual(expected(request(number=(high << 32) | 79), DIRTY).status, 2)
            self.assertEqual(expected(request(number=(high << 32) | 80), DIRTY).signed_status, -38)
        for output in ((1 << 32) | BASE, (1 << 63) | BASE, WORD_MASK):
            self.assertEqual(expected(request(output=output), DIRTY).signed_status, -14)
        self.assertEqual(expected(request(number=0x4000004f), DIRTY).signed_status, -38)

    def test_oracle_preserves_mutable_caller_inputs(self):
        for size in (0, 1, 2, WORD_MASK):
            saved = bytearray(request(size=size))
            user = bytearray(DIRTY)
            before = (bytes(saved), bytes(user))
            outcome = expected(saved, user)
            self.assertEqual((bytes(saved), bytes(user)), before)
            self.assertEqual(outcome.after[0], before[0])

    def test_repeated_publication_is_stable(self):
        for offset in (0, 1, 24, 32, 127, 128, 4094):
            first = expected(request(output=BASE + offset), DIRTY)
            second = expected(*first.after)
            self.assertEqual((first.status, second.status), (2, 2))
            self.assertEqual(first.after, second.after)

    def test_finite_fixture_counts_and_known_results(self):
        summary = pure_preflight()
        self.assertEqual(summary['cases'], 4651)
        self.assertEqual(summary['groups'], EXPECTED_GROUPS)
        self.assertEqual(summary['statuses'], EXPECTED_STATUSES)
        self.assertEqual(summary['fixture_sha256'], EXPECTED_FIXTURE_SHA256)
        self.assertEqual(summary['native_owner_calls'], 0)
        self.assertFalse(summary['runtime_qualified'])


if __name__ == '__main__':
    unittest.main()
