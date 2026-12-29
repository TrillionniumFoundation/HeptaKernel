"""Deterministic byte cases and independent expectations for Linux casefold."""
from __future__ import annotations

import random

MASK = (1 << 64) - 1
MAXIMUM = (1 << 63) - 1
INVALID = (-256) & MASK
NAMES = ('strcasecmp', 'strncasecmp')
FOLD = bytes(byte + 32 if 65 <= byte <= 90 or 192 <= byte <= 214 or 216 <= byte <= 222
             else byte for byte in range(256))


def expected(name, roots, args):
    if name not in NAMES or len(roots) != 2 or len(args) != (name == 'strncasecmp'):
        raise ValueError('Invalid case shape')
    if any(len(root) > MAXIMUM for root in roots):
        return INVALID
    count = args[0] if args else None
    available = min(map(len, roots))
    limit = available if count is None else min(available, count)
    left, right = roots
    for index in range(limit):
        left_byte, right_byte = left[index], right[index]
        if count is not None and (left_byte == 0 or right_byte == 0):
            return (left_byte - right_byte) & MASK
        left_byte, right_byte = FOLD[left_byte], FOLD[right_byte]
        if left_byte != right_byte or left_byte == 0:
            return (left_byte - right_byte) & MASK
    return 0 if count is not None and count <= available else INVALID


def literal_checks():
    rows = (
        ('strcasecmp', [b'A\0', b'a\0'], [], 0),
        ('strcasecmp', [b'\xc0\0', b'\xe0\0'], [], 0),
        ('strcasecmp', [b'\xd6\0', b'\xf6\0'], [], 0),
        ('strcasecmp', [b'\xd8\0', b'\xf8\0'], [], 0),
        ('strcasecmp', [b'\xde\0', b'\xfe\0'], [], 0),
        ('strcasecmp', [b'\xd7', b'\xf7'], [], -32),
        ('strcasecmp', [b'\xdf', b'\xff'], [], -32),
        ('strcasecmp', [b'\xff', b'\x80'], [], 127),
        ('strcasecmp', [b'\x80', b'\xff'], [], -127),
        ('strcasecmp', [b'\0', b'A'], [], -97),
        ('strcasecmp', [b'A', b'\0'], [], 97),
        ('strcasecmp', [b'\0', b'\xc0'], [], -224),
        ('strncasecmp', [b'\0', b'A'], [1], -65),
        ('strncasecmp', [b'A', b'\0'], [MASK], 65),
        ('strncasecmp', [b'\0', b'\xc0'], [MASK], -192),
        ('strncasecmp', [b'\xc0', b'\0'], [1], 192),
        ('strcasecmp', [b'A', b'D'], [], -3),
        ('strncasecmp', [b'A', b'D'], [1 << 32], -3),
        ('strcasecmp', [b'A', b'a'], [], INVALID),
        ('strncasecmp', [b'A', b'a'], [1], 0),
        ('strncasecmp', [b'A', b'a'], [2], INVALID),
        ('strncasecmp', [b'', b''], [0], 0),
        ('strncasecmp', [b'', b'A'], [1], INVALID),
        ('strcasecmp', [b'', b''], [], INVALID),
        ('strcasecmp', [b'Ab\0X', b'aB\0Y'], [], 0),
        ('strncasecmp', [b'Ab\0X', b'aB\0Y'], [MASK], 0),
        ('strncasecmp', [b'Az', b'aY'], [1], 0),
        ('strncasecmp', [b'Az', b'aY'], [2], 1),
        ('strcasecmp', [b'\0', b'\xff'], [], -255),
        ('strncasecmp', [b'\xff', b'\0'], [1 << 63], 255),
    )
    for name, roots, args, value in rows:
        if expected(name, roots, args) != value & MASK:
            raise ValueError('Independent literal differs: ' + repr((name, roots, args)))
    return len(rows)


def cases():
    for left_byte in range(256):
        for right_byte in range(256):
            roots = [bytes([left_byte, 0, 0xA5]), bytes([right_byte, 0, 0x5A])]
            yield 'strcasecmp', roots, [], 'all-byte-pairs'
            yield 'strncasecmp', roots, [1], 'all-byte-pairs'
    payloads = (b'', b'\0', b'A', b'a', b'B', b'AA', b'aA', b'Ab', b'aB',
                b'A\0', b'a\0X', b'A\0Y', b'\xc0', b'\xe0', b'\xd7\0',
                b'\xff\0', b'\x80\0', b'\0unused')
    for left_payload in payloads:
        for right_payload in payloads:
            yield 'strcasecmp', [left_payload, right_payload], [], 'short-boundaries'
            for count in sorted({0, 1, 2, 3, len(left_payload), len(right_payload), max(len(left_payload), len(right_payload)) + 1,
                                 255, 256, (1 << 32) - 1, 1 << 32, 1 << 63, MASK}):
                yield 'strncasecmp', [left_payload, right_payload], [count], 'short-full-count'
    for size in (0, 1, 7, 8, 15, 16, 31, 63, 255, 256, 4095, 4096, 4097, 65536):
        left_prefix = b'A' * size
        for left, right in ((left_prefix, b'a' * size), (left_prefix + b'\0X', b'a' * size + b'\0Y'),
                            (left_prefix + b'\0', b'a' * size + b'B'),
                            (left_prefix + b'\xc0', b'a' * size + b'\xe1')):
            yield 'strcasecmp', [left, right], [], 'long-prefix'
            for count in sorted({0, size, size + 1, size + 2, 1 << 32, MASK}):
                yield 'strncasecmp', [left, right], [count], 'long-full-count'
    rng = random.Random(0x43415345464F4C44)
    for sample_index in range(768):
        left = rng.randbytes(rng.randrange(513))
        if rng.randrange(2):
            left += b'\0' + rng.randbytes(3)
        right = bytearray(left.translate(FOLD) if rng.randrange(2) else left)
        if right and rng.randrange(2):
            right[rng.randrange(len(right))] = rng.randrange(256)
        if rng.randrange(4) == 0:
            right = right[:rng.randrange(len(right) + 1)]
        roots = [left, bytes(right)]
        yield 'strcasecmp', roots, [], 'deterministic-random'
        for count in (rng.randrange(1025), rng.choice((0, 1 << 32, 1 << 63, MASK))):
            yield 'strncasecmp', roots, [count], 'deterministic-random'


def protected_cases():
    for size in (0, 1, 7, 8, 15, 16, 31, 255, 4095, 4096, 4097):
        left, right = b'A' * size, b'a' * size
        for roots in ([left, right], [left + b'\0', right + b'\0'],
                      [left + b'\0', right + b'Z'], [left + b'Z', right + b'\0'],
                      [left + b'\xc0', right + b'\xe1'], [b'', right + b'\0'],
                      [left + b'\0', b'']):
            yield 'strcasecmp', roots, [], 'guarded'
            for count in sorted({0, size, size + 1, size + 2, MASK}):
                yield 'strncasecmp', roots, [count], 'guarded'


def alias_cases():
    for payload, left, right in ((b'AbC\0', 0, 0), (b'Aa\0', 0, 1),
                                 (b'Ab\0aB\0', 0, 3), (b'\xc0\xe0\0', 0, 1),
                                 (b'\xff\0\x80\0', 0, 2), (b'Ab\0', 3, 3),
                                 (b'Aa\0', 1, 0)):
        yield 'strcasecmp', payload, left, right, []
        for count in (0, 1, 2, 1 << 32, MASK):
            yield 'strncasecmp', payload, left, right, [count]


def inaccessible_cases():
    for name in NAMES:
        counts = (0, 1, MASK) if name == 'strncasecmp' else (None,)
        for count in counts:
            args = [] if count is None else [count]
            for large in (1 << 63, MASK):
                for lengths in ([large, 1], [1, large], [large, large]):
                    yield name, lengths, args, INVALID
        for lengths in ([0, 0], [0, 1], [1, 0], [0, MAXIMUM], [MAXIMUM, 0]):
            yield name, lengths, [] if name == 'strcasecmp' else [MASK], INVALID
        if name == 'strncasecmp':
            for lengths in ([0, 0], [0, 1], [1, 0], [1, 1], [MAXIMUM, MAXIMUM],
                            [1 << 32, 1 << 32]):
                yield name, lengths, [0], 0


CONTROLS = (
    dict(name='ascii_only', before='bool.or(fold_left_byte_ascii,fold_left_byte_extended)',
         after='bool.or(fold_left_byte_ascii,fold_left_byte_ascii)', occurrences=2,
         case=('strcasecmp', [b'\xc0\0', b'\xe0\0'], []), result=(-32) & MASK),
    dict(name='fold_before_nul',
         before='branch either_nul different(left_raw,right_raw) fold(observed_left,observed_right,observed_count,observed_index,left_raw,right_raw)',
         after='jump fold(observed_left,observed_right,observed_count,observed_index,left_raw,right_raw)', occurrences=1,
         case=('strncasecmp', [b'\0', b'A'], [MASK]), result=(-97) & MASK),
    dict(name='byte_count', before='  more:bool = compare.lt(loop_index,loop_count)',
         after='  narrow:u8 = int.cast(loop_count) {"mode":"wrap"}\n'
               '  widened:u64 = int.cast(narrow) {"mode":"wrap"}\n'
               '  more:bool = compare.lt(loop_index,widened)', occurrences=2,
         case=('strncasecmp', [b'A', b'D'], [1 << 32]), result=0),
    dict(name='sign_only', before='  result:u64 = int.sub.wrap(difference_left,difference_right)',
         after='  less:bool = compare.lt(difference_left,difference_right)\n'
               '  negative:u64 = const() {"value":18446744073709551615}\n'
               '  positive:u64 = const() {"value":1}\n'
               '  result:u64 = select(less,negative,positive)', occurrences=2,
         case=('strcasecmp', [b'A', b'D'], []), result=MASK),
)


def control_source(original, plan):
    if original.count(plan['before']) != plan['occurrences']:
        raise ValueError('Control edit count differs: ' + plan['name'])
    if expected(*plan['case']) == plan['result']:
        raise ValueError('Control witness does not distinguish the defect')
    return original.replace(plan['before'], plan['after'])
