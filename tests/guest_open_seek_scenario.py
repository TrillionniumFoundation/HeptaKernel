#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent observable sequence for actual CPL3 shared-OFD lseek."""
from guest_open_scenario import APPEND, CLO, HIGH, PATHS
from guest_open_pio_scenario import abi as pio_abi
from test_guest_open_seek_native import Model, MAX_OFFSET

FINAL_ALPHA = b'QbcdXY' + bytes(6) + b'Z!+!'
SCENARIO = (
    ('open', -100, 'alpha', 2 | CLO, 0),
    ('open', -100, 'alpha', 2, 1), ('dup', 0, 2),
    ('seek', 0, 2, 0, 2), ('read', 2, 2, b'cd'), ('seek', 0, 0, 1, 4),
    ('read', 1, 1, b'a'), ('seek', 2, -2, 2, 4), ('write', 0, b'XY', 2),
    ('seek', 1, 12, 0, 12), ('write', 1, b'Z!', 2), ('seek', 0, 0, 2, 14),
    ('seek', 2, -14, 1, 0), ('read', 0, 14, b'abcdXY' + bytes(6) + b'Z!'),
    ('seek', 0, MAX_OFFSET, 0, MAX_OFFSET), ('rawio', 0, 2, 3, -22),
    ('pread', 2, 3, 0, b'abc'), ('pwrite', 2, b'Q', 0, 1),
    ('seek', 0, 0, 1, MAX_OFFSET), ('seek', 2, 1, 1, -22),
    ('seek', 2, -(1 << 63), 1, -22), ('seek', 0, -MAX_OFFSET, 1, 0),
    ('seek', 2, 1 << 32, 0, 1 << 32), ('read', 0, 1, b''),
    ('seek', 0, -1, 0, -22), ('seek', -1, -1, 5, -9),
    ('seek', 0, 0, 5, -22), ('seek', HIGH, 0, HIGH | 1, 1 << 32),
    ('open', -100, 'alpha', 2 | APPEND, 3),
    ('seek', 3, MAX_OFFSET, 0, MAX_OFFSET), ('pwrite', 3, b'+', 0, 1),
    ('seek', 3, 0, 1, MAX_OFFSET), ('rawio', 1, 3, 1, -22),
    ('seek', 3, 0, 0, 0), ('write', 3, b'!', 1),
    ('seek', 3, 0, 1, 16), ('seek', 2, 0, 2, 16),
    ('close', 0, 0), ('open', -100, 'beta', 2, 0),
    ('seek', 0, 1, 0, 1), ('seek', 2, 0, 1, 16),
    ('read', 0, 2, b'VW'), ('seek', 0, -1, 2, 5), ('read', 0, 2, b'Z'),
    ('seek', 1, 0, 0, 0), ('read', 1, 16, FINAL_ALPHA),
    ('fcntl', 2, 0), ('close', 2, 0), ('seek', 2, 0, 1, -9),
    ('open', -100, 'alpha', 0, 2), ('seek', 2, -2, 2, 14),
    ('read', 2, 3, b'+!'), ('seek', 2, 0, 1, 16),
)


def abi(case):
    if case[0] == 'seek': return 8, case[1], case[2], case[3], 0, case[4]
    if case[0] == 'rawio': return case[1], case[2], 0x600100, case[3], 0, case[4]
    return pio_abi(case)


def advance(model, phase, case):
    nr, fd, arg, count, offset, expected = abi(case); kind = case[0]
    if nr == 257:
        result, _ = model.operate(0, 2 if case[2] == 'beta' else 1,
                                  (count & 3) + 1, count & APPEND, int(bool(count & CLO)))
    elif nr in (32, 3): result, _ = model.operate(1 if nr == 32 else 2, fd)
    elif nr == 72: result = int(model.fds[fd][2])
    elif nr == 8: result, _ = model.operate(7, fd, arg, count)
    else:
        user = case[2] if kind in ('write', 'pwrite') else b'Z' * count
        result, after = model.operate(nr - 12 if nr in (17, 18) else nr + 3,
                                      fd, count, offset, user=user)
        if kind in ('read', 'pread'):
            payload = case[3] if kind == 'read' else case[4]
            assert after == payload + b'Z' * (count - len(payload)), (phase, after, payload)
    assert result == expected, (phase, case, result, expected)


def expected_state():
    model = Model()
    for phase, case in enumerate(SCENARIO): advance(model, phase, case)
    assert model.inodes[0][2][:16] == FINAL_ALPHA and model.inodes[0][1] == 16
    assert model.inodes[1][2][:6] == b'UVWXYZ' and model.inodes[1][1] == 6
    return model.encode()
