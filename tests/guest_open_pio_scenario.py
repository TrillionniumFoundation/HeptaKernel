#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit public results for interleaved sequential and positional syscalls."""
from guest_open_scenario import APPEND, CLO, HIGH, PATHS

FINAL_ALPHA = b'qbcXYf' + bytes(4) + b'Z!+!?'
FINAL_BETA_LINUX = b'WuvXYZX'
SCENARIO = (
    ('open', -100, 'alpha', 2 | CLO, 0),
    ('open', -100, 'alpha', 2, 1),
    ('dup', 0, 2),
    ('read', 0, 2, b'ab'),
    ('pread', 2, 3, 1, b'bcd'),
    ('read', 2, 1, b'c'),
    ('pwrite', 1, b'XY', 3, 2),
    ('read', 0, 3, b'XYf'),
    ('read', 1, 2, b'ab'),
    ('pread', 0, 5, 1, b'bcXYf'),
    ('pwrite', 0, b'Z!', 10, 2),
    ('read', 0, 8, bytes(4) + b'Z!'),
    ('read', 1, 12, b'cXYf' + bytes(4) + b'Z!'),
    ('open', -100, 'alpha', 2 | APPEND | CLO, 3),
    ('read', 3, 2, b'ab'),
    ('dup', 3, 4),
    ('pwrite', 4, b'+', 0, 1),
    ('read', 3, 3, b'cXY'),
    ('pread', 4, 13, 0, b'abcXYf' + bytes(4) + b'Z!+'),
    ('pwrite', 3, b'!', 4096, 1),
    ('read', 4, 1, b'f'),
    ('write', 4, b'?', 1),
    ('read', 3, 1, b''),
    ('pwrite', 1, b'q', 0, 1),
    ('read', 1, 3, b'+!?'),
    ('pread', 0, 15, 0, FINAL_ALPHA),
    ('read', 0, 3, b'+!?'),
    ('rawpio', 18, 0, 0, 0, (1 << 63) - 1, 0),
    ('rawpio', 17, 2, 0, 0, (1 << 63) - 1, 0),
    ('rawpio', 18, -1, 0, 0, -1, -22),
    ('rawpio', 17, 0, 0, 0, -1, -22),
    ('rawpio', 18, 0, 0x600100, 1, (1 << 63) - 1, -22),
    ('rawpio', 17, 0, 0x600100, 2, (1 << 63) - 2, -22),
    ('rawpio', 18, -1, 0x600100, 1, (1 << 63) - 1, -9),
    ('rawpio', 17, 0, 0x600fff, 2, 0, -14),
    ('rawpio', 18, 1, 0x600fff, 2, 0, -14),
    ('rawpio', 17, 0, -1, 1, 0, -14),
    ('rawpio', 18, 1, -1, 1, 0, -14),
    ('pread', HIGH, 3, 1, b'bcX'),
    ('pwrite', HIGH | 1, b'q', 0, 1),
    ('open', -100, 'beta', 1, 5),
    ('rawpio', 17, 5, 0x600100, 1, 0, -9),
    ('pwrite', 5, b'uv', 1, 2),
    ('open', -100, 'beta', 0, 6),
    ('rawpio', 18, 6, 0x600100, 1, 0, -9),
    ('pread', 6, 6, 0, b'UuvXYZ'),
    ('read', 6, 2, b'Uu'),
    ('close', 0, 0),
    ('open', -100, 'beta', 2, 0),
    ('pread', 2, 15, 0, FINAL_ALPHA),
    ('pwrite', 0, b'W', 0, 1),
    ('read', 6, 4, b'vXYZ'),
    ('read', 0, 6, b'WuvXYZ'),
    ('close', 2, 0),
    ('open', -100, 'alpha', 0, 2),
    ('pread', 2, 8, 5, b'f' + bytes(4) + b'Z!+'),
    ('read', 2, 1, b'q'),
    ('fcntl', 3, 1), ('fcntl', 4, 0),
    ('close', 0, 0), ('close', 1, 0), ('close', 2, 0), ('close', 3, 0),
    ('close', 4, 0), ('close', 5, 0), ('close', 6, 0),
    ('open', -100, 'alpha', 2, 0),
    ('pread', 0, 15, 0, FINAL_ALPHA),
    ('read', 0, 1, b'q'), ('close', 0, 0),
    ('open', -100, 'beta', 2 | APPEND, 0),
    ('pwrite', 0, b'X', 8192, 1),
    ('read', 0, 7, FINAL_BETA_LINUX), ('close', 0, 0),
    ('rawpio', 17, 0, 0x600100, 1, 0, -9),
    ('open', -100, 'beta', 2, 0),
    ('pread', 0, 2, 8192, b''),
    ('pread', 0, 1, (1 << 63) - 2, b''),
    ('close', 0, 0),
    # The final bounded-capacity campaign is separately excluded from the
    # Linux oracle; a Linux regular file has no 4096-byte backing limit.
    ('open', -100, 'beta', 2, 0),
    ('pwrite', 0, b'uvwx', 4094, 2),
    ('pread', 0, 4, 4092, bytes(2) + b'uv'),
    ('rawpio', 18, 0, 0x600100, 1, 4096, -28),
    ('pread', 0, 8, 4095, b'v'),
    ('read', 0, 7, FINAL_BETA_LINUX),
    ('dup', 0, 1),
    ('pread', 1, 7, 0, FINAL_BETA_LINUX),
    ('read', 1, 3, bytes(3)),
    ('open', -100, 'beta', 2 | APPEND, 2),
    ('rawpio', 18, 2, 0x600100, 1, 0, -28),
    ('rawpio', 18, 2, 0, 0, 0, 0),
    ('close', 0, 0), ('close', 1, 0), ('close', 2, 0),
)
CAPACITY_START = 79
POLICY_EXCLUDED = {34: 'entire input/output span must lie in the single admitted user page',
                   35: 'entire input/output span must lie in the single admitted user page'}
POLICY_EXCLUDED.update({i: '4096-byte backing capacity and its dependent observations'
                        for i in range(CAPACITY_START, len(SCENARIO))})


def abi(case):
    """nr, fd/dirfd, pointer/command, count/flags, R10 offset, expected result."""
    kind = case[0]
    if kind == 'open': return 257, case[1], PATHS[case[2]], case[3], 0, case[4]
    if kind in ('dup', 'close'): return (32 if kind == 'dup' else 3), case[1], 0, 0, 0, case[2]
    if kind == 'fcntl': return 72, case[1], 1, 0, 0, case[2]
    if kind == 'read': return 0, case[1], 0x600100, case[2], 0, len(case[3])
    if kind == 'write': return 1, case[1], 0x600100, len(case[2]), 0, case[3]
    if kind == 'pread': return 17, case[1], 0x600100, case[2], case[3], len(case[4])
    if kind == 'pwrite': return 18, case[1], 0x600100, len(case[2]), case[3], case[4]
    if kind == 'rawpio': return tuple(case[1:])
    raise AssertionError(case)


def advance(model, phase, case):
    """Independent object model for canonical bytes and every OFD epoch/cursor."""
    nr, fd, pointer, count, offset, expected = abi(case)
    kind = case[0]
    if nr == 257:
        result, _ = model.operate(0, 2 if case[2] == 'beta' else 1,
                                  (count & 3) + 1, count & APPEND, int(bool(count & CLO)))
    elif nr in (32, 3): result, _ = model.operate(1 if nr == 32 else 2, fd)
    elif nr == 72: result = int(model.fds[fd][2])
    elif expected == -14 or phase == 33:
        # The guest's address admission and the raw Linux fd-before-positive-
        # overflow order are outside the canonical owner's request ABI.
        result = expected
    else:
        user = case[2] if kind in ('write', 'pwrite') else b'Z' * count
        result, after = model.operate(nr - 12 if nr in (17, 18) else nr + 3,
                                      fd, count, offset, user=user)
        if kind in ('read', 'pread'):
            payload = case[3] if kind == 'read' else case[4]
            assert after == payload + b'Z' * (count - len(payload)), (phase, after, payload)
    assert result == expected, (phase, case, result, expected)


def expected_state():
    from test_guest_open_pio_native import Model
    model = Model()
    assert SCENARIO[CAPACITY_START] == ('open', -100, 'beta', 2, 0)
    for phase, case in enumerate(SCENARIO): advance(model, phase, case)
    assert all(row[1] is None for row in model.fds + model.ofds)
    assert model.inodes[0][1] == len(FINAL_ALPHA) and model.inodes[0][2][:len(FINAL_ALPHA)] == FINAL_ALPHA
    assert model.inodes[1][1] == 4096
    assert model.inodes[1][2] == FINAL_BETA_LINUX + bytes(4094 - len(FINAL_BETA_LINUX)) + b'uv'
    return model.encode()
