#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observable syscall inputs and independently specified Linux results."""
HIGH = 0xa5c31f4800000000
CLO = 524288
APPEND = 1024
PATHS = {'alpha': 0x600000, 'beta': 0x600010, 'alphb': 0x600020, '/alpha': 0x600030}
SCENARIO = (
    ('open', -100, 'alpha', 2 | CLO, 0), ('fcntl', 0, 1),
    ('open', -100, 'alpha', 2, 1), ('dup', 0, 2), ('fcntl', 2, 0), ('fcntl', 0, 1),
    ('read', 0, 2, b'ab'), ('read', 1, 1, b'a'), ('write', 1, b'XYZ', 3),
    ('read', 2, 4, b'YZef'), ('read', 0, 1, b''), ('close', 0, 0),
    ('open', -100, 'beta', 2, 0), ('read', 0, 2, b'UV'), ('close', 2, 0),
    ('open', -100, 'alpha', 2 | CLO | APPEND, 2), ('read', 2, 2, b'aX'),
    ('write', 2, b'++', 2), ('dup', 2, 3), ('read', 3, 1, b''), ('fcntl', 3, 0),
    ('write', 3, b'!', 1), ('read', 1, 16, b'ef++!'), ('open', -100, 'alpha', 0, 4),
    ('read', 4, 9, b'aXYZef++!'), ('badwrite', 4, 0x600100, 1, -9),
    ('open', -100, 'beta', 1, 5), ('badread', 5, 0x600100, 1, -9),
    ('write', 5, b'xy', 2), ('read', 0, 4, b'WXYZ'), ('open', -100, 'alphb', 2, -2),
    ('open', -100, 'alpha', 3, -22), ('open', -100, 'alpha', 2 | 64, -95),
    ('open', -100, 'alpha', 2 | 512, -95), ('open', 7, '/alpha', 0, 6),
    ('read', 6, 1, b'a'), ('open', 7, 'alpha', 0, -95), ('badpath', -100, -1, 2, -14),
    ('badread', 0, 0x600fff, 2, -14), ('badwrite', 1, 0x600fff, 2, -14),
    ('badread', 1, 0, 0, 0), ('badwrite', 2, 0, 0, 0), ('badread', 7, 0x600100, 1, -9),
    ('dup', 7, -9), ('close', 7, -9), ('open', -100, 'beta', 0, 7),
    ('open', -100, 'alpha', 2, -24), ('dup', 0, -24), ('close', 1, 0),
    ('open', -100, 'alpha', 2, 1), ('read', 1, 3, b'aXY'), ('close', 3, 0), ('close', 2, 0),
    ('open', -100, 'alpha', 2 | APPEND, 2), ('read', 2, 1, b'a'), ('write', 2, b'?', 1),
    ('read', 6, 16, b'XYZef++!?'), ('close', 0, 0), ('close', 1, 0), ('close', 2, 0),
    ('close', 4, 0), ('close', 5, 0), ('close', 6, 0), ('close', 7, 0),
    ('open', -100, 'beta', 2, 0), ('read', 0, 6, b'xyWXYZ'), ('close', 0, 0),
    ('badread', 0, 0x600100, 1, -9), ('unknown', 999, -38),
    ('endpath', -100, 0x600fff, 2, -14), ('longpath', -100, 0x600080, 2, -36),
    ('open', -100, 'alpha', HIGH | 2, 0), ('dup', HIGH, 1),
    ('read', 0, 10, b'aXYZef++!?'), ('read', 1, 1, b''), ('close', HIGH, 0), ('close', 1, 0),
)
POLICY_EXCLUDED = {31: 'access mode 3 is outside supported O_RDONLY/O_WRONLY/O_RDWR',
                   32: 'O_CREAT is explicitly unsupported in this slice',
                   33: 'O_TRUNC is explicitly unsupported in this slice',
                   36: 'relative path supports AT_FDCWD only',
                   38: 'entire span must lie in the admitted user page',
                   39: 'entire span must lie in the admitted user page',
                   69: 'path NUL must lie in the admitted user page',
                   70: 'bounded namespace path scan is capped at 64 bytes'}


def abi(case):
    kind = case[0]
    if kind == 'open':
        _, fd, name, flags, expected = case
        return 257, fd, PATHS[name], flags, expected
    if kind in ('badpath', 'endpath', 'longpath'): return (257, *case[1:])
    if kind == 'fcntl': return 72, case[1], 1, 0, case[2]
    if kind in ('dup', 'close'): return (32 if kind == 'dup' else 3), case[1], 0, 0, case[2]
    if kind == 'read': return 0, case[1], 0x600100, case[2], len(case[3])
    if kind == 'write': return 1, case[1], 0x600100, len(case[2]), case[3]
    if kind in ('badread', 'badwrite'): return (0 if kind == 'badread' else 1), *case[1:]
    return case[1], 0, 0, 0, case[2]


def expected_state():
    from test_guest_open_native import Model
    model = Model()
    for phase, case in enumerate(SCENARIO):
        nr, fd, pointer, count, expected = abi(case)
        kind = case[0]
        if phase in POLICY_EXCLUDED or kind in ('unknown', 'badpath') or kind == 'open' and case[2] == 'alphb': continue
        if kind == 'fcntl':
            assert int(model.fds[fd][2]) == expected
            continue
        if nr == 257:
            inode = 2 if case[2] == 'beta' else 1
            result, _ = model.operate(0, inode, (count & 3) + 1, count & APPEND, int(bool(count & CLO)))
        elif nr in (32, 3): result, _ = model.operate(1 if nr == 32 else 2, fd)
        else:
            user = case[2] if kind == 'write' else b'Z' * count
            result, after = model.operate(3 + nr, fd, count, user=user)
            if kind == 'read': assert after == case[3] + b'Z' * (count - len(case[3])), phase
        assert result == expected, (phase, result, expected)
    assert all(row[1] is None for row in model.fds + model.ofds)
    assert model.inodes[0][2][:10] == b'aXYZef++!?'
    assert model.inodes[1][2][:6] == b'xyWXYZ'
    return model.encode()
