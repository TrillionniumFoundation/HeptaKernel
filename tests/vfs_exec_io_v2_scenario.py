#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent actual-exec trace for numerical range/cursor error precedence.

The original v1 workload and its retained evidence remain separate. This
version adds crossed errors while using the same descriptor/object model.
"""
from __future__ import annotations
import guest_file_exec_scenario as initial
import vfs_exec_io_scenario as original
import vfs_fcntl_exec_scenario as setter

PROGRAM = 'tests/fixtures/vfs_exec_io_v2_program.S'
USER_LIMIT = (1 << 47) - 4096
MAX_OFFSET = (1 << 63) - 1
BASE = 0x600000
prefix = setter.prefix


def row(kind, nr, a=0, b=0, c=0, d=0, result=0, payload=b''):
    return kind, nr, a, b, c, d, result, payload


def suffix(cursor_first=False):
    # Every original nonterminal call is retained. No existing layout or
    # canary assertion is relaxed to fit the extended single-page ELF.
    common = original.suffix()[:-1] + [
        row('read', 0, 8, USER_LIMIT + 1, 0, result=-9),
        row('read', 0, 8, 0, 1, result=-9),
        row('write', 1, 6, USER_LIMIT + 1, 0, result=-9),
    ]
    numeric = [
        row('read', 0, 6, USER_LIMIT + 1, 0, result=-14),
        row('read', 0, 6, USER_LIMIT, 0),
    ]
    cursor = [
        row('seek', 8, 6, MAX_OFFSET, 0, result=MAX_OFFSET),
        row('read', 0, 6, 0, 1, result=-22),
        row('read', 0, 6, 1, 1, result=-22),
        row('read', 0, 6, USER_LIMIT + 1, 1, result=-14),
        row('read', 0, 6, 0, 0),
        row('seek', 8, 6, 0, 1, result=MAX_OFFSET),
        row('seek', 8, 6, 10, 0, result=10),
    ]
    return common + (cursor + numeric if cursor_first else numeric + cursor) + [row('exit', 60)]


def sequence(image, cursor_first=False):
    return prefix(image) + [('exec', 59, initial.PATH, initial.ARGV, 0, 0, 0, b'')] + suffix(cursor_first)


def io_result(model, case):
    """Observable fixed-window contract over independently represented objects.

    Successful histories have a valid graph and active pin. Malformed-state
    cases are handled separately with an exact recorded injected preimage.
    """
    _, nr, rawfd, address, count, _, _, payload = case
    assert nr in (0, 1)
    fd = rawfd & 0xffffffff
    if fd >= len(model.fds) or model.fds[fd][1] is None:
        return -9, b''
    descriptor = model.ofds[model.fds[fd][1]]
    if not descriptor[3] & (nr + 1):
        return -9, b''
    if address > USER_LIMIT or count > USER_LIMIT - address:
        return -14, b''
    if count > 4096 or count > MAX_OFFSET - descriptor[2]:
        return -22, b''
    if count and not (BASE <= address <= BASE + 4096 and count <= BASE + 4096 - address):
        return -14, b''
    return model.operate(nr + 3, fd, count, user=payload if nr else bytes(count))


def advance(model, case):
    if case[1] in (0, 1):
        before = model.encode()
        result, user = io_result(model, case)
        assert result == case[6], (case, result)
        if case[1] == 0 and result > 0:
            assert user[:result] == case[7], (case, user[:result])
        if result <= 0:
            assert model.encode() == before
    else:
        setter.advance(model, case)


def history(image, cursor_first=False):
    model = initial.Model()
    generation, active = 1, 0
    rows = []
    for phase, case in enumerate(sequence(image, cursor_first)):
        before = initial.encode(model, generation, active)
        if case[1] == 59 and case[6] == 0:
            initial.close_exec(model)
            generation, active = 2, 1
        else:
            advance(model, case)
        rows.append(dict(phase=phase, case=case, before=before,
                         after=initial.encode(model, generation, active)))
    assert len(rows) == 83
    assert sum(r['case'][1] in (0, 1) for r in rows) == 22
    return rows


def expected_state(image, cursor_first=False):
    return history(image, cursor_first)[-1]['after']
