# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte expectations for normal-child wait4 option selection."""
from __future__ import annotations

import hashlib
import struct

MASK = (1 << 64) - 1
LEGAL = 0xE000000B
OPTION_BITS = (0, 1, 3, 29, 30, 31)
OPTIONS = tuple(sum(1 << bit for index, bit in enumerate(OPTION_BITS)
                    if selection >> index & 1) for selection in range(64))
MAGIC = 0x3130304C54414948
READY = 0x3130505754414948
SHAPES = (64, 128, 352)


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK for value in values))


def word(raw, offset):
    return struct.unpack_from('<Q', raw, offset)[0]


def changed(raw, offset, value):
    result = bytearray(raw)
    struct.pack_into('<Q', result, offset, value & MASK)
    return bytes(result)


def ledger(state=1, *, parent=17, child=29, epoch=10, parent_inc=0x100000001,
           child_inc=0x8000000000000001, status=0x5A00):
    """An independent single-thread, ordinary SIGCHLD-child ledger fixture."""
    row = [MAGIC, 1, epoch, parent, parent_inc, parent, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    if state:
        row[6:11] = [child, child_inc, parent, parent_inc, state]
        row[14] = child
    if state >= 2:
        row[11:14] = [status, epoch - 1, epoch if state == 3 else 0]
        row[15] = 60
    return words(*row)


def raw_request(current, *, pid=-1, options=0):
    return words(1, word(current, 16), word(current, 24), word(current, 32),
                 pid, options, 0, 0)


def canonical_ledger(raw):
    if len(raw) != 128:
        return False
    m, v, e, p, pi, pt, c, ci, cp, cpi, s, status, event, consumed, ct, kind = struct.unpack('<16Q', raw)
    if not (m == MAGIC and v == 1 and e > 0 and 1 <= p <= 0x7FFFFFFF and
            pi > 0 and pt == p and s <= 3):
        return False
    if s == 0:
        return raw[48:] == bytes(80)
    if not (1 <= c <= 0x7FFFFFFF and c != p and ci > 0 and cp == p and
            cpi == pi and ct == c):
        return False
    if s == 1:
        return (status, event, consumed, kind) == (0, 0, 0, 0)
    if status & ~0xFF00 or not (0 < event <= e) or kind not in (60, 231):
        return False
    return consumed == 0 if s == 2 else event < consumed <= e


def normalize(raw):
    """Compute canonical request bytes without running or parsing HIA."""
    version, epoch, parent, incarnation, pid_raw, options_raw, a, b = struct.unpack('<8Q', raw)
    if version != 1 or a or b:
        return -22, None
    options = options_raw & 0xFFFFFFFF
    if options & ~LEGAL:
        return -22, None
    pid = pid_raw & 0xFFFFFFFF
    if pid == 0x80000000:
        return -3, None
    if pid == 0xFFFFFFFF:
        selection, selected = 0, 0
    elif 1 <= pid <= 0x7FFFFFFF:
        selection, selected = 1, pid
    else:
        return -95, None
    if options & 0x80000000 and not options & 0x40000000:
        selection, selected = 1, parent
    return 0, words(1, epoch, parent, incarnation, selection, selected, options & 1, 0)


def owner_plan(canonical, current, prior):
    """Original owner contract expressed as immutable byte expectations."""
    version, epoch, parent, incarnation, selection, selected, options, reserved = struct.unpack('<8Q', canonical)
    if version != 1 or reserved or not ((selection == 0 and selected == 0) or
            (selection == 1 and 1 <= selected <= 0x7FFFFFFF)):
        return -22, prior
    if options not in (0, 1):
        return -95, prior
    if not canonical_ledger(current):
        return -5, prior
    if (epoch, parent, incarnation) != tuple(word(current, at) for at in (16, 24, 32)):
        return -11, prior
    state = word(current, 80)
    if state in (0, 3) or (selection == 1 and selected != word(current, 48)):
        disposition = 2
    elif state == 2:
        disposition = 3
    else:
        disposition = options
    if disposition == 3 and epoch == MASK:
        return -75, prior
    result = word(current, 48) if disposition == 3 else (-10 if disposition == 2 else 0)
    status = word(current, 88) if disposition == 3 else 0
    plan = (words(READY, 1, 64, 128, 288, disposition, result, status) + canonical + current +
            words(disposition == 3, disposition != 0, disposition == 3, 0))
    return 0, plan


def predict(before, lengths=SHAPES):
    if tuple(lengths) != SHAPES:
        return (-22) & MASK, tuple(before)
    raw, current, work = (value[:size] for value, size in zip(before, SHAPES, strict=True))
    status, canonical = normalize(raw)
    if status:
        return status & MASK, tuple(before)
    status, plan = owner_plan(canonical, current, bytes(8) + work[72:])
    return status & MASK, (before[0], before[1], canonical + plan + before[2][352:])


def cases():
    """Cartesian options, raw widths, states, refusals and stale plan storage."""
    result = []
    work = words(0xA5A5A5A5A5A5A5A5) * 44
    highs = (0, 1 << 32, 1 << 63, 0xFFFFFFFF00000000)

    def add(name, request, current, lengths=SHAPES, workspace=work):
        result.append(dict(name=name, before=(request, current, workspace), lengths=tuple(lengths)))

    for state in range(4):
        current = ledger(state)
        for options in OPTIONS:
            for pid in (0xFFFFFFFF, 29, 17):
                for high in highs:
                    add(f'matrix/{state}/{options:08x}/{pid:08x}/{high:016x}',
                        raw_request(current, pid=pid | high, options=options | high), current)
    current = ledger(2)
    for bit in range(32):
        if bit in OPTION_BITS:
            continue
        for pid in (0xFFFFFFFF, 0x80000000):
            for high in highs:
                add(f'illegal/{bit}/{pid:08x}/{high:016x}',
                    raw_request(current, pid=pid | high, options=LEGAL | (1 << bit) | high), current)
    for options in OPTIONS:
        for high in highs:
            add(f'int-min/{options:08x}/{high:016x}',
                raw_request(current, pid=0x80000000 | high, options=options | high), current)
        for pid in (0, 0xFFFFFFFE, 0x80000001):
            add(f'group/{options:08x}/{pid:08x}', raw_request(current, pid=pid, options=options), current)
    for options in (0, 1, 0x80000000, 0xC0000000, LEGAL):
        for epoch in (10, 0x8000000000000010, MASK):
            current = ledger(2, epoch=epoch)
            add(f'epoch/{options:08x}/{epoch:016x}', raw_request(current, options=options), current)
        current = ledger(2)
        request = raw_request(current, options=options)
        for at in (8, 16, 24):
            for bit in (0, 31, 32, 63):
                add(f'stale/{options:08x}/{at}/{bit}', changed(request, at, word(request, at) ^ (1 << bit)), current)
        for at in (0, 48, 56):
            add(f'format/{options:08x}/{at}', changed(request, at, 2), current)
        for at in range(128):
            bad = bytearray(current)
            bad[at] ^= 128
            add(f'ledger/{options:08x}/{at}', request, bytes(bad))
        for root, size in enumerate(SHAPES):
            for length in (0, 1, size - 1, size + 1, 1 << 63, MASK):
                lengths = list(SHAPES)
                lengths[root] = length
                add(f'shape/{options:08x}/{root}/{length}', request, current, lengths)
    assert len({row['name'] for row in result}) == len(result)
    return result


def self_test():
    count = 0
    for row in cases():
        status, after = predict(row['before'], row['lengths'])
        assert after[:2] == row['before'][:2]
        if not status:
            plan = after[2][64:]
            assert len(plan) == 288 and word(plan, 0) == READY
            assert plan[64:128] == after[2][:64] and plan[128:256] == row['before'][1]
            raw_options = word(row['before'][0], 40) & 0xFFFFFFFF
            if raw_options & 0x80000000 and not raw_options & 0x40000000:
                assert word(plan, 40) == 2 and word(plan, 48) == (-10) & MASK
        count += 1
    return dict(case_count=count, legal_option_combinations=len(OPTIONS),
                HIA_executions=0, native_calls=0, Linux_syscalls=0)


if __name__ == '__main__':
    import json
    print(json.dumps(self_test(), sort_keys=True))
