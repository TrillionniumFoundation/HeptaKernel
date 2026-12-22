# SPDX-License-Identifier: GPL-2.0-only
"""Continuous original authority and corrected NONBLOCK completion histories."""
from __future__ import annotations
import default_task_callback_complete_tls_v5_oracle as m


def cases(seed):
    rows, saved, fixtures = [], {}, {}
    delegates, exits = {}, {}

    def add(name, operation, before, *, previous=None, lengths=None, bridge=0,
            slot=None, family='validation', expected=None):
        before = tuple(before)
        if slot is None:
            slot = m.word(before[3 if operation == 'return' else 5], 24 if operation == 'return' else 32)
            if slot not in (0, 1): slot = 0
        assert slot in (0, 1)
        lengths = tuple(m.sizes(operation) if lengths is None else lengths)
        updates = [] if previous is None else m.prior.transfer.changes(saved[previous], before)
        assert name not in saved
        status, after = m.whole(operation, before, lengths, bridge, slot)
        if expected is not None: assert status == expected & m.MASK, (name, status, expected)
        rows.append(dict(name=name, operation=operation, before=before, lengths=lengths,
                         bridge=bridge, slot=slot, previous=previous, fixture_updates=updates, family=family))
        saved[name] = after; fixtures.setdefault(operation, before)
        return after, name

    def capture(label, current, previous, number, *, switch=False, family='history', **args):
        current = m.syscall_fixture(current, number, **args)
        current, previous = add(label + '-capture', 'capture', current, previous=previous, family=family, expected=0)
        if switch:
            slot = m.word(current[3], 24)
            current = list(current)
            current[11] = m.prior.transfer_witness(current, slot, m.word(current[3], 16), irq=False)
            current, previous = add(label + '-observe', 'transfer_observe', current,
                previous=previous, family=family, slot=slot, expected=0)
        current, previous = add(label + '-dispatch', 'dispatch', current, previous=previous, family=family, expected=0)
        return current, previous

    def transfer(label, current, previous, outgoing, family):
        for stage in ('prepare', 'snapshot_ready', 'fs_finish', 'gs_finish', 'activate'):
            if stage != 'prepare': current = m.prior.provider_fixture(current, stage, outgoing, irq=False)
            current, previous = add(label + '-' + stage, 'transfer_' + stage, current,
                previous=previous, slot=outgoing, family=family, expected=0)
            destination = outgoing ^ 1
            address = m.word(current[3], 1280) + 320 + 160 * destination
            current, previous = add(label + '-gate-' + stage, 'selected_frame', current,
                previous=previous, family=family, expected=address if stage == 'activate' else -11)
        return current, previous

    # Both tasks complete delegated syscalls repeatedly in the same allocations.
    for slot in (0, 1):
        current, previous = m.fixture(seed, f'legacy-{slot}', slot), None
        for turn, value in enumerate((0, 1 << 32, m.MASK, -22 & m.MASK)):
            label = f'legacy-{slot}-{turn}'
            current, previous = capture(label, current, previous, 158, family='delegate-history')
            current = m.receipt_fixture(current, result=value)
            delegates.setdefault(slot, current)
            current, previous = add(label + '-complete', 'complete', current, previous=previous,
                                    family='delegate-history', expected=0)
            current, previous = add(label + '-complete-again', 'complete', current, previous=previous,
                                    family='delegate-history', expected=-5)
    for armed in (False, True):
        for exit_number in (60, 231):
            label = f'exit-{int(armed)}-{exit_number}'; family = 'wait-exit-history'
            current = list(m.fixture(seed, label)); current[3] = bytes(1408) + current[3][1408:]
            current[5] = bytes(3584) + current[5][3584:]
            current, previous = add(label + '-initialize', 'init', current, family=family, expected=0)
            current, previous = add(label + '-transfer-initialize', 'transfer_initialize', current,
                                    previous=previous, family=family, expected=0)
            number = 61 if armed else 24
            current, previous = capture(label + '-parent', current, previous, number, switch=True,
                arg0=m.MASK, arg1=m.prior.prior.old.STATUS, family=family)
            assert m.word(current[3], 232) == (3 if armed else 2)
            current, previous = transfer(label + '-to-child', current, previous, 0, family)
            current, previous = capture(label + '-child-exit', current, previous,
                exit_number | (0xffffffff << 32), switch=True, arg0=0x1234567800000107, family=family)
            current = m.receipt_fixture(current)
            exits.setdefault('armed' if armed else 'unarmed', current)
            current, previous = add(label + '-child-complete', 'complete', current,
                                    previous=previous, family=family, expected=0)
            assert m.word(current[3], 24) == 0 and m.word(current[3], 296) == (5 if armed else 4)
            current, previous = add(label + '-child-complete-again', 'complete', current,
                                    previous=previous, family=family, expected=-5)
            current, previous = transfer(label + '-to-parent', current, previous, 1, family)
            if not armed:
                current, previous = capture(label + '-parent-reap', current, previous, 61,
                    arg0=m.MASK, arg1=m.prior.prior.old.STATUS, family=family)
                assert m.word(current[3], 296) == 5
            assert current[4][256:260] == bytes.fromhex('00070000')
            current, previous = capture(label + '-parent-exit', current, previous, exit_number, arg0=9, family=family)
            current = m.receipt_fixture(current); exits.setdefault('parent', current)
            current, previous = add(label + '-parent-complete', 'complete', current,
                                    previous=previous, family=family, expected=0)
            assert m.word(current[3], 24) == m.word(current[3], 56) == 2
            add(label + '-parent-complete-again', 'complete', current, previous=previous,
                family=family, expected=-5)

    # Full receipts and all authority words are checked against independent byte
    # semantics. Opaque words that the contract preserves need not be rejected.
    complete_fixtures = {f'delegate-{slot}': value for slot, value in delegates.items()}
    complete_fixtures.update(exits)
    for name, base in complete_fixtures.items():
        for at in range(256):
            add(f'receipt-byte-{name}-{at}', 'complete', m.flip(base, 12, at), family='receipt-validation')
        for at in range(0, 1408, 8):
            add(f'complete-authority-{name}-{at}', 'complete',
                m.mutate(base, 3, at, m.word(base[3], at) ^ 1), family='authority-validation')
        for value in (1, 2, 16, 1 << 32, (1 << 32) | 16, m.MASK, -5 & m.MASK):
            add(f'tls-status-{name}-{value}', 'complete', m.mutate(base, 12, 40, value),
                family='status-validation', expected=value)
        for code in (0, 1, 16, 18, 0xffffffff, 1 << 32, (1 << 32) | 16, m.MASK):
            for ended in (0, 1, 16, 18, 0xffffffff, 1 << 32, (1 << 32) | 16, m.MASK, -5 & m.MASK):
                before = m.mutate(m.mutate(base, 12, 32, code), 12, 48, ended)
                add(f'bridge-end-{name}-{code}-{ended}', 'complete', before, family='bridge-end-matrix')
        for phase in (0, 1, 2, 4, 5, 6, 7, 9, m.MASK):
            add(f'complete-phase-{name}-{phase}', 'complete', m.mutate(base, 3, 56, phase), expected=-5)
        before = m.mutate(m.mutate(m.mutate(base, 12, 40, 1 << 32), 12, 48, 2), 12, 32, m.MASK)
        add(f'status-precedence-{name}', 'complete', before, expected=1 << 32)
        add(f'binding-precedes-status-{name}', 'complete', m.mutate(before, 12, 56, 1), expected=-5)
        add(f'width-precedes-end-{name}', 'complete', m.mutate(before, 12, 40, 0), expected=-71, family='admission-order')
        for at, value in ((0, int.from_bytes(b'DTCBRC04', 'little')), (8, 4)):
            add(f'v4-receipt-{name}-{at}', 'complete', m.mutate(base, 12, at, value), expected=-5, family='version-boundary')
        if name in ('armed', 'unarmed', 'parent'):
            add(f'exit-zero-end-{name}', 'complete', m.mutate(base, 12, 48, 0), expected=-71, family='exit-boundary')
            add(f'exit-actual-end16-{name}', 'complete', base, expected=0, family='exit-boundary')

    failed = m.mutate(exits['armed'], 3, 408, 2)
    failed, previous = add('cleanup-wake-failure', 'complete', failed, expected=-95, family='partial-failure')
    assert m.word(failed[3], 56) == 4 and m.word(failed[3], 296) == 4
    failed, previous = add('cleanup-wake-failure-refuses-retry', 'complete', failed,
        previous=previous, expected=-5, family='partial-failure')
    add('cleanup-wake-failure-refuses-frame', 'selected_frame', failed, previous=previous,
        expected=-11, family='partial-failure')

    for argument, size in enumerate(m.sizes('complete')):
        for length in (0, size - 1, size + 1):
            lengths = list(m.sizes('complete')); lengths[argument] = length
            add(f'shape-{argument}-{length}', 'complete', exits['armed'], lengths=lengths, expected=-22, family='shape')
    assert len({row['name'] for row in rows}) == len(rows)
    return rows
