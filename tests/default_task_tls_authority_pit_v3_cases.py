# SPDX-License-Identifier: GPL-2.0-only
"""Continuous ordinary TLS PIT histories and full-root refusal controls."""
from __future__ import annotations
import default_task_tls_authority_pit_v3_oracle as m


def cases(seed):
    rows, saved, fixtures = [], {}, {}

    def add(name, operation, before, *, previous=None, lengths=None, bridge=0,
            slot=None, family='validation', expected=None):
        before = tuple(before)
        slot = m.word(before[5], 32) if slot is None else slot
        assert slot in (0, 1)
        lengths = tuple(m.sizes(operation) if lengths is None else lengths)
        updates = [] if previous is None else m.transfer.changes(saved[previous], before)
        assert name not in saved
        status, after = m.whole(operation, before, lengths, bridge, slot)
        if expected is not None:
            assert status == expected & m.MASK, (name, status, expected)
        rows.append(dict(name=name, operation=operation, before=before, lengths=lengths,
                         bridge=bridge, slot=slot, previous=previous, fixture_updates=updates,
                         family=family))
        saved[name] = after
        fixtures.setdefault(operation, before)
        return after, name

    def mutate(roots, index, at, number):
        result = list(roots); result[index] = m.put(result[index], at, number)
        return tuple(result)

    # Execute every unchanged original authority case against the additive object.
    extras = m.fixture(seed, 'legacy-extra')[8:]
    for row in m.prior.cases(seed):
        add('old-' + row['name'], row['operation'], (*row['before'], *extras),
            previous='old-' + row['previous'] if row['previous'] else None,
            lengths=row['lengths'], bridge=row['bridge'], family='legacy')

    def complete_transfer(label, current, previous, slot, *, irq=True, family='irq-switch'):
        for stage in ('prepare', 'snapshot_ready', 'fs_finish', 'gs_finish', 'activate'):
            if stage != 'prepare':
                current = m.provider_fixture(current, stage, slot, irq=irq)
            op = 'transfer_' + stage + ('_irq' if stage == 'activate' and irq else '')
            current, previous = add(label + '-' + stage, op, current, previous=previous,
                                    slot=slot, family=family, expected=0)
            expected = m.word(current[3], 1280) + 320 + 160 * m.word(current[3], 24) if stage == 'activate' else -11
            current, previous = add(label + '-gate-after-' + stage, 'selected_frame', current,
                                    previous=previous, family=family, expected=expected)
        return current, previous

    settings = (
        ('nonzero', ((0x40005040, 0x40006060), (0x40005080, 0x40006100)), (3, 5)),
        ('zero-one', ((0, 0), (0x40005080, 0x40006100)), (0, 5)),
        ('same-base', ((0x40005040, 0x40006060), (0x40005040, 0x40006060)), (9, 7)),
        ('boundary', ((m.LIMIT - 1, 1), (1, m.LIMIT - 1)), (m.MASK - 1, m.MASK - 1)),
    )
    for label, bases, generations in settings:
        current = list(m.fixture(seed, label, bases=bases, generations=generations))
        current[3] = bytes(1408) + current[3][1408:]
        current[5] = bytes(3584) + current[5][3584:]
        current, previous = add(label + '-initialize-authority', 'init', current,
                                family='irq-switch', expected=0)
        current, previous = add(label + '-initialize-transfer', 'transfer_initialize', current,
                                previous=previous, slot=0, family='irq-switch', expected=0)
        for turn in range(4):
            slot = turn & 1; prefix = f'{label}-{turn}'
            current = m.refresh_hardware(current)
            current = mutate(current, 6, 120, m.prior.old.CODE + 16 * (turn + 1))
            current = mutate(current, 6, 32, 0xf0f0f0f000000000 + turn)
            current = mutate(current, 6, 96, 0xa0a0a0a000000000 + turn)
            current, previous = add(prefix + '-capture', 'pit_capture', current,
                                    previous=previous, family='irq-switch', expected=0)
            assert m.word(current[3], 24) == slot and m.word(current[3], 56) == 6
            current, previous = add(prefix + '-duplicate-capture', 'pit_capture', current,
                                    previous=previous, family='irq-switch', expected=-5)
            current, previous = add(prefix + '-gate-captured', 'selected_frame', current,
                                    previous=previous, family='irq-switch', expected=-11)
            current = list(current)
            current[11] = m.transfer_witness(current, slot, m.word(current[3], 16))
            current, previous = add(prefix + '-observe', 'transfer_observe_irq', current,
                                    previous=previous, family='irq-switch', expected=0)
            current, previous = add(prefix + '-duplicate-observe', 'transfer_observe_irq', current,
                                    previous=previous, family='irq-switch', expected=-16)
            current, previous = add(prefix + '-schedule', 'pit_schedule', current,
                                    previous=previous, family='irq-switch', expected=slot ^ 1)
            current, previous = add(prefix + '-duplicate-schedule', 'pit_schedule', current,
                                    previous=previous, family='irq-switch', expected=-5)
            current, previous = add(prefix + '-gate-before-restore', 'selected_frame', current,
                                    previous=previous, family='irq-switch', expected=-11)
            current, previous = complete_transfer(prefix, current, previous, slot)
            assert current[8][:1280] == fixtures['transfer_initialize'][8][:1280] or label != 'nonzero'

    # Native cooperative transitions create the non-runnable counterpart before
    # the new IRQ entries retain the running task. No transfer is attempted then.
    for label, start in (('waiting-parent', 0), ('zombie-child', 1)):
        current = list(m.fixture(seed, label, slot=start))
        raw = current[6]
        for at, value in ((112, 61 if start == 0 else 60), (72, m.MASK if start == 0 else 7),
                          (80, m.prior.old.STATUS), (88, 0), (40, 0),
                          (96, m.word(raw, 120)), (32, m.word(raw, 136))):
            raw = m.put(raw, at, value)
        current[6] = raw; current = m.refresh_hardware(current, irq=False)
        current, previous = add(label + '-syscall-capture', 'capture', current,
                                family='irq-retain', expected=0)
        current = list(current)
        current[11] = m.transfer_witness(current, start, m.word(current[3], 16), irq=False)
        current, previous = add(label + '-syscall-observe', 'transfer_observe', current,
                                previous=previous, family='irq-retain', expected=0)
        current, previous = add(label + '-syscall-dispatch', 'dispatch', current,
                                previous=previous, family='irq-retain', expected=0)
        if start == 1:
            current = list(current); current[7] = m.packed(1, 7, 60, 0) + current[7][32:]
            current, previous = add(label + '-cleanup', 'cleanup_finish', current,
                                    previous=previous, bridge=16, family='irq-retain', expected=0)
            current, previous = add(label + '-wake', 'wake', current, previous=previous,
                                    family='irq-retain', expected=0)
        current, previous = complete_transfer(label, current, previous, start, irq=False, family='irq-retain')
        running = start ^ 1
        for turn in range(3):
            before_transfer = current[5]
            current = m.refresh_hardware(current)
            current = mutate(current, 6, 32, m.MASK - turn)
            current = mutate(current, 6, 96, m.MASK - 16 - turn)
            current, previous = add(f'{label}-{turn}-capture', 'pit_capture', current,
                                    previous=previous, family='irq-retain', expected=0)
            current, previous = add(f'{label}-{turn}-duplicate-capture', 'pit_capture', current,
                                    previous=previous, family='irq-retain', expected=-5)
            current, previous = add(f'{label}-{turn}-schedule', 'pit_schedule', current,
                                    previous=previous, family='irq-retain', expected=running)
            current, previous = add(f'{label}-{turn}-duplicate-schedule', 'pit_schedule', current,
                                    previous=previous, family='irq-retain', expected=-5)
            address = m.word(current[3], 1280) + 320 + 160 * running
            current, previous = add(f'{label}-{turn}-selected', 'selected_frame', current,
                                    previous=previous, family='irq-retain', expected=address)
            assert current[5] == before_transfer

    # The final representable serial can be captured and scheduled once.
    current = mutate(m.fixture(seed, 'serial'), 3, 16, m.MASK - 1)
    current, previous = add('serial-final-capture', 'pit_capture', current, expected=0)
    current, previous = add('serial-final-schedule', 'pit_schedule', current, previous=previous, expected=1)
    current = m.refresh_hardware(current)
    current, previous = add('serial-no-wrap', 'pit_capture', current, previous=previous, expected=-75)
    assert m.word(current[3], 16) == m.MASK

    # Each word of the full witness and authority is independently perturbed.
    # Opaque owner words may remain admissible; the independent model determines
    # that result rather than incorrectly requiring every mutation to refuse.
    for slot in (0, 1):
        base = m.fixture(seed, f'mutation-{slot}', slot=slot)
        _, captured = m.whole('pit_capture', base)
        for at in range(0, 1520, 8):
            add(f'irq-hardware-{slot}-{at}', 'pit_capture',
                mutate(base, 2, at, m.word(base[2], at) ^ 1))
        for at in range(0, 112, 8):
            for value in (0, m.MASK):
                add(f'irq-hardware-extreme-{slot}-{at}-{value}', 'pit_capture',
                    mutate(base, 2, at, value))
        for operation, before in (('pit_capture', base), ('pit_schedule', captured)):
            for at in range(0, 1408, 8):
                add(f'authority-{operation}-{slot}-{at}', operation,
                    mutate(before, 3, at, m.word(before[3], at) ^ 1))
            for phase in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, m.MASK):
                add(f'phase-{operation}-{slot}-{phase}', operation, mutate(before, 3, 56, phase))
        for at in range(0, 160, 8):
            for value in dict.fromkeys((0, m.MASK, m.word(base[6], at) ^ 1)):
                add(f'raw-frame-{slot}-{at}-{value}', 'pit_capture', mutate(base, 6, at, value))
        for flags in (2, 0x202, 0x602, 0xad7, 0x10202, 0, 0x402, 0x3202, m.MASK):
            add(f'raw-flags-{slot}-{flags}', 'pit_capture', mutate(base, 6, 136, flags))
        top = m.word(base[3], 128 + 8 * slot)
        for rsp in (0, top - 4097, top - 4096, top - 4095, top - 1, top, top + 1, m.MASK):
            add(f'raw-rsp-{slot}-{rsp}', 'pit_capture', mutate(base, 6, 144, rsp))
        # Original SYSCALL and new IRQ authority entry contracts remain distinct.
        add(f'old-capture-refuses-irq-{slot}', 'capture', base, expected=-5)
        syscall = list(m.refresh_hardware(base, irq=False))
        syscall[6] = m.put(m.put(syscall[6], 32, m.word(syscall[6], 136)), 96, m.word(syscall[6], 120))
        add(f'new-capture-refuses-syscall-{slot}', 'pit_capture', syscall, expected=-5)
        add(f'old-capture-still-accepts-syscall-{slot}', 'capture', syscall, expected=0)

    # Every new argument length is checked before any content read or mutation.
    for operation in m.OPERATIONS:
        if operation in m.prior.OPERATIONS:
            continue
        before = fixtures[operation]
        for argument, size in enumerate(m.sizes(operation)):
            for length in (0, size - 1, size + 1):
                lengths = list(m.sizes(operation)); lengths[argument] = length
                add(f'shape-{operation}-{argument}-{length}', operation, before,
                    lengths=lengths, expected=-22)

    # Old and IRQ-specific transfer witnesses cannot authorize the other entry.
    before = fixtures['transfer_observe_irq']
    add('old-transfer-refuses-irq-witness', 'transfer_observe', before, expected=-116)
    before = fixtures['transfer_observe']
    add('irq-transfer-refuses-syscall-witness', 'transfer_observe_irq', before, expected=-116)
    for operation in ('transfer_observe_irq', 'transfer_activate_irq'):
        before = fixtures[operation]
        for at in range(0, 128, 8):
            add(f'irq-transfer-witness-{operation}-{at}', operation,
                mutate(before, 11, at, m.word(before[11], at) ^ 1))

    # Partial or failed TLS restoration always leaves the old selected-frame
    # export closed, including full-width nonzero provider return values.
    for operation, result_at in (('transfer_snapshot_ready', 96),
                                 ('transfer_fs_finish', 80), ('transfer_gs_finish', 88)):
        for returned in (1, 1 << 32, (1 << 32) | 1, m.MASK, -5 & m.MASK):
            name = f'failed-provider-{operation}-{returned}'
            current, previous = add(name, operation,
                mutate(fixtures[operation], 5, result_at, returned), expected=returned)
            assert m.word(current[5], 16) == 9
            add(name + '-return-gate', 'selected_frame', current, previous=previous, expected=-11)
    for phase in (2, 3, 4, 5, 6, 9):
        add(f'return-gate-phase-{phase}', 'selected_frame',
            mutate(fixtures['selected_frame'], 5, 16, phase), expected=-11)
    for at in range(0, 1280, 8):
        before = fixtures['transfer_activate_irq']
        # The current is task0 in this first retained protocol history.
        current, previous = add(f'activation-frozen-owner-{at}', 'transfer_activate_irq',
            mutate(before, 9, at, m.word(before[9], at) ^ 1), expected=-116)
        add(f'activation-frozen-owner-gate-{at}', 'selected_frame', current,
            previous=previous, expected=-11)
    assert len({row['name'] for row in rows}) == len(rows)
    return rows
