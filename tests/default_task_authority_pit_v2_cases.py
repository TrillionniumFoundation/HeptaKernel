#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic PIT fixtures plus the unchanged seven-entry regression campaign."""
from __future__ import annotations

from collections import Counter
import default_task_authority_cases as prior
import default_task_authority_pit_v2_oracle as model

MASK, TOP, STATUS = model.MASK, model.STACK_TOP, model.STATUS
word, words, put, change, toggle, pattern = model.word, model.words, model.put, model.change, model.toggle, model.pattern


def hardware(authority, *, flags=2):
    slot = word(authority, 24)
    assert slot in (0, 1)
    top = word(authority, 1336)
    return words(1, 2, word(authority, 240 + 64 * slot), top, word(authority, 1352),
                 32, word(authority, 1304), 0, 0, top - 160, top - 168, flags, 0, 0)


def raw_for(authority, seed, name, *, rsp=None, rcx=0x8123456789abcdef, r11=0xfedcba9876543210):
    slot = word(authority, 24)
    assert slot in (0, 1)
    raw = bytearray(pattern(seed, name, 160))
    previous = authority[320 + 160 * slot:480 + 160 * slot]
    raw[120:160] = previous[120:160]
    put(raw, 96, rcx)
    put(raw, 32, r11)
    if rsp is not None:
        put(raw, 144, rsp)
    return bytes(raw)


class Suite:
    def __init__(self, seed):
        self.seed, self.rows, self.states, self.names = seed, [], {}, set()
        self.reuses = 0

    def add(self, name, entry, bodies, *, category, root_ids=None, lengths=None,
            bridge=0, result=None, slot=None, phase=None):
        name = 'pit-v2/' + name
        assert name not in self.names
        self.names.add(name)
        sizes = model.SIZES[entry]
        lengths = tuple(sizes if lengths is None else lengths)
        ids = tuple(root_ids or (name + '/root' + str(i) for i in range(len(sizes))))
        assert len(set(ids)) == len(ids) == len(sizes)
        roots, reused = [], []
        for rid, body, size, length in zip(ids, bodies, sizes, lengths, strict=True):
            body = bytes(body)
            assert len(body) >= size and 0 <= length <= size + 8
            if rid in self.states:
                saved = self.states[rid]
                assert body == saved or (len(body) == size and body == saved[:size]), (name, rid)
                assert len(saved) >= max(size, length)
                roots.append(saved)
                reused.append(rid)
                self.reuses += 1
            else:
                extent = max(size, length) + 16
                roots.append(body + pattern(self.seed, rid + '/tail', max(0, extent - len(body))))
        returned, after, info = model.predict(entry, tuple(roots), lengths, bridge=bridge)
        if result is not None:
            assert returned == result & MASK, (name, returned, result)
        a = after[model.AUTHORITY_INDEX[entry]]
        if slot is not None:
            assert word(a, 24) == slot, name
        if phase is not None:
            assert word(a, 56) == phase, name
        self.rows.append(dict(name=name, entry=entry, before=tuple(roots), lengths=lengths,
            bridge=bridge, root_ids=ids, reused=tuple(reused), category=category))
        self.states.update(zip(ids, after, strict=True))
        return after, info


def history(suite, index, *, blocked, kind, status_pointer, high):
    """Every retained authority/page is reused at the same native allocation."""
    prefix = f'pit-history/{index}'
    aid, pageid = prefix + '/authority', prefix + '/page'
    config = prior.configuration(parent_inc=(1 << 63) | index | 1, child_inc=MASK - index)
    frames = prior.initial_frames(suite.seed, prefix, config)
    a = suite.add(prefix + '/init', 'init', (config, frames, bytes(1408)),
        category='pit-continuous-history', root_ids=(prefix + '/config', prefix + '/frames', aid),
        result=0, slot=0, phase=0)[0][2]
    page = pattern(suite.seed, prefix + '/page-data', 4096)

    def pit(label, destination):
        nonlocal a
        incoming = raw_for(a, suite.seed, prefix + '/' + label,
                           rsp=TOP - (index * 29 + len(label)) % 4097)
        previous, serial = word(a, 24), word(a, 16)
        frame_untouched = a[320 + 160 * (previous ^ 1):480 + 160 * (previous ^ 1)]
        a, info = suite.add(prefix + '/' + label, 'pit_capture', (incoming, hardware(a), a),
            category='pit-continuous-history', root_ids=(prefix + '/' + label + '/raw',
                prefix + '/' + label + '/hw', aid), result=destination, slot=destination,
            phase=destination)[0][2], None
        assert a[320 + 160 * previous:480 + 160 * previous] == incoming
        assert a[320 + 160 * (previous ^ 1):480 + 160 * (previous ^ 1)] == frame_untouched
        assert word(a, 16) == serial + 1

    def call(label, nr, *, rdi=0, rsi=0, rdx=0, result_phase=None, result_slot=None):
        nonlocal a, page
        raw = prior.raw_for(a, nr, rdi=rdi, rsi=rsi, rdx=rdx)
        a = suite.add(prefix + '/' + label + '/capture', 'capture', (raw, prior.hardware(a), a),
            category='pit-continuous-history', root_ids=(prefix + '/' + label + '/raw',
                prefix + '/' + label + '/hw', aid), result=0, phase=6)[0][2]
        a, page = suite.add(prefix + '/' + label + '/dispatch', 'dispatch', (a, page),
            category='pit-continuous-history', root_ids=(aid, pageid), result=0,
            phase=result_phase, slot=result_slot)[0]

    # IRQ transitions save arbitrary GPR values before a real syscall capture.
    pit('first-parent-to-child', 1)
    pit('first-child-to-parent', 0)
    call('parent-noevent', high | 61, rdi=high | 0xffffffff, rsi=status_pointer,
         rdx=high | 1, result_phase=0, result_slot=0)
    assert word(a, 432) == 0
    if blocked:
        call('blocking-wait', high | 61, rdi=high | 0xffffffff, rsi=status_pointer,
             rdx=high, result_phase=1, result_slot=1)
        assert word(a, 232) == 3 and word(a, 40) == 1
        for n in range(3):
            pit(f'waiting-parent-stays-blocked-{n}', 1)
        assert word(a, 232) == 3 and word(a, 40) == 1
    else:
        pit('event-before-wait-switch', 1)
    call('child-identity', high | 39, result_phase=1, result_slot=1)
    assert word(a, 592) == word(config, 32)
    code = 0xfedcba9876543200 | (index * 17 & 255)
    call('child-exit', high | kind, rdi=code, result_phase=3, result_slot=1)
    refused_frame = raw_for(a, suite.seed, prefix + '/exiting-irq')
    before = a
    a = suite.add(prefix + '/irq-during-exit-refuses', 'pit_capture',
        (refused_frame, hardware(a), a), category='pit-continuous-history',
        root_ids=(prefix + '/exit-irq-raw', prefix + '/exit-irq-hw', aid), result=-5, phase=3)[0][2]
    assert a == before
    a = suite.add(prefix + '/cleanup', 'cleanup_finish', (prior.process_for(a), a),
        category='pit-continuous-history', root_ids=(prefix + '/process', aid),
        bridge=16, result=0, phase=4, slot=1)[0][1]
    a, page = suite.add(prefix + '/wake', 'wake', (a, page), category='pit-continuous-history',
        root_ids=(aid, pageid), result=0, phase=0, slot=0)[0]
    if not blocked:
        assert word(a, 296) == 4
        pit('zombie-never-runs', 0)
        call('reap', high | 61, rdi=high | word(config, 32), rsi=status_pointer,
             rdx=high, result_phase=0, result_slot=0)
    assert word(a, 296) == 5 and word(a, 656) == 3
    if status_pointer:
        assert page[256:260] == ((code & 255) << 8).to_bytes(4, 'little')
    for n in range(3):
        pit(f'reaped-never-runs-{n}', 0)
    call('second-wait-echild', high | 61, rdi=MASK, rsi=status_pointer, rdx=high | 1,
         result_phase=0, result_slot=0)
    assert word(a, 432) == (-10 & MASK)
    call('parent-exit', high | 231, rdi=0, result_phase=3, result_slot=0)
    a = suite.add(prefix + '/parent-cleanup', 'cleanup_finish', (prior.process_for(a), a),
        category='pit-continuous-history', root_ids=(prefix + '/parent-process', aid),
        bridge=16, result=0, phase=2, slot=2)[0][1]
    assert word(a, 32) == 0
    # Invalid phase must be rejected before any access depending on slot 0/1.
    a = suite.add(prefix + '/stopped-irq-refuses', 'pit_capture',
        (refused_frame, bytes(112), a), category='pit-continuous-history',
        root_ids=(prefix + '/stop-raw', prefix + '/stop-hw', aid), result=-5)[0][2]


def campaign(seed, *, include_original=True):
    assert isinstance(seed, bytes) and len(seed) == 32
    suite = Suite(seed)
    settled = {slot: prior.modeled_state(seed, slot=slot) for slot in (0, 1)}
    for slot, a in settled.items():
        raw, hw = raw_for(a, seed, f'pit-base-{slot}'), hardware(a)
        suite.add(f'switch/{slot}', 'pit_capture', (raw, hw, a), category='pit-valid-switch',
                  result=slot ^ 1, slot=slot ^ 1, phase=slot ^ 1)
        for rsp in (TOP - 4096, TOP - 4095, TOP - 17, TOP - 16, TOP - 15, TOP - 1, TOP):
            suite.add(f'rsp/{slot}/{rsp}', 'pit_capture', (change(raw, 144, rsp), hw, a),
                      category='pit-valid-unaligned-rsp', result=slot ^ 1)
        for value in (0, 1, 0xffffffff, 1 << 32, 1 << 63, MASK):
            for at in (32, 96):
                suite.add(f'live-rcx-r11/{slot}/{at}/{value}', 'pit_capture',
                    (change(raw, at, value), hw, a), category='pit-live-rcx-r11', result=slot ^ 1)
        for serial in (1, 2, (1 << 32) - 1, 1 << 32, 1 << 63, MASK - 1, MASK):
            state = change(a, 16, serial)
            suite.add(f'serial/{slot}/{serial}', 'pit_capture', (raw, hw, state),
                category='pit-serial-boundary', result=-75 if serial == MASK else slot ^ 1)
        for byte in range(160):
            suite.add(f'frame-byte/{slot}/{byte}', 'pit_capture', (toggle(raw, byte), hw, a),
                      category='pit-complete-frame')
        for byte in range(112):
            suite.add(f'hardware-byte/{slot}/{byte}', 'pit_capture', (raw, toggle(hw, byte), a),
                      category='pit-complete-hardware')
        for byte in range(1408):
            suite.add(f'authority-byte/{slot}/{byte}', 'pit_capture', (raw, hw, toggle(a, byte)),
                      category='pit-complete-authority')
        for at in (120, 128, 136, 144, 152):
            for value in (0, 1, MASK, 1 << 32, 1 << 63):
                suite.add(f'frame-word/{slot}/{at}/{value}', 'pit_capture',
                    (change(raw, at, value), hw, a), category='pit-frame-boundaries')
        for flags in (2, 3, 6, 1 << 63 | 2, 0xfffffffffffff9ff, 0, 0x202, 0x402, MASK):
            suite.add(f'flags/{slot}/{flags}', 'pit_capture', (raw, hardware(a, flags=flags), a),
                      category='pit-kernel-flags')
        for at in (72, 80):
            for value in (word(a, 1320) - 160, word(a, 1320) - 224, word(a, 1336) - 224,
                          word(a, 1336) - 160, word(a, 1336) - 168, 0, MASK):
                suite.add(f'entry-geometry/{slot}/{at}/{value}', 'pit_capture',
                    (raw, change(hw, at, value), a), category='pit-direct-callback-geometry')
        suite.add(f'syscall-kind/{slot}', 'pit_capture', (raw, prior.hardware(a), a),
                  category='pit-refusal-precedence', result=-5)
        suite.add(f'overflow-before-hardware/{slot}', 'pit_capture',
            (bytes(160), bytes(112), change(a, 16, MASK)), category='pit-refusal-precedence', result=-75)
        suite.add(f'authority-before-overflow/{slot}', 'pit_capture',
            (bytes(160), bytes(112), toggle(change(a, 16, MASK), 0)),
            category='pit-refusal-precedence', result=-5)

    for phase in ('captured', 'delegated', 'exiting', 'published', 'stopped'):
        for armed in (False, True):
            a = prior.modeled_state(seed, slot=1, phase=phase, armed=armed)
            suite.add(f'phase/{phase}/{armed}', 'pit_capture',
                (raw_for(settled[0], seed, phase), hardware(settled[0]), a),
                category='pit-nonsettled-refusal', result=-5)
    blocked = prior.modeled_state(seed, slot=1, armed=True)
    for label, a, result in [('blocked-parent', blocked, 1),
            ('reaped-child', prior.modeled_state(seed, slot=1, phase='reaped'), 0)]:
        suite.add(label, 'pit_capture', (raw_for(a, seed, label), hardware(a), a),
                  category='pit-only-runnable', result=result, slot=result, phase=result)

    raw, hw, a = raw_for(settled[0], seed, 'shape'), hardware(settled[0]), settled[0]
    for root, size in enumerate(model.SIZES['pit_capture']):
        for length in (0, 1, size - 1, size + 1, size + 8):
            lengths = list(model.SIZES['pit_capture'])
            lengths[root] = length
            suite.add(f'shape/{root}/{length}', 'pit_capture', (raw, hw, a), lengths=lengths,
                      category='pit-fully-allocated-shape', result=-22)
    suite.add('shape/all', 'pit_capture', (bytes(160), bytes(112), bytes(1408)), lengths=(0, 0, 0),
              category='pit-fully-allocated-shape', result=-22)
    for kind in (60, 231):
        for blocked in (False, True):
            for pointer in (0, STATUS):
                for high in (0, 0xffffffff00000000):
                    index = sum(row['name'].endswith('/init') for row in suite.rows)
                    history(suite, index, blocked=blocked, kind=kind, status_pointer=pointer, high=high)

    old_rows, old_design = prior.campaign(seed) if include_original else ([], None)
    rows = old_rows + suite.rows
    assert len({row['name'] for row in rows}) == len(rows)
    counts = Counter(row['entry'] for row in rows)
    categories = Counter(row['category'] for row in rows)
    return rows, dict(planned_calls=len(rows), original_regression_calls=len(old_rows),
        pit_increment_calls=len(suite.rows), planned_root_reuses=sum(len(row['reused']) for row in rows),
        by_entry=dict(sorted(counts.items())), by_category=dict(sorted(categories.items())),
        original_campaign=old_design, actual_subject_calls=0, actual_guest_executions=0,
        direct_irq_callback_entry_rsp_is_top_minus_168=True,
        supplied_hardware_records_are_model_data=True)
