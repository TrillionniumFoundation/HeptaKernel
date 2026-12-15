#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic legal-allocation cases; all authority/hardware rows are data."""
from __future__ import annotations
from collections import Counter
import default_task_authority_oracle as model

MASK, CODE, TOP, STATUS = model.MASK, model.CODE, model.STACK_TOP, model.STATUS
word, words, change, toggle, pattern = model.word, model.words, model.change, model.toggle, model.pattern
SIZES, AUTHORITY_INDEX = model.SIZES, model.AUTHORITY_INDEX
HIGH = (0, 1 << 32, 1 << 63, 0xffffffff00000000)
EXPECTED_CALLS = 7827
EXPECTED_REUSES = 2592
EXPECTED_ENTRIES = dict(init=2250, capture=1032, dispatch=759,
    cleanup_finish=891, wake=728, selected_frame=1806, legacy_finish=361)
EXPECTED_CATEGORIES = {
    'actual-root-history': 1536, 'full64-raw-low32-number': 112,
    'valid-user-stack-range': 14, 'full64-serial': 14, 'complete-raw-frame': 320,
    'complete-hardware-record': 224, 'kernel-flags-data': 18, 'refusal-precedence': 10,
    'complete-authority-validation': 1408, 'phase-separation': 42,
    'complete-152-nonrax': 304, 'full64-legacy-result': 20, 'u32-bridge-zero-extension': 16,
    'all-low8-and-full64-exit': 1280, 'complete-process-record': 32,
    'cleanup-needs-original-16': 8, 'full64-incarnation': 128,
    'complete-configuration': 224, 'complete-initial-frames': 320,
    'whole-initial-empty-root': 1408, 'virtual-interval-end-and-alignment': 45,
    'pairwise-disjoint-virtual-roots': 36, 'physical-backing-is-independent-scalar': 8,
    'adjacent-not-overlapping': 1, 'raw-wait-original-provider-order': 192,
    'scope-after-provider-private-writes': 20, 'wake-refusal-no-fake-return': 5,
    'fully-allocated-shape': 82,
}

def configuration(*, parent=17, child=29, parent_inc=0x100000001,
                  child_inc=0x8000000000000001):
    return words(
        model.CONFIG_MAGIC, 1, parent, parent_inc, child, child_inc, 0x1000, 0x2000,
        TOP, TOP, CODE + 0x40, CODE + 0x80, model.DATA, STATUS, CODE, CODE + 4096,
        0x100000, 0x110000, 0x130000, 0x150000,
        0x200000, 0x240000, 0x240000, 0x280000, 0x280000, 0x284000,
        0x150020, 32, 0x300000, 0x600000, 1, 0)

def frame(seed, name, *, rip=CODE + 0x40, rsp=TOP - 13, nr=39,
          rdi=0, rsi=0, rdx=0, r10=0, flags=514, syscall=True):
    raw = bytearray(pattern(seed, name, 160))
    for at, value in ((40, r10), (72, rdi), (80, rsi), (88, rdx), (112, nr),
                      (120, rip), (128, 67), (136, flags), (144, rsp), (152, 59)):
        model.put(raw, at, value)
    if syscall:
        model.put(raw, 32, flags)
        model.put(raw, 96, rip)
    return bytes(raw)

def initial_frames(seed, name='initial', config=None):
    c = configuration() if config is None else config
    return (frame(seed, name + '/parent', rip=word(c, 80), syscall=False)
            + frame(seed, name + '/child', rip=word(c, 88), rsp=TOP - 511, syscall=False))

def hardware(a, *, flags=2):
    slot = word(a, 24)
    return words(1, 1, word(a, 240 + slot * 64), word(a, 1336), word(a, 1352),
                 32, word(a, 1304), 0, 0, word(a, 1320) - 160,
                 word(a, 1320) - 224, flags, 0, 0)

def raw_for(a, nr, *, rdi=0, rsi=0, rdx=0, r10=0, rsp=None):
    slot = word(a, 24)
    out = bytearray(a[320 + slot * 160:480 + slot * 160])
    for at, value in ((40, r10), (72, rdi), (80, rsi), (88, rdx), (112, nr)):
        model.put(out, at, value)
    if rsp is not None:
        model.put(out, 144, rsp)
    model.put(out, 32, word(out, 136))
    model.put(out, 96, word(out, 120))
    return bytes(out)

def process_for(a):
    slot = word(a, 24)
    return words(1, word(a, 392 + slot * 160) & 255,
                 word(a, 432 + slot * 160) & 0xffffffff, 0)

def model_step(entry, bodies, *, bridge=0):
    code, after, info = model.predict(entry, tuple(bodies), bridge=bridge)
    assert code == 0, (entry, code)
    return after, info

def modeled_state(seed, *, slot=0, phase='settled', code=0xa5, nr=60, armed=False):
    """Make supplied fixture data. These setup calls are Python only."""
    c = configuration()
    a = model.initialize(c, initial_frames(seed, config=c))
    page = pattern(seed, 'modeled-page', 4096)
    if slot or armed:
        raw = raw_for(a, 61 if armed else 24, rdi=MASK, rsi=STATUS, rdx=0)
        a = model_step('capture', (raw, hardware(a), a))[0][2]
        a, page = model_step('dispatch', (a, page))[0]
        assert word(a, 24) == 1
    if phase == 'settled':
        return a
    assert phase in ('captured', 'delegated', 'exiting', 'published', 'reaped', 'stopped')
    number = 999 if phase == 'delegated' else (39 if phase == 'captured' else nr)
    if phase in ('exiting', 'published', 'reaped', 'stopped'):
        assert word(a, 24) == 1
    raw = raw_for(a, number, rdi=code)
    a = model_step('capture', (raw, hardware(a), a))[0][2]
    if phase == 'captured':
        return a
    a, page = model_step('dispatch', (a, page))[0]
    if phase in ('delegated', 'exiting'):
        return a
    a = model_step('cleanup_finish', (process_for(a), a), bridge=16)[0][1]
    if phase == 'published':
        return a
    a, page = model_step('wake', (a, page))[0]
    if word(a, 296) != 5:
        raw = raw_for(a, 61, rdi=MASK, rsi=STATUS, rdx=0)
        a = model_step('capture', (raw, hardware(a), a))[0][2]
        a, page = model_step('dispatch', (a, page))[0]
    if phase == 'reaped':
        return a
    raw = raw_for(a, 231, rdi=0)
    a = model_step('capture', (raw, hardware(a), a))[0][2]
    a, page = model_step('dispatch', (a, page))[0]
    a = model_step('cleanup_finish', (process_for(a), a), bridge=16)[0][1]
    return a

class Suite:
    def __init__(self, seed):
        self.seed = seed
        self.rows = []
        self.names = set()
        self.states = {}
        self.reuses = 0

    def add(self, name, entry, bodies, *, category, lengths=None, bridge=0,
            root_ids=None, result=None, action=None, slot=None, rax=None):
        assert name not in self.names
        self.names.add(name)
        sizes = SIZES[entry]
        lengths = tuple(sizes if lengths is None else lengths)
        ids = tuple(root_ids or (name + '/root' + str(i) for i in range(len(sizes))))
        assert len(ids) == len(set(ids)) == len(sizes)
        roots, reused = [], []
        for root_id, body, size, length in zip(ids, bodies, sizes, lengths, strict=True):
            body = bytes(body)
            assert len(body) >= size and 0 <= length <= size + 8
            if root_id in self.states:
                previous = self.states[root_id]
                assert body == previous or (len(body) == size and body == previous[:size]), (name, root_id)
                assert len(previous) >= max(size, length)
                roots.append(previous)
                reused.append(root_id)
                self.reuses += 1
            else:
                assert len(body) in (size, size + 16)
                extent = max(size, length) + 16
                roots.append(body + pattern(self.seed, root_id + '/tail', max(0, extent - len(body))))
        returned, after, info = model.predict(entry, tuple(roots), lengths, bridge=bridge)
        if result is not None:
            assert returned == result & MASK, (name, 'literal result', returned, result)
        a = after[AUTHORITY_INDEX[entry]][:1408]
        if action is not None:
            assert word(a, 56) == action, (name, 'literal action')
        if slot is not None:
            assert word(a, 24) == slot, (name, 'literal selected slot')
        if rax is not None:
            assert slot in (0, 1) and word(a, 432 + slot * 160) == rax & MASK, (name, 'literal syscall RAX')
        row = dict(name=name, entry=entry, before=tuple(roots), lengths=lengths,
                   bridge=bridge, root_ids=ids, reused=tuple(reused), category=category)
        self.rows.append(row)
        for root_id, payload in zip(ids, after, strict=True):
            self.states[root_id] = payload
        return after, info

def history(suite, index, *, kind, code, blocked, status_pointer, high):
    prefix = f'history/{index}'
    aid, pageid = prefix + '/authority', prefix + '/page'
    c = configuration(parent_inc=(1 << 63) | index | 1, child_inc=MASK - index)
    frames = initial_frames(suite.seed, prefix, c)
    a = suite.add(prefix + '/init', 'init', (c, frames, bytes(1408)),
        category='actual-root-history', root_ids=(prefix + '/config', prefix + '/frames', aid),
        result=0, action=0, slot=0)[0][2]
    page = pattern(suite.seed, prefix + '/page-body', 4096)

    def select(label, expected_slot=None, error=None):
        nonlocal a
        want = error if error is not None else word(a, 1280) + 320 + expected_slot * 160
        a = suite.add(prefix + '/' + label, 'selected_frame', (a,),
            category='actual-root-history', root_ids=(aid,), result=want)[0][0]

    def call(label, nr, *, rdi=0, rsi=0, rdx=0, r10=0, want_action=None, want_slot=None, want_rax=None):
        nonlocal a, page
        raw = raw_for(a, nr, rdi=rdi, rsi=rsi, rdx=rdx, r10=r10,
                      rsp=TOP - 1 - ((index * 17) % 4096))
        a = suite.add(prefix + '/' + label + '/capture', 'capture', (raw, hardware(a), a),
            category='actual-root-history', root_ids=(prefix + '/' + label + '/raw',
            prefix + '/' + label + '/hardware', aid), result=0, action=6)[0][2]
        a, page = suite.add(prefix + '/' + label + '/dispatch', 'dispatch', (a, page),
            category='actual-root-history', root_ids=(aid, pageid), result=0,
            action=want_action, slot=want_slot, rax=want_rax)[0]

    select('initial-frame', 0)
    call('noevent', high | 61, rdi=high | 0xffffffff, rsi=status_pointer, rdx=high | 1,
         want_action=0, want_slot=0, want_rax=0)
    call('block-or-yield', high | (61 if blocked else 24),
         rdi=MASK, rsi=status_pointer, rdx=high, want_action=1, want_slot=1)
    assert word(a, 232) == (3 if blocked else 2)
    if blocked:
        assert word(a, 432) == (high | 61) and word(a, 40) == 1
    select('child-frame', 1)
    call('child-id', high | 39, want_action=1, want_slot=1, want_rax=word(c, 32))
    call('child-exit-begin', high | kind, rdi=code, want_action=3, want_slot=1)
    assert word(a, 296) == 7 and not (word(a, 32) & 2) and word(a, 720) == 1
    select('exiting-not-returnable', error=-11)
    process = process_for(a)
    a = suite.add(prefix + '/bridge18-refusal', 'cleanup_finish', (process, a),
        category='actual-root-history', root_ids=(prefix + '/process', aid),
        bridge=18, result=-5, action=3)[0][1]
    a = suite.add(prefix + '/cleanup-finish', 'cleanup_finish', (process, a),
        category='actual-root-history', root_ids=(prefix + '/process', aid),
        bridge=16, result=0, action=4, slot=1)[0][1]
    assert word(a, 296) == 4 and word(a, 720) == 2 and word(a, 728) == ((code & 255) << 8)
    select('published-not-returnable', error=-11)
    a, page = suite.add(prefix + '/wake', 'wake', (a, page),
        category='actual-root-history', root_ids=(aid, pageid),
        result=0, action=0, slot=0, rax=word(c, 32) if blocked else 0)[0]
    select('parent-frame', 0)
    if not blocked:
        assert word(a, 296) == 4
        call('reap', high | 61, rdi=high | word(c, 32), rsi=status_pointer,
             rdx=high, want_action=0, want_slot=0, want_rax=word(c, 32))
    assert word(a, 296) == 5 and (word(a, 656), word(a, 736), word(a, 744)) == (3, 2, 3)
    if status_pointer:
        assert page[256:260] == ((code & 255) << 8).to_bytes(4, 'little')
    call('repeated-echild', high | 61, rdi=MASK, rsi=status_pointer,
         rdx=high | 1, want_action=0, want_slot=0, want_rax=-10)
    call('parent-exit-begin', high | 231, rdi=MASK, want_action=3, want_slot=0)
    a = suite.add(prefix + '/parent-cleanup', 'cleanup_finish', (process_for(a), a),
        category='actual-root-history', root_ids=(prefix + '/parent-process', aid),
        bridge=16, result=0, action=2, slot=2)[0][1]
    select('stopped-not-returnable', error=-11)
    assert word(a, 232) == 6 and word(a, 32) == 0

def campaign(seed):
    assert isinstance(seed, bytes) and len(seed) == 32
    s = Suite(seed)
    page = pattern(seed, 'ordinary-page', 4096)
    c = configuration()
    f = initial_frames(seed)
    settled = modeled_state(seed)
    child = modeled_state(seed, slot=1)
    delegated = {slot: modeled_state(seed, slot=slot, phase='delegated') for slot in (0, 1)}
    exiting = modeled_state(seed, slot=1, phase='exiting')
    published = modeled_state(seed, slot=1, phase='published')
    reaped = modeled_state(seed, slot=1, phase='reaped')
    captured = modeled_state(seed, phase='captured')

    for kind in (60, 231):
        for code in (0, 1, 7, 127, 128, 255, 0x100000001, MASK):
            for blocked in (False, True):
                for pointer in (0, STATUS):
                    index = sum(row['name'].endswith('/init') and row['category'] == 'actual-root-history' for row in s.rows)
                    history(s, index, kind=kind, code=code, blocked=blocked,
                            status_pointer=pointer, high=HIGH[index % 4])

    for slot, a in ((0, settled), (1, child)):
        for hi in HIGH:
            for nr in (0, 1, 9, 24, 39, 59, 60, 61, 110, 158, 186, 231, 322, 0xffffffff):
                raw = raw_for(a, hi | nr, rdi=MASK, rdx=hi | 1)
                state = model_step('capture', (raw, hardware(a), a))[0][2]
                s.add(f'number/{slot}/{hi}/{nr}', 'dispatch', (state, page), category='full64-raw-low32-number', result=0)
        for rsp in (TOP - 4096, TOP - 4095, TOP - 17, TOP - 16, TOP - 15, TOP - 1, TOP):
            raw = raw_for(a, 39, rsp=rsp)
            s.add(f'user-rsp/{slot}/{rsp}', 'capture', (raw, hardware(a), a),
                  category='valid-user-stack-range', result=0, action=6, slot=slot)
        for serial in (1, 2, (1 << 32) - 1, 1 << 32, 1 << 63, MASK - 1, MASK):
            state = change(a, 16, serial)
            raw = raw_for(state, 39)
            s.add(f'serial/{slot}/{serial}', 'capture', (raw, hardware(state), state),
                  category='full64-serial', result=-75 if serial == MASK else 0)
        for byte in range(160):
            raw = toggle(raw_for(a, 39), byte)
            s.add(f'raw-byte/{slot}/{byte}', 'capture', (raw, hardware(a), a), category='complete-raw-frame')
        for byte in range(112):
            h = toggle(hardware(a), byte)
            s.add(f'hardware-byte/{slot}/{byte}', 'capture', (raw_for(a, 39), h, a),
                  category='complete-hardware-record')
        for flags in (2, 3, 6, 0x8000000000000002, 0xfffffffffffff9ff, 0, 0x202, 0x402, MASK):
            s.add(f'kernel-flags/{slot}/{flags}', 'capture',
                  (raw_for(a, 39), hardware(a, flags=flags), a), category='kernel-flags-data')
        bad = change(a, 16, MASK)
        s.add(f'precedence/serial-before-hardware/{slot}', 'capture',
              (toggle(raw_for(a, 39), 128), bytes(112), bad), category='refusal-precedence', result=-75)

    for byte in range(1408):
        s.add(f'authority-byte/{byte}', 'selected_frame', (toggle(settled, byte),),
              category='complete-authority-validation')
    phases = dict(settled=settled, captured=captured, delegated=delegated[0], exiting=exiting,
                  published=published, reaped=reaped, stopped=modeled_state(seed, slot=1, phase='stopped'))
    for label, a in phases.items():
        bases = {
            'capture': (raw_for(settled, 39), hardware(settled), a),
            'dispatch': (a, page), 'cleanup_finish': (words(1, 0xa5, 60, 0), a),
            'wake': (a, page), 'selected_frame': (a,),
            'legacy_finish': (delegated[0][320:480], a)}
        for entry, bodies in bases.items():
            s.add(f'phase/{label}/{entry}', entry, bodies, bridge=16 if entry == 'cleanup_finish' else 0,
                  category='phase-separation')

    for slot, a in delegated.items():
        raw = a[320 + 160 * slot:480 + 160 * slot]
        for byte in tuple(range(112)) + tuple(range(120, 160)):
            s.add(f'legacy-nonrax/{slot}/{byte}', 'legacy_finish', (toggle(raw, byte), a),
                  category='complete-152-nonrax', result=-5)
        for value in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 1 << 32,
                      1 << 63, MASK - 127, MASK - 21, MASK):
            s.add(f'legacy-rax/{slot}/{value}', 'legacy_finish', (change(raw, 112, value), a),
                  category='full64-legacy-result', result=0, action=slot, slot=slot, rax=value)
        for bridge in (1, 16, 18, 127, 128, 0x7fffffff, 0x80000000, 0xffffffff):
            s.add(f'legacy-bridge/{slot}/{bridge}', 'legacy_finish', (toggle(raw, 0), a),
                  bridge=bridge, category='u32-bridge-zero-extension', result=bridge)
        s.add(f'legacy/phase-before-bridge/{slot}', 'legacy_finish',
              (raw, change(a, 56, 6)), bridge=0x80000000, category='refusal-precedence', result=-5)

    for kind in (60, 231):
        for code in tuple(range(256)) + tuple((1 << bit) | 0xa5 for bit in range(64)):
            label = f'exit-code/{kind}/{code}'
            # Duplicate low-bit witnesses intentionally get distinct case names.
            label += '/' + str(len(s.rows))
            a = modeled_state(seed, slot=1, phase='exiting', code=code, nr=kind, armed=True)
            aid, pid = label + '/authority', label + '/process'
            a = s.add(label + '/cleanup', 'cleanup_finish', (process_for(a), a), bridge=16,
                root_ids=(pid, aid), category='all-low8-and-full64-exit', result=0, action=4)[0][1]
            a, after_page = s.add(label + '/wake', 'wake', (a, page),
                root_ids=(aid, label + '/page'), category='all-low8-and-full64-exit',
                result=0, action=0, slot=0, rax=29)[0]
            assert after_page[256:260] == ((code & 255) << 8).to_bytes(4, 'little')
            assert word(a, 728) == ((code & 255) << 8) and word(a, 296) == 5
    for byte in range(32):
        s.add(f'cleanup-byte/{byte}', 'cleanup_finish', (toggle(process_for(exiting), byte), exiting),
              bridge=16, category='complete-process-record', result=-5)
    for bridge in (0, 1, 15, 17, 18, 0x7fffffff, 0x80000000, 0xffffffff):
        s.add(f'cleanup-bridge/{bridge}', 'cleanup_finish', (process_for(exiting), exiting),
              bridge=bridge, category='cleanup-needs-original-16', result=-5)

    for bit in range(64):
        for which in ('parent', 'child'):
            cfg = configuration(parent_inc=(1 << bit) if which == 'parent' else 1,
                                child_inc=(1 << bit) if which == 'child' else MASK)
            s.add(f'incarnation/{which}/{bit}', 'init', (cfg, initial_frames(seed, config=cfg), bytes(1408)),
                  category='full64-incarnation', result=0)
    for at in range(0, 256, 8):
        for value in (0, 1, MASK, 1 << 32, 1 << 63, (word(c, at) - 1) & MASK, (word(c, at) + 1) & MASK):
            cfg = change(c, at, value)
            s.add(f'config-word/{at}/{value}/{len(s.rows)}', 'init', (cfg, f, bytes(1408)),
                  category='complete-configuration')
    for byte in range(320):
        s.add(f'initial-frame/{byte}', 'init', (c, toggle(f, byte), bytes(1408)),
              category='complete-initial-frames')
    for byte in range(1408):
        s.add(f'init-nonempty/{byte}', 'init', (c, f, toggle(bytes(1408), byte)),
              category='whole-initial-empty-root', result=-5)

    def region(cfg, index, start):
        at = 128 + model.REGION_OFFSETS[index]
        cfg = change(cfg, at, start)
        if index in (4, 5, 6):
            cfg = change(cfg, at + 8, (start + model.REGION_SIZES[index]) & MASK)
        return cfg
    for index, size in enumerate(model.REGION_SIZES):
        highest = (model.LIMIT - size) & ~15
        for start in (highest, highest + 16, 4096, 4080, MASK & ~15):
            cfg = region(c, index, start)
            s.add(f'region-boundary/{index}/{start}', 'init', (cfg, f, bytes(1408)),
                  category='virtual-interval-end-and-alignment')
        for other in range(index + 1, len(model.REGION_SIZES)):
            cfg = region(c, index, word(c, 128 + model.REGION_OFFSETS[other]))
            s.add(f'region-overlap/{index}/{other}', 'init', (cfg, f, bytes(1408)),
                  category='pairwise-disjoint-virtual-roots', result=-5)
    for physical in (4096, model.LIMIT - 4096, word(c, 128), word(c, 136), 0, 4095, model.LIMIT, MASK):
        cfg = change(c, 232, physical)
        s.add(f'physical-declaration/{physical}', 'init', (cfg, f, bytes(1408)),
              category='physical-backing-is-independent-scalar')
    assert word(c, 168) == word(c, 176) and word(c, 184) == word(c, 192)
    s.add('adjacent-three-stacks', 'init', (c, f, bytes(1408)), category='adjacent-not-overlapping', result=0)

    for hi in HIGH:
        for pid in (0xffffffff, 29, 31, 0, 0x80000000, 0xfffffffe):
            for option in (0, 1, 2, 4, 8, 0x1000000, 0x20000000, 0xe000000b):
                raw = raw_for(settled, hi | 61, rdi=hi | pid, rsi=STATUS, rdx=hi | option)
                a = model_step('capture', (raw, hardware(settled), settled))[0][2]
                s.add(f'wait-raw/{hi}/{pid}/{option}', 'dispatch', (a, page),
                      category='raw-wait-original-provider-order', result=0)
    for pointer in (0, STATUS, STATUS + 1, 1 << 63, MASK):
        for usage in (0, 1, 1 << 32, MASK):
            raw = raw_for(settled, 61, rdi=MASK, rsi=pointer, rdx=1, r10=usage)
            a = model_step('capture', (raw, hardware(settled), settled))[0][2]
            s.add(f'wait-copyout-scope/{pointer}/{usage}', 'dispatch', (a, page),
                  category='scope-after-provider-private-writes', result=0)
    armed = modeled_state(seed, slot=1, phase='published', armed=True)
    for pid, option, usage in ((0x80000000, 4, 0), (0x80000000, 0, 0), (0, 0, 0), (MASK, 2, 0), (MASK, 0, 1)):
        a = change(change(change(armed, 392, pid), 408, option), 360, usage)
        s.add(f'wake-refusal/{pid}/{option}/{usage}', 'wake', (a, page),
              category='wake-refusal-no-fake-return')

    valid = {
        'init': (c, f, bytes(1408)),
        'capture': (raw_for(settled, 39), hardware(settled), settled),
        'dispatch': (captured, page),
        'cleanup_finish': (process_for(exiting), exiting),
        'wake': (published, page),
        'selected_frame': (settled,),
        'legacy_finish': (delegated[0][320:480], delegated[0]),
    }
    for entry, bodies in valid.items():
        for root, size in enumerate(SIZES[entry]):
            for length in (0, 1, size - 1, size + 1, size + 8):
                lengths = list(SIZES[entry])
                lengths[root] = length
                s.add(f'shape/{entry}/{root}/{length}', entry, bodies, lengths=lengths,
                      bridge=16 if entry == 'cleanup_finish' else 0,
                      category='fully-allocated-shape', result=-22)
        s.add(f'shape/{entry}/all', entry, tuple(pattern(seed, 'bad-' + entry + str(i), n)
              for i, n in enumerate(SIZES[entry])), lengths=tuple(0 for _ in SIZES[entry]),
              category='fully-allocated-shape', result=-22)
        if entry != 'init':
            bad = list(bodies)
            bad[AUTHORITY_INDEX[entry]] = toggle(bad[AUTHORITY_INDEX[entry]], 0)
            s.add(f'authority-before-operation/{entry}', entry, tuple(bad),
                  bridge=0xffffffff if entry in ('cleanup_finish', 'legacy_finish') else 0,
                  category='refusal-precedence', result=-5)
    assert set(row['entry'] for row in s.rows) == set(SIZES)
    assert len(s.rows) == EXPECTED_CALLS and s.reuses == EXPECTED_REUSES
    assert Counter(row['entry'] for row in s.rows) == EXPECTED_ENTRIES
    assert Counter(row['category'] for row in s.rows) == EXPECTED_CATEGORIES
    return s.rows, dict(planned_calls=len(s.rows), planned_root_reuses=s.reuses,
        by_entry=dict(sorted(Counter(row['entry'] for row in s.rows).items())),
        by_category=dict(sorted(Counter(row['category'] for row in s.rows).items())),
        actual_subject_calls=0, actual_guest_executions=0, all_declared_lengths_fully_allocated=True,
        input_hardware_and_cleanup_records_are_model_data=True)
