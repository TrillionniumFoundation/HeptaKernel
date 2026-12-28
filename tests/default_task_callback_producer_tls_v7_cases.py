# SPDX-License-Identifier: GPL-2.0-only
"""Boundary, whole-root mutation and real-allocation continuation cases."""
from __future__ import annotations
import hashlib
import default_task_callback_producer_tls_v7_oracle as m


def fixtures(seed):
    old = m.v6
    for slot in (0, 1):
        for number, option in ((0, 0), (158, 4097), (158, 4098), (158, 4099), (159, 4097),
                               ((0xffffffff << 32) | 158, (1 << 32) | 4098)):
            label = f'{slot}-{number}-{option}'
            roots = old.syscall_fixture(old.fixture(seed, label, slot), number, arg0=option)
            for action in ('capture', 'dispatch'):
                status, roots = old.whole(action, roots)
                assert status == 0, (label, action, status)
            for result in (0, 158, 1 << 32, m.MASK):
                ready = old.receipt_fixture(roots, result=result)
                yield label + f'-rax-{result}', ready
    # Preserve original wait/exit models, including child wake, parent halt and
    # partially published original cleanup/wake failures.
    import default_task_callback_route_tls_v6_cases as prior_cases
    for row in prior_cases.cases(seed):
        if row['operation'] == 'complete' and row['family'] in ('wait-exit-history', 'partial-failure'):
            a = row['before'][3]
            if m.word(a, 24) in (0, 1) and m.word(a, 56) == 3:
                yield 'original-' + row['name'], row['before']


def cases(seed=b'HeptaKernel-callback-producer-v7-20261228'):
    rows, bases = [], {}
    def add(name, op, before, lengths=None, previous=None):
        before = tuple(before)
        lengths = tuple(m.SIZES[op] if lengths is None else lengths)
        assert all(len(raw) >= length for raw, length in zip(before, lengths, strict=True))
        rows.append(dict(name=name, operation=op, before=before, lengths=lengths, previous=previous))
        return m.whole(op, before, lengths)[1]
    for label, roots in fixtures(seed):
        inp = m.envelope(roots, transport_tail=hashlib.shake_256(label.encode()).digest(64)
                         if m.word(roots[12], 40) == 0 else None)
        a = roots[3][:1408]
        receipt = hashlib.shake_256(b'receipt' + label.encode()).digest(272)
        work = roots[4][:4096] + receipt
        producer = (inp + bytes(range(16)), a + bytes(range(16)), receipt)
        composed = (producer[0], producer[1], work)
        add('produce-' + label, 'produce', producer)
        output = add('complete-' + label, 'complete', composed)
        add('duplicate-' + label, 'complete', output, previous='complete-' + label)
        mode = 'handled' if m.word(roots[12], 40) == 0 else 'exit' if m.word(a, 56) == 3 else 'delegate'
        bases.setdefault(mode, (producer, composed))
    assert set(bases) == {'handled', 'delegate', 'exit'}
    for mode, (producer, composed) in bases.items():
        for op, base in (('produce', producer), ('complete', composed)):
            # Every byte of observed material and every authority word is changed
            # separately; each complete before/after root is compared.
            for at in range(320):
                raw = bytearray(base[0]); raw[at] ^= 1
                add(f'{mode}-{op}-input-byte-{at}', op, (bytes(raw), *base[1:]))
            for at in range(0, 1408, 8):
                add(f'{mode}-{op}-authority-word-{at}', op,
                    (base[0], m.put(base[1], at, m.word(base[1], at) ^ (1 << 63)), base[2]))
            for index, wanted in enumerate(m.SIZES[op]):
                for length in (0, 1, wanted - 1, wanted + 1, wanted + 16):
                    lengths = list(m.SIZES[op]); lengths[index] = length
                    add(f'{mode}-{op}-length-{index}-{length}', op, base, lengths)
            for value in (2, 16, 1 << 32, 1 << 63, m.MASK, -5 & m.MASK, -22 & m.MASK):
                add(f'{mode}-{op}-tls-{value}', op, (m.put(base[0], 16, value), *base[1:]))
            for at in (24, 32, 40, 48, 56, 264, 272, 280, 288, 296, 304, 312):
                for value in (0, 1, 3, 16, 1 << 32, m.UNCALLED, m.MASK):
                    add(f'{mode}-{op}-wide-{at}-{value}', op, (m.put(base[0], at, value), *base[1:]))
        # Standalone produce may overwrite a previous result under exclusive
        # ownership; errors must preserve that old receipt byte for byte.
        name = mode + '-same-receipt-first'
        after = add(name, 'produce', producer)
        next_name = mode + '-same-receipt-repeat'
        after = add(next_name, 'produce', after, previous=name)
        bad = (m.put(after[0], 8, 99), *after[1:])
        add(mode + '-same-receipt-refusal', 'produce', bad, previous=next_name)
    for op, base in (('produce', bases['delegate'][0]), ('complete', bases['delegate'][1])):
        for error in (1, 16, 1 << 32, 1 << 63, -5 & m.MASK, -71 & m.MASK, m.UNCALLED):
            source = base[0]
            for at, value in ((40, error), (272, 1), (288, error), (296, m.UNCALLED),
                              (304, m.UNCALLED), (312, error)):
                source = m.put(source, at, value)
            add(f'{op}-begin-refusal-{error}', op, (source, *base[1:]))
            # Stale capture must win over a nonzero provider result.
            source = m.put(source, 24, m.word(source, 24) + 1)
            add(f'{op}-capture-before-provider-{error}', op, (source, *base[1:]))
        # end must propagate full width, while stale observation return is a
        # protocol error rather than a claimed provider failure.
        for ended in (0, 1, 16, 1 << 32, -5 & m.MASK, m.MASK):
            source = base[0]
            for at in (40, 304, 312): source = m.put(source, at, ended)
            add(f'{op}-end-result-{ended}', op, (source, *base[1:]))
    assert len({row['name'] for row in rows}) == len(rows)
    return rows
