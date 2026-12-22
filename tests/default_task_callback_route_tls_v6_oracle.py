# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte semantics for captured TLS routing and ordinary completion.

All receipts in this model are supplied data. An accepted route does not prove
execution of the full bridge, privileged TLS or a physical caller's identity.
"""
from __future__ import annotations
import default_task_callback_complete_tls_v5_oracle as predecessor
import default_task_tls_authority_pit_v3_oracle as prior

MASK = prior.MASK
word, packed, put, replace = prior.word, prior.packed, prior.put, prior.replace
MAGIC = int.from_bytes(b'DTCBRC06', 'little')
UNCALLED = -115 & MASK
ROOT_NAMES = predecessor.ROOT_NAMES
OPERATIONS = predecessor.OPERATIONS
sizes, argument_indices = predecessor.sizes, predecessor.argument_indices
fixture, syscall_fixture = predecessor.fixture, predecessor.syscall_fixture
mutate, flip = predecessor.mutate, predecessor.flip


def captured_set(authority):
    slot = word(authority, 24)
    assert slot in (0, 1)
    base = 320 + 160 * slot
    return word(authority, base + 112) & 0xffffffff == 158 and (
        word(authority, base + 72) & 0xffffffff) in (4097, 4098)


def whole(operation, roots, lengths=None, bridge=0, slot=0):
    assert len(roots) == len(ROOT_NAMES)
    lengths = tuple(sizes(operation) if lengths is None else lengths)
    indices = argument_indices(operation, slot)
    assert len(indices) == len(lengths)
    assert all(len(roots[index]) >= max(size, length) for index, size, length in
               zip(indices, sizes(operation), lengths, strict=True))
    if operation != 'complete':
        status, after = prior.whole(operation, roots[:12], lengths, bridge, slot)
        return status, (*after, roots[12])
    if lengths != (256, 1408, 4096): return -22 & MASK, tuple(roots)
    authority, receipt = roots[3], roots[12]
    selected, serial, phase = (word(authority, at) for at in (24, 16, 56))
    if not (word(receipt, 0) == MAGIC and word(receipt, 8) == 6 and serial > 0
            and selected in (0, 1) and phase in (3, 8)
            and word(receipt, 16) == serial and word(receipt, 24) == selected):
        return -5 & MASK, tuple(roots)
    tls, route = word(receipt, 40), word(receipt, 56)
    if tls not in (0, 1): return tls, tuple(roots)
    handled = captured_set(authority)
    code, ended = word(receipt, 32), word(receipt, 48)
    if handled:
        if (tls, route, phase, code, ended) != (0, 2, 8, UNCALLED, UNCALLED):
            return -71 & MASK, tuple(roots)
    else:
        if (tls, route) != (1, 1): return -71 & MASK, tuple(roots)
        if code > 0xffffffff: return -71 & MASK, tuple(roots)
        if ended != code: return (ended if ended else -71 & MASK), tuple(roots)
        if code != (0 if phase == 8 else 16):
            return (code if code else -71 & MASK), tuple(roots)
    result = list(roots)
    if phase == 8:
        status, after = prior.prior.prediction('legacy_finish', (receipt[64:224], authority), bridge=0)
        result[3] = after[1]
        return status, tuple(result)
    assert not handled
    if receipt[64:224] != authority[320 + 160 * selected:480 + 160 * selected]:
        return -5 & MASK, tuple(roots)
    status, after = prior.prior.prediction('cleanup_finish', (receipt[224:256], authority), bridge=16)
    result[3] = after[1]
    if status: return status, tuple(result)
    phase = word(result[3], 56)
    if phase == 4:
        status, after = prior.prior.prediction('wake', (result[3], result[4]))
        result[3], result[4] = after
        return status, tuple(result)
    return (0 if phase == 2 else -5 & MASK), tuple(result)


def receipt_fixture(roots, *, result=0, bridge=None, tls=None, nonblock=None, route=None):
    out = list(roots)
    authority = out[3]
    selected, phase = word(authority, 24), word(authority, 56)
    assert selected in (0, 1) and phase in (3, 8)
    handled = captured_set(authority)
    raw = authority[320 + 160 * selected:480 + 160 * selected]
    process = out[7][:32]
    if phase == 8: raw = put(raw, 112, result)
    else: process = packed(1, word(raw, 72) & 255, word(raw, 112) & 0xffffffff, 0)
    out[7] = process + out[7][32:]
    code = (UNCALLED if handled else 0 if phase == 8 else 16) if bridge is None else bridge
    ended = code if nonblock is None else nonblock
    actual_tls = (0 if handled else 1) if tls is None else tls
    tag = (2 if handled else 1) if route is None else route
    out[12] = packed(MAGIC, 6, word(authority, 16), selected, code, actual_tls, ended, tag)
    out[12] += raw + process + roots[12][256:]
    return tuple(out)
