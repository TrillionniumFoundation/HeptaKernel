# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte semantics for COMPLETE's original NONBLOCK boundary.

Receipts and provider observations are supplied ordinary data. These predictions
never authenticate full-bridge execution, TLS restoration or task origin.
"""
from __future__ import annotations
import hashlib
import default_task_tls_authority_pit_v3_oracle as prior

MASK = prior.MASK
word, packed, put, replace = prior.word, prior.packed, prior.put, prior.replace
MAGIC = int.from_bytes(b'DTCBRC05', 'little')
ROOT_NAMES = (*prior.ROOT_NAMES, 'receipt')
OPERATIONS = (*prior.OPERATIONS, 'complete')


def sizes(operation):
    return (256, 1408, 4096) if operation == 'complete' else prior.sizes(operation)


def argument_indices(operation, slot=0):
    return (12, 3, 4) if operation == 'complete' else prior.argument_indices(operation, slot)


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
    a, r = roots[3], roots[12]
    selected, serial, phase = (word(a, at) for at in (24, 16, 56))
    if not (word(r, 0) == MAGIC and word(r, 8) == 5 and serial > 0 and selected in (0, 1)
            and phase in (3, 8) and word(r, 56) == 0
            and word(r, 16) == serial and word(r, 24) == selected):
        return -5 & MASK, tuple(roots)
    if word(r, 40): return word(r, 40), tuple(roots)
    code, ended = word(r, 32), word(r, 48)
    if code > 0xffffffff: return -71 & MASK, tuple(roots)
    if ended != code: return (ended if ended else -71 & MASK), tuple(roots)
    if code != (0 if phase == 8 else 16):
        return (code if code else -71 & MASK), tuple(roots)
    result = list(roots)
    if phase == 8:
        status, after = prior.prior.prediction('legacy_finish', (r[64:224], a), bridge=0)
        result[3] = after[1]
        return status, tuple(result)
    if r[64:224] != a[320 + 160 * selected:480 + 160 * selected]:
        return -5 & MASK, tuple(roots)
    status, after = prior.prior.prediction('cleanup_finish', (r[224:256], a), bridge=16)
    result[3] = after[1]
    if status: return status, tuple(result)
    phase = word(result[3], 56)
    if phase == 4:
        status, after = prior.prior.prediction('wake', (result[3], result[4]))
        result[3], result[4] = after
        return status, tuple(result)
    return (0 if phase == 2 else -5 & MASK), tuple(result)


def fixture(seed, label='base', slot=0):
    return (*prior.fixture(seed, label, slot), hashlib.shake_256(seed + label.encode() + b'receipt').digest(288))


def syscall_fixture(roots, number, *, arg0=0, arg1=0, arg2=0, arg3=0):
    result = list(roots)
    slot = word(result[3], 24)
    raw = result[3][320 + 160 * slot:480 + 160 * slot] + result[6][160:]
    for at, value in ((112, number), (72, arg0), (80, arg1), (88, arg2), (40, arg3),
                      (32, word(raw, 136)), (96, word(raw, 120))):
        raw = put(raw, at, value)
    result[6] = raw
    return prior.refresh_hardware(tuple(result), irq=False)


def receipt_fixture(roots, *, result=0, bridge=None, tls=0, nonblock=None):
    out = list(roots)
    a, slot, phase = out[3], word(out[3], 24), word(out[3], 56)
    assert slot in (0, 1) and phase in (3, 8)
    raw = a[320 + 160 * slot:480 + 160 * slot]
    process = out[7][:32]
    if phase == 8: raw = put(raw, 112, result)
    else: process = packed(1, word(raw, 72) & 255, word(raw, 112) & 0xffffffff, 0)
    out[7] = process + out[7][32:]
    code = (0 if phase == 8 else 16) if bridge is None else bridge
    ended = code if nonblock is None else nonblock
    out[12] = packed(MAGIC, 5, word(a, 16), slot, code, tls, ended, 0) + raw + process + out[12][256:]
    return tuple(out)


def mutate(roots, index, at, value):
    out = list(roots); out[index] = put(out[index], at, value); return tuple(out)


def flip(roots, index, at):
    out = list(roots); raw = bytearray(out[index]); raw[at] ^= 1
    out[index] = bytes(raw); return tuple(out)
