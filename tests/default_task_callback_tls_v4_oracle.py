# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte semantics for post-bridge completion and syscall returns.

Bridge receipts, callback observations and TLS provider observations are ordinary
fixtures here. This model gives them no hardware or full-bridge execution credit.
"""
from __future__ import annotations
import hashlib
import default_task_tls_authority_pit_v3_oracle as prior

MASK = prior.MASK
word, packed, put, replace = prior.word, prior.packed, prior.put, prior.replace
MAGIC = int.from_bytes(b'DTCBRC04', 'little')
ROOT_NAMES = (*prior.ROOT_NAMES, 'receipt', 'runtime0', 'runtime1')
OPERATIONS = (*prior.OPERATIONS, 'complete', 'return')
SIZES = dict(complete=(256, 1408, 4096), return_=(1408, 3584, 512))


def sizes(operation):
    return SIZES['return_' if operation == 'return' else operation] if operation in ('complete', 'return') else prior.sizes(operation)


def argument_indices(operation, slot=0):
    if operation == 'complete': return 12, 3, 4
    if operation == 'return': return 3, 5, 13 + slot
    return prior.argument_indices(operation, slot)


def whole(operation, roots, lengths=None, bridge=0, slot=0):
    assert len(roots) == len(ROOT_NAMES)
    lengths = tuple(sizes(operation) if lengths is None else lengths)
    indexes = argument_indices(operation, slot)
    assert len(lengths) == len(indexes)
    assert all(len(roots[i]) >= max(size, length) for i, size, length in
               zip(indexes, sizes(operation), lengths, strict=True))
    if operation not in ('complete', 'return'):
        status, after = prior.whole(operation, roots[:12], lengths, bridge, slot)
        return status, (*after, *roots[12:])
    if lengths != sizes(operation): return -22 & MASK, tuple(roots)
    result = list(roots)
    a, receipt = roots[3], roots[12]
    selected, serial, phase = (word(a, at) for at in (24, 16, 56))
    if operation == 'complete':
        valid = (word(receipt, 0) == MAGIC and word(receipt, 8) == 4 and serial > 0
                 and selected in (0, 1) and phase in (3, 8) and word(receipt, 56) == 0
                 and word(receipt, 16) == serial and word(receipt, 24) == selected)
        if not valid: return -5 & MASK, tuple(roots)
        for at in (40, 48):
            if word(receipt, at): return word(receipt, at), tuple(roots)
        code = word(receipt, 32)
        if code > 0xffffffff: return -71 & MASK, tuple(roots)
        expected = 0 if phase == 8 else 16
        if code != expected: return code if code else -71 & MASK, tuple(roots)
        if phase == 8:
            status, after = prior.prior.prediction('legacy_finish', (receipt[64:224], a), bridge=0)
            result[3] = after[1]
            return status, tuple(result)
        if receipt[64:224] != a[320 + 160 * selected:480 + 160 * selected]:
            return -5 & MASK, tuple(roots)
        status, after = prior.prior.prediction('cleanup_finish', (receipt[224:256], a), bridge=16)
        result[3] = after[1]
        if status: return status, tuple(result)
        phase = word(result[3], 56)
        if phase == 4:
            status, after = prior.prior.prediction('wake', (result[3], result[4]))
            result[3], result[4] = after
            return status, tuple(result)
        return (0 if phase == 2 else -5 & MASK), tuple(result)
    address, after = prior.prior.prediction('selected_frame', (a, roots[5]))
    assert after == (a, roots[5])
    if not 4096 <= address < 67108864: return address, tuple(roots)
    if selected not in (0, 1) or address != (word(a, 1280) + 320 + 160 * selected) & MASK:
        return -5 & MASK, tuple(roots)
    runtime = roots[13 + slot]
    completed = word(runtime, 40)
    if word(runtime, 16) != 12 or word(runtime, 32) != (completed + 1) & MASK:
        return -5 & MASK, tuple(roots)
    for at, value in ((16, 11), (40, (completed + 1) & MASK),
                      (112, word(a, 432 + 160 * selected)), (200, address)):
        runtime = put(runtime, at, value)
    result[13 + slot] = runtime
    return address, tuple(result)


def fixture(seed, label='base', slot=0):
    original = prior.fixture(seed, label, slot)
    fill = lambda name, n: hashlib.shake_256(seed + label.encode() + name.encode()).digest(n)
    runtimes = []
    for index in (0, 1):
        runtime = fill(f'runtime{index}', 544)
        for at, value in ((16, 0), (32, 0), (40, 0)):
            runtime = put(runtime, at, value)
        runtimes.append(runtime)
    return (*original, fill('receipt', 288), *runtimes)


def syscall_fixture(roots, number, *, arg0=0, arg1=0, arg2=0, arg3=0):
    result = list(roots); slot = word(result[3], 24)
    raw = result[3][320 + 160 * slot:480 + 160 * slot] + result[6][160:]
    for at, value in ((112, number), (72, arg0), (80, arg1), (88, arg2), (40, arg3),
                      (32, word(raw, 136)), (96, word(raw, 120))):
        raw = put(raw, at, value)
    result[6] = raw
    runtime = result[13 + slot]
    # Supplied ordinary bytes matching the original callback_observe publication.
    for at, value in ((192, word(result[3], 1320) - 160), (184, word(result[3], 1320) - 224),
                      (32, (word(runtime, 32) + 1) & MASK), (16, 12)):
        runtime = put(runtime, at, value)
    result[13 + slot] = runtime
    return prior.refresh_hardware(tuple(result), irq=False)


def receipt_fixture(roots, *, result=0, bridge=None, tls=0, nonblock=0):
    out = list(roots); a = out[3]; slot = word(a, 24); phase = word(a, 56)
    assert slot in (0, 1) and phase in (3, 8)
    raw = a[320 + 160 * slot:480 + 160 * slot]
    process = out[7][:32]
    if phase == 8:
        raw = put(raw, 112, result)
    else:
        process = packed(1, word(raw, 72) & 255, word(raw, 112) & 0xffffffff, 0)
    out[7] = process + out[7][32:]
    code = (0 if phase == 8 else 16) if bridge is None else bridge
    out[12] = packed(MAGIC, 4, word(a, 16), slot, code, tls, nonblock, 0) + raw + process + out[12][256:]
    return tuple(out)


def mutate(roots, index, at, number):
    result = list(roots); result[index] = put(result[index], at, number)
    return tuple(result)


def flip(roots, index, at):
    result = list(roots); raw = bytearray(result[index]); raw[at] ^= 1
    result[index] = bytes(raw); return tuple(result)
