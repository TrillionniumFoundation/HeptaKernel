# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte semantics for TLS PIT capture, scheduling and return gates.

Host hardware witnesses and restore receipts are supplied ordinary fixtures.
They never establish actual TLS restoration, interrupt entry or task origin.
"""
from __future__ import annotations

import hashlib
import default_task_tls_authority_v2_oracle as prior
import tls_taskpair_transfer_v2_oracle as transfer

MASK, LIMIT = prior.MASK, transfer.LIMIT
word, packed, put, replace = transfer.word, transfer.packed, transfer.put, transfer.replace
SIZES = dict(prior.SIZES, pit_capture=(160, 1520, 1408), pit_schedule=(1408,))
INDEX = dict(prior.INDEX, pit_capture=(6, 2, 3), pit_schedule=(3,))
TRANSFER_OPERATIONS = ('initialize', 'observe', 'observe_irq', 'prepare', 'snapshot_ready',
                       'fs_finish', 'gs_finish', 'activate', 'activate_irq')
OPERATIONS = (*SIZES, *('transfer_' + name for name in TRANSFER_OPERATIONS))
ROOT_NAMES = ('config', 'initial_frames', 'hardware', 'authority', 'status_page',
              'transfer', 'raw_frame', 'cleanup', 'owner0', 'owner1', 'transfer_config',
              'transfer_witness')


def argument_indices(operation, slot=0):
    if operation in INDEX:
        return INDEX[operation]
    name = operation.removeprefix('transfer_')
    if name == 'initialize':
        return 10, 5
    if name in ('observe', 'observe_irq'):
        return 11, 5
    if name in ('activate', 'activate_irq'):
        return 9 - slot, 11, 5
    return 8 + slot, 9 - slot, 5


def sizes(operation):
    if operation in SIZES:
        return SIZES[operation]
    name = operation.removeprefix('transfer_').removesuffix('_irq')
    return transfer.sizes(name)


def interrupt_hardware_valid(raw, h, a):
    if (len(raw), len(h), len(a)) != (160, 1520, 1408):
        return False
    slot = word(a, 24)
    if slot not in (0, 1):
        return False
    config, owner = h[1392:1520], h[112:1392]
    if not prior.config_matches(config, a):
        return False
    state = replace(bytes(3584), 128, config)
    if not transfer.owner_valid(owner, state, slot):
        return False
    if owner[336:368] != packed(word(h, 64), word(h, 56), word(h, 96), word(h, 104)):
        return False
    irq = word(a, 1336)
    expected = (1, 2, word(a, 240 + 64 * slot), irq, word(a, 1352), 32, word(a, 1304))
    return (tuple(word(h, 8 * i) for i in range(7)) == expected
            and word(h, 72) == irq - 160 and word(h, 80) == irq - 168
            and word(h, 88) & 1536 == 0 and word(h, 88) & 2 == 2
            and word(h, 96) == word(h, 104) == 0
            and prior.old.frame_valid(raw, word(a, 128 + 8 * slot), syscall=False))


def authority_prediction(operation, before, lengths=None, bridge=0):
    if operation in prior.OPERATIONS:
        return prior.prediction(operation, before, lengths, bridge)
    expected_sizes = SIZES[operation]
    lengths = tuple(expected_sizes if lengths is None else lengths)
    assert all(len(raw) >= max(size, length) for raw, size, length in
               zip(before, expected_sizes, lengths, strict=True))
    if lengths != expected_sizes:
        return -22 & MASK, tuple(before)
    index = 2 if operation == 'pit_capture' else 0
    a = before[index][:1408]
    if not prior.authority_valid(a):
        return -5 & MASK, tuple(before)
    selected, phase = word(a, 24), word(a, 56)
    if selected not in (0, 1):
        return -5 & MASK, tuple(before)
    if operation == 'pit_capture':
        if phase != selected:
            return -5 & MASK, tuple(before)
        if word(a, 16) == MASK:
            return -75 & MASK, tuple(before)
        if not interrupt_hardware_valid(before[0][:160], before[1][:1520], a):
            return -5 & MASK, tuple(before)
        a = replace(a, 320 + 160 * selected, before[0][:160])
        a = put(put(a, 16, word(a, 16) + 1), 56, 6)
        result = 0
    else:
        assert operation == 'pit_schedule'
        if phase != 6:
            return -5 & MASK, tuple(before)
        other = selected ^ 1
        result = other if word(a, 232 + 64 * other) == 2 else selected
        if result != selected and word(a, 232 + 64 * selected) == 1:
            a = put(a, 232 + 64 * selected, 2)
        a = put(put(put(a, 232 + 64 * result, 1), 24, result), 56, result)
        ready = int(word(a, 232) in (1, 2)) | (2 if word(a, 296) in (1, 2) else 0)
        a = put(a, 32, ready)
    out = list(before)
    out[index] = a + before[index][1408:]
    return result, tuple(out)


def transfer_irq_hardware_valid(witness, state, slot, activating):
    w, c = transfer.words(witness[:128]), transfer.words(state[128:256])
    return (w[0] == 2 and w[1] == 0 and w[2] == c[8 + slot] and w[3] == c[10]
            and w[4] < LIMIT and w[5] < LIMIT and w[6] == w[7] == 0
            and w[8] & 2 == 2 and w[8] & 1536 == 0
            and w[9] == c[12] and w[10] == c[13] and w[11] == 32
            and w[12] == c[12] - 160 and w[13] == c[12] - 168 and w[15] == slot
            and (w[14] == word(state, 64) if activating else w[14] > word(state, 64)))


def transfer_prediction(operation, before, lengths, slot=0):
    if operation not in ('observe_irq', 'activate_irq'):
        return transfer.prediction(operation, before, lengths, slot)
    expected_sizes = transfer.sizes(operation.removesuffix('_irq'))
    if tuple(lengths) != expected_sizes:
        return -22 & MASK, tuple(before)
    config, witness, owner0, owner1, state = before
    status = transfer.phase_status(state, 1 if operation == 'observe_irq' else 6)
    if status:
        return status, tuple(before)
    if operation == 'observe_irq':
        if word(state, 24) == MASK:
            return -75 & MASK, tuple(before)
        current = word(state, 32)
        if not transfer_irq_hardware_valid(witness, state, current, False):
            return -116 & MASK, tuple(before)
        value = replace(state, 256, witness[:128])
        for at, number in ((64, word(witness, 112)), (40, current ^ 1),
                           (48, -115), (56, 0), (16, 2)):
            value = put(value, at, number)
        result = 0
    else:
        incoming = (owner1, owner0)[slot]
        target, serial = word(state, 40), word(state, 24)
        okay = (incoming[:1280] == state[2304:3584]
                and transfer_irq_hardware_valid(witness, state, target, True)
                and incoming[336:368] == witness[32:64] and serial < MASK)
        if okay:
            value = replace(state, 704, witness[:128])
            for at, number in ((24, serial + 1), (32, target), (48, 0), (56, 0), (16, 1)):
                value = put(value, at, number)
            result = 0
        else:
            value = put(put(put(state, 48, -116), 56, 1), 16, 9)
            result = -116 & MASK
    return result, (*before[:4], value)


def whole(operation, roots, lengths=None, bridge=0, slot=0):
    lengths = tuple(sizes(operation) if lengths is None else lengths)
    indexes = argument_indices(operation, slot)
    assert len(roots) == len(ROOT_NAMES)
    assert all(len(roots[index]) >= max(size, length) for index, size, length in
               zip(indexes, sizes(operation), lengths, strict=True))
    if operation in SIZES:
        status, after = authority_prediction(operation, tuple(roots[i] for i in indexes), lengths, bridge)
        result = list(roots)
        for index, raw in zip(indexes, after, strict=True):
            result[index] = raw
        return status, tuple(result)
    state_roots = tuple(roots[index] for index in (10, 11, 8, 9, 5))
    status, after = transfer_prediction(operation.removeprefix('transfer_'), state_roots, lengths, slot)
    result = list(roots)
    for index, raw in zip((10, 11, 8, 9, 5), after, strict=True):
        result[index] = raw
    return status, tuple(result)


def transfer_witness(roots, slot, serial, irq=True):
    c, owner = roots[10], roots[8 + slot]
    top = word(c, 96 if irq else 88)
    return packed(2 if irq else 1, 0, word(c, 64 + 8 * slot), word(c, 80),
                  *transfer.words(owner[336:368]), 2, word(c, 96), word(c, 104), 32,
                  top - 160, top - (168 if irq else 224), serial, slot) + roots[11][128:]


def refresh_hardware(roots, *, irq=True):
    result = list(roots)
    a = result[3]
    slot, owner = word(a, 24), result[8 + word(a, 24)]
    top = word(a, 1336 if irq else 1320)
    prefix = packed(1, 2 if irq else 1, word(a, 240 + 64 * slot), word(a, 1336),
                    word(a, 1352), 32, word(a, 1304), word(owner, 344), word(owner, 336),
                    top - 160, top - (168 if irq else 224), 2, 0, 0)
    result[2] = prefix + owner[:1280] + result[10][:128] + result[2][1520:]
    result[11] = transfer_witness(result, slot, word(a, 16), irq)
    return tuple(result)


def fixture(seed, label='base', slot=0,
            bases=((0x40005040, 0x40006060), (0x40005080, 0x40006100)), generations=(3, 5)):
    first = prior.fixture(seed, label, slot, bases, generations)
    original = transfer.fixture(seed, label, bases, generations)
    config = put(original[0], 104, 0x284000)
    result = (*first, original[2], original[3], config, original[1])
    result = list(refresh_hardware(result))
    registers = hashlib.shake_256(seed + label.encode() + b'irq-registers').digest(120)
    result[6] = replace(result[6], 0, registers)
    result[6] = put(result[6], 144, prior.old.STACK_TOP - 13)
    assert prior.authority_valid(result[3][:1408])
    assert interrupt_hardware_valid(result[6][:160], result[2][:1520], result[3][:1408])
    return tuple(result)


def provider_fixture(roots, operation, slot, *, irq=True):
    result = list(roots)
    state_roots = tuple(roots[index] for index in (10, 11, 8, 9, 5))
    if operation == 'activate':
        result[11] = transfer_witness(roots, slot ^ 1, word(roots[5], 64), irq)
    else:
        after = transfer.injected(state_roots, operation, slot)
        result[5] = after[4]
    return tuple(result)
