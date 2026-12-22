#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte semantics for default-frame PIT selection.

The original seven entries use their unchanged independent model. PIT is modeled
from the published interrupt contract, without parsing or executing HIA source.
Supplied hardware words are fixture data; native host success does not establish
that an interrupt occurred or that CR3, TSS, GS or TLS were actually changed.
"""
from __future__ import annotations

import default_task_authority_oracle as prior

MASK, CODE, STACK_TOP, DATA, STATUS = prior.MASK, prior.CODE, prior.STACK_TOP, prior.DATA, prior.STATUS
word, put, words, change, toggle, pattern = prior.word, prior.put, prior.words, prior.change, prior.toggle, prior.pattern
SIZES = dict(prior.SIZES, pit_capture=(160, 112, 1408))
AUTHORITY_INDEX = dict(prior.AUTHORITY_INDEX, pit_capture=2)


def interrupt_hardware_valid(frame, hardware, authority):
    """Admit the direct IRQ callback's pre-prologue observation record."""
    if len(frame) != 160 or len(hardware) != 112 or len(authority) != 1408:
        return False
    selected = word(authority, 24)
    if selected not in (0, 1):
        return False
    irq_top = word(authority, 1336)
    expected = (1, 2, word(authority, 240 + 64 * selected), irq_top,
                word(authority, 1352), 32, word(authority, 1304), 0, 0,
                irq_top - 160, irq_top - 168)
    if tuple(word(hardware, 8 * i) for i in range(11)) != expected:
        return False
    flags = word(hardware, 88)
    return (flags & 0x600 == 0 and flags & 2 == 2
            and word(hardware, 96) == word(hardware, 104) == 0
            and prior.frame_valid(frame, word(authority, 128 + 8 * selected), syscall=False))


def predict(entry, before, lengths=None, *, bridge=0):
    """Return the exact u64 result, all allocated bytes and model-only effects."""
    if entry != 'pit_capture':
        return prior.predict(entry, before, lengths, bridge=bridge)
    sizes = SIZES[entry]
    lengths = tuple(sizes if lengths is None else lengths)
    assert len(before) == len(lengths) == len(sizes)
    assert 0 <= bridge <= 0xffffffff
    assert all(0 <= length and len(raw) >= max(size, length)
               for raw, size, length in zip(before, sizes, lengths, strict=True))
    info = dict(model_import_path=[], logical_publication=False, logical_consumption=False,
                logical_wake=False, parent_continuation_armed=False, status_bytes_written=0,
                wait_disposition=None, shape_refusal=False, pit_capture=False,
                pit_switch=False, selected_before=None, selected_after=None)
    after = [bytearray(raw) for raw in before]

    def finish(result):
        return result & MASK, tuple(bytes(raw) for raw in after), info

    if lengths != sizes:
        info['shape_refusal'] = True
        return finish(-22)
    authority = after[2][:1408]
    if not prior.authority_valid(authority):
        return finish(-5)
    selected, phase = word(authority, 24), word(authority, 56)
    if selected not in (0, 1) or phase != selected:
        return finish(-5)
    serial = word(authority, 16)
    if serial == MASK:
        return finish(-75)
    if not interrupt_hardware_valid(after[0][:160], after[1][:112], authority):
        return finish(-5)
    other = selected ^ 1
    destination = other if word(authority, 232 + 64 * other) == 2 else selected
    put(authority, 16, serial + 1)
    authority[320 + 160 * selected:480 + 160 * selected] = after[0][:160]
    if destination != selected:
        put(authority, 232 + 64 * selected, 2)
    put(authority, 232 + 64 * destination, 1)
    put(authority, 24, destination)
    put(authority, 56, destination)
    ready = int(word(authority, 232) in (1, 2)) | (2 if word(authority, 296) in (1, 2) else 0)
    put(authority, 32, ready)
    after[2][:1408] = authority
    info.update(pit_capture=True, pit_switch=destination != selected,
                selected_before=selected, selected_after=destination)
    return finish(destination)
