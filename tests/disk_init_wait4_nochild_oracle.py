# SPDX-License-Identifier: GPL-2.0-only
"""Byte oracle for the single-process default frame route.

This module imports neither the HIA author nor a native execution provider.
Delegated syscalls are compared with the actual preserved native provider by
the differential harness; this oracle does not invent their result.
"""
from __future__ import annotations
import struct

MASK64 = (1 << 64) - 1
SIZES = (160, 4096, 122880)
RAW_ORDER = ('r15','r14','r13','r12','r11','r10','r9','r8',
             'rbp','rdi','rsi','rdx','rcx','rbx','rax','rip','cs','rflags','rsp','ss')
SAVED_ORDER = ('rax','rbx','rbp','rdi','rsi','rdx','r8','r9',
               'r10','r12','r13','r14','r15','rcx','r11','rsp')

def u64(raw, at):
    return int.from_bytes(raw[at:at+8], 'little')

def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(value & MASK64 for value in values))

def changed(raw, at, value):
    return raw[:at] + words(value) + raw[at+8:]

def frame(*, pid=-1, options=0, status=0, rusage=0, number=61, seed=0):
    registers = {name: ((index+1) * 0x0102030405060709 + seed) & MASK64
                 for index, name in enumerate(RAW_ORDER)}
    registers.update(rax=number, rdi=pid & MASK64, rsi=status & MASK64,
                     rdx=options & MASK64, r10=rusage & MASK64,
                     rip=0x40000180, rcx=0x40000180, rsp=0x40002f80,
                     cs=0x43, ss=0x3b, rflags=0x202, r11=0x202)
    return words(*(registers[name] for name in RAW_ORDER))

def roots(**arguments):
    raw = frame(**arguments)
    user = bytes((i * 37 + 41) % 251 for i in range(4096))
    context = bytearray((i * 19 + 83) % 251 for i in range(122880))
    context[79280:79312] = bytes(32)
    return raw, user, bytes(context)

def linux_result(pid_register, options_register):
    """Linux pid_t/int conversion, then kernel_wait4 front-end order."""
    options = options_register % (1 << 32)
    permitted = sum(1 << bit for bit in (0, 1, 3, 29, 30, 31))
    if options & (0xffffffff ^ permitted):
        return -22
    pid = pid_register % (1 << 32)
    if pid >= 1 << 31:
        pid -= 1 << 32
    if pid == -(1 << 31):
        return -3
    return -10

def prediction(before, lengths=SIZES):
    """Return component status, full roots and explicit publication facts.

    Backings may contain trailing sentinels. Non-61 returns status None,
    meaning delegated, not a claimed predecessor result or execution.
    """
    if len(before) != 3:
        raise ValueError('Expected exactly three root buffers')
    before = tuple(bytes(value) for value in before)
    if any(len(value) < extent for value, extent in zip(before, SIZES, strict=True)):
        raise ValueError('Backing objects must contain the full ABI roots')
    info = dict(linux_return_present=False, linux_result=None,
                status_written=False, rusage_written=False, delegated=False)
    if tuple(lengths) != SIZES:
        return 1, before, info
    raw, user, context = before
    registers = dict(zip(RAW_ORDER, struct.unpack('<20Q', raw[:160]), strict=True))
    if registers['rax'] % (1 << 32) != 61:
        return None, before, dict(info, delegated=True)
    if any(u64(context, offset) != 0 for offset in (79280, 79288, 79296, 79304)):
        return 17, before, info
    next_context = bytearray(context)
    next_context[79264:79280] = bytes(16)
    if (registers['cs'], registers['ss']) != (0x43, 0x3b):
        code = 3
    elif any(not (4096 <= registers[name] < (1 << 47)) for name in ('rip', 'rsp')):
        code = 4
    elif (registers['rflags'] & 0x202 != 0x202 or
          registers['rflags'] & 2428887 != registers['rflags']):
        code = 5
    elif (registers['rcx'] != registers['rip'] or registers['r11'] != registers['rflags']):
        code = 6
    else:
        code = 0
    if code:
        return code, (raw, user, bytes(next_context)), info
    next_context[79136:79264] = words(*(registers[name] for name in SAVED_ORDER))
    result = linux_result(registers['rdi'], registers['rdx'])
    next_context[79264:79280] = words(1, result)
    return 0, (changed(raw, 112, result), user, bytes(next_context)), dict(
        info, linux_return_present=True, linux_result=result)

def campaign():
    """Complete option-bit coverage and directed boundary/precedence cases."""
    initial = roots()
    result = []
    def add(label, *, body=None, lengths=SIZES, **arguments):
        raw = frame(**arguments) if body is None else body
        result.append(dict(label=label, before=(raw, initial[1], initial[2]), lengths=tuple(lengths)))
    selectors = (0, 1, 2, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff)
    option_bits = (0, 1, 3, 29, 30, 31)
    highs = (0, 1 << 32, 1 << 63, 0xffffffff00000000)
    pointers = ((0, 0), (1, MASK64), (0x800000000000, 0xffff800000000000), (0x600fff, 0x601000))
    for choice in range(64):
        options = sum(1 << bit for index, bit in enumerate(option_bits) if choice >> index & 1)
        for pid in selectors:
            for index, high in enumerate(highs):
                status, rusage = pointers[index]
                add('legal/%02d/pid-%08x/high-%d' % (choice, pid, index),
                    pid=high|pid, options=high|options, number=high|61, status=status, rusage=rusage)
    for bit in range(32):
        if bit in option_bits:
            continue
        for pid in (0x80000000, 0xffffffff):
            for index, high in enumerate(highs):
                add('illegal/bit-%d/pid-%08x/high-%d' % (bit, pid, index),
                    pid=high|pid, options=high|(1 << bit)|0xe000000b, status=MASK64, rusage=MASK64)
    for index, extent in enumerate(SIZES):
        for length in (0, 1, extent-1, extent+1, 1 << 63, MASK64):
            lengths = list(SIZES); lengths[index] = length
            add('shape/root-%d/length-%d' % (index, length), lengths=lengths,
                pid=0x80000000, options=4, status=1, rusage=MASK64)
    for at in (79280, 79288, 79296, 79304):
        for value in (1, 1 << 63, MASK64):
            before = (frame(pid=0x80000000, options=4), initial[1], changed(initial[2], at, value))
            result.append(dict(label='process/%d/%d' % (at, value), before=before, lengths=SIZES))
    for at in (128, 152):
        for value in (0, 0x23, 0x3b, 0x43, MASK64):
            if value != u64(initial[0], at):
                add('selector/%d/%d' % (at, value), body=changed(frame(), at, value))
    for at in (120, 144):
        for value in (0, 4095, 4096, (1 << 47)-1, 1 << 47, MASK64):
            raw = changed(frame(), at, value)
            if at == 120:
                raw = changed(raw, 96, value)
            add('geometry/%d/%d' % (at, value), body=raw)
    for bit in range(64):
        flags = 0x202 ^ (1 << bit)
        add('flags/bit-%d' % bit, body=changed(changed(frame(), 136, flags), 32, flags))
    for at in (32, 96):
        for value in (0, 1, MASK64):
            add('binding/%d/%d' % (at, value), body=changed(frame(), at, value))
    for label, raw in (
        ('selectors-before-geometry', changed(changed(frame(options=4),128,0),120,0)),
        ('geometry-before-flags', changed(changed(frame(options=4),120,0),136,0)),
        ('flags-before-binding', changed(changed(frame(options=4),136,0),96,0)),
        ('binding-before-options', changed(frame(options=4,pid=0x80000000),96,0)),
    ):
        add('precedence/' + label, body=raw)
    return result
