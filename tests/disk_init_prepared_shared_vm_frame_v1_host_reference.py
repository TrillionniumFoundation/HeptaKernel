#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte expectations for nonprivileged prepared-frame routes.

Serialized physical addresses are policy values only.  This model deliberately
rejects a case whose admitted operation would reach a real publish/zero entry.
It never executes HIA source or invokes a native provider to obtain an answer.
"""
from __future__ import annotations

import struct

import disk_init_brk_policy_v1_reference as capture
import disk_init_brk_prepare_v1_reference as prepare
import ext2_vfs_host_support as vfs
import test_disk_init_shared_usercopy_plan as shared
import test_x86_vfs_syscall_frame as frame
import vfs_unified_dispatch_support as dispatch

MAX = (1 << 64) - 1
SIZES = (160, 4096, 81920)
SAVED_AT, ADAPTER_AT, PROCESS_AT = 79136, 79264, 79280
VFS_AT, STATE_AT, ARENA_AT = 65600, 70112, 65920
IDENTITIES = {39: 1, 186: 1, 110: 0, 102: 0, 104: 0, 107: 0, 108: 0}
ALPHA = bytes((i * 29 + 7) & 255 for i in range(2399))
BETA = bytes((i * 43 + 11) & 255 for i in range(3073))


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(v & MAX for v in values))


def word(raw, at):
    return int.from_bytes(raw[at:at + 8], 'little')


def replaced(raw, at, value):
    return raw[:at] + words(value) + raw[at + 8:]


def raw_frame(number=12, args=(0, 0, 0, 0, MAX, 0), seed=41):
    raw = frame.changed(frame.frame(seed), 'rax', number)
    for name, value in zip(('rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9'), args, strict=True):
        raw = frame.changed(raw, name, value)
    return raw


def vfs_model():
    return vfs.imported_model(ALPHA, BETA)


def fixture(number=12, args=(0, 0, 0, 0, MAX, 0), *, heap=False):
    owners = shared.base_fixture(fragmented=True)
    if heap:
        owners = shared.repack(owners, heap=shared.available(owners)[:2],
                               hg=2, byte_epoch=3,
                               current=shared.HEAP + 2 * shared.PAGE - 17)
    image = capture.accepted_image()
    status, (_, policy) = capture.boot_expected((image, bytes(128)), (len(image), 128))
    assert status == 0
    context = bytearray((i * 31 + 17) & 255 for i in range(SIZES[2]))
    context[:65600] = owners
    context[1280:1408] = policy
    context[VFS_AT:VFS_AT + 96] = vfs.namespace()
    context[STATE_AT:SAVED_AT] = vfs.canonical(vfs_model())
    context[PROCESS_AT:PROCESS_AT + 32] = bytes(32)
    user = bytearray((i * 19 + 29) & 255 for i in range(SIZES[1]))
    user[32:40], user[64:72] = b'alpha\0\0\0', b'beta\0\0\0\0'
    assert shared.owner_model(bytes(context[:65600])) is not None
    return raw_frame(number, args), bytes(user), bytes(context)


def valid_config(context):
    if any(word(context, at) != value for at, value in shared.CONFIG_WORDS.items()):
        return False
    old = bytearray(context[:40960])
    old[0:16] = words(shared.coordinator.HEADER_MAGIC, 1)
    old[184:256] = bytes(72)
    return shared.coordinator.valid_config(old)


def vm_result(context):
    """Only admission refusals, empty anonymous operations and brk queries."""
    if not valid_config(context):
        return MAX - 21, context, 'configuration-refusal'
    if shared.owner_model(context[:65600]) is None:
        return MAX - 4, context, 'ownership-state-refusal'
    state = bytearray(context)
    request = bytes(state[384:448])
    phase, nr, address, length, prot, flags, fd, offset = struct.unpack('<8Q', request)
    assert phase == 0 and nr in (9, 10, 11, 12)
    if nr == 12:
        code, (captured,) = capture.capture_expected((bytes(state[:40960]),), (40960,))
        state[:40960] = captured
        if code:
            return code, bytes(state), 'brk-capture-refusal'
        prepared = prepare.reference((bytes(state[1408:1576]), bytes(state[752:816]),
                                      bytes(state[1584:1744])))
        state[1584:1744] = prepared['after'][2]
        if prepared['status']:
            return prepared['status'], bytes(state), 'brk-prepare-refusal'
        assert prepared['admission'] in (1, 2), 'case would enter a brk transaction'
        return word(state, 784), bytes(state), 'brk-query-or-refusal'
    if nr == 9 and (prot != 3 or flags != 0x22) or nr == 10 and prot > 3:
        return MAX - 94, context, 'anonymous-policy-refusal'
    # Shared ownership stages BOTH ledgers, including the entire heap book.
    state[12288:17472] = state[4096:9280]
    status, reply, book = shared.policy.map_model(request, bytes(state[448:480]),
                                                 bytes(state[16384:16928]))
    assert status == 0 and book == bytes(state[16384:16928])
    state[448:480] = reply
    _, value, first, count = struct.unpack('<4Q', reply)
    partial = nr == 10 and value == MAX - 11 and count > 0
    assert count == 0 or value >> 63 and not partial, 'case would enter an anonymous transaction'
    return value, bytes(state), 'anonymous-admission-or-empty'


def predict(before, lengths=SIZES, model=None):
    assert tuple(map(len, before)) == SIZES and all(type(v) is bytes for v in before)
    raw, user, context = before
    if tuple(lengths) != SIZES:
        return 1, tuple(before), 'shape-refusal'
    nr = word(raw, 112) & 0xffffffff
    if any(context[PROCESS_AT:PROCESS_AT + 32]):
        return 17, tuple(before), 'stopped-process'
    state = bytearray(context)
    state[ADAPTER_AT:ADAPTER_AT + 16] = bytes(16)
    status, saved, unchanged = frame.model(bytes(16), bytes(state[SAVED_AT:ADAPTER_AT]), raw)
    assert unchanged == raw
    if status:
        return status, (raw, user, bytes(state)), 'frame-refusal'
    state[SAVED_AT:ADAPTER_AT] = saved
    if nr in (9, 10, 11, 12):
        registers = dict(zip(frame.RAW, struct.unpack('<20Q', raw), strict=True))
        state[384:448] = words(0, nr, *(registers[k] for k in ('rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9')))
        value, updated, route = vm_result(bytes(state))
        state[:] = updated
    elif nr in IDENTITIES:
        value, route = IDENTITIES[nr], 'VFS-process-query'
    else:
        # Full ordinary resident bridge, including real dispatcher and providers.
        model = vfs_model() if model is None else model
        assert vfs.canonical(model) == bytes(state[STATE_AT:SAVED_AT])
        value, packet, arena, vfs_state = dispatch.model_result(
            model, saved + bytes(state[VFS_AT:VFS_AT + 96]),
            user + bytes(state[ARENA_AT + 4096:STATE_AT]),
            bytes(state[STATE_AT:SAVED_AT]))
        state[VFS_AT + 96:ARENA_AT] = packet
        state[ARENA_AT:STATE_AT] = arena
        state[STATE_AT:SAVED_AT] = vfs_state
        user, route = arena[:4096], 'VFS-resident-dispatch'
    state[ADAPTER_AT:ADAPTER_AT + 16] = words(1, value)
    return 0, (frame.changed(raw, 'rax', value), user, bytes(state)), route


def cases():
    rows = []
    base = fixture()
    def add(name, before=base, lengths=SIZES):
        row = dict(id=name, before=tuple(before), lengths=tuple(lengths))
        # Refuse an unsafe test vector before even loading a subject library.
        row['expected'] = predict(row['before'], row['lengths'])
        rows.append(row)
    for root, size in enumerate(SIZES):
        for length in (0, size - 1, size + 1, (1 << 32) + size, 1 << 63, MAX):
            lengths = list(SIZES); lengths[root] = length
            add(f'shape/{root}/{length}', lengths=lengths)
    for nr in (9, 10, 11, 12, 39):
        before = fixture(nr)
        for at in range(PROCESS_AT, PROCESS_AT + 32, 8):
            add(f'stopped/{nr}/{at}', (before[0], before[1], replaced(before[2], at, 1 << 63)))
    for nr in (9, 12, 39):
        before = fixture(nr)
        for name, value in (('cs', 0x18), ('ss', 0x10), ('rip', 0), ('rsp', 1 << 47),
                            ('flags', 2), ('flags', 0x80000202), ('rcx', 0), ('r11', MAX)):
            add(f'capture/{nr}/{name}/{value}', (frame.changed(before[0], name, value), *before[1:]))
    for nr in (9, 10, 11, 12):
        before = fixture(nr)
        add(f'configuration/{nr}', (*before[:2], replaced(before[2], 0, 0)))
        for at in (40960, 53312, 4096, 8736, 360, 32768):
            value = word(before[2], at) ^ 0x80
            add(f'ownership/{nr}/{at}', (*before[:2], replaced(before[2], at, value)))
    specs = (
        ('mmap-protection', 9, (0, 4096, 1, 0x22, MAX, 0)),
        ('mmap-protection-wide', 9, (0, 4096, (1 << 32) | 3, 0x22, MAX, 0)),
        ('mmap-flags', 9, (0, 4096, 3, 0, MAX, 0)),
        ('mmap-empty', 9, (0, 0, 3, 0x22, MAX, 0)),
        ('mmap-offset', 9, (0, 4096, 3, 0x22, MAX, 1)),
        ('mmap-capacity', 9, (0, 262145, 3, 0x22, MAX, 0)),
        ('mmap-address', 9, (shared.ANON, 4096, 3, 0x22, MAX, 0)),
        ('mprotect-policy', 10, (shared.ANON, 4096, 4, 0, MAX, 0)),
        ('mprotect-empty', 10, (shared.ANON, 0, 3, 0, MAX, 0)),
        ('mprotect-unmapped', 10, (shared.ANON, 4096, 3, 0, MAX, 0)),
        ('munmap-empty', 11, (shared.ANON, 0, 0, 0, MAX, 0)),
        ('munmap-unaligned', 11, (shared.ANON + 1, 4096, 0, 0, MAX, 0)),
        ('munmap-outside', 11, (0, 4096, 0, 0, MAX, 0)),
        ('munmap-unmapped', 11, (shared.ANON, 4096, 0, 0, MAX, 0)),
        ('brk-query', 12, (0, 0, 0, 0, MAX, 0)),
        ('brk-below-minimum', 12, (shared.HEAP - 1, 0, 0, 0, MAX, 0)),
    )
    for name, nr, args in specs:
        add(name, fixture(nr, args))
    for nr, args in ((9, specs[3][2]), (10, specs[8][2]), (11, specs[13][2]), (12, specs[14][2])):
        for high in (1 << 32, 1 << 63):
            add(f'low32/{nr}/{high}', fixture(high | nr, args, heap=True))
    add('brk-policy-refusal', (*base[:2], replaced(base[2], 1280, 0)))
    add('VFS-open', fixture(2, (0x600020, 0, 0, 0, MAX, 0)))
    add('VFS-unsupported', fixture(9999))
    add('VFS-identity', fixture((1 << 63) | 39))
    assert len({row['id'] for row in rows}) == len(rows)
    return rows


def history():
    """Only raw capture is replaced; user and context retain native outputs."""
    return (
        ('brk-query', 12, (0, 0, 0, 0, MAX, 0)),
        ('mmap-empty', (1 << 32) | 9, (0, 0, 3, 0x22, MAX, 0)),
        ('open', 2, (0x600020, 0, 0, 0, MAX, 0)),
        ('mprotect-empty', (1 << 63) | 10, (shared.ANON, 0, 3, 0, MAX, 0)),
        ('read-end', 0, (0, 0x600fef, 17, 0, MAX, 0)),
        ('munmap-unmapped', (1 << 32) | 11, (shared.ANON, 4096, 0, 0, MAX, 0)),
        ('seek-full-u64', 8, (0, (1 << 32) + 13, 0, 0, MAX, 0)),
        ('brk-refusal', (1 << 63) | 12, (shared.HEAP - 1, 0, 0, 0, MAX, 0)),
        ('seek-start', 8, (0, 0, 0, 0, MAX, 0)),
        ('read', 0, (0, 0x600100, 31, 0, MAX, 0)),
        ('getpid', 39, (0, 0, 0, 0, MAX, 0)),
        ('close', 3, (0, 0, 0, 0, MAX, 0)),
        ('brk-query-after', 12, (0, 0, 0, 0, MAX, 0)),
        ('munmap-empty-after', 11, (shared.ANON, 4096, 0, 0, MAX, 0)),
    )
