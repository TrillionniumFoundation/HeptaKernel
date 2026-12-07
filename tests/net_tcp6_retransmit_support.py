#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent conservative TCP retransmission owner and complete wire oracle."""
from __future__ import annotations
import struct
import net_tcp6_support as tcp

TIMER_BYTES = 160
HEADER_BYTES = 32
MAGIC = b'HTR6'
TX_DONE, ACK_SYNC, POLL = 1, 2, 3
IDLE, ARMED, AWAITING_TX = 0, 1, 2
MAX_EPOCH = (1 << 64) - 16
PIT_HZ = 1193182
WINDOW_MIN = 58976
RTOS = (1, 2, 4, 8, 16, 32, 60)


def field(timer, at, size=8):
    return int.from_bytes(timer[32 + at:32 + at + size], 'little')


def put(timer, at, value, size=8):
    timer[32 + at:32 + at + size] = value.to_bytes(size, 'little')


def ticket(timer):
    return field(timer, 80), field(timer, 32, 4), field(timer, 36, 4)


def command(timer, operation, epoch, completion=None):
    if operation == TX_DONE:
        generation, una, nxt = ticket(timer) if completion is None else completion
    else:
        generation, una, nxt = (0, 0, 0) if completion is None else completion
    return struct.pack('<QQQII', operation, epoch, generation, una, nxt) + timer[32:]


def epochs(seconds):
    # An initial partly elapsed window contributes no elapsed-time credit.
    return 1 + (seconds * PIT_HZ + WINDOW_MIN - 1) // WINDOW_MIN


def identity(owner):
    return owner[8:12] + owner[24:28] + owner[32:56]


def valid(timer):
    if len(timer) != TIMER_BYTES or timer[32:36] != MAGIC:
        return False
    mode = field(timer, 4, 1)
    flight = (field(timer, 36, 4) - field(timer, 32, 4)) & tcp.MASK
    return (mode in (IDLE, ARMED, AWAITING_TX) and field(timer, 5, 1) <= 1
            and not any(timer[38:40]) and field(timer, 8) <= field(timer, 16) < MAX_EPOCH
            and field(timer, 24) in RTOS and field(timer, 80) > 0 and not any(timer[120:])
            and ((flight == 0) if mode == IDLE else (1 <= flight <= 513)))


def retransmission(owner):
    seq, nxt, ack, origin = (tcp.get(owner, at) for at in (12, 16, 20, 72))
    syn = owner[4] == tcp.SYN_RCVD
    acknowledged = (seq - origin) & tcp.MASK
    offset = 0 if syn else tcp.get(owner, 68, 2) + acknowledged
    amount = 0 if syn else tcp.get(owner, 70, 2) - acknowledged
    flags = 18 if syn else (24 if amount else 16) | (1 if owner[4] == tcp.LAST_ACK else 0)
    # Canonical zero flow label; the retransmitter has no borrowed RX frame.
    frame = tcp.packet(seq=ack, peer_mac=owner[34:40], peer_ip=owner[40:56],
                       port=tcp.get(owner, 32, 2), flow=0x60000000)
    return tcp.emit(frame, owner, seq, ack, flags, offset, amount)


def model(owner, original, capacity=tcp.OUTPUT_BYTES):
    if len(original) != TIMER_BYTES or len(owner) != tcp.STATE_BYTES or capacity < tcp.OUTPUT_BYTES:
        return tcp.BAD, b'', original
    op, now, generation, supplied_una, supplied_nxt = struct.unpack_from('<QQQII', original)
    if op not in (TX_DONE, ACK_SYNC, POLL) or now >= MAX_EPOCH or not tcp.valid_state(owner) or (op != TX_DONE and any(original[16:32])):
        return tcp.BAD, b'', original
    timer = bytearray(original)
    virgin = not any(timer[32:])
    if owner[4] == tcp.LISTEN:
        return (0, b'', original) if virgin and op != TX_DONE else (tcp.BAD, b'', original)
    if virgin:
        if owner[4] != tcp.SYN_RCVD:
            return tcp.BAD, b'', original
        if op == POLL:
            return 0, b'', original
        if op == TX_DONE:
            return tcp.BAD, b'', original
        timer[32:36] = MAGIC
        timer[36] = AWAITING_TX
        put(timer, 80, 1)
        put(timer, 8, now)
        put(timer, 16, now)
        put(timer, 24, 1)
        put(timer, 32, tcp.get(owner, 12), 4)
        put(timer, 36, tcp.get(owner, 16), 4)
        timer[72:104] = identity(owner)
        return 0, b'', bytes(timer)
    if not valid(timer) or timer[72:104] != identity(owner) or now < field(timer, 16):
        return tcp.BAD, b'', original
    una, nxt = tcp.get(owner, 12), tcp.get(owner, 16)
    old_una, old_nxt = field(timer, 32, 4), field(timer, 36, 4)
    same = (una, nxt) == (old_una, old_nxt)
    if op == ACK_SYNC:
        if not same:
            advance, flight = (una - old_una) & tcp.MASK, (old_nxt - old_una) & tcp.MASK
            if advance > flight or not (nxt == old_nxt or una == old_nxt) or field(timer, 80) == (1 << 64) - 1:
                return tcp.BAD, b'', original
            put(timer, 80, field(timer, 80) + 1)
            timer[36] = IDLE if una == nxt else ARMED if nxt == old_nxt else AWAITING_TX
            put(timer, 32, una, 4)
            put(timer, 36, nxt, 4)
            put(timer, 8, now)
            if timer[37] and owner[4] != tcp.SYN_RCVD and field(timer, 24) < 4:
                put(timer, 24, 4)
        put(timer, 16, now)
        return 0, b'', bytes(timer)
    if not same:
        return tcp.BAD, b'', original
    if op == TX_DONE:
        if (generation, supplied_una, supplied_nxt) != ticket(timer):
            return tcp.BAD, b'', original
        if timer[36] == AWAITING_TX:
            timer[36] = ARMED
            put(timer, 8, now)
        put(timer, 16, now)
        return 0, b'', bytes(timer)
    if timer[36] != ARMED or now - field(timer, 8) < epochs(field(timer, 24)):
        put(timer, 16, now)
        return 0, b'', bytes(timer)
    count = field(timer, 72)
    if count == (1 << 64) - 1 or field(timer, 80) == (1 << 64) - 1:
        return tcp.BAD, b'', original
    put(timer, 80, field(timer, 80) + 1)
    timer[36] = AWAITING_TX
    timer[37] |= owner[4] == tcp.SYN_RCVD
    put(timer, 16, now)
    put(timer, 24, min(60, field(timer, 24) * 2))
    put(timer, 72, count + 1)
    wire = retransmission(owner)
    return len(wire), wire, bytes(timer)
