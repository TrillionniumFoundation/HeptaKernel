# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte specification for callback production and existing V6.

Producer inputs are observations supplied by the caller. This model never
authenticates execution of privileged TLS or the complete syscall bridge.
"""
from __future__ import annotations
import struct
import default_task_callback_route_tls_v6_oracle as v6

MASK = (1 << 64) - 1
UNCALLED = MASK - 114
SIZES = {'produce': (320, 1408, 256), 'complete': (320, 1408, 4352)}


def word(data, offset): return struct.unpack_from('<Q', data, offset)[0]
def packed(*values): return struct.pack('<' + 'Q' * len(values), *(v & MASK for v in values))
def put(data, offset, value): return data[:offset] + packed(value) + data[offset + 8:]


def produce(before, lengths=None):
    lengths = tuple(SIZES['produce'] if lengths is None else lengths)
    if lengths != SIZES['produce']: return -22 & MASK, tuple(before)
    supplied, authority, old = before
    serial, slot, phase = (word(authority, at) for at in (16, 24, 56))
    if not (supplied[:8] == b'CBPROD07' and word(supplied, 8) == 7 and serial > 0
            and slot in (0, 1) and phase in (3, 8) and word(supplied, 24) == serial
            and word(supplied, 32) == slot and supplied[48:64] == bytes(16)):
        return -5 & MASK, tuple(before)
    tls = word(supplied, 16)
    if tls not in (0, 1): return tls, tuple(before)
    captured = authority[320 + 160 * slot:480 + 160 * slot]
    original_nr, option = word(captured, 112), word(captured, 72)
    handled = original_nr & 0xffffffff == 158 and option & 0xffffffff in (4097, 4098)
    if handled:
        if (tls, phase, word(supplied, 40)) != (0, 8, UNCALLED):
            return -71 & MASK, tuple(before)
        bridge, route = UNCALLED, 2
    else:
        if tls != 1: return -71 & MASK, tuple(before)
        record = supplied[256:320]
        stage, nr, begin, bridge, ended, final = (word(record, at) for at in (16, 24, 32, 40, 48, 56))
        if not (record[:8] == b'UCNBTR01' and word(record, 8) == 1
                and nr == original_nr and final == word(supplied, 40)):
            return -71 & MASK, tuple(before)
        if stage == 1:
            valid = begin != 0 and (bridge, ended) == (UNCALLED, UNCALLED) and final == begin
            return (begin if valid else -71 & MASK), tuple(before)
        if not (stage == 3 and begin == 0 and bridge <= 0xffffffff and final == ended):
            return -71 & MASK, tuple(before)
        if ended != bridge: return (ended if ended else -71 & MASK), tuple(before)
        if bridge != (0 if phase == 8 else 16): return (bridge if bridge else -71 & MASK), tuple(before)
        route = 1
    live_raw = supplied[64:224]
    if phase == 8:
        valid_frame = live_raw[:112] == captured[:112] and live_raw[120:] == captured[120:]
    else:
        valid_frame = live_raw == captured
    if not valid_frame: return -5 & MASK, tuple(before)
    header = b'DTCBRC06' + packed(6, serial, slot, bridge, tls, bridge, route)
    output = header + supplied[64:256]
    assert len(output) == 256
    return 0, (supplied, authority, output + old[256:])


def whole(operation, before, lengths=None):
    before = tuple(before)
    lengths = tuple(SIZES[operation] if lengths is None else lengths)
    if lengths != SIZES[operation]: return -22 & MASK, before
    if operation == 'produce': return produce(before, lengths)
    assert operation == 'complete'
    supplied, authority, workspace = before
    status, produced = produce((supplied, authority, workspace[4096:]))
    if status: return status, before
    # The unchanged V6 byte model supplies the authority/cleanup/wake transition.
    roots = [b''] * 13
    roots[3], roots[4], roots[12] = authority, workspace[:4096], produced[2][:256]
    status, after = v6.whole('complete', tuple(roots))
    result = after[4][:4096] + produced[2][:256] + workspace[4352:]
    return status, (supplied, after[3], result)


def envelope(roots, *, transport_tail=None):
    """Translate an existing V6 fixture into independently specified observations."""
    authority, receipt = roots[3], roots[12]
    tls, bridge = word(receipt, 40), word(receipt, 32)
    slot = word(authority, 24)
    original_nr = word(authority, 320 + slot * 160 + 112)
    returned = UNCALLED if tls == 0 else word(receipt, 48)
    if transport_tail is None:
        transport_tail = b'UCNBTR01' + packed(1, 3, original_nr, 0, bridge, returned, returned)
    assert len(transport_tail) == 64
    return b'CBPROD07' + packed(7, tls, word(authority, 16), slot, returned, 0, 0) + receipt[64:256] + transport_tail
