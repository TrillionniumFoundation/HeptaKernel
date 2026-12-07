#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded passive TCP6 owner and wire model.

One connection, one in-flight segment, a 512-byte echo queue. No timer, socket
ABI, active open, extension headers, congestion controller or reassembly.
"""
from __future__ import annotations
import struct
from net_ipv6_support import BAD, IP, MAC, checksum
STATE_BYTES = 640
OUTPUT_BYTES = 586
MAGIC = b"HTC6"
LISTEN, SYN_RCVD, ESTABLISHED, LAST_ACK, CLOSED = range(5)
MASK = 0xffffffff

def get(state, at, size=4):
    return int.from_bytes(state[at:at + size], "little")

def put(state, at, value, size=4):
    state[at:at + size] = (value & ((1 << (8 * size)) - 1)).to_bytes(size, "little")

def fresh(iss):
    value = bytearray(STATE_BYTES)
    put(value, 8, iss)
    return bytes(value)

def valid_state(state):
    if len(state) != STATE_BYTES or state[:4] != MAGIC:
        return False
    phase, received_fin, sent_fin = state[4:7]
    if phase > CLOSED or received_fin > 1 or sent_fin > received_fin or state[7] or any(state[76:128]):
        return False
    if phase == LISTEN:
        return not any(state[4:8] + state[12:])
    iss, una, nxt, rcv, irs = (get(state, at) for at in (8, 12, 16, 20, 24))
    qlen, sent, offset, amount = (get(state, at, 2) for at in (64, 66, 68, 70))
    origin = get(state, 72)
    flight = (nxt - una) & MASK
    if not 1 <= get(state, 30, 2) <= 512 or not get(state, 32, 2):
        return False
    if state[34] & 1 or not any(state[34:40]):
        return False
    peer = state[40:56]
    if not any(peer) or peer[0] == 255 or peer in (IP, bytes(15) + b"\x01"):
        return False
    if not 0 <= offset <= sent <= qlen <= 512 or offset + amount > sent or any(state[128 + qlen:]):
        return False
    if phase == SYN_RCVD:
        return (una == iss and nxt == ((iss + 1) & MASK) and rcv == ((irs + 1) & MASK)
                and not (qlen or sent or offset or amount or received_fin or sent_fin) and origin == iss)
    if phase == CLOSED:
        return not (qlen or sent or offset or amount or flight) and origin == nxt
    if phase == ESTABLISHED:
        if sent_fin or flight > amount:
            return False
        if not amount:
            return not offset and not flight and origin == nxt
        return (flight > 0 and offset + amount == sent and ((origin + amount) & MASK) == nxt
                and ((una - origin) & MASK) <= amount)
    return (received_fin == sent_fin == 1 and sent == qlen and offset + amount == sent
            and 1 <= flight <= amount + 1 and ((origin + amount + 1) & MASK) == nxt
            and ((una - origin) & MASK) <= amount)

def options(data):
    mss = None
    at = 0
    known = {2: 4, 3: 3, 4: 2, 8: 10}
    while at < len(data):
        kind = data[at]
        if kind == 0:
            return (mss or 1220) if not any(data[at:]) else None
        if kind == 1:
            at += 1
            continue
        if at + 1 >= len(data):
            return None
        size = data[at + 1]
        if size < 2 or at + size > len(data):
            return None
        if kind in known and size != known[kind]:
            return None
        if kind == 5 and (not 10 <= size <= 34 or (size - 2) % 8):
            return None
        if kind == 2:
            if mss is not None:
                return None
            mss = int.from_bytes(data[at + 2:at + 4], "big")
            if not mss:
                return None
        at += size
    return mss or 1220

def decode(frame):
    if not 74 <= len(frame) <= 1514 or frame[:6] != MAC or frame[6] & 1 or not any(frame[6:12]):
        return None
    if frame[12:14] != b"\x86\xdd" or frame[14] >> 4 != 6 or frame[20] != 6 or not frame[21]:
        return None
    peer = frame[22:38]
    if frame[38:54] != IP or not any(peer) or peer[0] == 255 or peer in (IP, bytes(15) + b"\x01"):
        return None
    size = int.from_bytes(frame[18:20], "big")
    end = 54 + size
    header = (frame[66] >> 4) * 4
    if size < 20 or end > len(frame) or frame[66] & 15 or not 20 <= header <= size:
        return None
    sport, dport, seq, ack, _, flags, window, _, urgent = struct.unpack_from("!HHIIBBHHH", frame, 54)
    if not sport or dport != 7 or urgent or size - header > 512:
        return None
    mss = options(frame[74:54 + header])
    if mss is None:
        return None
    pseudo = frame[22:54] + struct.pack("!I3xB", size, 6)
    if checksum(pseudo + frame[54:end]):
        return None
    return dict(sport=sport, seq=seq, ack=ack, flags=flags, window=window,
                data=frame[54 + header:end], start=54 + header, mss=min(mss, 512))

def packet(*, seq, ack=0, flags=16, window=4096, data=b"", options=b"", padding=b"",
           peer_mac=bytes.fromhex("020304050607"), peer_ip=bytes.fromhex("fd000000000000000000000000000001"),
           port=45678, flow=0x61234567):
    assert len(options) % 4 == 0 and len(options) <= 40
    tcp = struct.pack("!HHIIBBHHH", port, 7, seq & MASK, ack & MASK,
                      ((20 + len(options)) // 4) << 4, flags, window, 0, 0) + options + data
    ip = struct.pack("!IHBB", flow, len(tcp), 6, 64) + peer_ip + IP
    raw = bytearray(MAC + peer_mac + b"\x86\xdd" + ip + tcp + padding)
    repair(raw)
    return bytes(raw)

def repair(frame):
    length = int.from_bytes(frame[18:20], "big")
    frame[70:72] = bytes(2)
    pseudo = bytes(frame[22:54]) + struct.pack("!I3xB", length, 6)
    struct.pack_into("!H", frame, 70, checksum(pseudo + bytes(frame[54:54 + length])))

def emit(frame, state, seq, ack, flags, offset=0, length=0):
    opt = b"\x02\x04\x02\x00" if flags & 2 else b""
    window = 0 if get(state, 64, 2) or state[5] else 512
    tcp = struct.pack("!HHIIBBHHH", 7, get(state, 32, 2), seq & MASK, ack & MASK,
                      ((20 + len(opt)) // 4) << 4, flags, window, 0, 0) + opt + state[128 + offset:128 + offset + length]
    ip = frame[14:18] + struct.pack("!HBB", len(tcp), 6, 64) + IP + frame[22:38]
    result = bytearray(frame[6:12] + MAC + b"\x86\xdd" + ip + tcp)
    repair(result)
    return bytes(result)

def clear_queue(state):
    state[64:72] = bytes(8)
    state[128:] = bytes(512)
    put(state, 72, get(state, 16))

def model(frame, capacity, original):
    if len(original) != STATE_BYTES or capacity < OUTPUT_BYTES:
        return BAD, b"", original
    state = bytearray(original)
    if not frame:
        if any(state[:8] + state[12:]):
            return BAD, b"", original
        state[:4] = MAGIC
        return 0, b"", bytes(state)
    item = decode(frame)
    if item is None or not valid_state(state) or state[4] == CLOSED:
        return BAD, b"", original
    phase = state[4]
    flags, seq, ack, data = (item[key] for key in ("flags", "seq", "ack", "data"))
    def result(wire=b""):
        assert valid_state(state)
        return len(wire), wire, bytes(state)
    if phase == LISTEN:
        if flags not in (2, 194) or data:
            return BAD, b"", original
        state[4] = SYN_RCVD
        iss = get(state, 8)
        for at, value in ((12, iss), (16, iss + 1), (20, seq + 1), (24, seq), (56, seq), (60, 0), (72, iss)):
            put(state, at, value)
        for at, value in ((28, item["window"]), (30, item["mss"]), (32, item["sport"])):
            put(state, at, value, 2)
        state[34:40], state[40:56] = frame[6:12], frame[22:38]
        return result(emit(frame, state, iss, seq + 1, 18))
    if item["sport"] != get(state, 32, 2) or frame[6:12] != state[34:40] or frame[22:38] != state[40:56]:
        return BAD, b"", original
    if phase == SYN_RCVD and flags in (2, 194) and not data and seq == get(state, 24):
        return result(emit(frame, state, get(state, 8), get(state, 20), 18))
    if flags in (4, 20) and not data:
        if seq != get(state, 20):
            return BAD, b"", original
        state[4] = CLOSED
        put(state, 12, get(state, 16))
        clear_queue(state)
        return result()
    if flags not in (16, 24, 17, 25):
        return BAD, b"", original
    if seq != get(state, 20):
        return result(emit(frame, state, get(state, 16), get(state, 20), 16))
    una, nxt = get(state, 12), get(state, 16)
    if ((ack - una) & MASK) > ((nxt - una) & MASK) or phase == SYN_RCVD and ack != nxt:
        return BAD, b"", original
    was_queue = get(state, 64, 2)
    put(state, 12, ack)
    if phase == SYN_RCVD:
        state[4] = ESTABLISHED
    if ack == nxt:
        state[68:72] = bytes(4)
        put(state, 72, nxt)
        if get(state, 66, 2) == get(state, 64, 2):
            clear_queue(state)
        if phase == LAST_ACK:
            state[4] = CLOSED
            return result()
    if (((seq - get(state, 56)) & MASK) < 0x80000000 and
            (seq != get(state, 56) or ((ack - get(state, 60)) & MASK) < 0x80000000)):
        put(state, 28, item["window"], 2)
        put(state, 56, seq)
        put(state, 60, ack)
    ack_needed = bool(data or flags & 1 or (was_queue and not get(state, 64, 2)))
    if not get(state, 64, 2) and not state[5] and (data or flags & 1):
        state[128:128 + len(data)] = data
        put(state, 64, len(data), 2)
        put(state, 20, get(state, 20) + len(data) + (flags & 1))
        state[5] = flags & 1
    if get(state, 12) == get(state, 16):
        sent, total = get(state, 66, 2), get(state, 64, 2)
        remaining = total - sent
        amount = min(remaining, get(state, 30, 2), get(state, 28, 2))
        fin = bool(state[5] and amount == remaining and get(state, 28, 2) > amount)
        if amount or fin:
            origin = get(state, 16)
            for at, value in ((68, sent), (70, amount), (66, sent + amount)):
                put(state, at, value, 2)
            put(state, 72, origin)
            put(state, 16, origin + amount + fin)
            if fin:
                state[6], state[4] = 1, LAST_ACK
            return result(emit(frame, state, origin, get(state, 20), (24 if amount else 16) | fin, sent, amount))
    if ack_needed:
        return result(emit(frame, state, get(state, 16), get(state, 20), 16))
    return result()
