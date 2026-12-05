#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Ethernet/IPv4 UDP echo packet oracle (RFC 768 and RFC 862)."""
from __future__ import annotations

import ctypes as C
import struct

from net_ipv6_support import (ROOT, BAD, CORE_SHA, MAC, QUEUE, QUEUE_NAMES, BOOT,
    LINKER, sha, run, section, compile_subject, bind_text, validate_compiler, checksum)

IP = bytes((192, 0, 2, 2))
SOURCE = ROOT / "src/net_ethernet_udp.hepta"


def recalc(frame, *, udp=True):
    iplen = struct.unpack_from("!H", frame, 16)[0]
    ulen = struct.unpack_from("!H", frame, 38)[0]
    frame[24:26] = bytes(2)
    struct.pack_into("!H", frame, 24, checksum(bytes(frame[14:34])))
    if udp:
        frame[40:42] = bytes(2)
        pseudo = bytes(frame[26:34]) + struct.pack("!BBH", 0, 17, ulen)
        value = checksum(pseudo + bytes(frame[34:34 + ulen])) or 65535
        struct.pack_into("!H", frame, 40, value)
    return iplen


def packet(rng, index, length, *, no_checksum=False, padding=0):
    assert 0 <= length <= 1472 and length + padding <= 1472
    peer = bytes((2,)) + rng.randbytes(5)
    peer_ip = bytes((192, 0, 2, 3 + index % 250))
    data = bytearray(rng.randbytes(length))
    if length >= 4:
        data[:4] = struct.pack("!I", index)
    udp = struct.pack("!HHHH", rng.randrange(1, 65536), 7, 8 + length, 0) + data
    header = struct.pack("!BBHHHBBH", 0x45, rng.randrange(256), 20 + len(udp),
                         rng.randrange(65536), rng.choice((0, 0x4000)), rng.randrange(1, 256), 17, 0)
    frame = bytearray(MAC + peer + b"\x08\x00" + header + peer_ip + IP + udp + rng.randbytes(padding))
    recalc(frame, udp=not no_checksum)
    return bytes(frame)


def oracle(frame, capacity, unused=b""):
    if not 42 <= len(frame) <= 1514 or capacity < 60 or unused:
        return BAD, None
    if frame[:6] != MAC or frame[6] & 1 or not any(frame[6:12]) or frame[12:14] != b"\x08\x00":
        return BAD, None
    if frame[14] != 0x45 or not frame[22] or frame[23] != 17:
        return BAD, None
    if frame[30:34] != IP or frame[26:30] == IP or not 0 < frame[26] < 224 or frame[26] == 127:
        return BAD, None
    iplen, fragment = struct.unpack_from("!H2xH", frame, 16)
    sport, dport, ulen, uck = struct.unpack_from("!HHHH", frame, 34)
    end = 14 + iplen
    size = max(60, end)
    if fragment & 0xBFFF or ulen < 8 or iplen != 20 + ulen or end > len(frame) or size > capacity:
        return BAD, None
    if not sport or dport != 7 or checksum(frame[14:34]):
        return BAD, None
    pseudo = frame[26:34] + struct.pack("!BBH", 0, 17, ulen)
    if uck and checksum(pseudo + frame[34:end]):
        return BAD, None
    # Reconstruct headers independently rather than copying the implementation's operations.
    header = bytearray(struct.pack("!BBHHHBBH", 0x45, frame[15], iplen,
                                  struct.unpack_from("!H", frame, 18)[0], fragment, 64, 17, 0)
                       + IP + frame[26:30])
    struct.pack_into("!H", header, 10, checksum(bytes(header)))
    udp = bytearray(struct.pack("!HHHH", dport, sport, ulen, 0) + frame[42:end])
    value = checksum(IP + frame[26:30] + struct.pack("!BBH", 0, 17, ulen) + bytes(udp)) or 65535
    struct.pack_into("!H", udp, 6, value)
    reply = frame[6:12] + MAC + b"\x08\x00" + header + udp
    return size, bytes(reply) + bytes(size - len(reply))


def zero_checksum_packet(rng, index):
    frame = bytearray(packet(rng, index, 2, no_checksum=True))
    frame[42:44] = bytes(2)
    pseudo = bytes(frame[26:34]) + struct.pack("!BBH", 0, 17, 10)
    value = checksum(pseudo + bytes(frame[34:44]))
    struct.pack_into("!H", frame, 42, value)
    assert checksum(pseudo + bytes(frame[34:44])) == 0
    assert frame[40:42] == bytes(2)
    return bytes(frame)


BAD_KINDS = ("ip-checksum", "udp-checksum", "target-ip", "target-port", "source-port",
    "fragment", "reserved-flag", "more-fragments", "version", "options", "ttl", "protocol",
    "source-zero", "source-loopback", "source-multicast", "source-self", "udp-length",
    "ip-length", "source-mac", "source-mac-zero", "ether-type")


def corrupt(frame, kind):
    frame = bytearray(frame)
    rebuild = True
    if kind == "ip-checksum": frame[24] ^= 1; rebuild = False
    elif kind == "udp-checksum": frame[40] ^= 1; rebuild = False
    elif kind == "target-ip": frame[33] ^= 1
    elif kind == "target-port": frame[37] ^= 1
    elif kind == "source-port": frame[34:36] = bytes(2)
    elif kind == "fragment": frame[21] = 1
    elif kind == "reserved-flag": frame[20] |= 0x80
    elif kind == "more-fragments": frame[20] |= 0x20
    elif kind == "version": frame[14] = 0x65
    elif kind == "options": frame[14] = 0x46
    elif kind == "ttl": frame[22] = 0
    elif kind == "protocol": frame[23] = 6
    elif kind == "source-zero": frame[26:30] = bytes(4)
    elif kind == "source-loopback": frame[26] = 127
    elif kind == "source-multicast": frame[26] = 224
    elif kind == "source-self": frame[26:30] = IP
    elif kind == "udp-length": frame[38:40] = b"\0\7"
    elif kind == "ip-length": frame[16:18] = b"\xff\xff"
    elif kind == "source-mac": frame[6] |= 1
    elif kind == "source-mac-zero": frame[6:12] = bytes(6)
    elif kind == "ether-type": frame[13] = 6
    else: raise AssertionError(kind)
    if rebuild: recalc(frame)
    return bytes(frame)


def load_subject(core, directory, source=None):
    subject = compile_subject(core, SOURCE.read_bytes() if source is None else source,
                              directory, {"f0": "net_udp_reply"})
    shared = directory / "udp.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    identity = bind_text(shared, [subject], directory)
    library = C.CDLL(str(shared))
    fn = library.net_udp_reply
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(shared.read_bytes())}


def mutations():
    source = SOURCE.read_bytes()
    replacements = {
        "ignore-owned-ip": (b"compare.eq(b_ip_ip,b_ip_own)", b"compare.eq(b_ip_ip,b_ip_ip)"),
        "ignore-udp-checksum": (b"compare.eq(uv_value,uv_mask)", b"compare.eq(uv_value,uv_value)"),
        "omit-port-swap": (b"select(b_byte_src_port,b_byte_plus2,b_byte_d)", b"select(b_byte_src_port,b_byte_i,b_byte_d)"),
        "wrong-ip-checksum": (b"bit.xor(b_checksum_ipsum,b_checksum_mask)", b"bit.or(b_checksum_ipsum,b_checksum_mask)"),
        "padding-disclosure": (b"select(b_byte_payload,b_byte_byte,b_byte_nil)", b"select(b_byte_payload,b_byte_byte,b_byte_byte)"),
        "zero-transmitted-checksum": (b"select(b_checksum_iszero,b_checksum_mask,b_checksum_ck)", b"select(b_checksum_iszero,b_checksum_ck,b_checksum_ck)"),
    }
    result = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1, name
        result[name] = source.replace(old, new)
    return result
