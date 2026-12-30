#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Ethernet/IPv6 UDP echo oracle, RFC 8200 section 8.1 and RFC 862."""
from __future__ import annotations

import ctypes as C
import ipaddress
import struct

from net_ipv6_support import (ROOT, BAD, CORE_SHA, MAC, IP, QUEUE, QUEUE_NAMES,
    BOOT, LINKER, sha, run, section, compile_subject, bind_text, validate_compiler, checksum)

SOURCE = ROOT / "src/net_ethernet_udp6.hepta"
MAX_PAYLOAD = 1452


def recalc(frame):
    length = struct.unpack_from("!H", frame, 58)[0]
    frame[60:62] = bytes(2)
    pseudo = bytes(frame[22:54]) + struct.pack("!I3xB", length, 17)
    value = checksum(pseudo + bytes(frame[54:54 + length])) or 65535
    struct.pack_into("!H", frame, 60, value)


def packet(rng, index, length, *, padding=0, trailing=0):
    assert 0 <= length <= MAX_PAYLOAD and 0 <= trailing <= MAX_PAYLOAD - length
    assert 0 <= padding <= MAX_PAYLOAD - length - trailing
    peer = b"\x02" + rng.randbytes(5)
    source = ipaddress.IPv6Address("fd00::").packed[:8] + (index + 3).to_bytes(8, "big")
    data = bytearray(rng.randbytes(length))
    if length >= 4: data[:4] = struct.pack("!I", index)
    udp = struct.pack("!HHHH", rng.randrange(1, 65536), 7, 8 + length, 0) + data
    header = struct.pack("!IHBB", 0x60000000 | rng.randrange(1 << 28), len(udp) + trailing, 17,
                         rng.randrange(1, 256)) + source + IP
    result = bytearray(MAC + peer + b"\x86\xdd" + header + udp + b"\xa5" * trailing + rng.randbytes(padding))
    recalc(result)
    return bytes(result)


def oracle(frame, capacity, unused=b""):
    if not 62 <= len(frame) <= 1514 or capacity < 62 or unused:
        return BAD, None
    dst_mac, src_mac, ether = frame[:6], frame[6:12], frame[12:14]
    if dst_mac != MAC or src_mac[0] & 1 or not any(src_mac) or ether != b"\x86\xdd":
        return BAD, None
    version_flow, payload_length, next_header, hops = struct.unpack_from("!IHBB", frame, 14)
    src, dst = frame[22:38], frame[38:54]
    peer = ipaddress.IPv6Address(src)
    if version_flow >> 28 != 6 or next_header not in (17, 44) or not hops or dst != IP:
        return BAD, None
    if peer.is_multicast or peer.is_unspecified or peer.is_loopback or src == IP:
        return BAD, None
    transport = 54
    if next_header == 44:
        if len(frame) < 70 or payload_length < 16:
            return BAD, None
        following, _, fragment, _ = struct.unpack_from("!BBHI", frame, 54)
        if following != 17 or fragment & 0xfff9:
            return BAD, None
        transport = 62
    carried = payload_length - (transport - 54)
    sport, dport, length, check = struct.unpack_from("!HHHH", frame, transport)
    end = 54 + payload_length
    transport_end = transport + length
    reply_end = 54 + length
    if carried < 8 or length < 8 or length > carried or end > len(frame) or reply_end > capacity:
        return BAD, None
    if not sport or dport != 7 or check == 0:
        return BAD, None
    pseudo = src + dst + struct.pack("!I3xB", length, 17)
    if checksum(pseudo + frame[transport:transport_end]):
        return BAD, None
    header = struct.pack("!IHBB", version_flow, length, 17, 64) + IP + src
    udp = bytearray(struct.pack("!HHHH", 7, sport, length, 0) + frame[transport + 8:transport_end])
    value = checksum(IP + src + struct.pack("!I3xB", length, 17) + bytes(udp)) or 65535
    struct.pack_into("!H", udp, 6, value)
    return reply_end, src_mac + MAC + b"\x86\xdd" + header + bytes(udp)


def zero_checksum_packet(rng, index):
    frame = bytearray(packet(rng, index, 2))
    frame[60:64] = bytes(4)
    pseudo = bytes(frame[22:54]) + struct.pack("!I3xB", 10, 17)
    value = checksum(pseudo + bytes(frame[54:64]))
    struct.pack_into("!H", frame, 62, value)
    assert checksum(pseudo + bytes(frame[54:64])) == 0
    frame[60:62] = b"\xff\xff"
    assert oracle(bytes(frame), 64)[1][60:62] == b"\xff\xff"
    return bytes(frame)


BAD_KINDS = ("checksum", "zero-checksum", "target-ip", "source-zero", "source-loopback",
    "source-multicast", "source-self", "source-mac-group", "source-mac-zero", "target-mac",
    "target-port", "source-port", "udp-short", "udp-long", "udp-mismatch", "ip-short",
    "ip-long", "version", "hop-limit", "next-header", "fragment", "extension", "ether-type")


def corrupt(frame, kind):
    frame = bytearray(frame)
    rebuild = True
    if kind == "checksum": frame[60] ^= 1; rebuild = False
    elif kind == "zero-checksum": frame[60:62] = bytes(2); rebuild = False
    elif kind == "target-ip": frame[53] ^= 1
    elif kind == "source-zero": frame[22:38] = bytes(16)
    elif kind == "source-loopback": frame[22:38] = bytes(15) + b"\x01"
    elif kind == "source-multicast": frame[22] = 255
    elif kind == "source-self": frame[22:38] = IP
    elif kind == "source-mac-group": frame[6] |= 1
    elif kind == "source-mac-zero": frame[6:12] = bytes(6)
    elif kind == "target-mac": frame[5] ^= 1
    elif kind == "target-port": frame[57] = 8
    elif kind == "source-port": frame[54:56] = bytes(2)
    elif kind == "udp-short": frame[58:60] = b"\0\7"
    elif kind == "udp-long": frame[58:60] = b"\xff\xff"
    elif kind == "udp-mismatch": frame[59] ^= 1
    elif kind == "ip-short": frame[18:20] = b"\0\7"
    elif kind == "ip-long": frame[18:20] = b"\xff\xff"
    elif kind == "version": frame[14] = 0x40
    elif kind == "hop-limit": frame[21] = 0
    elif kind == "next-header": frame[20] = 6
    elif kind == "fragment": frame[20] = 44
    elif kind == "extension": frame[20] = 0
    elif kind == "ether-type": frame[12:14] = b"\x08\x06"
    else: raise AssertionError(kind)
    if rebuild:
        recalc(frame)
        if kind in ("udp-short", "udp-long", "udp-mismatch"):
            # Keep the IPv6-carried checksum valid while corrupting only the
            # UDP length relation, so the length guard is tested independently.
            frame[60:62] = bytes(2)
            carried = struct.unpack_from("!H", frame, 18)[0]
            pseudo = bytes(frame[22:54]) + struct.pack("!I3xB", carried, 17)
            struct.pack_into("!H", frame, 60,
                             checksum(pseudo + bytes(frame[54:54 + carried])) or 65535)
    return bytes(frame)


def load_subject(core, directory, source=None):
    subject = compile_subject(core, SOURCE.read_bytes() if source is None else source,
                              directory, {"f0": "net_udp6_reply"})
    shared = directory / "udp6.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    identity = bind_text(shared, [subject], directory)
    library = C.CDLL(str(shared))
    fn = library.net_udp6_reply
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(shared.read_bytes())}


def mutations():
    source = SOURCE.read_bytes()
    replacements = {
        "ignore-owned-ip": (b"compare.eq(d_d,d_want)", b"compare.eq(d_d,d_d)"),
        "ignore-checksum": (b"compare.eq(k_sum,k_mask)", b"compare.eq(k_sum,k_sum)"),
        "allow-zero-checksum": (b"compare.ne(l_ck,l_zero)", b"compare.eq(l_ck,l_ck)"),
        "ignore-udp-length": (b"compare.le(l_ulen,l_size)", b"compare.eq(l_size,l_size)"),
        "require-equal-udp-length": (b"compare.le(l_ulen,l_size)", b"compare.eq(l_ulen,l_size)"),
        "ignore-udp-minimum": (b"compare.le(l_min,l_ulen)", b"compare.eq(l_min,l_min)"),
        "use-ip-checksum-length": (b"checksum(l_f,l_o,l_end,l_ulen,l_extra)", b"checksum(l_f,l_o,l_end,l_size,l_extra)"),
        "include-ip-trailing-bytes": (b"int.add.wrap(l_header,l_ulen)", b"int.add.wrap(l_header,l_size)"),
        "omit-port-swap": (b"select(v_port1,v_plus2,v_d)", b"select(v_port1,v_i,v_d)"),
        "omit-ip-swap": (b"select(v_ip1,v_plus16,v_b)", b"select(v_ip1,v_i,v_b)"),
        "zero-transmitted-checksum": (b"select(f_iszero,f_mask,f_ck)", b"select(f_iszero,f_ck,f_ck)"),
    }
    result = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1, name
        result[name] = source.replace(old, new)
    return result
