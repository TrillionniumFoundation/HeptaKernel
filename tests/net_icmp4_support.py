#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Ethernet/IPv4 ICMP Echo packet model (RFC 792)."""
from __future__ import annotations

import ctypes as C
import struct

from net_ipv6_support import (ROOT, BAD, CORE_SHA, MAC, sha, run, checksum,
                              compile_subject, bind_text, replace_once)

IP = bytes((192, 0, 2, 2))
SOURCE = ROOT / "src/net_ethernet_icmp4.hepta"


def recalc(frame, *, icmp=True):
    frame[24:26] = bytes(2)
    struct.pack_into("!H", frame, 24, checksum(bytes(frame[14:34])))
    if icmp:
        end = 14 + struct.unpack_from("!H", frame, 16)[0]
        frame[36:38] = bytes(2)
        struct.pack_into("!H", frame, 36, checksum(bytes(frame[34:end])))


def packet(rng, index, length, *, padding=0):
    assert 0 <= length <= 1472 and length + padding <= 1472
    peer = bytes((2,)) + rng.randbytes(5)
    peer_ip = bytes((192, 0, 2, 3 + index % 250))
    message = struct.pack("!BBHHH", 8, 0, 0, rng.randrange(65536), index % 65536) + rng.randbytes(length)
    header = struct.pack("!BBHHHBBH", 0x45, rng.randrange(256), 20 + len(message),
                         rng.randrange(65536), rng.choice((0, 0x4000)), rng.randrange(1, 256), 1, 0)
    frame = bytearray(MAC + peer + b"\x08\x00" + header + peer_ip + IP + message + rng.randbytes(padding))
    recalc(frame)
    return bytes(frame)


def zero_checksum_packet(rng, index, *, reply=False):
    frame = bytearray(packet(rng, index, 0 if reply else 2))
    frame[38:42] = b"\xff\xff\0\0" if reply else bytes(4)
    if not reply:
        frame[36:38] = frame[42:44] = bytes(2)
        struct.pack_into("!H", frame, 42, checksum(bytes(frame[34:44])))
    recalc(frame)
    if not reply: assert frame[36:38] == bytes(2)
    else: assert oracle(bytes(frame), 2048)[1][36:38] == bytes(2)
    return bytes(frame)


def oracle(frame, capacity, unused=b""):
    if not 42 <= len(frame) <= 1514 or capacity < 60 or unused:
        return BAD, None
    if frame[:6] != MAC or frame[6] & 1 or not any(frame[6:12]) or frame[12:14] != b"\x08\x00":
        return BAD, None
    if frame[14] != 0x45 or not frame[22] or frame[23] != 1 or frame[34:36] != b"\x08\0":
        return BAD, None
    if frame[30:34] != IP or frame[26:30] == IP or not 0 < frame[26] < 224 or frame[26] == 127:
        return BAD, None
    total, fragment = struct.unpack_from("!H2xH", frame, 16)
    end, size = 14 + total, max(60, 14 + total)
    if not 28 <= total <= 1500 or end > len(frame) or size > capacity or fragment & 0xBFFF:
        return BAD, None
    if checksum(frame[14:34]) or checksum(frame[34:end]):
        return BAD, None
    # Construct independent headers from decoded fields; no implementation helper is used.
    header = bytearray(struct.pack("!BBHHHBBH", 0x45, frame[15], total,
        struct.unpack_from("!H", frame, 18)[0], fragment, 64, 1, 0) + IP + frame[26:30])
    struct.pack_into("!H", header, 10, checksum(bytes(header)))
    identifier, sequence = struct.unpack_from("!HH", frame, 38)
    message = bytearray(struct.pack("!BBHHH", 0, 0, 0, identifier, sequence) + frame[42:end])
    struct.pack_into("!H", message, 2, checksum(bytes(message)))
    result = frame[6:12] + MAC + b"\x08\x00" + header + message
    return size, bytes(result) + bytes(size - len(result))


BAD_KINDS = ("ip-checksum", "icmp-checksum", "target-ip", "target-mac", "type", "code",
    "fragment", "reserved-flag", "more-fragments", "version", "options", "ttl", "protocol",
    "source-zero", "source-loopback", "source-multicast", "source-self", "icmp-short",
    "ip-length", "source-mac", "source-mac-zero", "ether-type", "broadcast", "multicast")


def corrupt(frame, kind):
    data = bytearray(frame)
    rebuild = True
    if kind == "ip-checksum": data[24] ^= 1; rebuild = False
    elif kind == "icmp-checksum": data[36] ^= 1; rebuild = False
    elif kind == "target-ip": data[33] ^= 1
    elif kind == "target-mac": data[0] ^= 2
    elif kind == "type": data[34] = 0
    elif kind == "code": data[35] = 1
    elif kind == "fragment": data[21] = 1
    elif kind == "reserved-flag": data[20] |= 0x80
    elif kind == "more-fragments": data[20] |= 0x20
    elif kind == "version": data[14] = 0x65
    elif kind == "options": data[14] = 0x46
    elif kind == "ttl": data[22] = 0
    elif kind == "protocol": data[23] = 17
    elif kind == "source-zero": data[26:30] = bytes(4)
    elif kind == "source-loopback": data[26] = 127
    elif kind == "source-multicast": data[26] = 224
    elif kind == "source-self": data[26:30] = IP
    elif kind == "icmp-short": data[16:18] = b"\0\x1b"
    elif kind == "ip-length": data[16:18] = b"\xff\xff"
    elif kind == "source-mac": data[6] |= 1
    elif kind == "source-mac-zero": data[6:12] = bytes(6)
    elif kind == "ether-type": data[13] = 6
    elif kind == "broadcast": data[30:34] = b"\xff" * 4
    elif kind == "multicast": data[30] = 224
    else: raise AssertionError(kind)
    if rebuild: recalc(data)
    return bytes(data)


def load_subject(core, directory, source=None):
    subject = compile_subject(core, SOURCE.read_bytes() if source is None else source,
                              directory, {"f0": "net_icmp4_reply"})
    library = directory / "icmp4.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", library, subject["path"]])
    identity = bind_text(library, [subject], directory)
    handle = C.CDLL(str(library)); fn = handle.net_icmp4_reply
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(library.read_bytes())}


def mutations():
    source = SOURCE.read_bytes()
    changes = {
        "skip-ip-checksum": (b'verify_ip_ok:bool = compare.eq(verify_ip,verify_complete)', b'verify_ip_ok:bool = const() {"value":true}'),
        "skip-icmp-checksum": (b'verify_icmp_ok:bool = compare.eq(verify_message,verify_complete)', b'verify_icmp_ok:bool = const() {"value":true}'),
        "accept-fragment": (b'length_unfragmented:bool = compare.eq(length_bits,length_zero)', b'length_unfragmented:bool = const() {"value":true}'),
        "accept-other-address": (b'addresses_target:bool = compare.eq(addresses_dst,addresses_own)', b'addresses_target:bool = const() {"value":true}'),
        "keep-request-type": (b'byte_clear:bool = bool.or(byte_checksums,byte_type)', b'byte_clear:bool = bool.or(byte_checksums,byte_checksums)'),
        "zero-reply-checksum": (b'finish_icmp_check:u64 = bit.xor(finish_message,finish_mask)', b'finish_icmp_check:u64 = const() {"value":0}'),
        "wrong-reply-ttl": (b'byte_ttl:u8 = const() {"value":64}', b'byte_ttl:u8 = const() {"value":63}'),
        "leak-padding": (b'byte_original:u8 = select(byte_payload,byte_read,byte_nil)', b'byte_original:u8 = select(byte_payload,byte_read,byte_read)'),
    }
    return {name: replace_once(source, old, new) for name, (old, new) in changes.items()}
