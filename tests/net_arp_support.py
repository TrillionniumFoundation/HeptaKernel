#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent RFC 826 packet construction and byte oracle for an owned IPv4 address."""
from __future__ import annotations

import ctypes as C
from pathlib import Path
import struct

from net_ipv6_support import (ROOT, BAD, CORE_SHA, MAC, QUEUE, QUEUE_NAMES, BOOT,
    LINKER, sha, run, section, compile_subject, bind_text, validate_compiler)

IP = bytes((192, 0, 2, 2))
SOURCE = ROOT / "src/net_ethernet_arp.hepta"


def packet(rng, index, *, broadcast=True, probe=False, padding=18):
    peer = bytes((2,)) + rng.randbytes(5)
    sender_ip = bytes(4) if probe else bytes((192, 0, 2, 3 + index % 250))
    header = struct.pack("!HHBBH", 1, 0x800, 6, 4, 1)
    return ((bytes((255,)) * 6 if broadcast else MAC) + peer + b"\x08\x06"
            + header + peer + sender_ip + rng.randbytes(6) + IP + rng.randbytes(padding))


def oracle(frame, capacity, unused=b""):
    if not 42 <= len(frame) <= 1514 or capacity < 60 or unused:
        return BAD, None
    destination, source, ethertype = frame[:6], frame[6:12], frame[12:14]
    if destination not in (MAC, b"\xff" * 6) or source[0] & 1 or not any(source):
        return BAD, None
    if ethertype != b"\x08\x06" or frame[14:22] != struct.pack("!HHBBH", 1, 0x800, 6, 4, 1):
        return BAD, None
    if frame[22:28] != source or frame[38:42] != IP:
        return BAD, None
    reply = (source + MAC + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, 2)
             + MAC + IP + source + frame[28:32] + bytes(18))
    assert len(reply) == 60
    return 60, reply


BAD_KINDS = ("ether-type", "hardware", "protocol", "hardware-length", "protocol-length",
             "opcode", "target", "sender-mismatch", "source-multicast", "source-zero")


def corrupt(frame, kind):
    frame = bytearray(frame)
    fields = {"ether-type": 13, "hardware": 15, "protocol": 17,
              "hardware-length": 18, "protocol-length": 19, "opcode": 21,
              "target": 41, "sender-mismatch": 22}
    if kind in fields:
        frame[fields[kind]] ^= 1
    elif kind == "source-multicast":
        frame[6] |= 1
        frame[22] |= 1
    elif kind == "source-zero":
        frame[6:12] = frame[22:28] = bytes(6)
    else:
        raise AssertionError(kind)
    return bytes(frame)


def load_subject(core, directory, source=None):
    subject = compile_subject(core, SOURCE.read_bytes() if source is None else source,
                              directory, {"f0": "net_arp_reply"})
    shared = directory / "arp.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    identity = bind_text(shared, [subject], directory)
    library = C.CDLL(str(shared))
    fn = library.net_arp_reply
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(shared.read_bytes())}


def mutations():
    source = SOURCE.read_bytes()
    pairs = {
        "ignore-owned-address": (b"compare.eq(b_ip_byte_actual,b_ip_byte_expected)",
                                  b"compare.eq(b_ip_byte_actual,b_ip_byte_actual)"),
        "ignore-sender-binding": (b"compare.eq(b_mac_byte_source,b_mac_byte_sha)",
                                   b"compare.eq(b_mac_byte_source,b_mac_byte_source)"),
        "wrong-operation": (b'b_write_byte_reply:u8 = const() {"value":2}',
                             b'b_write_byte_reply:u8 = const() {"value":1}'),
        "padding-disclosure": (b'b_write_byte_pad:u8 = const() {"value":0}',
                               b'b_write_byte_pad:u8 = const() {"value":165}'),
    }
    result = {}
    for name, (old, new) in pairs.items():
        assert source.count(old) == 1
        result[name] = source.replace(old, new)
    return result
