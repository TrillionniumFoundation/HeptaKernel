#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent RFC 4861 owned-address Neighbor Solicitation/Advertisement oracle."""
from __future__ import annotations

import ctypes as C
import struct

from net_ipv6_support import (ROOT, BAD, CORE_SHA, MAC, IP, QUEUE, QUEUE_NAMES,
    BOOT, LINKER, sha, run, section, compile_subject, bind_text, validate_compiler,
    checksum, recalc)

SOURCE = ROOT / "src/net_ethernet_ndp.hepta"
SOLICITED = bytes.fromhex("ff0200000000000000000001ff000002")
ALLNODES = bytes.fromhex("ff020000000000000000000000000001")
GROUP_MAC = bytes.fromhex("3333ff000002")
ALLNODES_MAC = bytes.fromhex("333300000001")


def packet(rng, index, *, dad=False, unicast=False, slla=True, options=b"", padding=0):
    peer = bytes((2,)) + rng.randbytes(5)
    source = bytes(16) if dad else b"\xfd" + rng.randbytes(15)
    destination = IP if unicast else SOLICITED
    options = (b"\x01\x01" + peer if slla else b"") + options
    icmp = struct.pack("!BBHI", 135, 0, 0, index & 0xFFFFFFFF) + IP + options
    header = struct.pack("!IHBB", 6 << 28 | rng.randrange(1 << 28), len(icmp), 58, 255)
    frame = bytearray((MAC if unicast else GROUP_MAC) + peer + b"\x86\xdd" +
                      header + source + destination + icmp + rng.randbytes(padding))
    recalc(frame)
    return bytes(frame)


def oracle(frame, capacity, unused=b""):
    if not 78 <= len(frame) <= 1514 or capacity < 86 or unused:
        return BAD, None
    if frame[12:14] != b"\x86\xdd" or frame[6] & 1 or not any(frame[6:12]):
        return BAD, None
    if frame[14] >> 4 != 6 or frame[20:22] != b"\x3a\xff" or frame[54:56] != b"\x87\0":
        return BAD, None
    size = struct.unpack_from("!H", frame, 18)[0]
    if size < 24 or 54 + size > len(frame) or frame[62:78] != IP:
        return BAD, None
    source, destination = frame[22:38], frame[38:54]
    if destination not in (IP, SOLICITED) or frame[:6] != (MAC if destination == IP else GROUP_MAC):
        return BAD, None
    dad = source == bytes(16)
    if source[0] == 255 or (dad and destination != SOLICITED):
        return BAD, None
    pseudo = source + destination + struct.pack("!I3xB", size, 58)
    message = frame[54:54 + size]
    if checksum(pseudo + message):
        return BAD, None
    # Parse variable-size options as a sequence, independently of native control flow.
    options = message[24:]
    while options:
        if len(options) < 2 or not options[1] or options[1] * 8 > len(options):
            return BAD, None
        length = options[1] * 8
        if options[0] == 1 and (dad or length != 8 or options[2:8] != frame[6:12]):
            return BAD, None
        options = options[length:]
    target = ALLNODES if dad else source
    target_mac = ALLNODES_MAC if dad else frame[6:12]
    advertisement = bytearray(struct.pack("!BBHI", 136, 0, 0, 0x20000000 if dad else 0x60000000)
                             + IP + b"\x02\x01" + MAC)
    pseudo = IP + target + struct.pack("!I3xB", len(advertisement), 58)
    struct.pack_into("!H", advertisement, 2, checksum(pseudo + advertisement))
    header = struct.pack("!IHBB", 6 << 28, len(advertisement), 58, 255) + IP + target
    return 86, bytes(target_mac + MAC + b"\x86\xdd" + header + advertisement)


BAD_KINDS = ("hop", "code", "type", "checksum", "version", "next-header", "target",
    "destination", "source-multicast", "source-mac-zero", "source-mac-multicast",
    "short-payload", "long-payload", "zero-option", "truncated-option", "odd-option-tail",
    "slla-size", "slla-mismatch", "dad-slla", "dad-unicast", "ether-type")


def corrupt(frame, kind):
    frame = bytearray(frame)
    if kind == "hop": frame[21] = 254
    elif kind == "code": frame[55] = 1
    elif kind == "type": frame[54] = 136
    elif kind == "checksum": frame[56] ^= 1; return bytes(frame)
    elif kind == "version": frame[14] = 0x40
    elif kind == "next-header": frame[20] = 17
    elif kind == "target": frame[77] ^= 1
    elif kind == "destination": frame[53] ^= 1
    elif kind == "source-multicast": frame[22] = 255
    elif kind == "source-mac-zero": frame[6:12] = bytes(6)
    elif kind == "source-mac-multicast": frame[6] |= 1
    elif kind == "short-payload": frame[18:20] = b"\0\x17"
    elif kind == "long-payload": frame[18:20] = b"\xff\xff"
    elif kind == "zero-option": frame[79] = 0
    elif kind == "truncated-option": frame[79] = 255
    elif kind == "odd-option-tail":
        frame = frame[:78] + b"\x7f"; frame[18:20] = b"\0\x19"
    elif kind == "slla-size":
        frame = frame[:86] + bytes(8); frame[79] = 2; frame[18:20] = b"\0\x28"
    elif kind == "slla-mismatch": frame[85] ^= 1
    elif kind == "dad-slla": frame[22:38] = bytes(16)
    elif kind == "dad-unicast":
        frame = frame[:78]; frame[18:20] = b"\0\x18"; frame[22:38] = bytes(16)
        frame[:6] = MAC; frame[38:54] = IP
    elif kind == "ether-type": frame[13] ^= 1
    else: raise AssertionError(kind)
    recalc(frame)
    return bytes(frame)


def load_subject(core, directory, source=None):
    subject = compile_subject(core, SOURCE.read_bytes() if source is None else source,
                              directory, {"f0": "net_ndp_reply"})
    shared = directory / "ndp.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    identity = bind_text(shared, [subject], directory)
    library = C.CDLL(str(shared))
    fn = library.net_ndp_reply
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(shared.read_bytes())}


def mutations():
    source = SOURCE.read_bytes()
    replacements = {
        "ignore-hop": (b"compare.eq(b_header_hop,b_header_maxhop)", b"compare.eq(b_header_hop,b_header_hop)"),
        "ignore-checksum": (b"compare.eq(b_checksum_sum,b_checksum_wanted)", b"compare.eq(b_checksum_sum,b_checksum_sum)"),
        "accept-dad-slla": (b"bool.not(b_source_option_dad)", b"compare.eq(b_source_option_dad,b_source_option_dad)"),
        "ignore-slla-binding": (b"compare.eq(b_source_option_value_actual,b_source_option_value_expected)", b"compare.eq(b_source_option_value_actual,b_source_option_value_actual)"),
        "dad-solicited-flag": (b"select(b_write_header_dad,b_write_header_unsolicited,b_write_header_solicited)", b"select(b_write_header_dad,b_write_header_solicited,b_write_header_solicited)"),
        "dad-unicast-mac": (b"select(b_write_mac_byte_dad,b_write_mac_byte_multicast,b_write_mac_byte_peer)", b"select(b_write_mac_byte_dad,b_write_mac_byte_peer,b_write_mac_byte_peer)"),
        "wrong-reply-checksum": (b"bit.xor(b_finish_sum,b_finish_mask)", b"bit.or(b_finish_sum,b_finish_mask)"),
    }
    # Route the refused target arm into the same destination validation as the valid arm.
    old = next(x for x in source.splitlines() if x.startswith(b"  branch b_target_valid "))
    destination = old.split(b"b_target_valid ", 1)[1].split(b" b_reject()", 1)[0]
    replacements["ignore-target"] = (old, old.replace(b"b_reject()", destination))
    result = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1 and old != new, name
        result[name] = source.replace(old, new)
    return result
