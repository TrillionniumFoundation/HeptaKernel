#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the actual native TCP6 owner against complete wire/state oracles."""
from __future__ import annotations
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import random
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
from net_ipv6_support import ROOT, CORE_SHA, BAD, sha, run, compile_subject, bind_text

SOURCE = ROOT / "src/net_ethernet_tcp6.hepta"


def load(compiler, source, output):
    subject = compile_subject(compiler, source, output / "owner", {"f0": "tcp6_owner"})
    shared = output / "owner.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    binding = bind_text(shared, [subject], output)
    lib = C.CDLL(str(shared))
    fn = lib.tcp6_owner
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, dict(native_text=binding, shared_sha256=sha(shared.read_bytes()))


class Checker:
    def __init__(self, function):
        self.fn = function
        self.counts = dict(calls=0, responses=0, consumed=0, refused=0)

    def call(self, frame, state, capacity=tcp.OUTPUT_BYTES):
        wanted, wire, after = tcp.model(frame, capacity, state)
        guard = b"\x96" * 32
        incoming = guard + frame + guard
        outgoing = guard + b"\xa5" * capacity + guard
        original = guard + state + guard
        p, o, s = (C.create_string_buffer(x) for x in (incoming, outgoing, original))
        result = self.fn(C.addressof(p) + 32, len(frame), C.addressof(o) + 32,
                         capacity, C.addressof(s) + 32, len(state))
        assert result == wanted, ("result", result, wanted, frame.hex(), state.hex())
        assert p.raw[:-1] == incoming, "input mutated"
        assert o.raw[:-1] == guard + wire + b"\xa5" * (capacity - len(wire)) + guard, "wire or output bounds"
        assert s.raw[:-1] == guard + after + guard, ("state or bounds", [(i, a, b) for i, (a, b) in enumerate(zip(s.raw[32:], after)) if a != b])
        self.counts["calls"] += 1
        self.counts["refused" if result == BAD else "responses" if result else "consumed"] += 1
        return result, wire, after


class Peer:
    def __init__(self, check, iss, irs, mss=512, window=4096, options=None):
        self.check, self.state = check, tcp.fresh(iss)
        self.step(b"")
        self.syn = tcp.packet(seq=irs, flags=2, window=window,
            options=struct.pack("!BBH", 2, 4, mss) if options is None else options)
        result, _ = self.step(self.syn)
        assert result == 78 and self.state[4] == tcp.SYN_RCVD

    def step(self, frame, capacity=tcp.OUTPUT_BYTES):
        result, wire, self.state = self.check.call(frame, self.state, capacity)
        return result, wire

    def send(self, data=b"", flags=16, window=4096, **kwargs):
        return self.step(tcp.packet(seq=tcp.get(self.state, 20), ack=tcp.get(self.state, 16),
                                   data=data, flags=flags, window=window, **kwargs))

    def drain(self, first=b"", window=4096):
        echoed = bytearray()
        if first:
            echoed.extend(first[54 + (first[66] >> 4) * 4:])
        calls = 0
        while tcp.get(self.state, 64, 2) or self.state[4] == tcp.LAST_ACK:
            calls += 1
            assert calls <= 520, "no forward progress"
            _, wire = self.send(window=window)
            if wire:
                echoed.extend(wire[54 + (wire[66] >> 4) * 4:])
        return bytes(echoed)


def campaign(fn):
    check = Checker(fn)
    rng = random.Random(0x929320261207)
    # End-to-end witnesses precede broad campaigns so every compiled mutation
    # has a short semantic counterexample and cannot pass on a process crash.
    for iss, irs, mss, window in ((0xffffffff, 0xfffffffe, 512, 4096),
                                 (0x12345678, 0x98765432, 7, 4096),
                                 (0xfffffff0, 0xfffffff0, 512, 1),
                                 (0, 0, 1, 4096)):
        peer = Peer(check, iss, irs, mss, window)
        initial = peer.state
        peer.step(peer.syn)
        assert peer.state == initial
        bad_ack = tcp.packet(seq=tcp.get(peer.state, 20), ack=(tcp.get(peer.state, 16) + 1) & tcp.MASK)
        assert peer.step(bad_ack)[0] == BAD
        peer.send(window=window)
        assert peer.state[4] == tcp.ESTABLISHED
        payload = rng.randbytes(37)
        frame = tcp.packet(seq=tcp.get(peer.state, 20), ack=tcp.get(peer.state, 16), data=payload, flags=24, window=window)
        _, first = peer.step(frame)
        pending = peer.state
        peer.step(frame)
        assert peer.state == pending
        assert peer.drain(first, window) == payload
        settled = peer.state
        _, duplicate = peer.step(frame)
        assert len(duplicate) == 74 and peer.state == settled
        _, wire = peer.send(data=b"last", flags=25, window=window)
        assert peer.drain(wire, window) == b"last"
        assert peer.state[4] == tcp.CLOSED
        assert peer.send()[0] == BAD
    # Every supported receive length, with sequence wrap and exact output bound.
    for length in range(513):
        peer = Peer(check, rng.getrandbits(32), (0xffffffff - length // 2) & tcp.MASK)
        peer.send()
        payload = rng.randbytes(length)
        _, first = peer.send(data=payload, flags=24 if payload else 16)
        assert peer.drain(first) == payload
        _, first = peer.send(flags=17)
        peer.drain(first)
        assert peer.state[4] == tcp.CLOSED
    # Zero window retains application bytes; a later admitted update transmits
    # them. Partial ACKs do not retire the retained in-flight segment.
    for mss in (1, 2, 7, 63, 255, 511, 512, 1220, 65535):
        peer = Peer(check, rng.getrandbits(32), rng.getrandbits(32), mss, 0)
        peer.send(window=0)
        payload = rng.randbytes(73)
        _, quiet = peer.send(data=payload, flags=24, window=0)
        assert len(quiet) == 74 and tcp.get(peer.state, 64, 2) == len(payload)
        assert tcp.get(peer.state, 12) == tcp.get(peer.state, 16)
        _, first = peer.send(window=31)
        flight = (tcp.get(peer.state, 16) - tcp.get(peer.state, 12)) & tcp.MASK
        if flight > 1:
            ack = (tcp.get(peer.state, 12) + flight // 2) & tcp.MASK
            peer.step(tcp.packet(seq=tcp.get(peer.state, 20), ack=ack, window=31))
            before = peer.state
            bad = tcp.packet(seq=tcp.get(peer.state, 20), ack=(tcp.get(peer.state, 16) + 1) & tcp.MASK)
            assert peer.step(bad)[0] == BAD and peer.state == before
        assert peer.drain(first, 31) == payload
        _, fin_ack = peer.send(flags=17, window=0)
        assert len(fin_ack) == 74 and peer.state[4] == tcp.ESTABLISHED and peer.state[5] == 1
        peer.send(window=1)
        assert peer.state[4] == tcp.LAST_ACK
        peer.send(window=1)
        assert peer.state[4] == tcp.CLOSED
    # Third handshake ACK may carry application bytes and FIN.
    for flags in (24, 25):
        peer = Peer(check, 0xffffffff, 0xffffffff, 3)
        _, first = peer.send(data=b"handshake-data", flags=flags)
        assert peer.drain(first) == b"handshake-data"
        assert peer.state[4] == (tcp.CLOSED if flags & 1 else tcp.ESTABLISHED)
    # Linux-shaped non-negotiated WS/SACK/TS SYN options and unknown TLVs.
    opts = b"\x02\x04\x05\xb4\x04\x02\x08\x0a" + struct.pack("!II", 0x12345678, 0) + b"\x01\x03\x03\x07"
    for options in (b"", opts, b"\x1e\x04\xaa\xbb", b"\x01\x00\x00\x00"):
        peer = Peer(check, rng.getrandbits(32), rng.getrandbits(32), options=options)
        peer.send()
        _, first = peer.send(data=b"opts", flags=24)
        assert peer.drain(first) == b"opts"
    peer = Peer(check, 0x12345678, 0xfffffff0)
    peer.send()
    state = peer.state
    valid = tcp.packet(seq=tcp.get(state, 20), ack=tcp.get(state, 16), data=b"bounded-owner", flags=24)
    malformed = []
    for at, value in ((0, 0), (6, 3), (12, 0), (14, 0x40), (20, 44), (21, 0),
                      (22, 255), (53, 3), (54, 0), (56, 0), (57, 8), (66, 0x51),
                      (66, 0x40), (66, 0xf0), (67, 32), (67, 2), (73, 1)):
        raw = bytearray(valid)
        raw[at] = value
        tcp.repair(raw)
        if tcp.model(bytes(raw), tcp.OUTPUT_BYTES, state)[0] == BAD:
            malformed.append(bytes(raw))
    raw = bytearray(valid); raw[70] ^= 1; malformed.append(bytes(raw))
    for at in (6, 22):
        raw = bytearray(valid); raw[at:at + (6 if at == 6 else 16)] = bytes(6 if at == 6 else 16); tcp.repair(raw); malformed.append(bytes(raw))
    for n in (0, 19, 65535):
        raw = bytearray(valid); struct.pack_into("!H", raw, 18, n); malformed.append(bytes(raw))
    for options in (b"\x02\x04\0\0", b"\x02\x04\0\x20" * 2, b"\x03\x02\0\0",
                    b"\x08\x04\0\0", b"\x1e\x01\0\0", b"\x1e\x08\0\0", b"\0\0\0\x01"):
        malformed.append(tcp.packet(seq=tcp.get(state, 20), ack=tcp.get(state, 16), options=options))
    malformed.append(tcp.packet(seq=tcp.get(state, 20), ack=tcp.get(state, 16), data=bytes(513)))
    for frame in malformed:
        assert check.call(frame, state)[0] == BAD
    for n in range(len(valid)):
        check.call(valid[:n], state)
    for capacity in range(tcp.OUTPUT_BYTES):
        assert check.call(valid, state, capacity)[0] == BAD
    for size in (0, 1, 7, 12, 63, 127, 639, 641):
        assert check.call(valid, state[:size] + bytes(max(0, size - len(state))))[0] == BAD
    for size in (1515, 1518, 2048):
        assert check.call(valid + bytes(size - len(valid)), state)[0] == BAD
    for at, value in ((0, 0), (4, 5), (5, 2), (6, 1), (7, 1), (76, 1), (127, 1), (639, 1)):
        changed = bytearray(state); changed[at] = value
        assert check.call(valid, bytes(changed))[0] == BAD
    for at, value in ((30, 0), (30, 513), (64, 513), (66, 1), (68, 1), (70, 1)):
        changed = bytearray(state); tcp.put(changed, at, value, 2)
        assert check.call(valid, bytes(changed))[0] == BAD
    # Same socket tuple with a different authenticated Ethernet/IP peer cannot
    # take ownership; valid source forms ensure this exercises the owner gate.
    for changed in (dict(peer_mac=bytes.fromhex("020304050608")),
                    dict(peer_ip=bytes.fromhex("fd000000000000000000000000000003")), dict(port=45679)):
        frame = tcp.packet(seq=tcp.get(state, 20), ack=tcp.get(state, 16), data=b"wrong-peer", **changed)
        assert check.call(frame, state)[0] == BAD
    # An exact-sequence peer RST releases queue ownership without transmitting.
    _, first = peer.send(data=b"reset", flags=24)
    bad_rst = tcp.packet(seq=(tcp.get(peer.state, 20) - 1) & tcp.MASK, flags=4)
    assert peer.step(bad_rst)[0] == BAD
    assert peer.step(tcp.packet(seq=tcp.get(peer.state, 20), flags=4))[0] == 0
    assert peer.state[4] == tcp.CLOSED and not any(peer.state[128:])
    return check.counts


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    core, output = args.compiler.resolve(), args.output.resolve()
    assert sha(core.read_bytes()) == CORE_SHA
    output.mkdir(parents=True, exist_ok=False)
    source = SOURCE.read_bytes()
    fn, identity = load(core, source, output)
    counts = campaign(fn)
    report = dict(schema="heptakernel.native-tcp6-owner-host.v1", status="PASS",
        full_linux_acceptance="HOLD", compiler_sha256=CORE_SHA, source_sha256=sha(source),
        identity=identity, counts=counts, timer_or_socket_abi_claimed=False)
    (output / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    main()
