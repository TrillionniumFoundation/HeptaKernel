#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA Neighbor Discovery with independent wire oracle and memory guards."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ndp_support import (ROOT, SOURCE, CORE_SHA, BAD, MAC, IP, SOLICITED,
    BAD_KINDS, sha, packet, oracle, corrupt, load_subject, mutations)


def check(fn, frame, capacity, unused=b""):
    def region(data):
        data = b"L" * 17 + data + b"R" * 23
        return C.create_string_buffer(data, len(data))
    source, output, state = region(frame), region(b"\xa5" * capacity), region(unused)
    before = source.raw, output.raw, state.raw
    expected, answer = oracle(frame, capacity, unused)
    got = fn(C.addressof(source) + 17, len(frame), C.addressof(output) + 17, capacity,
             C.addressof(state) + 17, len(unused))
    assert got == expected, ("result", got, expected, frame.hex(), capacity)
    assert source.raw == before[0] and state.raw == before[2], "input/state modified"
    wanted = before[1] if answer is None else before[1][:17] + answer + before[1][17 + len(answer):]
    assert output.raw == wanted, ("output", got, frame.hex())
    return got != BAD


def campaign(fn):
    rng = random.Random(0x486120261205)
    counts = {"accepted": 0, "refused": 0}
    def trial(frame, capacity=1514, unused=b""):
        accepted = check(fn, frame, capacity, unused)
        counts["accepted" if accepted else "refused"] += 1
    for units in range(180):
        unknown = bytes((253, units)) + rng.randbytes(8 * units - 2) if units else b""
        for dad, unicast, slla in ((False, False, False), (False, False, True),
                                    (False, True, True), (True, False, False)):
            frame = packet(rng, units, dad=dad, unicast=unicast, slla=slla, options=unknown)
            if len(frame) <= 1514:
                trial(frame, 86); trial(frame, 85)
    for kind in range(256):
        if kind == 1: continue
        trial(packet(rng, kind, options=bytes((kind, 1)) + rng.randbytes(6)))
    for i in range(50):
        frame = packet(rng, i, padding=i % 17)
        trial(frame)
        for kind in BAD_KINDS: trial(corrupt(frame, kind))
        repeated = bytearray(frame[:86] + frame[78:86]); repeated[18:20] = b"\0\x28"
        from net_ipv6_support import recalc
        recalc(repeated); trial(bytes(repeated))
    frame = packet(rng, 0)
    for size in range(len(frame)): trial(frame[:size])
    for capacity in range(86): trial(frame, capacity)
    for i in range(6):
        altered = bytearray(frame); altered[i] ^= 2; trial(bytes(altered))
    for size in (1515, 2048, 65536): trial(frame + bytes(size - len(frame)))
    trial(frame, 86, b"x")
    for _ in range(1000):
        altered = bytearray(frame); altered[rng.randrange(len(frame))] ^= 1 << rng.randrange(8)
        trial(bytes(altered))
    return counts


def protected_pages(fn):
    pid = os.fork()
    if pid == 0:
        try:
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            maps, page = [], mmap.PAGESIZE
            def region():
                area = mmap.mmap(-1, 3 * page, prot=3)
                address = C.addressof(C.c_char.from_buffer(area)); maps.append(area)
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                return address + page, address + 2 * page
            rng = random.Random(4861)
            frames = [packet(rng, 1, slla=False), packet(rng, 2), packet(rng, 3, dad=True, slla=False),
                packet(rng, 4, slla=False, options=b"\xfd\xb3" + rng.randbytes(1430), padding=4)]
            for frame in frames + [corrupt(frames[1], k) for k in ("checksum", "zero-option", "truncated-option", "odd-option-tail")]:
                begin, end = region(); dest, dend = region()
                C.memmove(end - len(frame), frame, len(frame)); C.memset(dest, 0xA5, page)
                assert libc.mprotect(begin, page, 1) == 0
                wanted, answer = oracle(frame, 86)
                if wanted == BAD: assert libc.mprotect(dest, page, 1) == 0
                got = fn(end - len(frame), len(frame), dend - 86, 86, dend, 0)
                assert got == wanted
                assert C.string_at(dest, page) == b"\xa5" * (page - 86) + (answer or b"\xa5" * 86)
                assert C.string_at(end - len(frame), len(frame)) == frame
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc(); os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected-pages", status)
    return 8


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = (SOURCE, ROOT / "tests/net_ndp_support.py", ROOT / "tests/net_ipv6_support.py", Path(__file__))
    identities = {str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in paths}
    report = {"schema": "heptakernel.net-ndp.v1", "status": "FAIL", "compiler_sha256": CORE_SHA,
              "source_sha256": identities, "full_linux_acceptance": "HOLD",
              "scope": "fixed owned-address Neighbor Solicitation response; no neighbor cache or NUD"}
    try:
        fn, report["native"] = load_subject(core, out / "native")
        report["host_cases"] = campaign(fn)
        report["protected_page_calls"] = protected_pages(fn)
        report["mutants"] = {}
        for name, source in mutations().items():
            fn, identity = load_subject(core, out / name, source)
            try: campaign(fn)
            except AssertionError as error: report["mutants"][name] = {**identity, "rejected": str(error)}
            else: raise AssertionError("undetected mutant: " + name)
        for f, digest in identities.items(): assert sha((ROOT / f).read_bytes()) == digest
        report["status"] = "PASS"
        print(json.dumps({k: report[k] for k in ("status", "host_cases", "protected_page_calls")}))
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__": main()
