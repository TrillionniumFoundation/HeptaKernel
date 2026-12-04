#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the composed native Ethernet/ICMPv6 path against a byte oracle."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import subprocess
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ipv6_support import (ROOT, CORE_SHA, BAD, ADMIT, FINISH, REPLY, QUEUE,
    ADAPTER, QUEUE_NAMES, BAD_KINDS, sha, inherited_sources, compile_subject,
    public_identity, load_protocol, packet, oracle, corrupt, recalc,
    protocol_mutations, validate_compiler)


def guarded(data):
    whole = b"L" * 17 + data + b"R" * 23
    return C.create_string_buffer(whole, len(whole))


def check(fn, frame, capacity, unused=b""):
    source, output, state = guarded(frame), guarded(b"\xa5" * capacity), guarded(unused)
    before_s, before_o, before_t = source.raw, output.raw, state.raw
    expected, payload = oracle(frame, capacity, unused)
    got = fn(C.addressof(source) + 17, len(frame), C.addressof(output) + 17, capacity,
             C.addressof(state) + 17, len(unused))
    assert got == expected, ("result", got, expected, len(frame), capacity)
    assert source.raw == before_s and state.raw == before_t, "input/state or adjacent canary changed"
    want = before_o if payload is None else before_o[:17] + payload + before_o[17 + len(payload):]
    assert output.raw == want, ("bytes", got, len(frame), capacity)
    return expected != BAD


def campaign(fn):
    rng = random.Random(0x6E100020261204)
    counts = {"accepted": 0, "refused": 0}

    def trial(frame, capacity, state=b""):
        accepted = check(fn, bytes(frame), capacity, state)
        counts["accepted" if accepted else "refused"] += 1

    for n in range(1457):
        frame = packet(rng, n, n)
        for capacity in (len(frame), len(frame) + 17, len(frame) - 1):
            trial(frame, capacity)
    for n in (0, 1, 2, 3, 7, 15, 31, 63, 511, 1232, 1449):
        frame = packet(rng, n, n, 7)
        total = len(frame) - 7
        for cap in (total, total + 3, len(frame) + 13, total - 1):
            trial(frame, cap)
        for kind in BAD_KINDS + ("mac-destination",):
            trial(corrupt(frame, kind), len(frame) + 7)
        for offset in (22, 37, 38, 53, 56, 57, 58, 60, total - 1):
            value = bytearray(frame)
            value[offset] ^= 1
            trial(value, len(value))
        for state in (b"x", b"not-empty"):
            trial(frame, len(frame), state)
    frame = packet(rng, 99, 81)
    for length in range(62):
        trial(frame[:length], 200)
    for length in (1519, 1520, 2048, 65536):
        trial(frame + bytes(length - len(frame)), 2100)
    for offset in range(6):
        value = bytearray(frame)
        value[offset] ^= 2
        trial(value, 200)
    for offset in range(38, 54):
        value = bytearray(frame)
        value[offset] ^= 1
        recalc(value)
        trial(value, 200)
    for capacity in range(62):
        trial(frame, capacity)
    return counts


def guard_child(fn):
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page = mmap.PAGESIZE
    mappings = []

    def region():
        area = mmap.mmap(-1, page * 3, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        address = C.addressof(C.c_char.from_buffer(area))
        assert libc.mprotect(address, page, 0) == 0
        assert libc.mprotect(address + page * 2, page, 0) == 0
        C.memset(address + page, 0xA5, page)
        mappings.append(area)
        return address + page, address + page * 2

    rng = random.Random(0x6E1000)
    count = 0
    for n in (0, 1, 1456):
        frame = packet(rng, n, n)
        s, se = region()
        d, de = region()
        C.memmove(se - len(frame), frame, len(frame))
        before = C.string_at(s, page)
        assert fn(se - len(frame), len(frame), de - len(frame), len(frame), de, 0) == len(frame)
        assert C.string_at(s, page) == before
        assert C.string_at(d, page) == b"\xa5" * (page - len(frame)) + oracle(frame, len(frame))[1]
        count += 1
    for kind in ("checksum", "type", "destination"):
        frame = corrupt(packet(rng, count, 17), kind)
        s, se = region()
        d, de = region()
        C.memmove(se - len(frame), frame, len(frame))
        before = C.string_at(s, page)
        assert fn(se - len(frame), len(frame), de - len(frame), len(frame), de, 0) == BAD
        assert C.string_at(s, page) == before and C.string_at(d, page) == b"\xa5" * page
        count += 1
    s, se = region()
    d, de = region()
    for n, cap, state in ((61, 62, 0), (1519, 62, 0), (62, 61, 0), (62, 62, 1)):
        assert fn(se, n, de - 62, cap, de, state) == BAD
        assert C.string_at(d, page) == b"\xa5" * page
        count += 1
    return count


def guard_campaign(fn):
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            os.write(writer, str(guard_child(fn)).encode())
            os._exit(0)
        except BaseException:
            traceback.print_exc()
            os._exit(1)
    os.close(writer)
    _, status = os.waitpid(child, 0)
    result = os.read(reader, 100)
    os.close(reader)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected-page child", status)
    return int(result)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler-dir", required=True, type=Path)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    directory = args.output.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    core = args.core_compiler.resolve()
    kernel_dir = args.compiler_dir.resolve()
    kernel = kernel_dir / "compiler-rebuilt-2"
    assert sha(core.read_bytes()) == CORE_SHA
    paths = (ADMIT, FINISH, REPLY, QUEUE, ADAPTER, Path(__file__).resolve(),
             Path(__file__).with_name("net_ipv6_support.py"),
             ROOT / "src/net_e1000_queue.hepta", ROOT / "src/ipv6_echo_input.hepta")
    sources = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.net-ipv6-native.v1", "status": "FAIL",
              "core_compiler_sha256": CORE_SHA, "kernel_compiler": validate_compiler(kernel_dir),
              "source_sha256": sources, "inherited_sources": inherited_sources(),
              "full_linux_acceptance": "HOLD", "actual_NIC_execution": "separate QEMU gate",
              "non_HIA_view_adapter": "fixed +14 pointer / -14 length and status sequencing"}
    try:
        queue = compile_subject(kernel, QUEUE.read_bytes(), directory / "queue", QUEUE_NAMES)
        report["split_queue"] = public_identity(queue)
        malformed = {
            "ordinary-core-compiler": (core, QUEUE.read_bytes()),
            "ordinary-core-profile": (kernel, QUEUE.read_bytes().replace(b"hepta.hia.program.kernel-tlb.v1", b"hepta.hia.program.v8")),
            "missing-privilege": (kernel, QUEUE.read_bytes().replace(b"privilege,", b"").replace(b"effects(privilege)", b"effects()")),
            "missing-atomic": (kernel, QUEUE.read_bytes().replace(b"atomic,", b"")),
            "missing-read": (kernel, QUEUE.read_bytes().replace(b"read,", b"")),
            "missing-write": (kernel, QUEUE.read_bytes().replace(b"write,", b"")),
            "missing-trap": (kernel, QUEUE.read_bytes().replace(b",trap)", b")")),
            "wrong-MMIO-address-width": (kernel, QUEUE.read_bytes().replace(b"x86.mmio.write32(address,value)", b"x86.mmio.write32(value,value)")),
        }
        for name, (compiler, source) in malformed.items():
            result = subprocess.run([str(compiler)], input=source, env={"PATH": ""}, capture_output=True, timeout=40)
            assert result.returncode == 2 and not result.stdout and not result.stderr, name
        report["profile_refusals"] = sorted(malformed)
        fn, report["protocol"] = load_protocol(core, directory / "protocol")
        report["cases"] = campaign(fn)
        report["protected_page_calls"] = guard_campaign(fn)
        report["compiled_mutants"] = {}
        for name, replacements in protocol_mutations().items():
            mutant, binding = load_protocol(core, directory / name, replacements)
            caught = None
            try:
                campaign(mutant)
            except AssertionError as error:
                caught = str(error)
            assert caught is not None, "mutant survived: " + name
            report["compiled_mutants"][name] = {**binding, "oracle_mismatch": caught}
        for name, digest in sources.items():
            assert sha((ROOT / name).read_bytes()) == digest
        assert sha(core.read_bytes()) == CORE_SHA
        assert validate_compiler(kernel_dir) == report["kernel_compiler"]
        report["inputs_reread_unchanged"] = True
        report["status"] = "PASS"
    finally:
        (directory / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "protected_page_calls": report["protected_page_calls"],
                      "mutants": len(report["compiled_mutants"])}), flush=True)


if __name__ == "__main__":
    main()
