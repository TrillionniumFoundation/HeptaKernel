#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute HIA IPv6 UDP echo against byte oracles and the real emulated e1000."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_udp6_support import (ROOT, SOURCE, BAD, CORE_SHA, MAC, IP, QUEUE, QUEUE_NAMES,
    BOOT, LINKER, MAX_PAYLOAD, sha, run, section, compile_subject, bind_text, validate_compiler,
    packet, oracle, zero_checksum_packet, corrupt, BAD_KINDS, load_subject, mutations, checksum)
from test_net_ipv6_qemu import run_peer

PAIRS = 48
FRAMES = 1 + 2 * PAIRS


def check(fn, frame, capacity=2048, unused=b""):
    source = C.create_string_buffer(b"S" * 16 + frame + b"s" * 16)
    output = C.create_string_buffer(b"D" * 16 + b"\xa5" * capacity + b"d" * 16)
    state = C.create_string_buffer(b"T" * 16 + unused + b"t" * 16)
    before = source.raw, output.raw, state.raw
    expected, wanted = oracle(frame, capacity, unused)
    got = fn(C.addressof(source) + 16, len(frame), C.addressof(output) + 16, capacity,
             C.addressof(state) + 16, len(unused))
    assert got == expected, ("result", got, expected, len(frame), capacity)
    assert source.raw == before[0] and state.raw == before[2], "input or auxiliary write"
    desired = before[1] if wanted is None else before[1][:16] + wanted + before[1][16 + len(wanted):]
    assert output.raw == desired, ("reply", len(frame), capacity)
    return expected != BAD


def campaign(fn):
    counts = {"accepted": 0, "refused": 0}
    def trial(frame, capacity=2048, unused=b""):
        counts["accepted" if check(fn, frame, capacity, unused) else "refused"] += 1
    rng = random.Random(0x6D20261207)
    # Test length bounds independently from checksum refusal before the full corpus.
    short = bytearray(packet(rng, 90000, 0))
    struct.pack_into("!4H", short, 54, 0, 7, 7, 257)
    pseudo = bytes(short[22:54]) + struct.pack("!I3xB", 7, 17)
    sport = checksum(pseudo + short[54:61])
    assert sport != 0
    struct.pack_into("!H", short, 54, sport)
    assert checksum(pseudo + short[54:61]) == 0
    trial(bytes(short))
    longer = bytearray(packet(rng, 90001, 17))
    struct.pack_into("!H", longer, 18, 24)
    trial(bytes(longer))
    for length in (0, 1, 2, 3, 63, 511, MAX_PAYLOAD - 1):
        for trailing in (1, 2, 7, 16, 257):
            if length + trailing > MAX_PAYLOAD:
                continue
            frame = packet(rng, 91000 + length, length, trailing=trailing)
            size = 62 + length
            trial(frame, size)
            trial(frame, size - 1)
            changed = bytearray(frame)
            changed[size:] = b"\x3c" * trailing
            trial(bytes(changed), size)
            trial(frame[:-1], size)
            damaged = bytearray(frame)
            damaged[60:62] = bytes(2)
            pseudo = bytes(damaged[22:54]) + struct.pack("!I3xB", 8+length+trailing, 17)
            struct.pack_into("!H", damaged, 60, checksum(pseudo+damaged[54:]) or 65535)
            assert oracle(bytes(damaged), size)[0] == BAD
            trial(bytes(damaged), size)
    for length in range(MAX_PAYLOAD + 1):
        frame = packet(rng, length, length)
        trial(frame, len(frame))
        trial(frame, len(frame) - 1)
        padded = packet(rng, length + 4096, length, padding=min(19, MAX_PAYLOAD - length))
        trial(padded, len(padded) + 13)
    for length in (0, 1, 2, 3, 63, 511, 1232, MAX_PAYLOAD):
        frame = packet(rng, length, length)
        for kind in BAD_KINDS: trial(corrupt(frame, kind))
        trial(frame, 2048, b"x")
        for amount in (0, 1, 14, 21, 54, 61): trial(frame, amount)
    base = packet(rng, 1000, 9)
    for length in range(len(base)): trial(base[:length])
    for length in (1515, 1518, 2048): trial(base + bytes(length - len(base)))
    edge = zero_checksum_packet(rng, 1800)
    trial(edge, len(edge))
    trial(corrupt(edge, "zero-checksum"), len(edge))
    return counts


def protected_trailing_bytes(fn, wrap=lambda frame: frame):
    """Check exact UDP copying with an unreadable declared IPv6 suffix."""
    pid = os.fork()
    if pid == 0:
        try:
            page = mmap.PAGESIZE
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            mappings = []
            def region():
                area = mmap.mmap(-1, 3 * page, prot=3)
                address = C.addressof(C.c_char.from_buffer(area))
                mappings.append(area)
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                return address + page, address + 2 * page
            rng = random.Random(0x6D5031)
            for length in (0, 1, 2, 3, 63, 511):
                frame = wrap(packet(rng, 92000 + length, length, trailing=257))
                used = len(frame) - 257
                size, wanted = oracle(frame, 1514)
                assert size == 62 + length
                begin, end = region()
                dest, dend = region()
                src, target = end - used, dend - size
                C.memmove(src, frame[:used], used)
                C.memset(dest, 0xa5, page)
                assert libc.mprotect(begin, page, 1) == 0
                assert fn(src, len(frame), target, size, dend, 0) == size
                assert C.string_at(src, used) == frame[:used]
                assert C.string_at(dest, page) == b"\xa5" * (page - size) + wanted
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected-trailing", status)
    return 6


def protected_pages(fn):
    pid = os.fork()
    if pid == 0:
        try:
            page = mmap.PAGESIZE
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            maps = []
            def region():
                area = mmap.mmap(-1, 3 * page, prot=3)
                address = C.addressof(C.c_char.from_buffer(area)); maps.append(area)
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                return address + page, address + 2 * page
            begin, end = region()
            rng = random.Random(0x6A726)
            for length in range(62):
                frame = packet(rng, length, 0)[:length]
                C.memmove(end - length, frame, length)
                assert fn(end - length, length, end, 2048, end, 0) == BAD
            for length in (0, 1, MAX_PAYLOAD):
                for at_end in (False, True):
                    frame = packet(rng, length, length)
                    size, wanted = oracle(frame, 1514)
                    begin, end = region(); dest, dend = region()
                    src = end - len(frame) if at_end else begin
                    target = dend - size if at_end else dest
                    C.memmove(src, frame, len(frame)); C.memset(dest, 0xA5, page)
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(frame), target, size, dend, 0) == size
                    offset = target - dest
                    assert C.string_at(dest, page) == b"\xa5" * offset + wanted + b"\xa5" * (page - offset - size)
                    assert C.string_at(src, len(frame)) == frame
                    assert libc.mprotect(begin, page, 3) == 0
                    invalid = corrupt(frame, "checksum"); C.memmove(src, invalid, len(invalid))
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(invalid), dend, size, end, 0) == BAD
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc(); os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected-pages", status)
    return 74


def traffic(rng):
    plan = [("valid", zero_checksum_packet(rng, 0))]
    lengths = (0, 1, 2, 3, 7, 15, 16, 17, 63, 127, 511, 1232, 1449, MAX_PAYLOAD)
    delivered = tuple(k for k in BAD_KINDS if k != "target-mac")
    for i in range(PAIRS):
        length = lengths[i % len(lengths)]
        trailing = min(MAX_PAYLOAD - length, i % 7)
        valid = (zero_checksum_packet(rng, i + 1) if i % 11 == 0 else
                 packet(rng, i + 1, length, trailing=trailing,
                        padding=min(MAX_PAYLOAD - length - trailing, i % 5)))
        kind = delivered[i % len(delivered)]
        request = zero_checksum_packet(rng, i + 100) if kind == "zero-checksum" else packet(rng, i + 100, max(length, 17))
        plan.extend(((kind, corrupt(request, kind)), ("valid", valid)))
    for kind, frame in plan:
        assert (oracle(frame, 2048)[0] != BAD) == (kind == "valid"), kind
    return plan


def build_image(directory, queue, protocol):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ("observer.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNET_PROTOCOL_ENTRY=net_udp6_reply",
         "-DNET_MIN_REPLY=62", "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, queue["path"], protocol["path"]])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                   "native_text": bind_text(elf, [queue, protocol], directory)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--qemu")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = (SOURCE, BOOT, LINKER, QUEUE, ROOT / "tests/net_udp6_support.py",
             ROOT / "tests/net_ipv6_support.py", ROOT / "tests/test_net_ipv6_qemu.py", Path(__file__))
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.net-udp6.v1", "status": "FAIL", "source_sha256": identities,
              "compiler_sha256": CORE_SHA, "owned_mac": MAC.hex(), "owned_ipv6": IP.hex(),
              "service_udp_port": 7, "full_linux_acceptance": "HOLD",
              "native_protocol_without_foreign_adapter": True}
    try:
        fn, report["native"] = load_subject(core, out / "native")
        report["host_cases"] = campaign(fn)
        report["protected_page_calls"] = protected_pages(fn)
        report["protected_trailing_calls"] = protected_trailing_bytes(fn)
        sources = {"native": SOURCE.read_bytes(), **mutations()}
        report["mutants"] = {}
        for name, source in sources.items():
            if name == "native": continue
            mutant, identity = load_subject(core, out / name, source)
            try: campaign(mutant)
            except AssertionError as error: report["mutants"][name] = {**identity, "rejected": str(error)}
            else: raise AssertionError("undetected mutant: " + name)
        if args.qemu:
            assert args.compiler_dir is not None
            report["kernel_compiler"] = validate_compiler(args.compiler_dir)
            queue = compile_subject(args.compiler_dir / "compiler-rebuilt-2", QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
            report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
            report["device_cases"] = []
            for name, source in sources.items():
                protocol = compile_subject(core, source, out / (name + "-device"), {"f0": "net_udp6_reply"})
                image, binding = build_image(out / (name + "-image"), queue, protocol)
                for machine in ("pc", "q35"):
                    row = {"case": name, **binding, "status": "FAIL"}; report["device_cases"].append(row)
                    row.update(run_peer(args.qemu, image, machine, image.parent, traffic_factory=traffic, response_oracle=oracle))
                    assert not row["timed_out"] and row["exit"] == 33, (name, machine, row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["truncated_wire_bytes"] == 0
                    if name == "native":
                        assert row["received_frames"] == row["matching_frames"] == PAIRS + 1
                        assert row["serial"][9:] == "R." + "d." * PAIRS + "P"
                        row["drop_then_recovery_pairs"] = PAIRS
                        row["RX_wraps"], row["TX_wraps"] = FRAMES // 16, (PAIRS + 1) // 16
                    else:
                        assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                    row["status"] = "PASS"
                    print(name, machine, "PASS", flush=True)
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest
        assert sha(core.read_bytes()) == CORE_SHA
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "host_cases": report.get("host_cases"),
                      "mutants": len(report.get("mutants", {})), "device_cases": len(report.get("device_cases", []))}))


if __name__ == "__main__":
    main()
