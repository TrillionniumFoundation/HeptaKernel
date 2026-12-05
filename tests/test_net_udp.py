#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native IPv4 UDP echo, independent checksums and actual e1000 DMA."""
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
from net_udp_support import (ROOT, SOURCE, CORE_SHA, BAD, MAC, IP, QUEUE, QUEUE_NAMES,
    BOOT, LINKER, BAD_KINDS, sha, run, section, compile_subject, bind_text,
    validate_compiler, packet, oracle, corrupt, load_subject, mutations, zero_checksum_packet)
from test_net_ipv6_qemu import run_peer

PAIRS = 48
FRAMES = 1 + 2 * PAIRS


def check(fn, frame, capacity, unused=b""):
    def guarded(data):
        raw = b"L" * 17 + data + b"R" * 23
        return C.create_string_buffer(raw, len(raw))
    source, output, state = guarded(frame), guarded(b"\xa5" * capacity), guarded(unused)
    before = source.raw, output.raw, state.raw
    expected, payload = oracle(frame, capacity, unused)
    got = fn(C.addressof(source) + 17, len(frame), C.addressof(output) + 17, capacity,
             C.addressof(state) + 17, len(unused))
    assert got == expected, ("result", got, expected, len(frame), capacity)
    assert source.raw == before[0] and state.raw == before[2], "input/state changed"
    wanted = before[1] if payload is None else before[1][:17] + payload + before[1][17 + len(payload):]
    assert output.raw == wanted, ("output bytes", got, frame.hex())
    return expected != BAD


def campaign(fn):
    rng = random.Random(0x0D420261205)
    counts = {"accepted": 0, "refused": 0}
    def trial(frame, capacity=1514, unused=b""):
        accepted = check(fn, frame, capacity, unused)
        counts["accepted" if accepted else "refused"] += 1
    for n in range(1473):
        for disabled in (False, True):
            frame = packet(rng, n, n, no_checksum=disabled)
            size = max(60, 42 + n)
            trial(frame, size)
            trial(frame, size - 1)
    for n in (0, 1, 2, 3, 7, 15, 16, 17, 63, 511, 1232, 1465):
        frame = packet(rng, n, n, padding=7)
        trial(frame, max(60, 42 + n))
        for kind in BAD_KINDS:
            trial(corrupt(frame, kind))
    frame = packet(rng, 13, 31)
    for size in range(42): trial(frame[:size])
    for capacity in range(60): trial(frame, capacity)
    for size in (1515, 2048, 65536): trial(frame + bytes(size - len(frame)))
    for at in range(6):
        altered = bytearray(frame); altered[at] ^= 2; trial(bytes(altered))
    trial(frame, 1514, b"x")
    trial(zero_checksum_packet(rng, 99), 60)
    return counts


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
                address = C.addressof(C.c_char.from_buffer(area))
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                maps.append(area)
                return address + page, address + 2 * page
            rng = random.Random(826)
            for length in (0, 1, 1472):
                for disabled in (False, True):
                    frame = packet(rng, length, length, no_checksum=disabled)
                    wanted_size, wanted = oracle(frame, 1514)
                    begin, end = region()
                    dest, dend = region()
                    C.memmove(end - len(frame), frame, len(frame))
                    C.memset(dest, 0xA5, page)
                    assert libc.mprotect(begin, page, 1) == 0
                    got = fn(end - len(frame), len(frame), dend - wanted_size, wanted_size, dend, 0)
                    assert got == wanted_size
                    assert C.string_at(dest, page) == b"\xa5" * (page - wanted_size) + wanted
                    assert C.string_at(end - len(frame), len(frame)) == frame
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected-pages", status)
    return 6


def traffic(rng):
    plan = [("valid", zero_checksum_packet(rng, 0))]
    lengths = (0, 1, 2, 3, 7, 15, 16, 17, 63, 127, 511, 1232, 1465, 1472)
    for i in range(PAIRS):
        length = lengths[i % len(lengths)]
        valid = (zero_checksum_packet(rng, i + 1) if i % 11 == 0 else
                 packet(rng, i + 1, length, no_checksum=bool(i % 3),
                        padding=min(1472 - length, i % 7)))
        frame = packet(rng, i + 1, max(length, 17))
        kind = BAD_KINDS[i % len(BAD_KINDS)]
        plan.append((kind, corrupt(frame, kind)))
        plan.append(("valid", valid))
    for kind, frame in plan:
        assert (oracle(frame, 2048)[0] != BAD) == (kind == "valid"), kind
    return plan


def build_image(directory, queue, protocol):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ("observer.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNET_PROTOCOL_ENTRY=net_udp_reply",
         "-DNET_MIN_REPLY=60", "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, queue["path"], protocol["path"]])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()),
                   "native_text": bind_text(elf, [queue, protocol], directory)}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", type=Path)
    p.add_argument("--qemu")
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = (SOURCE, BOOT, LINKER, QUEUE, ROOT / "tests/net_udp_support.py",
             ROOT / "tests/net_ipv6_support.py", ROOT / "tests/test_net_ipv6_qemu.py", Path(__file__))
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.net-udp.v1", "status": "FAIL", "source_sha256": identities,
              "compiler_sha256": CORE_SHA, "owned_mac": MAC.hex(), "owned_ipv4": list(IP),
              "full_linux_acceptance": "HOLD", "native_protocol_without_foreign_adapter": True, "service_udp_port": 7}
    try:
        fn, report["native"] = load_subject(core, out / "native")
        report["host_cases"] = campaign(fn)
        report["protected_page_calls"] = protected_pages(fn)
        report["mutants"] = {}
        sources = {"native": SOURCE.read_bytes(), **mutations()}
        for name, source in sources.items():
            if name == "native":
                continue
            mutant, identity = load_subject(core, out / name, source)
            try:
                campaign(mutant)
            except AssertionError as error:
                report["mutants"][name] = {**identity, "rejected": str(error)}
            else:
                raise AssertionError("undetected mutant: " + name)
        if args.qemu:
            assert args.compiler_dir is not None
            report["kernel_compiler"] = validate_compiler(args.compiler_dir)
            queue = compile_subject(args.compiler_dir / "compiler-rebuilt-2", QUEUE.read_bytes(),
                                    out / "queue", QUEUE_NAMES)
            report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
            report["device_cases"] = []
            for name, source in sources.items():
                protocol = compile_subject(core, source, out / (name + "-device"), {"f0": "net_udp_reply"})
                image, binding = build_image(out / (name + "-image"), queue, protocol)
                for machine in ("pc", "q35"):
                    row = {"case": name, **binding, "status": "FAIL"}
                    report["device_cases"].append(row)
                    row.update(run_peer(args.qemu, image, machine, image.parent,
                                        traffic_factory=traffic, response_oracle=oracle))
                    assert not row["timed_out"], "a timeout is a failure"
                    assert row["exit"] == 33, (name, machine, row["serial"], row["stderr"])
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
        for path, digest in identities.items():
            assert sha((ROOT / path).read_bytes()) == digest
        assert sha(core.read_bytes()) == CORE_SHA
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "host_cases": report["host_cases"],
                      "mutants": len(report["mutants"]), "device_cases": len(report.get("device_cases", []))}))


if __name__ == "__main__":
    main()
