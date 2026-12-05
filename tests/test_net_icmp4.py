#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native ICMPv4 Echo, protected views, mutations and discovered e1000 traffic."""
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
from net_icmp4_support import (ROOT, SOURCE, CORE_SHA, BAD, IP, MAC, BAD_KINDS,
    packet, corrupt, oracle, zero_checksum_packet, load_subject, mutations, sha)
from net_ipv6_support import BOOT, LINKER, QUEUE_NAMES, compile_subject, validate_compiler, run
import test_net_discovered_pci as pci
from test_net_discovered_endpoint import build
from test_net_ndp_qemu import MCAST, MCAST_OBSERVER, observe_mcast
from test_net_ipv6_qemu import run_peer

PAIRS = 64
FRAMES = 1 + PAIRS * 2


def check(fn, frame, capacity=2048, unused=b""):
    def guarded(data):
        raw = b"L" * 17 + data + b"R" * 23
        return C.create_string_buffer(raw, len(raw))
    src, out, extra = guarded(frame), guarded(b"\xa5" * capacity), guarded(unused)
    before = src.raw, out.raw, extra.raw
    expected, reply = oracle(frame, capacity, unused)
    got = fn(C.addressof(src) + 17, len(frame), C.addressof(out) + 17, capacity,
             C.addressof(extra) + 17, len(unused))
    assert got == expected, ("result", got, expected, len(frame), capacity)
    assert src.raw == before[0] and extra.raw == before[2], "read-only input changed"
    wanted = before[1] if reply is None else before[1][:17] + reply + before[1][17 + len(reply):]
    assert out.raw == wanted, ("reply bytes", len(frame), capacity)
    return reply is not None


def campaign(fn):
    rng = random.Random(0x79220261205)
    counts = {"accepted": 0, "refused": 0}
    def trial(frame, capacity=2048, unused=b""):
        counts["accepted" if check(fn, frame, capacity, unused) else "refused"] += 1
    for n in range(1473): trial(packet(rng, n, n))
    for i in range(256):
        n = rng.randrange(1473); padding = rng.randrange(min(1472 - n, 64) + 1)
        frame = packet(rng, i, n, padding=padding); size = max(60, 42 + n)
        for capacity in (size - 1, size, size + 17): trial(frame, capacity)
    for i in range(72):
        frame = packet(rng, i, i * 19 % 1473)
        for kind in BAD_KINDS: trial(corrupt(frame, kind))
    frame = packet(rng, 1, 1472)
    for size in range(len(frame)): trial(frame[:size])
    for extra in (b"x", bytes(16)): trial(frame, 2048, extra)
    for capacity in range(60): trial(packet(rng, capacity, 0), capacity)
    for total in (1515, 2048, 65536): trial(frame + bytes(total - len(frame)), total)
    for i in range(16):
        trial(zero_checksum_packet(rng, i))
        trial(zero_checksum_packet(rng, i, reply=True))
    # A zero checksum value is data, not UDP's optional-checksum convention.
    altered = bytearray(packet(rng, 0, 2)); altered[36:38] = bytes(2)
    trial(bytes(altered))
    return counts


def protected_pages(fn):
    pid = os.fork()
    if pid == 0:
        try:
            page = mmap.PAGESIZE; mappings = []
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            def region():
                area = mmap.mmap(-1, 3 * page, prot=3)
                address = C.addressof(C.c_char.from_buffer(area)); mappings.append(area)
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                return address + page, address + 2 * page
            begin, guard = region()
            for size in range(42): assert fn(guard, size, guard, 2048, guard, 0) == BAD
            for capacity in range(60): assert fn(guard, 42, guard, capacity, guard, 0) == BAD
            assert fn(guard, 42, guard, 60, guard, 1) == BAD
            rng = random.Random(792)
            for length in (0, 1, 1472):
                for at_end in (False, True):
                    frame = packet(rng, length, length); size, reply = oracle(frame, 2048)
                    begin, end = region(); dest, dend = region()
                    src = end - len(frame) if at_end else begin
                    target = dend - size if at_end else dest
                    C.memmove(src, frame, len(frame)); C.memset(dest, 0xA5, page)
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(frame), target, size, end, 0) == size
                    offset = target - dest
                    assert C.string_at(dest, page) == b"\xa5" * offset + reply + b"\xa5" * (page - offset - size)
                    assert C.string_at(src, len(frame)) == frame
                    # Bad ICMP checksum must refuse even with completely inaccessible output.
                    assert libc.mprotect(begin, page, 3) == 0
                    invalid = corrupt(frame, "icmp-checksum"); C.memmove(src, invalid, len(invalid))
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(invalid), dend, size, end, 0) == BAD
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc(); os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    return 115


def traffic(rng):
    plan = [("valid", packet(rng, 0, 0))]
    lengths = (0, 1, 2, 3, 17, 63, 127, 511, 1232, 1471, 1472)
    # A different destination MAC is filtered by the device before DMA. Its
    # native-parser refusal is covered on the host, not counted as guest RX.
    delivered_bad_kinds = tuple(k for k in BAD_KINDS if k != "target-mac")
    for i in range(PAIRS):
        valid = (zero_checksum_packet(rng, i, reply=bool(i & 8)) if i % 8 == 0 else
                 packet(rng, i + 1, lengths[i % len(lengths)]))
        kind = delivered_bad_kinds[i % len(delivered_bad_kinds)]
        bad = corrupt(packet(rng, i + 1, 17), kind)
        plan.extend(((kind, bad), ("valid", valid)))
    for kind, frame in plan: assert (oracle(frame, 2048)[0] != BAD) == (kind == "valid"), kind
    return plan


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--core-compiler", required=True, type=Path)
    p.add_argument("--compiler-dir", type=Path)
    p.add_argument("--qemu")
    p.add_argument("--output", required=True, type=Path)
    args = p.parse_args(); core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False); assert sha(core.read_bytes()) == CORE_SHA
    paths = [SOURCE, BOOT, LINKER, pci.DISCOVER, pci.INITIALIZE, pci.QUEUE, pci.OBSERVER, MCAST, MCAST_OBSERVER,
             Path(__file__), ROOT / "tests/net_icmp4_support.py"]
    paths += [ROOT / ("tests/" + n + ".py") for n in ("net_ipv6_support", "test_net_discovered_endpoint",
        "test_net_discovered_pci", "test_net_ipv6_qemu", "test_net_ndp_qemu")]
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.net-icmp4-native.v1", "status": "FAIL", "source_sha256": identities,
              "core_compiler_sha256": CORE_SHA, "owned_mac": MAC.hex(), "owned_ipv4": IP.hex(),
              "full_linux_acceptance": "HOLD", "mutants": {}, "device_cases": []}
    try:
        fn, report["native"] = load_subject(core, out / "native")
        report["host_cases"] = campaign(fn); report["protected_page_calls"] = protected_pages(fn)
        sources = {"native": SOURCE.read_bytes(), **mutations()}
        for name, source in sources.items():
            if name == "native": continue
            mutant, identity = load_subject(core, out / name, source)
            try: campaign(mutant)
            except AssertionError as error: report["mutants"][name] = {**identity, "detected": str(error)}
            else: raise AssertionError("undetected mutant: " + name)
        if args.qemu:
            assert args.compiler_dir is not None
            report["kernel_compiler"] = validate_compiler(args.compiler_dir)
            compiler = args.compiler_dir / "compiler-rebuilt-2"
            discovery = compile_subject(compiler, pci.DISCOVER.read_bytes(), out / "discovery", {"f0": "native_e1000_discover"})
            initializer = compile_subject(compiler, pci.INITIALIZE.read_bytes(), out / "initializer", {"f0": "native_discovered_pci"})
            queue = compile_subject(compiler, pci.QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
            mcast = compile_subject(compiler, MCAST.read_bytes(), out / "mcast", {"f0": "native_ndp_multicast"})
            report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
            for name, source in sources.items():
                protocol = compile_subject(core, source, out / (name + "-device"), {"f0": "net_endpoint"})
                image, binding = build(out / (name + "-image"), discovery, initializer, queue, protocol, mcast, FRAMES)
                for topology in (("root4", "function7", "bridge", "nested") if name == "native" else ("nested",)):
                    model, address, before, target = pci.TOPOLOGIES[topology]
                    for machine in ("pc", "q35"):
                        directory = out / (name + "-" + topology + "-" + machine); directory.mkdir()
                        pcd, mta = directory / "pci.bin", directory / "mta.bin"
                        extra = ("-chardev", "file,id=pci,path=" + str(pcd), "-device", "isa-debugcon,iobase=0xea,chardev=pci",
                                 "-chardev", "file,id=mta,path=" + str(mta), "-device", "isa-debugcon,iobase=0xeb,chardev=mta")
                        row = {"case": name, "topology": topology, "status": "FAIL", **binding}
                        report["device_cases"].append(row)
                        row.update(run_peer(args.qemu, image, machine, directory, traffic_factory=traffic,
                            response_oracle=oracle, device_model=model, device_address=address,
                            before_device_args=before, extra_args=extra))
                        row["pci"] = pci.observe(pcd, 0, target); row["multicast"] = observe_mcast(mta)
                        assert not row["timed_out"] and row["exit"] == 33, (name, machine, row["serial"])
                        assert len(row["pci"]["calls"]) == 13 and row["pci"]["mismatches"] == 0
                        assert row["multicast"]["calls"] == 6 and row["multicast"]["all_match"]
                        assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                        assert not row["truncated_wire_bytes"]
                        if name == "native":
                            assert row["received_frames"] == row["matching_frames"] == PAIRS + 1
                            assert row["serial"][9:] == "R." + "d." * PAIRS + "P"
                        else:
                            assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                        row["status"] = "PASS"; print(name, topology, machine, "PASS", flush=True)
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest, path
        report["status"] = "PASS"
    finally: (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "host": report.get("host_cases"), "guards": report.get("protected_page_calls"),
                      "mutants": len(report["mutants"]), "device_cases": len(report["device_cases"])}))


if __name__ == "__main__": main()
