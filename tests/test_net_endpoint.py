#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One native HIA Ethernet entry for ARP, IPv4/IPv6 UDP, ICMPv4, ICMPv6 and Neighbor Discovery."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import random
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_arp_support as arp
import net_udp_support as udp
import net_udp6_support as udp6
import net_ipv6_support as ipv6
import net_ndp_support as ndp
import net_icmp4_support as icmp4
import test_net_arp as arp_tests
import test_net_udp as udp_tests
import test_net_udp6 as udp6_tests
import test_net_ipv6_native as ipv6_tests
import test_net_ndp as ndp_tests
from test_net_icmp6 import readonly_pages
from test_net_ndp_qemu import observe_mcast
from test_net_ipv6_qemu import run_peer
from net_ipv6_support import (ROOT, BAD, CORE_SHA, BOOT, LINKER, QUEUE, QUEUE_NAMES,
    sha, run, section, compile_subject, bind_text, validate_compiler)

SOURCE = ROOT / "src/net_ethernet_endpoint.hepta"
UNITS = [ROOT / ("src/net_ethernet_" + name + ".hepta") for name in ("arp", "udp", "icmp6", "ndp", "icmp4", "udp6")]
PAIRS = 144
FRAMES = 1 + 2 * PAIRS


def inherited_units():
    bodies = b"".join(path.read_bytes().split(b"\n", 1)[1] for path in UNITS)
    assert SOURCE.read_bytes().endswith(bodies), "composed protocol implementation drifted"
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in UNITS}


def oracle(frame, capacity, unused=b""):
    if len(frame) < 14: return BAD, None
    if frame[12:14] == b"\x86\xdd" and len(frame) >= 55 and frame[20] in (17, 44):
        return udp6.oracle(frame, capacity, unused)
    if frame[12:14] == b"\x86\xdd" and len(frame) >= 55 and frame[54] == 135:
        return ndp.oracle(frame, capacity, unused)
    if frame[12:14] == b"\x08\x00" and len(frame) >= 24 and frame[23] == 1:
        return icmp4.oracle(frame, capacity, unused)
    check = {b"\x08\x06": arp.oracle, b"\x08\x00": udp.oracle, b"\x86\xdd": ipv6.oracle}.get(frame[12:14])
    return (BAD, None) if check is None else check(frame, capacity, unused)


def traffic(rng):
    plan = [("valid", arp.packet(rng, 0, broadcast=True))]
    lengths = (0, 1, 2, 3, 7, 15, 16, 17, 63, 127, 511, 1232, 1456)
    for i in range(PAIRS):
        protocol, sequence = i % 6, i // 6
        n = lengths[sequence % len(lengths)]
        if protocol == 0:
            valid = arp.packet(rng, i + 1, broadcast=bool(sequence & 1), probe=sequence % 7 == 0)
            kind = arp.BAD_KINDS[sequence % len(arp.BAD_KINDS)]
            bad = arp.corrupt(valid, kind)
        elif protocol == 1:
            valid = (udp.zero_checksum_packet(rng, i + 1) if sequence % 5 == 0 else
                     udp.packet(rng, i + 1, n, no_checksum=bool(sequence % 3)))
            kind = udp.BAD_KINDS[sequence % len(udp.BAD_KINDS)]
            bad = udp.corrupt(udp.packet(rng, i + 1, max(n, 17)), kind)
        elif protocol == 2:
            valid = ipv6.packet(rng, i + 1, n)
            kind = ipv6.BAD_KINDS[sequence % len(ipv6.BAD_KINDS)]
            bad = ipv6.corrupt(ipv6.packet(rng, i + 1, max(n, 17)), kind)
        elif protocol == 3:
            valid = ndp.packet(rng, i + 1, dad=sequence % 3 == 0, slla=sequence % 3 != 0,
                               unicast=sequence % 3 == 1)
            kind = ndp.BAD_KINDS[sequence % len(ndp.BAD_KINDS)]
            bad = ndp.corrupt(ndp.packet(rng, i + 1), kind)
        elif protocol == 4:
            valid = (icmp4.zero_checksum_packet(rng, i + 1, reply=bool(sequence & 1)) if sequence % 5 == 0 else
                     icmp4.packet(rng, i + 1, n))
            delivered_kinds = tuple(k for k in icmp4.BAD_KINDS if k != "target-mac")
            kind = delivered_kinds[sequence % len(delivered_kinds)]
            bad = icmp4.corrupt(icmp4.packet(rng, i + 1, max(n, 17)), kind)
            if kind == "protocol":
                changed = bytearray(bad); changed[23] = 6; icmp4.recalc(changed); bad = bytes(changed)
        else:
            length = min(n, udp6.MAX_PAYLOAD)
            valid = (udp6.zero_checksum_packet(rng, i + 1) if sequence % 5 == 0 else
                     udp6.packet(rng, i + 1, length))
            delivered = tuple(k for k in udp6.BAD_KINDS if k != "target-mac")
            kind = delivered[sequence % len(delivered)]
            request = (udp6.zero_checksum_packet(rng, i + 100) if kind == "zero-checksum" else
                       udp6.packet(rng, i + 100, max(length, 17)))
            bad = udp6.corrupt(request, kind)
        if i % 11 == 0 and protocol != 5:
            unknown = bytearray(valid)
            unknown[12:14] = struct.pack("!H", (0x8100, 0x88A8, 0x88CC)[protocol % 3])
            bad, kind = bytes(unknown), "unsupported-ether-type"
        plan.extend(((kind, bad), ("valid", valid)))
    assert len(plan) == FRAMES
    for kind, frame in plan:
        assert (oracle(frame, 2048)[0] != BAD) == (kind == "valid"), kind
    return plan


def check(fn, frame, capacity=2048, unused=b""):
    source = C.create_string_buffer(b"S" * 16 + frame + b"s" * 16)
    output = C.create_string_buffer(b"D" * 16 + b"\xa5" * capacity + b"d" * 16)
    state = C.create_string_buffer(b"T" * 16 + unused + b"t" * 16)
    before = source.raw, output.raw, state.raw
    expected, wanted = oracle(frame, capacity, unused)
    got = fn(C.addressof(source) + 16, len(frame), C.addressof(output) + 16, capacity,
             C.addressof(state) + 16, len(unused))
    assert got == expected, ("result", got, expected, len(frame))
    assert source.raw == before[0] and state.raw == before[2]
    desired = before[1] if wanted is None else before[1][:16] + wanted + before[1][16 + len(wanted):]
    assert output.raw == desired, ("reply", len(frame), frame[12:14].hex())


def campaign(fn):
    # Import the standalone device campaign only after this module is loaded;
    # its build helper also consumes the endpoint module.
    from test_net_icmp4 import campaign as icmp4_campaign
    result = {"arp": arp_tests.campaign(fn), "udp": udp_tests.campaign(fn),
              "icmp6": ipv6_tests.campaign(fn), "ndp": ndp_tests.campaign(fn), "icmp4": icmp4_campaign(fn), "udp6": udp6_tests.campaign(fn)}
    plan = traffic(random.Random(0xE20261205))
    for _, frame in plan: check(fn, frame)
    for n in range(14): check(fn, bytes(n))
    for kind in (0, 1, 0x0608, 0x0008, 0xDD86, 0x8100, 0x88A8, 0x88CC, 0xFFFF):
        frame = bytearray(arp.packet(random.Random(kind), kind));frame[12:14] = struct.pack("!H", kind)
        check(fn, bytes(frame))
    result["mixed_frames"] = len(plan)
    result["dispatch_refusals"] = 23
    return result


def short_guard(fn):
    pid = os.fork()
    if pid == 0:
        try:
            area = mmap.mmap(-1, mmap.PAGESIZE, prot=3)
            address = C.addressof(C.c_char.from_buffer(area))
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            assert libc.mprotect(address, mmap.PAGESIZE, 0) == 0
            for n in range(14): assert fn(address, n, address, 0, address, 0) == BAD
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    return 14


def short_ipv6_guard(fn):
    pid = os.fork()
    if pid == 0:
        try:
            page = mmap.PAGESIZE
            area = mmap.mmap(-1, 2 * page, prot=3)
            address = C.addressof(C.c_char.from_buffer(area))
            libc = C.CDLL(None, use_errno=True)
            libc.mprotect.argtypes = (C.c_void_p, C.c_size_t, C.c_int)
            assert libc.mprotect(address + page, page, 0) == 0
            for n in range(14, 55):
                frame = bytearray(n); frame[12:14] = b"\x86\xdd"
                C.memmove(address + page - n, bytes(frame), n)
                assert fn(address + page - n, n, address + page, 86, address + page, 0) == BAD
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc(); os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    return 41


def load_subject(core, directory, source):
    subject = compile_subject(core, source, directory, {"f0": "net_endpoint"})
    shared = directory / "endpoint.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    identity = bind_text(shared, [subject], directory)
    library = C.CDLL(str(shared))
    fn = library.net_endpoint
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": identity, "shared_sha256": sha(shared.read_bytes())}


def icmp4_boundary_guard(fn):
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
            begin, end = region()
            for n in range(14, 24):
                frame = bytearray(n); frame[12:14] = b"\x08\x00"
                C.memmove(end - n, bytes(frame), n)
                assert fn(end - n, n, end, 2048, end, 0) == BAD
            rng = random.Random(0xE4792)
            for length in (0, 1, 1472):
                for at_end in (False, True):
                    frame = icmp4.packet(rng, length, length)
                    size, reply = icmp4.oracle(frame, 2048)
                    begin, end = region(); dest, dend = region()
                    src = end - len(frame) if at_end else begin
                    target = dend - size if at_end else dest
                    C.memmove(src, frame, len(frame)); C.memset(dest, 0xA5, page)
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(frame), target, size, end, 0) == size
                    offset = target - dest
                    assert C.string_at(dest, page) == b"\xa5" * offset + reply + b"\xa5" * (page - offset - size)
                    assert C.string_at(src, len(frame)) == frame
                    assert libc.mprotect(begin, page, 3) == 0
                    invalid = icmp4.corrupt(frame, "icmp-checksum"); C.memmove(src, invalid, len(invalid))
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(invalid), dend, size, end, 0) == BAD
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc(); os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    return 22


def mutations():
    source = SOURCE.read_bytes()
    replacements = {
        "misroute-udp6": (b'call(udp6_frame,udp6_output,udp6_unused) {"function":"ethernet_udp6_reply"}', b'call(udp6_frame,udp6_output,udp6_unused) {"function":"ethernet_icmp6_reply"}'),
        "udp6-zero-checksum": (b"select(f_iszero,f_mask,f_ck)", b"select(f_iszero,f_ck,f_ck)"),
        "udp6-accept-zero-checksum": (b"compare.ne(l_ck,l_zero)", b"compare.eq(l_ck,l_ck)"),
        "misroute-arp": (b'call(arp_frame,arp_output,arp_unused) {"function":"ethernet_arp_reply"}', b'call(arp_frame,arp_output,arp_unused) {"function":"ethernet_udp_reply"}'),
        "misroute-udp": (b'call(udp_frame,udp_output,udp_unused) {"function":"ethernet_udp_reply"}', b'call(udp_frame,udp_output,udp_unused) {"function":"ethernet_arp_reply"}'),
        "misroute-icmp6": (b'call(icmp_frame,icmp_output,icmp_unused) {"function":"ethernet_icmp6_reply"}', b'call(icmp_frame,icmp_output,icmp_unused) {"function":"ethernet_udp_reply"}'),
        "ignore-arp-owned-address": (b"compare.eq(b_ip_byte_actual,b_ip_byte_expected)", b"compare.eq(b_ip_byte_actual,b_ip_byte_actual)"),
        "udp-zero-checksum": (b"select(b_checksum_iszero,b_checksum_mask,b_checksum_ck)", b"select(b_checksum_iszero,b_checksum_ck,b_checksum_ck)"),
        "icmp6-wrong-origin": (b'value:u8 = buffer.load(frame,at)', b'value:u8 = buffer.load(frame,index)'),
        "misroute-ndp": (b'call(ndp_frame,ndp_output,ndp_unused) {"function":"ethernet_ndp_reply"}', b'call(ndp_frame,ndp_output,ndp_unused) {"function":"ethernet_icmp6_reply"}'),
        "ndp-dad-solicited": (b"select(b_write_header_dad,b_write_header_unsolicited,b_write_header_solicited)", b"select(b_write_header_dad,b_write_header_solicited,b_write_header_solicited)"),
        "misroute-icmp4": (b'call(echo4_frame,echo4_output,echo4_unused) {"function":"ethernet_icmp4_reply"}', b'call(echo4_frame,echo4_output,echo4_unused) {"function":"ethernet_udp_reply"}'),
        "icmp4-kept-request-type": (b'byte_clear:bool = bool.or(byte_checksums,byte_type)', b'byte_clear:bool = bool.or(byte_checksums,byte_checksums)'),
    }
    changed = {}
    for name, (old, new) in replacements.items():
        assert source.count(old) == 1, name
        changed[name] = source.replace(old, new)
    return changed


def build_image(directory, queue, protocol, pci=None, mcast=None):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ("observer.o", "guest.elf", "guest32.elf"))
    flags, observer = [], []
    subjects = [queue, protocol]
    if mcast is not None:
        flags.append("-DHEPTAKERNEL_NATIVE_NDP_MCAST")
        observed = directory / "mcast-observer.o"
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie",
             ROOT / "tests/fixtures/net_ndp_multicast_observer.S", "-o", observed])
        observer.append(observed)
        subjects.append(mcast)
    if pci is not None:
        flags.append("-DHEPTAKERNEL_NATIVE_E1000_PCI")
        observed = directory / "pci-observer.o"
        run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie",
             ROOT / "tests/fixtures/net_native_pci_observer.S", "-o", observed])
        observer.append(observed)
        subjects.append(pci)
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, "-DNET_PROTOCOL_ENTRY=net_endpoint",
         "-DNET_MIN_REPLY=60", "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", obj])
    if pci is not None:
        assembly = run(["objdump", "-d", obj]).decode()
        assert not re.search(r"\bout\s+%[a-z]+,\(?%dx\)?", assembly), "assembly PCI configuration remains"
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, *observer, *(subject["path"] for subject in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                   "observer_sha256": sha(obj.read_bytes()),
                   "native_pci": pci is not None,
                   "native_text": bind_text(elf, subjects, directory)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--qemu")
    parser.add_argument("--native-pci", action="store_true")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    core, out = args.core_compiler.resolve(), args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    paths = [SOURCE, BOOT, LINKER, QUEUE, *UNITS, Path(__file__)]
    paths += [ROOT / ("tests/" + name + ".py") for name in (
        "net_arp_support", "net_udp_support", "net_ipv6_support", "test_net_arp", "test_net_udp",
        "test_net_ipv6_native", "test_net_icmp6", "test_net_ipv6_qemu", "test_net_ndp",
        "net_ndp_support", "test_net_ndp_qemu", "net_icmp4_support", "test_net_icmp4",
        "net_udp6_support", "test_net_udp6",
        "test_net_discovered_endpoint", "test_net_discovered_pci")]
    paths += [ROOT / p for p in ("src/x86_e1000_ndp_multicast.hepta", "tests/fixtures/net_ndp_multicast_observer.S")]
    if args.native_pci:
        assert args.qemu and args.compiler_dir is not None
        paths += [ROOT / p for p in ("src/x86_e1000_pci.hepta", "tests/fixtures/net_native_pci_observer.S",
            "tests/test_net_native_pci.py", "tests/test_net_e1000_qemu.py")]
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.net-endpoint.v1", "status": "FAIL", "source_sha256": identities,
              "compiler_sha256": CORE_SHA, "inherited_protocol_units": inherited_units(),
              "full_linux_acceptance": "HOLD", "native_protocol_without_foreign_adapter": True, "native_pci": args.native_pci}
    try:
        fn, report["native"] = load_subject(core, out / "native", SOURCE.read_bytes())
        report["host_cases"] = campaign(fn)
        report["protected_page_calls"] = {"arp": arp_tests.protected_pages(fn), "udp": udp_tests.protected_pages(fn),
                                          "icmp6": readonly_pages(fn), "ndp": ndp_tests.protected_pages(fn),
                                          "icmp4": icmp4_boundary_guard(fn), "udp6": udp6_tests.protected_pages(fn),
                                          "short_dispatch": short_guard(fn), "short_ipv6_dispatch": short_ipv6_guard(fn)}
        report["mutants"] = {}
        sources = {"native": SOURCE.read_bytes(), **mutations()}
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
            mcast = compile_subject(args.compiler_dir / "compiler-rebuilt-2",
                                    (ROOT / "src/x86_e1000_ndp_multicast.hepta").read_bytes(),
                                    out / "multicast", {"f0": "native_ndp_multicast"})
            report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
            report["device_cases"] = []
            pci = None
            if args.native_pci:
                from test_net_native_pci import SOURCE as PCI_SOURCE, observe
                pci = compile_subject(args.compiler_dir / "compiler-rebuilt-2", PCI_SOURCE.read_bytes(),
                                      out / "pci", {"f0": "native_e1000_pci"})
            for name, source in sources.items():
                protocol = compile_subject(core, source, out / (name + "-device"), {"f0": "net_endpoint"})
                image, binding = build_image(out / (name + "-image"), queue, protocol, pci, mcast)
                for machine in ("pc", "q35"):
                    row = {"case": name, **binding, "status": "FAIL"}
                    report["device_cases"].append(row)
                    receipt = image.parent / (machine + ".pci.bin")
                    mta_receipt = image.parent / (machine + ".mta.bin")
                    extra = ("-chardev", "file,id=mta-observer,path=" + str(mta_receipt),
                             "-device", "isa-debugcon,iobase=0xeb,chardev=mta-observer")
                    if pci is not None:
                        extra += ("-chardev", "file,id=pci-observer,path=" + str(receipt),
                                 "-device", "isa-debugcon,iobase=0xea,chardev=pci-observer")
                    row.update(run_peer(args.qemu, image, machine, image.parent, traffic_factory=traffic,
                                        response_oracle=oracle, extra_args=extra))
                    row["multicast"] = observe_mcast(mta_receipt)
                    assert row["multicast"]["calls"] == 6 and row["multicast"]["all_match"]
                    if pci is not None:
                        row["pci"] = observe(receipt, 0)
                        assert row["pci"]["mismatches"] == 0 and len(row["pci"]["calls"]) == 10
                    assert not row["timed_out"] and row["exit"] == 33, (name, machine, row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["truncated_wire_bytes"] == 0
                    if name == "native":
                        assert row["received_frames"] == row["matching_frames"] == PAIRS + 1
                        assert row["serial"][9:] == "R." + "d." * PAIRS + "P"
                        row["RX_wraps"], row["TX_wraps"] = FRAMES // 16, (PAIRS + 1) // 16
                        row["drop_then_recovery_pairs"] = PAIRS
                    else:
                        assert row["received_frames"] != row["expected_frames"] or row["matching_frames"] != row["expected_frames"]
                    row["status"] = "PASS"
                    print(name, machine, "PASS", flush=True)
        for path, digest in identities.items(): assert sha((ROOT / path).read_bytes()) == digest
        assert sha(core.read_bytes()) == CORE_SHA
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "host_cases": report["host_cases"],
                      "mutants": len(report["mutants"]), "device_cases": len(report.get("device_cases", []))}))


if __name__ == "__main__":
    main()
