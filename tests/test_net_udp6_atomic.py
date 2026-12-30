#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent IPv6 UDP atomic-fragment admission, isolation and wire evidence."""
from __future__ import annotations

import argparse
import ctypes as C
import json
import mmap
import os
from pathlib import Path
import platform
import random
import socket
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_udp6_support as udp6
import test_net_udp6 as legacy
import test_net_endpoint as endpoint
from net_ipv6_support import (ROOT, BAD, CORE_SHA, BOOT, LINKER, QUEUE, QUEUE_NAMES,
    sha, run, section, compile_subject, bind_text, validate_compiler, checksum)
from test_net_ipv6_qemu import run_peer

MAX_PAYLOAD = 1444
PAIRS = 64
FRAMES = 1 + 2 * PAIRS
EXTRA_BAD = ("more-fragments", "nonzero-offset", "offset-and-more", "large-offset",
             "fragment-protocol", "nested-fragment", "short-fragment", "short-upper",
             "undeclared-upper", "wrong-pseudo-length")
BAD_KINDS = EXTRA_BAD + udp6.BAD_KINDS


def fragment(frame, *, identification=0, reserved=0, flags=0):
    """Insert the wire Fragment header without changing the UDP checksum."""
    header = bytearray(frame[:54])
    payload = struct.unpack_from("!H", header, 18)[0]
    following = header[20]
    header[20] = 44
    struct.pack_into("!H", header, 18, (payload + 8) & 65535)
    extension = struct.pack("!BBHI", following, reserved, flags, identification)
    return bytes(header) + extension + frame[54:]


def packet(rng, index, length, *, padding=0, trailing=0, identification=None, reserved=0, flags=0):
    assert 0 <= length <= MAX_PAYLOAD and 0 <= trailing <= MAX_PAYLOAD - length
    assert 0 <= padding <= MAX_PAYLOAD - length - trailing
    plain = udp6.packet(rng, index, length, padding=padding, trailing=trailing)
    return fragment(plain, identification=index if identification is None else identification,
                    reserved=reserved, flags=flags)


def corrupt(frame, kind):
    damaged = bytearray(frame)
    if kind == "more-fragments":
        struct.pack_into("!H", damaged, 56, 1)
    elif kind == "nonzero-offset":
        struct.pack_into("!H", damaged, 56, 8)
    elif kind == "offset-and-more":
        struct.pack_into("!H", damaged, 56, 9)
    elif kind == "large-offset":
        struct.pack_into("!H", damaged, 56, 65528)
    elif kind == "fragment-protocol":
        damaged[54] = 58
    elif kind == "nested-fragment":
        damaged[54] = 44
    elif kind == "short-fragment":
        return bytes(damaged[:61])
    elif kind == "short-upper":
        return bytes(damaged[:69])
    elif kind == "undeclared-upper":
        struct.pack_into("!H", damaged, 18, 15)
    elif kind == "wrong-pseudo-length":
        declared = struct.unpack_from("!H", damaged, 18)[0]
        damaged[68:70] = bytes(2)
        pseudo = bytes(damaged[22:54]) + struct.pack("!I3xB", declared, 17)
        value = checksum(pseudo + bytes(damaged[62:54 + declared])) or 65535
        struct.pack_into("!H", damaged, 68, value)
    else:
        following, reserved, flags, ident = struct.unpack_from("!BBHI", frame, 54)
        plain = bytearray(frame[:54] + frame[62:])
        plain[20] = following
        struct.pack_into("!H", plain, 18, struct.unpack_from("!H", plain, 18)[0] - 8)
        return fragment(udp6.corrupt(bytes(plain), kind), identification=ident,
                        reserved=reserved, flags=flags)
    return bytes(damaged)


def campaign(fn):
    counts = {"accepted": 0, "refused": 0}
    def trial(frame, capacity=2048, unused=b""):
        expected = udp6.oracle(frame, capacity, unused)[0]
        legacy.check(fn, frame, capacity, unused)
        counts["refused" if expected == BAD else "accepted"] += 1

    rng = random.Random(0x6946820020261207)
    baseline = packet(rng, 1, 17, identification=0x12345678)
    # Put targeted witnesses first: every compiled control has a small witness.
    trial(baseline)
    trial(packet(rng, 2, 17, reserved=255, flags=6))
    for length in (0, 1, 2, 3, 63, 511, MAX_PAYLOAD - 1):
        for trailing in (1, 2, 7, 16, 257):
            if length + trailing > MAX_PAYLOAD:
                continue
            frame = packet(rng, 93000 + length, length, trailing=trailing,
                           reserved=255, flags=6)
            size = 62 + length
            trial(frame, size)
            trial(frame, size - 1)
            changed = bytearray(frame)
            changed[70+length:] = b"\x3c" * trailing
            trial(bytes(changed), size)
            trial(frame[:-1], size)
            trial(corrupt(frame, "wrong-pseudo-length"), size)
    for kind in BAD_KINDS:
        witness = (fragment(udp6.zero_checksum_packet(rng, 3)) if kind == "zero-checksum"
                   else baseline)
        invalid = corrupt(witness, kind)
        assert udp6.oracle(invalid, 2048)[0] == BAD, kind
        trial(invalid)
        trial(witness)
    for length in range(MAX_PAYLOAD + 1):
        frame = packet(rng, length + 10, length)
        reply_length = 62 + length
        trial(frame, reply_length)
        trial(frame, reply_length - 1)
        # A successful response needs eight bytes less storage than the input.
        trial(frame, len(frame) - 1)
        padded = packet(rng, length + 5000, length,
                        padding=min(MAX_PAYLOAD - length, 19),
                        reserved=rng.randrange(256), flags=rng.randrange(4) * 2)
        trial(padded, reply_length)
    for reserved in range(256):
        for flags in (0, 2, 4, 6):
            trial(packet(rng, 10000 + reserved, 2, reserved=reserved, flags=flags))
    for ident in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff):
        frame = packet(rng, 12000, 24, identification=ident)
        # These packets have the identical source, destination and identification.
        for kind in ("more-fragments", "nonzero-offset", "offset-and-more"):
            trial(corrupt(frame, kind))
            trial(frame)
        trial(frame)  # a duplicate atomic packet is independent, too
    for bit in range(3, 16):
        frame = bytearray(baseline)
        struct.pack_into("!H", frame, 56, 1 << bit)
        trial(bytes(frame))
    for length in range(len(baseline)):
        trial(baseline[:length])
    trial(baseline, 2048, b"x")
    for amount in (0, 1, 14, 54, 61):
        trial(baseline, amount)
    for length in (1515, 1518, 2048):
        trial(baseline + bytes(length - len(baseline)))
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
                maps.append(area)
                assert libc.mprotect(address, page, 0) == 0
                assert libc.mprotect(address + 2 * page, page, 0) == 0
                return address + page, address + 2 * page
            begin, end = region()
            rng = random.Random(6946)
            base = packet(rng, 1, 0)
            for length in range(70):
                frame = base[:length]
                C.memmove(end - length, frame, length)
                assert fn(end - length, length, end, 2048, end, 0) == BAD
            for length in (0, 1, MAX_PAYLOAD):
                for at_end in (False, True):
                    frame = packet(rng, length + 2, length, reserved=255, flags=6)
                    size, wanted = udp6.oracle(frame, 1514)
                    begin, end = region()
                    dest, dend = region()
                    src = end - len(frame) if at_end else begin
                    target = dend - size if at_end else dest
                    C.memmove(src, frame, len(frame))
                    C.memset(dest, 0xa5, page)
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(frame), target, size, dend, 0) == size
                    offset = target - dest
                    assert C.string_at(dest, page) == b"\xa5" * offset + wanted + b"\xa5" * (page - offset - size)
                    assert C.string_at(src, len(frame)) == frame
                    assert libc.mprotect(begin, page, 3) == 0
                    damaged = corrupt(frame, "checksum")
                    C.memmove(src, damaged, len(damaged))
                    assert libc.mprotect(begin, page, 1) == 0
                    assert fn(src, len(damaged), dend, size, end, 0) == BAD
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("protected-pages", status)
    return 70 + 3 * 2 * 2


def mutations(source):
    replacements = {
        "accept-more-fragments": (b'r_mask:u64 = const() {"value":65529}', b'r_mask:u64 = const() {"value":65528}'),
        "accept-nonzero-offset": (b'r_mask:u64 = const() {"value":65529}', b'r_mask:u64 = const() {"value":1}'),
        "reject-reserved-fields": (b'r_mask:u64 = const() {"value":65529}', b'r_mask:u64 = const() {"value":65535}'),
        "accept-other-fragment-protocol": (b'compare.eq(r_next,r_udp)', b'compare.eq(r_next,r_next)'),
        "include-fragment-in-checksum": (b'call(k_f,k_data,k_input_end,k_address_sum)', b'call(k_f,k_addresses,k_input_end,k_address_sum)'),
        "use-extension-pseudo-length": (
            b'  k_seed:u64 = int.add.wrap(k_size,k_proto)',
            b'  k_extra64:u64 = int.cast(k_extra) {"mode":"wrap"}\n  k_wrong:u64 = int.add.wrap(k_size,k_extra64)\n  k_seed:u64 = int.add.wrap(k_wrong,k_proto)'),
        "omit-fragment-data-skip": (b'select(v_upper,v_shifted_source,v_offset)', b'select(v_upper,v_offset,v_offset)'),
        "retain-fragment-payload-length": (b'select(v_length_lo,v_length_low,v_a_length)', b'select(v_length_lo,v_value,v_a_length)'),
        "retain-fragment-next-header": (b'select(v_is_next,v_udp,v_b_length)', b'select(v_is_next,v_value,v_b_length)'),
        "omit-fragment-dispatch": (b'compare.eq(p6_next,p6_fragment)', b'compare.eq(p6_next,p6_udp)'),
    }
    result = {}
    for name, (before, after) in replacements.items():
        assert source.count(before) == 1, name
        result[name] = source.replace(before, after)
    return result


def traffic(rng, composed):
    plan = [("valid", fragment(udp6.zero_checksum_packet(rng, 0), reserved=255, flags=6))]
    lengths = (0, 1, 2, 3, 7, 15, 16, 17, 63, 127, 511, 1232, 1443, MAX_PAYLOAD)
    delivered = tuple(k for k in BAD_KINDS if k != "target-mac")
    for i in range(PAIRS):
        length = lengths[i % len(lengths)]
        trailing = min(MAX_PAYLOAD - length, i % 7)
        valid = packet(rng, i + 1, length, identification=i & 1, reserved=i * 3,
                       flags=(i % 4) * 2, trailing=trailing,
                       padding=min(i % 5, MAX_PAYLOAD - length - trailing))
        kind = delivered[i % len(delivered)]
        if kind == "zero-checksum":
            valid = fragment(udp6.zero_checksum_packet(rng, i + 1), identification=i & 1)
        invalid = corrupt(valid, kind)
        recovery = valid
        if i >= 8 and i % 3:
            if not composed:
                recovery = udp6.packet(rng, i + 100, length)
            else:
                protocol = (i // 3) % 6
                if protocol == 0:
                    recovery = endpoint.arp.packet(rng, i + 100, broadcast=True)
                elif protocol == 1:
                    recovery = endpoint.udp.packet(rng, i + 100, length)
                elif protocol == 2:
                    recovery = endpoint.ipv6.packet(rng, i + 100, length)
                elif protocol == 3:
                    recovery = endpoint.ndp.packet(rng, i + 100, unicast=True, slla=True)
                elif protocol == 4:
                    recovery = endpoint.icmp4.packet(rng, i + 100, length)
                else:
                    recovery = udp6.packet(rng, i + 100, length)
        plan.extend(((kind, invalid), ("valid", recovery)))
    response = endpoint.oracle if composed else udp6.oracle
    for kind, frame in plan:
        assert (response(frame, 2048)[0] != BAD) == (kind == "valid"), kind
    assert len(plan) == FRAMES
    return plan


def build_image(directory, queue, protocol):
    directory.mkdir(parents=True, exist_ok=False)
    obj, elf, image = (directory / name for name in ("observer.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNET_PROTOCOL_ENTRY=net_atomic_reply",
         "-DNET_MIN_REPLY=60", "-DNET_FRAME_COUNT=" + str(FRAMES), BOOT, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, obj, queue["path"], protocol["path"]])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                   "observer_object_sha256": sha(obj.read_bytes()),
                   "native_text": bind_text(elf, [queue, protocol], directory)}


def linux_fragment_probe():
    """Record availability honestly; this does not replace the independent packet oracle."""
    result = {"kernel": platform.release(), "status": "BLOCKED",
              "scope": "atomic-fragment UDP receive semantics on Linux loopback; addresses and ports differ from the owned endpoint"}
    try:
        raw = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
    except OSError as error:
        result["errno"] = error.errno
        result["reason"] = str(error)
        return result
    observations = []
    address = socket.inet_pton(socket.AF_INET6, "::1")
    with raw, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("::1", 0))
        receiver.settimeout(0.25)
        port = receiver.getsockname()[1]
        def send(data, ident, flags=0, reserved=0, trailing=b""):
            body = bytearray(struct.pack("!HHHH", 38001, port, 8 + len(data), 0) + data)
            value = checksum(address * 2 + struct.pack("!I3xB", len(body), 17) + body) or 65535
            struct.pack_into("!H", body, 6, value)
            ip = struct.pack("!IHBB", 0x60000000, len(body) + 8 + len(trailing), 44, 64) + address * 2
            wire = ip + struct.pack("!BBHI", 17, reserved, flags, ident) + body + trailing
            raw.sendto(wire, ("::1", 0))
            try:
                observed = receiver.recv(4096)
            except socket.timeout:
                observed = None
            observations.append({"input_hex": wire.hex(), "expected_payload_hex": data.hex() if flags & 0xfff9 == 0 else None,
                                 "observed_payload_hex": observed.hex() if observed is not None else None})
            assert observed == (data if flags & 0xfff9 == 0 else None)
        ident = int.from_bytes(os.urandom(4), "big")
        for i, length in enumerate((0, 1, 8, 16, 63)):
            send(bytes(range(length)), (ident + i) & 0xffffffff, (i % 4) * 2, 255)
            send(bytes(range(length)), (ident + i + 5) & 0xffffffff, (i % 4) * 2, 255, b"\xa5" * 17)
        data = b"same-id-atomic-independent"
        for flags in (1, 8):
            send(data, ident, flags)
            send(data, ident)
    result.update(status="PASS", cases=observations)
    return result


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
    # The inherited endpoint campaign imports this module lazily. Load it before
    # freezing source identities so every local oracle dependency is covered.
    import test_net_icmp4
    paths = (udp6.SOURCE, endpoint.SOURCE, BOOT, LINKER, QUEUE, Path(__file__).resolve(),
             ROOT / "tests/net_udp6_support.py", ROOT / "tests/test_net_udp6.py",
             ROOT / "tests/test_net_endpoint.py", ROOT / "tests/net_ipv6_support.py",
             ROOT / "tests/test_net_ipv6_qemu.py", ROOT / "tools/net_udp6_atomic.mk",
             ROOT / "compatibility/hia-toolchain-lock.json",
             ROOT / "compatibility/hia-kernel-toolchain-lock.json")
    loaded = set(paths)
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename is not None:
            path = Path(filename).resolve()
            if path.suffix == ".py" and path.is_relative_to(ROOT):
                loaded.add(path)
    paths = sorted(loaded)
    identities = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in paths}
    identities.update(endpoint.inherited_units())
    report = {"schema": "heptakernel.net-udp6-atomic.v1", "status": "FAIL",
              "command": sys.argv, "source_sha256": identities, "core_compiler_sha256": CORE_SHA,
              "fragment_reassembly": False, "socket_abi": False, "interrupt_driven": False,
              "full_linux_acceptance": "HOLD", "native_cases": {}, "mutants": {}, "device_cases": []}
    try:
        sources = {"udp6": udp6.SOURCE.read_bytes(), "endpoint": endpoint.SOURCE.read_bytes()}
        for name, source in sources.items():
            fn, identity = udp6.load_subject(core, out / name, source)
            row = {"native": identity, "atomic_cases": campaign(fn),
                   "protected_page_calls": protected_pages(fn),
                   "protected_trailing_calls": legacy.protected_trailing_bytes(fn, fragment)}
            row["legacy_cases"] = legacy.campaign(fn) if name == "udp6" else endpoint.campaign(fn)
            report["native_cases"][name] = row
        controls = mutations(sources["endpoint"])
        for name, source in controls.items():
            fn, identity = udp6.load_subject(core, out / name, source)
            try:
                campaign(fn)
            except AssertionError as error:
                report["mutants"][name] = {**identity, "rejected": str(error)}
            else:
                raise AssertionError("undetected mutant: " + name)
        report["linux_receive_probe"] = linux_fragment_probe()
        if args.qemu:
            assert args.compiler_dir is not None
            report["kernel_compiler"] = validate_compiler(args.compiler_dir)
            queue = compile_subject(args.compiler_dir / "compiler-rebuilt-2", QUEUE.read_bytes(),
                                    out / "queue", QUEUE_NAMES)
            report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
            for name, source in {**sources, **controls}.items():
                composed = name != "udp6"
                protocol = compile_subject(core, source, out / (name + "-device"),
                                           {"f0": "net_atomic_reply"})
                image, binding = build_image(out / (name + "-image"), queue, protocol)
                for machine in ("pc", "q35"):
                    row = {"case": name, "status": "FAIL", **binding}
                    report["device_cases"].append(row)
                    row.update(run_peer(args.qemu, image, machine, image.parent,
                        traffic_factory=lambda rng: traffic(rng, composed),
                        response_oracle=endpoint.oracle if composed else udp6.oracle))
                    assert not row["timed_out"] and row["exit"] == 33, (name, machine, row["serial"], row["stderr"])
                    assert row["fully_sent_frames"] == row["completed_RX_frames"] == FRAMES
                    assert row["truncated_wire_bytes"] == 0
                    if name in sources:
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
    print(json.dumps({"status": report["status"], "native_cases": {k: v["atomic_cases"] for k, v in report["native_cases"].items()},
                      "mutants": len(report["mutants"]), "device_cases": len(report["device_cases"])}))


if __name__ == "__main__":
    main()
