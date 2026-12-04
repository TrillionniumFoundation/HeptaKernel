#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent native UDP wire oracle and actual Linux datagram observations."""
from __future__ import annotations

import argparse
import ctypes as C
import errno
import json
import mmap
import os
from pathlib import Path
import random
import socket
import struct
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ipv6_support import (ROOT, CORE_SHA, BAD, sha, run, compile_subject,
                             bind_text, checksum, replace_once)

SOURCE = ROOT / "src/ipv6_udp_build.hepta"
INGRESS = ROOT / "src/ipv6_udp_input.hepta"


def load(compiler, source, directory):
    subject = compile_subject(compiler, source, directory, {"f0": "udp_operation"})
    shared = directory / "subject.so"
    run(["ld", "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", shared, subject["path"]])
    bindings = bind_text(shared, [subject], directory)
    lib = C.CDLL(str(shared))
    fn = lib.udp_operation
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    fn.restype = C.c_uint32
    return fn, {"native_text": bindings, "shared_sha256": sha(shared.read_bytes())}


def request(rng, count):
    source = bytes([0xFD]) + rng.randbytes(15)
    destination = bytes([0xFD]) + rng.randbytes(15)
    return source + destination + struct.pack("!HHI", rng.randrange(1, 65536), rng.randrange(1, 65536), 0) + rng.randbytes(count)


def oracle(req, capacity, unused=b""):
    if not 40 <= len(req) <= 1492 or unused or capacity < len(req) + 8:
        return BAD, None
    if any(address[0] == 255 or not any(address) for address in (req[:16], req[16:32])):
        return BAD, None
    if req[32:34] == b"\0\0" or req[34:36] == b"\0\0" or req[36:40] != bytes(4):
        return BAD, None
    length = len(req) - 32
    udp = req[32:36] + struct.pack("!HH", length, 0) + req[40:]
    value = checksum(req[:32] + struct.pack("!I3xB", length, 17) + udp) or 65535
    udp = udp[:6] + struct.pack("!H", value) + udp[8:]
    packet = struct.pack("!IHBB", 6 << 28, length, 17, 64) + req[:32] + udp
    assert len(packet) == len(req) + 8
    return len(packet), packet


def invoke(fn, req, capacity, unused=b""):
    source = C.create_string_buffer(b"I" * 17 + req + b"J" * 19)
    output = C.create_string_buffer(b"L" * 17 + b"\xa5" * capacity + b"R" * 19)
    state = C.create_string_buffer(b"S" * 17 + unused + b"T" * 19)
    before_s, before_o, before_t = source.raw, output.raw, state.raw
    result = fn(C.addressof(source) + 17, len(req), C.addressof(output) + 17, capacity,
                C.addressof(state) + 17, len(unused))
    assert source.raw == before_s and state.raw == before_t, "input/state changed"
    assert output.raw[:17] == before_o[:17] and output.raw[17 + capacity:] == before_o[17 + capacity:], "boundary changed"
    return result, output.raw[17:17 + capacity]


def zero_checksum_request(rng):
    value = bytearray(request(rng, 2))
    value[40:42] = b"\0\0"
    udp = bytes(value[32:36]) + struct.pack("!HHH", 10, 0, 0)
    needed = checksum(bytes(value[:32]) + struct.pack("!I3xB", 10, 17) + udp)
    struct.pack_into("!H", value, 40, needed)
    _, wire = oracle(bytes(value), 50)
    assert wire[46:48] == b"\xff\xff"
    return bytes(value)


def campaign(fn, ingress):
    rng = random.Random(0x1712062026)
    counts = {"accepted": 0, "refused": 0, "native_ingress_roundtrips": 0}

    def trial(req, capacity, unused=b""):
        status, wire = oracle(bytes(req), capacity, unused)
        actual, output = invoke(fn, bytes(req), capacity, unused)
        assert actual == status, ("result", len(req), capacity, actual, status)
        expected = b"\xa5" * capacity if wire is None else wire + b"\xa5" * (capacity - len(wire))
        assert output == expected, ("wire bytes", len(req), capacity)
        counts["refused" if wire is None else "accepted"] += 1
        if wire is not None and ingress is not None:
            got, untouched = invoke(ingress, wire, 31, b"INGRESS-STATE")
            assert got == ((len(wire) - 48) << 16) | 48
            assert untouched == b"\xa5" * 31
            counts["native_ingress_roundtrips"] += 1

    for n in range(1453):
        req = request(rng, n)
        for capacity in (n + 48, n + 65, n + 47):
            trial(req, capacity)
    for n in (0, 1, 2, 3, 31, 1451, 1452):
        req = request(rng, n)
        for at in (0, 16):
            invalid = bytearray(req)
            invalid[at:at + 16] = bytes(16)
            trial(invalid, n + 48)
            invalid[at] = 255
            trial(invalid, n + 48)
        for at in (32, 34):
            invalid = bytearray(req)
            invalid[at:at + 2] = bytes(2)
            trial(invalid, n + 48)
        for at in range(36, 40):
            invalid = bytearray(req)
            invalid[at] = 1
            trial(invalid, n + 48)
        for state in (b"x", b"not-empty"):
            trial(req, n + 48, state)
    for n in [*range(40), 1493, 1494, 2048]:
        trial(bytes(n), max(n, 48))
    trial(zero_checksum_request(rng), 50)
    counts["computed_zero_encoded_ffff"] = 1
    return counts


def guard_child(fn):
    libc = C.CDLL(None, use_errno=True)
    libc.mprotect.argtypes = [C.c_void_p, C.c_size_t, C.c_int]
    libc.mprotect.restype = C.c_int
    page, mappings = mmap.PAGESIZE, []

    def region():
        area = mmap.mmap(-1, page * 3, prot=mmap.PROT_READ | mmap.PROT_WRITE)
        address = C.addressof(C.c_char.from_buffer(area))
        assert libc.mprotect(address, page, 0) == 0
        assert libc.mprotect(address + page * 2, page, 0) == 0
        C.memset(address + page, 0xA5, page)
        mappings.append(area)
        return address + page, address + page * 2

    rng, calls = random.Random(17), 0
    for n in (0, 1, 1452):
        req = request(rng, n)
        s, se = region()
        d, de = region()
        C.memmove(se - len(req), req, len(req))
        before = C.string_at(s, page)
        assert fn(se - len(req), len(req), de - n - 48, n + 48, de, 0) == n + 48
        assert C.string_at(s, page) == before
        assert C.string_at(d, page) == b"\xa5" * (page - n - 48) + oracle(req, n + 48)[1]
        calls += 1
    s, se = region()
    d, de = region()
    for n, cap, extra in ((39, 48, 0), (1493, 48, 0), (40, 47, 0), (40, 48, 1)):
        assert fn(se, n, de - 48, cap, de, extra) == BAD
        assert C.string_at(d, page) == b"\xa5" * page
        calls += 1
    return calls


def protected_pages(fn):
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
    raw = os.read(reader, 64)
    os.close(reader)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, status
    return int(raw)


def sockaddr(address="::1", port=0, family=socket.AF_INET6):
    return struct.pack("<H", family) + struct.pack("!H", port) + bytes(4) + socket.inet_pton(socket.AF_INET6, address) + bytes(4)


def linux_observations(fn):
    libc = C.CDLL(None, use_errno=True)
    libc.syscall.restype = C.c_long

    def syscall(number, *args):
        result = libc.syscall(C.c_long(number), *args)
        return -C.get_errno() if result == -1 else result

    def bind_case(raw, length, expected):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            buf = C.create_string_buffer(raw + bytes(128))
            got = syscall(49, C.c_long(sock.fileno()), C.c_void_p(C.addressof(buf)), C.c_long(length))
            assert got == expected, ("Linux bind", length, got, expected)
            return {"sockaddr_hex": raw.hex(), "addrlen": length, "result": got,
                    "assigned_port_nonzero": sock.getsockname()[1] != 0 if got == 0 else None}

    bindings = []
    for length in (0, 1, 23):
        bindings.append(bind_case(sockaddr(), length, -errno.EINVAL))
    for length in (24, 25, 27, 28, 29, 64, 128):
        bindings.append(bind_case(sockaddr(), length, 0))
    bindings.append(bind_case(sockaddr(), 129, -errno.EINVAL))
    bindings.append(bind_case(sockaddr(family=socket.AF_INET), 28, -errno.EAFNOSUPPORT))
    bindings.append(bind_case(sockaddr(address="fd00::2"), 28, -errno.EADDRNOTAVAIL))
    datagrams = []
    rng = random.Random(0x6D6017)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sender, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as receiver:
        sender.bind(("::1", 0))
        receiver.bind(("::1", 0))
        same = C.create_string_buffer(sockaddr(port=sender.getsockname()[1]))
        assert syscall(49, C.c_long(sender.fileno()), C.c_void_p(C.addressof(same)), C.c_long(28)) == -errno.EINVAL
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as contender:
            assert syscall(49, C.c_long(contender.fileno()), C.c_void_p(C.addressof(same)), C.c_long(28)) == -errno.EADDRINUSE
        for n in (0, 1, 2, 3, 7, 64, 511, 1452):
            payload = rng.randbytes(n)
            req = socket.inet_pton(socket.AF_INET6, "::1") * 2 + struct.pack("!HHI", sender.getsockname()[1], receiver.getsockname()[1], 0) + payload
            size, native = invoke(fn, req, n + 48)
            assert (size, native) == oracle(req, n + 48)
            assert native[48:] == payload
            for capacity in sorted(set((0, n // 2, n, n + 7))):
                for flags in (socket.MSG_DONTWAIT, socket.MSG_DONTWAIT | socket.MSG_TRUNC):
                    # Linux observes the same payload and endpoint tuple. The native IP
                    # packet is checked by the separate byte oracle, not raw-injected.
                    assert sender.sendto(native[48:], receiver.getsockname()) == n
                    output = C.create_string_buffer(b"L" * 17 + b"\xa5" * capacity + b"R" * 19)
                    origin = C.create_string_buffer(28)
                    addrlen = C.c_uint32(28)
                    result = syscall(45, C.c_long(receiver.fileno()), C.c_void_p(C.addressof(output) + 17),
                                     C.c_size_t(capacity), C.c_long(flags), C.c_void_p(C.addressof(origin)), C.byref(addrlen))
                    copied = min(n, capacity)
                    wanted = n if flags & socket.MSG_TRUNC else copied
                    assert result == wanted, (n, capacity, flags, result, wanted)
                    assert output.raw == b"L" * 17 + payload[:copied] + b"\xa5" * (capacity - copied) + b"R" * 19 + b"\0"
                    assert addrlen.value == 28 and origin.raw == sockaddr(port=sender.getsockname()[1])
                    empty = syscall(45, C.c_long(receiver.fileno()), C.c_void_p(C.addressof(output) + 17),
                                    C.c_size_t(capacity), C.c_long(socket.MSG_DONTWAIT), C.c_void_p(), C.c_void_p())
                    assert empty == -errno.EAGAIN, "a datagram must be consumed, including at zero capacity"
                    datagrams.append({"bytes": n, "capacity": capacity, "flags": flags,
                                      "result": result, "copied": copied, "next_receive": empty,
                                      "native_wire_sha256": sha(native), "payload_sha256": sha(payload)})
        destination = C.create_string_buffer(sockaddr(port=0))
        payload = C.create_string_buffer(b"x")
        assert syscall(44, C.c_long(sender.fileno()), C.c_void_p(C.addressof(payload)), C.c_long(1),
                       C.c_long(0), C.c_void_p(C.addressof(destination)), C.c_long(28)) == -errno.EINVAL
    return {"bind_cases": bindings, "second_bind_result": -errno.EINVAL,
            "port_conflict_result": -errno.EADDRINUSE, "sendto_zero_port_result": -errno.EINVAL,
            "datagrams": datagrams, "native_IP_packets_raw_injected_into_Linux": False}


def mutations(source):
    pairs = {
        "wrong-next-header": (b'w_protocol:u8 = const() {"value":17}', b'w_protocol:u8 = const() {"value":16}'),
        "missing-payload-copy": (b"w_header,w_prefix,w_payload)", b"w_header,w_prefix,w_zero)"),
        "missing-last-port-byte": (b'w_tuple:usize = const() {"value":36}', b'w_tuple:usize = const() {"value":35}'),
        "zero-checksum-omitted": (b"select(f_is_zero,f_mask,f_complement)", b"select(f_is_zero,f_zero,f_complement)"),
        "one-zero-port-admitted": (b"bool.and(p_s,p_d)", b"bool.or(p_s,p_d)"),
        "one-invalid-address-admitted": (b"bool.and(a_src,a_dst)", b"bool.or(a_src,a_dst)"),
        "reserved-byte-ignored": (b"compare.eq(b_byte,b_zero)", b"compare.eq(b_byte,b_byte)"),
        "wrong-hop-limit": (b'w_hops:u8 = const() {"value":64}', b'w_hops:u8 = const() {"value":63}'),
    }
    return {name: replace_once(source, old, new) for name, (old, new) in pairs.items()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    compiler, output = args.compiler.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    assert sha(compiler.read_bytes()) == CORE_SHA
    sources = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in
               (SOURCE, INGRESS, Path(__file__).resolve(), Path(__file__).with_name("net_ipv6_support.py"))}
    source = SOURCE.read_bytes()
    assert source.endswith(INGRESS.read_bytes().split(b"\n", 1)[1])
    report = {"schema": "heptakernel.ipv6-udp-build.v1", "status": "FAIL",
              "compiler_sha256": CORE_SHA, "source_sha256": sources,
              "full_linux_acceptance": "HOLD", "actual_NIC_IO": False,
              "socket_state_machine_implemented": False}
    try:
        native, report["builder"] = load(compiler, source, output / "builder")
        ingress, report["ingress"] = load(compiler, INGRESS.read_bytes(), output / "ingress")
        report["cases"] = campaign(native, ingress)
        report["protected_page_calls"] = protected_pages(native)
        report["linux"] = linux_observations(native)
        report["compiled_mutants"] = {}
        for name, altered in mutations(source).items():
            fn, binding = load(compiler, altered, output / name)
            caught = None
            try:
                campaign(fn, None)
            except AssertionError as error:
                caught = str(error)
            assert caught is not None, name + " survived"
            report["compiled_mutants"][name] = {**binding, "oracle_mismatch": caught}
        for name, digest in sources.items():
            assert sha((ROOT / name).read_bytes()) == digest
        assert sha(compiler.read_bytes()) == CORE_SHA
        report["inputs_reread_unchanged"] = True
        report["status"] = "PASS"
    finally:
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "cases": report["cases"],
                      "protected_page_calls": report["protected_page_calls"],
                      "linux_datagrams": len(report["linux"]["datagrams"]),
                      "mutants": len(report["compiled_mutants"])}), flush=True)


if __name__ == "__main__":
    main()
