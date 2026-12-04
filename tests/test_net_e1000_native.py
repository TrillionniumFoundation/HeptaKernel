#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the privileged queue and execute the independent native echo oracle."""
from __future__ import annotations

import argparse
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import random
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler

QUEUE = ROOT / "src/net_e1000_queue.hepta"
ECHO = ROOT / "src/net_ethernet_echo.hepta"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(command, **kwargs):
    return subprocess.run([str(x) for x in command], check=True,
                          capture_output=True, timeout=40, **kwargs).stdout


def compile_object(compiler, source, directory, exports):
    directory.mkdir()
    (directory / "source.hepta").write_bytes(source)
    native = run([compiler], input=source, env={"PATH": ""})
    assert native == run([compiler], input=source, env={"PATH": ""})
    obj = directory / "subject.o"
    obj.write_bytes(native)
    assert not run(["nm", "-u", obj]).strip()
    names = {row.split()[-1] for row in run(["nm", "-g", obj]).decode().splitlines()}
    assert names == set(exports), names
    output = directory / "subject.text"
    run(["objcopy", "-O", "binary", "--only-section=.text", obj, output])
    assert obj.read_bytes() == native
    machine = output.read_bytes()
    return obj, machine, {"source_sha256": sha(source), "object_sha256": sha(native),
                          "text_sha256": sha(machine), "exports": sorted(names),
                          "empty_PATH_reproducible": True}


def load_echo(compiler, source, directory):
    obj, machine, receipt = compile_object(compiler, source, directory, ["f0"])
    shared, output = directory / "subject.so", directory / "shared.text"
    run(["ld", "-shared", "-z", "noexecstack", "-o", shared, obj])
    run(["objcopy", "-O", "binary", "--only-section=.text", shared, output])
    assert output.read_bytes() == machine
    library = C.CDLL(str(shared))
    fn = library.f0
    fn.restype = C.c_uint32
    fn.argtypes = [C.c_void_p, C.c_size_t] * 3
    receipt["shared_text_identical"] = True
    return fn, receipt


def oracle(frame, capacity, unused):
    if not 14 <= len(frame) <= 1518:
        return 6, None
    if capacity < len(frame):
        return 1, None
    if unused:
        return 2, None
    if frame[12:14] != b"\x88\xb5":
        return 6, None
    return 0, frame[6:12] + frame[:6] + frame[12:]


def guarded(data):
    whole = b"L" * 17 + data + b"R" * 23
    return C.create_string_buffer(whole, len(whole))


def check_echo(fn, frame, capacity, unused=b""):
    source, output, extra = guarded(frame), guarded(b"\xa5" * capacity), guarded(unused)
    source_before, output_before, extra_before = source.raw, output.raw, extra.raw
    expected, payload = oracle(frame, capacity, unused)
    status = fn(C.addressof(source) + 17, len(frame), C.addressof(output) + 17, capacity,
                C.addressof(extra) + 17, len(unused))
    assert status == expected, (status, expected, len(frame), capacity, frame[12:14])
    assert source.raw == source_before, "input or input guards changed"
    assert extra.raw == extra_before, "unused buffer or its guards changed"
    wanted = output_before if payload is None else (
        output_before[:17] + payload + output_before[17 + len(payload):])
    assert output.raw == wanted, "MACs, type, payload, output tail or guards differ"


def campaign(fn):
    rng = random.Random(0x100E8086)
    cases = 0
    for length in range(14, 1519):
        frame = bytearray(rng.getrandbits(8) for _ in range(length))
        frame[12:14] = b"\x88\xb5"
        for capacity in (length, length + 17, length - 1):
            check_echo(fn, bytes(frame), capacity)
            cases += 1
    for length in [*range(14), 1519, 1520, 2048]:
        check_echo(fn, bytes(length), length + 19)
        cases += 1
    for length in (14, 60, 1518):
        for kind in (b"\0\0", b"\x08\x00", b"\x08\x06", b"\x86\xdd",
                     b"\x88\xb4", b"\0\xb5", b"\x88\xff"):
            frame = b"DSTMACSRCMAC" + kind + bytes((i * 31 + 7) % 256 for i in range(length - 14))
            check_echo(fn, frame, length + 9)
            cases += 1
        for unused in (b"x", b"not-empty"):
            check_echo(fn, b"DSTMACSRCMAC\x88\xb5" + bytes(length - 14), length, unused)
            cases += 1
    return cases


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

    calls = 0
    for length in (14, 60, 1518):
        s, se = region()
        d, de = region()
        frame = b"DSTMACSRCMAC\x88\xb5" + bytes((i * 7 + 3) % 256 for i in range(length - 14))
        C.memmove(se - length, frame, length)
        before = C.string_at(s, page)
        assert fn(se - length, length, de - length, length, de, 0) == 0
        assert C.string_at(s, page) == before
        assert C.string_at(d, page) == b"\xa5" * (page - length) + oracle(frame, length, b"")[1]
        calls += 1
    s, se = region()
    d, de = region()
    for length in (13, 1519):
        assert fn(se, length, de - 14, 14, de, 0) == 6
        assert C.string_at(d, page) == b"\xa5" * page
        calls += 1
    # These preflight refusals must not even inspect an inaccessible input.
    assert fn(se, 14, de - 13, 13, de, 0) == 1
    assert fn(se, 14, de - 14, 14, de, 1) == 2
    assert C.string_at(d, page) == b"\xa5" * page
    return calls + 2


def guard_campaign(fn):
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            count = guard_child(fn)
            os.write(writer, str(count).encode())
            os._exit(0)
        except BaseException:
            traceback.print_exc()
            os._exit(1)
    os.close(writer)
    _, status = os.waitpid(child, 0)
    result = os.read(reader, 100)
    os.close(reader)
    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, ("guard child", status)
    return int(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--legacy-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    kernel_dir = args.compiler_dir.resolve()
    kernel = kernel_dir / "compiler-rebuilt-2"
    core = args.legacy_compiler.resolve()
    lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())
    assert sha(core.read_bytes()) == lock["compiler_sha256"]
    queue, echo = QUEUE.read_bytes(), ECHO.read_bytes()
    report = {"schema": "heptakernel.net-e1000-native.v1", "status": "FAIL",
              "kernel_compiler": validate_compiler(kernel_dir),
              "core_compiler_sha256": lock["compiler_sha256"],
              "runner_sha256": sha(Path(__file__).read_bytes()),
              "queue_hardware_execution": "separate QEMU gate required",
              "TIPG_readback_and_wire_timing_qualified": False,
              "physical_hardware_qualified": False, "full_linux_acceptance": "HOLD"}
    try:
        _, machine, report["queue"] = compile_object(kernel, queue, out / "queue", ["f0", "f1", "f2", "f3"])
        assert machine.count(bytes.fromhex("0faef0")) == 4
        report["queue"]["mfence_sites"] = 4
        refused = {
            "ordinary-core-compiler": (core, queue),
            "ordinary-core-profile": (kernel, queue.replace(b"hepta.hia.program.kernel-tlb.v1", b"hepta.hia.program.v8")),
            "missing-privilege": (kernel, queue.replace(b"privilege,", b"").replace(b"effects(privilege)", b"effects()")),
            "missing-atomic": (kernel, queue.replace(b"atomic,", b"")),
            "missing-read": (kernel, queue.replace(b"read,", b"")),
            "missing-write": (kernel, queue.replace(b"write,", b"")),
            "missing-trap": (kernel, queue.replace(b",trap)", b")")),
            "wrong-MMIO-address-width": (kernel, queue.replace(b"x86.mmio.write32(address,value)", b"x86.mmio.write32(value,value)")),
            "wrong-MMIO-value-width": (kernel, queue.replace(b"x86.mmio.write32(address,value)", b"x86.mmio.write32(address,address)")),
            "wrong-PCI-port-width": (kernel, queue.replace(b"selector:u16", b"selector:u64")),
        }
        for name, (producer, malformed) in refused.items():
            if producer == kernel:
                assert malformed != queue, name
            result = subprocess.run([str(producer)], input=malformed, env={"PATH": ""},
                                    capture_output=True, timeout=40)
            assert result.returncode == 2 and not result.stdout and not result.stderr, name
        report["queue_profile_refusals"] = sorted(refused)
        native, report["echo"] = load_echo(core, echo, out / "echo")
        report["echo_cases"] = campaign(native)
        report["echo_guard_page_cases"] = guard_campaign(native)
        mutations = {
            "wrong-MAC": echo.replace(b"int.add.wrap(b6_at,b6_six)", b"int.sub.wrap(b6_at,b6_at)"),
            "partial-EtherType": echo.replace(b"bool.and(b3_hi_ok,b3_lo_ok)", b"bool.or(b3_hi_ok,b3_lo_ok)"),
        }
        report["echo_mutants"] = {}
        for name, source in mutations.items():
            assert source != echo, name
            fn, identity = load_echo(core, source, out / ("echo-mutant-" + name))
            frame = b"DSTMACSRCMAC" + (b"\x88\0" if name == "partial-EtherType" else b"\x88\xb5") + bytes(range(46))
            caught = False
            try:
                check_echo(fn, frame, len(frame))
            except AssertionError:
                caught = True
            assert caught, name
            report["echo_mutants"][name] = {**identity, "independent_oracle_rejected": True}
        assert QUEUE.read_bytes() == queue and ECHO.read_bytes() == echo
        assert validate_compiler(kernel_dir) == report["kernel_compiler"]
        assert sha(core.read_bytes()) == report["core_compiler_sha256"]
        assert sha(Path(__file__).read_bytes()) == report["runner_sha256"]
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {report['echo_cases']} echo cases, {report['echo_guard_page_cases']} guarded calls, "
          f"{len(refused)} privileged profile refusals, 2 detected echo mutants")


if __name__ == "__main__":
    main()
