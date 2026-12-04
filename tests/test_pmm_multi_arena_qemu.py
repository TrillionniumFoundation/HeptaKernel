#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real HIA multi-arena allocation on E820-admitted physical guest RAM."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess

from test_pmm_multi_arena import (COMPILER_SHA, ROOT, SOURCE, arena, pack, request,
                                 model, setword, sha, compile_hia, text_bytes)

FIXTURE = ROOT / "tests/fixtures/pmm_multi_arena.S"
LINKER = ROOT / "arch/x86_64/linker.ld"


def run(argv, **kwargs):
    result = subprocess.run([str(x) for x in argv], capture_output=True,
                            timeout=30, **kwargs)
    if result.returncode:
        raise RuntimeError((argv, result.returncode, result.stderr.decode(errors="replace")))
    return result.stdout


def symbol(path, name):
    matches = [int(row.split()[0], 16) for row in run(["nm", "-n", path]).decode().splitlines()
               if len(row.split()) == 3 and row.split()[2] == name]
    assert len(matches) == 1
    return matches[0]


def make_cases(late=False):
    initial = pack([arena(0x600000, 17, 2), arena(0x400000, 3, 1),
                    arena(0x800000, 257, 9)])
    if late:
        last = struct.unpack_from("<Q", initial, 40)[0]
        initial = setword(initial, last + 56, 1)
        rc, reply, after = model(request(), 24, initial)
        assert rc == 4 and after == initial
        return initial, request() + reply + struct.pack("<Q", 0) + after, 1, 0
    state = initial
    records = []
    addresses = []

    def add(req, action=0):
        nonlocal state
        rc, reply, after = model(req, 24, state)
        assert reply is not None
        records.append(req + reply + struct.pack("<Q", action) + after)
        state = after
        return rc, struct.unpack("<3Q", reply)[1]

    assert add(request(2, 0)) == (0, 265)
    for _ in range(265):
        status, address = add(request(), 1)
        assert status == 0 and address not in addresses
        addresses.append(address)
    assert add(request())[0] == 5
    assert add(request(2, 0)) == (0, 0)
    for address in reversed(addresses):
        assert add(request(1, address), 2) == (0, address)
    assert state == initial
    assert add(request(1, addresses[0]))[0] == 7
    assert add(request(0, 8), 1) == (0, 0x608000)
    assert add(request(1, 0x608000), 2) == (0, 0x608000)
    assert add(request(2, 0)) == (0, 265)
    assert state == initial
    return initial, b"".join(records), len(records), 266


def link_case(out, name, allocator, admission, late=False, corrupt=False):
    directory = out / name
    directory.mkdir()
    initial, cases, count, writes = make_cases(late)
    initial_path, cases_path = directory / "initial.bin", directory / "cases.bin"
    initial_path.write_bytes(initial)
    cases_path.write_bytes(cases)
    obj, guest, image = (directory / x for x in ("observer.o", "guest.elf", "guest32.elf"))
    renamed = directory / "pmm.o"
    e820 = directory / "e820.o"
    run(["objcopy", "--redefine-sym", "f0=pmm_f0", allocator, renamed])
    run(["objcopy", "--redefine-sym", "f0=e820_f0", admission, e820])
    args = ["cc", "-m64", "-c", "-nostdlib", "-fno-pie",
            f"-DSTATE_BYTES={len(initial)}", f"-DCASE_COUNT={count}",
            f"-DCASE_BYTES={64 + len(initial)}",
            f'-DINITIAL_PATH="{initial_path}"', f'-DCASES_PATH="{cases_path}"']
    if late:
        args.append("-DLATE_CORRUPTION")
    if corrupt:
        args.append("-DCORRUPT_PHYSICAL")
    run([*args, FIXTURE, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", guest, obj, renamed, e820])
    assert not run(["nm", "-u", guest]).strip()
    run(["objcopy", "-O", "elf32-i386", guest, image])
    text = text_bytes(guest)
    assert text == text_bytes(image)
    header = [row.split() for row in run(["objdump", "-h", guest]).decode().splitlines()
              if len(row.split()) >= 6 and row.split()[1] == ".text"]
    assert len(header) == 1
    vma = int(header[0][3], 16)
    ranges = []
    identities = {}
    for label, original, renamed_obj, entry in (
        ("allocator", allocator, renamed, "pmm_f0"),
        ("e820", admission, e820, "e820_f0"),
    ):
        native = text_bytes(original)
        assert native == text_bytes(renamed_obj)
        at = symbol(guest, entry) - vma - symbol(original, "f0")
        assert at >= 0 and text[at:at + len(native)] == native
        ranges.append((at, at + len(native)))
        identities[label + "_text_sha256"] = sha(native)
    ranges.sort()
    assert ranges[0][1] <= ranges[1][0]
    return image, dict(guest_sha256=sha(guest.read_bytes()),
                       image_sha256=sha(image.read_bytes()),
                       fixture_cases=count, physical_page_writes=writes,
                       initial_sha256=sha(initial), cases_sha256=sha(cases), **identities)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--object", type=Path, required=True)
    parser.add_argument("--e820-object", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler.resolve()
    allocator = args.object.resolve()
    e820 = args.e820_object.resolve()
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    source = SOURCE.read_bytes()
    assert compile_hia(compiler, source) == allocator.read_bytes()
    e820_source = (ROOT / "src/e820_region.hepta").read_bytes()
    assert compile_hia(compiler, e820_source) == e820.read_bytes()
    report = dict(schema="heptakernel.pmm-multi-arena-qemu.v1", status="FAIL",
                  full_linux_acceptance="HOLD", single_owner_only=True,
                  compiler_sha256=COMPILER_SHA, source_sha256=sha(source),
                  object_sha256=sha(allocator.read_bytes()),
                  e820_source_sha256=sha(e820_source), e820_object_sha256=sha(e820.read_bytes()),
                  observer_sha256=sha(FIXTURE.read_bytes()), cases=[])
    old = b'validate_state__scan__more:bool = compare.lt(validate_state__scan__i,validate_state__scan__n)'
    new = b'only_first:u64 = const() {"value":1}\n  validate_state__scan__more:bool = compare.lt(validate_state__scan__i,only_first)'
    assert source.count(old) == 1
    skipped = out / "skip-later.o"
    skipped.write_bytes(compile_hia(compiler, source.replace(old, new)))
    old_write = b'toggle_page__start__after:u8 = bit.xor(toggle_page__start__before,toggle_page__start__mask)'
    new_write = b'toggle_page__start__after:u8 = bit.or(toggle_page__start__before,toggle_page__start__before)'
    assert source.count(old_write) == 1
    unwritten = out / "no-bitmap-write.o"
    unwritten.write_bytes(compile_hia(compiler, source.replace(old_write, new_write)))
    try:
        for name, obj, late, corrupt, expected_rc, expected_bytes in (
            ("native", allocator, False, False, 33, b"EM"),
            ("late-corruption-refused", allocator, True, False, 33, b"ER"),
            ("skip-later-detected", skipped, True, False, 35, b"EF"),
            ("no-bitmap-write-detected", unwritten, False, False, 35, b"EF"),
            ("physical-corruption-detected", allocator, False, True, 35, b"EF"),
        ):
            image, bindings = link_case(out, name, obj, e820, late, corrupt)
            for machine in ("pc", "q35"):
                row = dict(case=name, machine=machine, expected_exit=expected_rc,
                           expected_output=expected_bytes.decode(), status="FAIL", **bindings)
                report["cases"].append(row)
                command = [args.qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1",
                           "-m", "32M" if machine == "pc" else "64M", "-accel", "tcg",
                           "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
                           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                           "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9",
                           "-kernel", str(image)]
                row["command"] = command
                result = subprocess.run(command, capture_output=True, timeout=20)
                row.update(returncode=result.returncode, output=result.stdout.decode(errors="replace"),
                           stderr=result.stderr.decode(errors="replace"))
                assert (result.returncode, result.stdout) == (expected_rc, expected_bytes), row
                row["status"] = "PASS"
        report["status"] = "PASS"
        report["physical_pages_per_positive"] = 265
        report["aligned_reuse_per_positive"] = 1
        report["all_three_arena_extents_admitted_by_native_e820"] = True
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], cases=len(report["cases"]),
                          physical_pages_per_positive=265, report=str(out / "report.json"))))


if __name__ == "__main__":
    main()
