#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute firmware discovery -> HIA initialization -> physical allocation in QEMU."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import time

from test_pmm_multi_arena import COMPILER_SHA, ROOT, sha, compile_hia, text_bytes, setword
from test_pmm_multi_init import SOURCE, discover, model
from test_pmm_multi_arena_qemu import run, symbol

FIXTURE = ROOT / "tests/fixtures/pmm_multi_init.S"
LINKER = ROOT / "arch/x86_64/linker.ld"
SENTINELS = {0x500000, 0x600000, 0x601000, 0x602000, 0x603000, 0x6FF000, 0x700000}


def link_case(out, name, initializer, allocator, admission, late=False, corrupt=False):
    directory = out / name
    directory.mkdir()
    obj, guest, image = (directory / x for x in ("observer.o", "guest.elf", "guest32.elf"))
    components = []
    for label, original, entry in (("initializer", initializer, "init_f0"),
                                    ("allocator", allocator, "pmm_f0"),
                                    ("e820", admission, "e820_f0")):
        renamed = directory / (label + ".o")
        run(["objcopy", "--redefine-sym", "f0=" + entry, original, renamed])
        components.append((label, original, renamed, entry))
    args = ["cc", "-m64", "-c", "-nostdlib", "-fno-pie"]
    if late:
        args.append("-DLATE_INVALID")
    if corrupt:
        args.append("-DCORRUPT_PHYSICAL")
    run([*args, FIXTURE, "-o", obj])
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
         "-T", LINKER, "-o", guest, obj, *(entry[2] for entry in components)])
    assert not run(["nm", "-u", guest]).strip()
    run(["objcopy", "-O", "elf32-i386", guest, image])
    text = text_bytes(guest)
    assert text == text_bytes(image)
    header = [row.split() for row in run(["objdump", "-h", guest]).decode().splitlines()
              if len(row.split()) >= 6 and row.split()[1] == ".text"]
    assert len(header) == 1
    vma = int(header[0][3], 16)
    ranges, identities = [], {}
    for label, original, renamed, entry in components:
        native = text_bytes(original)
        assert native == text_bytes(renamed)
        at = symbol(guest, entry) - vma - symbol(original, "f0")
        assert at >= 0 and text[at:at + len(native)] == native
        ranges.append((at, at + len(native)))
        identities[label + "_text_sha256"] = sha(native)
    ranges.sort()
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    return image, dict(guest_sha256=sha(guest.read_bytes()), image_sha256=sha(image.read_bytes()),
                       **identities)


def frames(raw):
    assert raw.startswith(b"E"), ("native E820 admission marker missing", raw[:80].hex())
    offset = 1
    found = {}
    order = []
    while offset < len(raw):
        kind = chr(raw[offset])
        offset += 1
        if kind in "PRF":
            assert offset == len(raw)
            return found, order, kind
        assert kind in "IMJSAD" and kind not in found, (kind, offset)
        assert offset + 8 <= len(raw)
        size = struct.unpack_from("<Q", raw, offset)[0]
        offset += 8
        assert size <= 1048576 and offset + size <= len(raw)
        found[kind] = raw[offset:offset + size]
        order.append(kind)
        offset += size
    raise AssertionError("explicit terminal marker missing")


def check_output(name, raw):
    values, order, terminal = frames(raw)
    req = values["I"]
    expected_measure = model(req, 32, b"")
    assert struct.unpack_from("<Q", req, 8)[0] == 0
    nm, nr = struct.unpack_from("<2Q", req, 32)
    records = [struct.unpack_from("<QQII", req, 64 + 24 * i) for i in range(nm)]
    reservations = [struct.unpack_from("<QQ", req, 64 + 24 * nm + 16 * i) for i in range(nr)]
    evidence = dict(terminal=terminal, frame_order=order, firmware_rows=records,
                    reservations=reservations, canonical_request_sha256=sha(req),
                    frames={k: dict(bytes=len(v), sha256=sha(v)) for k, v in values.items()})
    if name in ("late-invalid-refused", "skip-late-detected"):
        assert expected_measure[0] == 3
        if name == "late-invalid-refused":
            assert terminal == "R" and order == ["I", "M", "J"]
            assert values["M"] == values["J"] == expected_measure[1]
            evidence["readonly_late_failure"] = True
        else:
            assert terminal == "F" and values["M"] != expected_measure[1]
            evidence["control_witness"] = "late malformed reservation was accepted by the native mutant"
        return evidence
    assert expected_measure[0] == 0
    _, needed, count, pages = struct.unpack("<4Q", expected_measure[1])
    init_req = setword(req, 8, 1)
    expected_init = model(init_req, 32, b"\xbd" * needed)
    assert expected_init[0] == 0
    status, regions = discover(req)
    assert status == 0
    expected_addresses = [base + 4096 * i for base, n in regions for i in range(n)]
    addresses = list(struct.unpack("<" + "Q" * (len(values["A"]) // 8), values["A"])) if "A" in values else []
    evidence.update(required_state_bytes=needed, discovered_arenas=regions,
                    arena_count=count, physical_pages=pages,
                    observed_allocated_pages=len(addresses))
    if name == "ignore-reservations-detected":
        assert terminal == "F" and values["S"] != expected_init[2]
        crossed = sorted(SENTINELS.intersection(addresses))
        assert crossed
        evidence["control_witness"] = dict(reserved_physical_pages_allocated=crossed)
        return evidence
    assert values["M"] == expected_measure[1] and values["J"] == expected_init[1]
    if name == "dirty-bitmap-detected":
        assert terminal == "F" and values["S"] != expected_init[2]
        evidence["control_witness"] = "allocator rejected genuinely initialized dirty bitmap"
        return evidence
    assert values["S"] == expected_init[2]
    assert addresses == expected_addresses and not SENTINELS.intersection(addresses)
    if name == "physical-corruption-detected":
        assert terminal == "F" and "D" not in values
        evidence["control_witness"] = "physical readback failed after correct metadata and address sequence"
        return evidence
    assert name == "native" and terminal == "P"
    assert order == ["I", "M", "J", "S", "A", "D"]
    assert values["D"] == expected_init[2]
    evidence.update(all_physical_words_checked=True, reserved_pages_unchanged=7,
                    exact_metadata_restored=True, complete_allocator_exhaustion=True)
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--object", type=Path, required=True)
    parser.add_argument("--allocator-object", type=Path, required=True)
    parser.add_argument("--e820-object", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler.resolve()
    initializer, allocator, admission = (p.resolve() for p in (args.object, args.allocator_object, args.e820_object))
    assert sha(compiler.read_bytes()) == COMPILER_SHA
    sources = [SOURCE, ROOT / "src/pmm_multi_arena.hepta", ROOT / "src/e820_region.hepta"]
    for source, obj in zip(sources, (initializer, allocator, admission)):
        assert compile_hia(compiler, source.read_bytes()) == obj.read_bytes()
    original = SOURCE.read_bytes()
    specs = [
        ("skip-late",
         b'validate_records__scan__more:bool = compare.lt(validate_records__scan__i,validate_records__scan__rows)',
         b'only_one:u64 = const() {"value":1}\n  validate_records__scan__more:bool = compare.lt(validate_records__scan__i,only_one)'),
        ("ignore-reservations",
         b'boundary__reservation__denied:bool = bool.or(boundary__reservation__blocked,boundary__reservation__contains)',
         b'boundary__reservation__denied:bool = bool.or(boundary__reservation__blocked,boundary__reservation__blocked)'),
        ("dirty-bitmap",
         b'write_arena__byte__z:u8 = const() {"value":0}',
         b'write_arena__byte__z:u8 = const() {"value":1}'),
    ]
    mutants, mutant_hashes = {}, {}
    for name, old, new in specs:
        assert original.count(old) == 1
        source = original.replace(old, new)
        obj = out / (name + ".o")
        obj.write_bytes(compile_hia(compiler, source))
        mutants[name] = obj
        mutant_hashes[name] = dict(source_sha256=sha(source), object_sha256=sha(obj.read_bytes()))
    report = dict(schema="heptakernel.pmm-multi-init-qemu.v1", status="FAIL",
                  full_linux_acceptance="HOLD", single_owner_only=True,
                  compiler_sha256=COMPILER_SHA, source_sha256=sha(original),
                  object_sha256=sha(initializer.read_bytes()), observer_sha256=sha(FIXTURE.read_bytes()),
                  negative_control_objects=mutant_hashes, cases=[])
    try:
        for name, obj, late, corrupt, expected in (
            ("native", initializer, False, False, 33),
            ("late-invalid-refused", initializer, True, False, 33),
            ("skip-late-detected", mutants["skip-late"], True, False, 35),
            ("ignore-reservations-detected", mutants["ignore-reservations"], False, False, 35),
            ("dirty-bitmap-detected", mutants["dirty-bitmap"], False, False, 35),
            ("physical-corruption-detected", initializer, False, True, 35),
        ):
            image, bindings = link_case(out, name, obj, allocator, admission, late, corrupt)
            for machine, memory in (("pc", "8M"), ("q35", "12M")):
                row = dict(case=name, machine=machine, memory=memory, status="FAIL", **bindings)
                report["cases"].append(row)
                command = [args.qemu, "-machine", machine, "-cpu", "qemu64", "-smp", "1",
                           "-m", memory, "-accel", "tcg", "-display", "none", "-serial", "none",
                           "-monitor", "none", "-no-reboot", "-device",
                           "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "stdio",
                           "-global", "isa-debugcon.iobase=0xe9", "-kernel", str(image)]
                row["command"] = command
                before = time.monotonic()
                result = subprocess.run(command, capture_output=True, timeout=45)
                raw = out / name / (machine + ".stdout.bin")
                raw.write_bytes(result.stdout)
                row.update(returncode=result.returncode, seconds=round(time.monotonic() - before, 3),
                           output_bytes=len(result.stdout), output_sha256=sha(result.stdout),
                           output_file=str(raw), stderr=result.stderr.decode(errors="replace"))
                assert result.returncode == expected, (name, machine, result.returncode, result.stdout[:80].hex())
                row["evidence"] = check_output(name, result.stdout)
                row["status"] = "PASS"
                print(json.dumps(dict(case=name, machine=machine, status="PASS", seconds=row["seconds"])), flush=True)
        positives = [row["evidence"] for row in report["cases"] if row["case"] == "native"]
        assert len({row["physical_pages"] for row in positives}) == 2
        assert len({row["canonical_request_sha256"] for row in positives}) == 2
        report["runtime_firmware_yields_different_discovered_state"] = True
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status=report["status"], cases=len(report["cases"]), report=str(out / "report.json"))))


if __name__ == "__main__":
    main()
