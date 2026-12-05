#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact raw CPL0 frame guards, capture, selection and RF execution witness.

The contract fixture supplies synthetic five-word hardware frames. Actual
external e1000 IRQ delivery is qualified by the separate network campaign.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from test_guest_native_syscall_setup import ROOT, bind, compile_object, run, sha
from test_x86_user_frame_return import CANARIES, REGISTERS, hardware_events

sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel_rf import validate_compiler

FIXTURE = "tests/fixtures/x86_kernel_rf_irq.S"
LINKER = "tests/fixtures/x86_user_frame_return.ld"
SOURCE = "src/x86_native_kernel_rf_irq.hepta"


def cases():
    result = {}
    for name, flags, extra in (
        ("integer-frame", 0x202, {}),
        ("interrupts-disabled", 2, {}),
        ("all-old-flags", 0xAD7, {}),
        ("rf-flag", 0x10202, {}),
        ("all-admitted-flags", 0x10AD7, {}),
        ("rf-breakpoint", 0x10202, {"KR_BREAKPOINT": 1}),
        ("direction-cleared-for-callback", 0x202, {"KR_CALLER_FLAGS": 0x402}),
        ("selected-frame", 0x10202, {"KR_SELECTED": 1}),
        ("selected-disabled-frame", 0x10002, {"KR_SELECTED": 1}),
    ):
        result[name] = {"defines": {"KR_FLAGS": flags, **extra}, "kind": "positive"}
    result["missing-rf-breakpoint-control"] = {
        "defines": {"KR_FLAGS": 0x202, "KR_BREAKPOINT": 1}, "kind": "rf-negative"}
    for name, definitions, guard in (
        ("pre-unaligned-capture", {"KR_FRAME_SHIFT": 8}, "pre-frame-alignment"),
        ("pre-caller-if", {"KR_CALLER_FLAGS": 0x202}, "pre-caller-if"),
        ("pre-caller-cs", {"KR_CALLER_CS": 0x20}, "pre-caller-cs"),
        ("pre-caller-ss", {"KR_CALLER_SS": 0x28}, "pre-caller-ss"),
        ("descriptor-null", {"KR_DESCRIPTOR": 0}, "descriptor-null"),
        ("descriptor-unaligned", {"KR_DESCRIPTOR_DELTA": 1}, "descriptor-alignment"),
        ("descriptor-upper-half", {"KR_DESCRIPTOR": 0xFFFF800000000000}, "descriptor-canonical"),
        ("callback-null", {"KR_CALLBACK": 0}, "callback-null"),
        ("callback-noncanonical", {"KR_CALLBACK": 0x800000000000}, "callback-canonical"),
        ("callback-upper-half", {"KR_CALLBACK": 0xFFFF800000000000}, "callback-canonical"),
        ("post-frame-null", {"KR_POST_POINTER": 0}, "post-frame-null"),
        ("post-frame-unaligned", {"KR_POST_POINTER_DELTA": 1}, "post-frame-alignment"),
        ("post-frame-noncanonical", {"KR_POST_POINTER": 0x800000000000}, "post-frame-canonical"),
        ("post-frame-upper-half", {"KR_POST_POINTER": 0xFFFF800000000000}, "post-frame-canonical"),
        ("post-frame-end", {"KR_POST_POINTER": 0x7FFFFFFFFF80}, "post-frame-end"),
        ("post-caller-if", {"KR_POST_IF": 1}, "post-caller-if"),
        ("post-caller-cs", {"KR_POST_CS": 0x20}, "post-caller-cs"),
        ("post-caller-ss", {"KR_POST_SS": 0x28}, "post-caller-ss"),
    ):
        result[name] = {"defines": definitions, "kind": "guard", "guard": guard}
    for phase in ("pre", "post"):
        for field, offset, values in (
            ("saved-cs", 128, (0, 0x20, 0x1B, 0x1000000000018)),
            ("saved-ss", 152, (0, 0x28, 0x13, 0x1000000000010)),
            ("rip", 120, (0, 0x800000000000, 0xFFFF800000000000)),
            ("rsp", 144, (0, 8, 0x800000000000, 0xFFFF800000000000)),
        ):
            for value in values:
                guard = field
                if field in ("rip", "rsp"):
                    guard += "-null" if value == 0 else "-alignment" if value == 8 else "-canonical"
                definitions = {f"KR_{phase.upper()}_FIELD": offset, f"KR_{phase.upper()}_VALUE": value}
                if phase == "post":
                    definitions["KR_SELECTED"] = 1
                result[f"{phase}-{field}-{value:x}"] = {
                    "defines": definitions, "kind": "guard", "guard": phase + "-" + guard}
        for bit in range(64):
            if 0x10AD7 & (1 << bit):
                continue
            definitions = {f"KR_{phase.upper()}_FIELD": 136,
                           f"KR_{phase.upper()}_VALUE": 0x10202 | (1 << bit)}
            if phase == "post":
                definitions["KR_SELECTED"] = 1
            result[f"{phase}-reserved-rflags-{bit}"] = {
                "defines": definitions, "kind": "guard", "guard": phase + "-flags-allowed"}
        for name, value in (("missing-bit-one", 0x10200), ("zero-flags", 0)):
            definitions = {f"KR_{phase.upper()}_FIELD": 136, f"KR_{phase.upper()}_VALUE": value}
            if phase == "post":
                definitions["KR_SELECTED"] = 1
            result[phase + "-" + name] = {
                "defines": definitions, "kind": "guard", "guard": phase + "-flags-required"}
    return result


def build(out, name, case, subject):
    directory = out / name
    directory.mkdir()
    boot, elf, image = (directory / filename for filename in ("observer.o", "kernel.elf", "multiboot.elf"))
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie",
        *(f"-D{key}={value}" for key, value in case["defines"].items()),
        "-o", boot, ROOT / FIXTURE)
    assembly = run("objdump", "-d", boot).decode()
    if re.search(r"\b(?:iretq|iretl|iret|sysretq|sysret)\s*$", assembly, re.M):
        raise AssertionError("Observer contains a frame return instruction")
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / LINKER, "-o", elf, boot, subject["object"])
    if run("nm", "-u", elf).strip():
        raise AssertionError("Unresolved native IRQ import")
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, {"native_kernel_rf_irq": subject})
    return {"image": str(image), "elf": str(elf), "symbols": table,
            "image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
            "boot_object_sha256": sha(boot.read_bytes()), "defines": case["defines"],
            "assembly_iret_sites": 0, "assembly_sysret_sites": 0,
            "native_object": subject}


def observe(qemu, out, name, board, case, image, qualification):
    directory = out / name
    debug, trace = directory / (board + ".frames"), directory / (board + ".trace")
    bind(Path(image["elf"]), Path(image["image"]), {"native_kernel_rf_irq": image["native_object"]})
    command = [qemu, "-accel", "tcg", "-machine", board, "-cpu", "qemu64", "-m", "64",
               "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "file:" + str(debug),
               "-kernel", image["image"], "-d", "int", "-D", str(trace)]
    result = subprocess.run(command, capture_output=True, timeout=20)
    (directory / (board + ".stdout")).write_bytes(result.stdout)
    (directory / (board + ".stderr")).write_bytes(result.stderr)
    (directory / (board + ".process.json")).write_text(json.dumps({
        "command": command, "returncode": result.returncode,
        "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr),
    }, indent=2, sort_keys=True) + "\n")
    data = debug.read_bytes()
    assert result.returncode == 33 and data[:5] == b"KR01T" and len(data) == 1030 and data[-1:] == b"T", \
        (name, board, result.returncode, len(data), data[:12])
    words = struct.unpack("<128Q", data[5:-1])
    meta, original, shadow, selected, selected_shadow, captured, callback = (
        words[:8], words[8:28], words[28:48], words[48:68], words[68:88], words[88:108], words[108:128])
    assert original == shadow and selected == selected_shadow, (name, "borrowed frame changed")
    assert original[:15] == CANARIES, (name, "native capture changed GPR")
    events = hardware_events(trace.read_text())
    assert len(events) == 1, (name, board, events)
    event = events[0]
    assert (meta[0], meta[1]) == (event["vector"], event["error"])
    assert captured[15:17] == (event["rip"], event["cs"])
    assert captured[:15] == tuple(event["registers"][r] for r in REGISTERS)
    assert captured[18] == event["registers"]["rsp"]
    assert (captured[17] ^ event["rflags"]) & ~0x10000 == 0
    assert event["cpl"] == 0
    called = 0 if case.get("guard", "").startswith(("pre-", "descriptor-", "callback-")) else 1
    assert meta[3] == called and meta[7] == 0, (name, "dispatch count or direction flag", meta)
    assert callback == (original if called else (0,) * 20), (name, "callback frame differs")
    if case["kind"] == "guard":
        ip = (image["symbols"]["native_kernel_rf_irq"] + qualification["guard_offsets"][case["guard"]]
              - image["native_object"]["entry_offset"])
        assert event["vector"] == 6 and event["rip"] == ip, (name, board, "wrong guard", event["rip"], ip)
    else:
        target = selected if case["defines"].get("KR_SELECTED") else original
        symbol = "selected_completed" if case["defines"].get("KR_SELECTED") else "completed"
        if case["kind"] == "rf-negative":
            symbol, vector = "resumed", 1
        else:
            vector = 6
        assert (event["vector"], event["rip"]) == (vector, image["symbols"][symbol]), (name, event)
        assert captured[:15] == target[:15] and captured[18:] == target[18:]
        assert captured[16] == target[16] and (captured[17] ^ target[17]) & ~0x10000 == 0
    return {"case": name, "board": board, "status": "PASS", "kind": case["kind"],
            "guard": case.get("guard"), "image": image, "returncode": result.returncode,
            "metadata": meta, "original": original, "selected": selected, "captured": captured,
            "hardware_event": event, "frame_receipt_sha256": sha(data),
            "trace_sha256": sha(trace.read_bytes()), "raw_bytes": len(data)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--case", action="append", help="Diagnostic subset; omitted for the complete campaign")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler_dir.resolve()
    identity = validate_compiler(compiler)
    qualification = json.loads((compiler / "report.json").read_text())["kernel_rf"]
    subject = compile_object(compiler / "compiler-rebuilt-2", (ROOT / SOURCE).read_bytes(),
                             out / "native", alias="native_kernel_rf_irq")
    assert subject["native_text_sha256"] == qualification["text_sha256"]
    all_cases = cases()
    chosen = {name: all_cases[name] for name in args.case} if args.case else all_cases
    files = {Path(__file__).resolve(), ROOT / FIXTURE, ROOT / LINKER, ROOT / SOURCE,
             ROOT / "tools/hia_kernel_rf_overlay.py",
             ROOT / "compatibility/hia-kernel-rf-toolchain-lock.json",
             ROOT / "compatibility/hia-kernel-toolchain-lock.json"}
    files.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
                 if getattr(m, "__file__", None) and Path(m.__file__).resolve().is_relative_to(ROOT)
                 and Path(m.__file__).suffix == ".py")
    inputs = {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(files)}
    report = {"schema": "heptakernel.kernel-rf-contract.v1", "status": "FAIL", "compiler": identity,
              "synthetic_hardware_frames": True, "external_irq_delivery_proved_by_this_campaign": False,
              "capture_stack_mapped_exclusive_lower_half_required": True,
              "initial_null_noncanonical_capture_stack_proved_safe": False,
              "full_linux_acceptance": "HOLD", "subset": bool(args.case), "inputs": inputs, "cases": []}
    try:
        for name, case in chosen.items():
            image = build(out, name, case, subject)
            for board in ("pc", "q35"):
                row = observe(args.qemu, out, name, board, case, image, qualification)
                report["cases"].append(row)
                print(name, board, "PASS", flush=True)
        report["status"] = "PASS"
        report["counts"] = {kind: sum(r["kind"] == kind for r in report["cases"])
                            for kind in ("positive", "guard", "rf-negative")}
        report["exercised_guards"] = sorted({r["guard"] for r in report["cases"] if r["guard"]})
        report["not_exercised_guards"] = sorted(set(qualification["guard_offsets"]) - set(report["exercised_guards"]))
        assert inputs == {str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in sorted(files)}, \
            "Qualification input changed during execution"
        assert validate_compiler(compiler) == identity, "Native compiler changed during execution"
        report["qemu_version"] = run(args.qemu, "--version").decode().strip()
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
