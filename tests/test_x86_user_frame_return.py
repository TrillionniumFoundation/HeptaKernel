#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify full native CPL3 integer returns and exact pre-commit refusals."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

from test_guest_native_syscall_setup import ROOT, bind, compile_object, run, sha
from build_user_frame_compiler_control import CONTROLS

sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_user_frame import load_overlay, validate_compiler

FIXTURE = "tests/fixtures/x86_user_frame_return.S"
LINKER = "tests/fixtures/x86_user_frame_return.ld"
REGISTERS = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
             "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax")
CANARIES = tuple(((i + 1) * 0x1111 << 48) | ((i + 1) * 0x10101010)
                 for i in range(14)) + (0x8877665544332211,)


def cases():
    result = {}
    for name, flags, delta, cs, ss in (
        ("integer-frame", 0x202, 0, 0x18, 0x10),
        ("syscall-selector", 0x202, -7, 0x08, 0x10),
        ("null-supervisor-ss", 0x202, -1, 0x18, 0),
        ("arithmetic-flags", 0xAD7, -3, 0x18, 0x10),
        ("direction-flag", 0x602, -5, 0x18, 0x10),
        ("single-step", 0x302, -9, 0x18, 0x10),
        ("resume-flag", 0x10202, -11, 0x18, 0x10),
        ("alignment-check-flag", 0x40202, -13, 0x18, 0x10),
        ("identification-flag", 0x200202, -15, 0x18, 0x10),
        ("all-admitted-flags", 0x250FD7, -1, 0x18, 0x10),
    ):
        result[name] = {"defines": {"UF_FLAGS": flags, "UF_RSP_DELTA": delta,
                                    "UF_CALLER_CS": cs, "UF_CALLER_SS": ss},
                        "flags": flags, "rsp": 0x40003000 + delta, "caller_cs": cs}
    result["page-fault-rf-breakpoint"] = {"defines": {"UF_FAULT": 1},
                                         "flags": 0x202, "rsp": 0x40003000, "caller_cs": 0x18,
                                         "page_fault": True}
    for name, defines, guard in (
        ("frame-null", {"UF_POINTER": 0}, "frame-null"),
        ("frame-unaligned", {"UF_POINTER_DELTA": 1}, "frame-alignment"),
        ("frame-upper-half", {"UF_POINTER": 0xFFFF800000000000}, "frame-canonical"),
        ("frame-noncanonical", {"UF_POINTER": 0x800000000000}, "frame-canonical"),
        ("frame-end-crosses-half", {"UF_POINTER": 0x7FFFFFFFFF80}, "frame-end"),
        ("caller-interrupts-enabled", {"UF_CALLER_IF": 1}, "caller-if"),
        ("wrong-supervisor-cs", {"UF_CALLER_CS": 0x48}, "caller-cs"),
        ("wrong-supervisor-ss", {"UF_CALLER_SS": 0x50}, "caller-ss"),
    ):
        result[name] = {"defines": defines, "guard": guard, "caller_cs": defines.get("UF_CALLER_CS", 0x18)}
    for field, offset, values in (
        ("saved-cs", 128, (0, 0x18, 0x40, 0x4B, 0x1000000000043)),
        ("saved-ss", 152, (0, 0x10, 0x38, 0x53, 0x100000000003B)),
        ("rip", 120, (0, 0x800000000000, 0xFFFF800000000000)),
        ("rsp", 144, (0, 0x800000000000, 0xFFFF800000000000)),
    ):
        for value in values:
            guard = field if field.startswith("saved") else field + ("-null" if value == 0 else "-canonical")
            result[f"{field}-{value:x}"] = {"defines": {"UF_FIELD_OFFSET": offset, "UF_FIELD_VALUE": value},
                                           "guard": guard, "caller_cs": 0x18}
    allowed = 0x250FD7
    for bit in range(64):
        if not allowed & (1 << bit):
            result[f"reserved-rflags-bit-{bit}"] = {
                "defines": {"UF_FIELD_OFFSET": 136, "UF_FIELD_VALUE": 0x202 | (1 << bit)},
                "guard": "flags-allowed", "caller_cs": 0x18}
    for name, value in (("missing-bit-one", 0x200), ("missing-user-if", 2), ("missing-both", 0)):
        result[name] = {"defines": {"UF_FIELD_OFFSET": 136, "UF_FIELD_VALUE": value},
                        "guard": "flags-required", "caller_cs": 0x18}
    return result


def build(out, name, case, subject, qualification):
    directory = out / name
    directory.mkdir()
    definitions = dict(case["defines"])
    if "guard" in case:
        definitions["UF_EXPECT_GUARD"] = 1
        definitions["UF_TRAP_DELTA"] = qualification["guard_offsets"][case["guard"]] - subject["entry_offset"]
    boot, elf, image = (directory / filename for filename in ("observer.o", "kernel.elf", "multiboot.elf"))
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie",
        *(f"-D{key}={value}" for key, value in definitions.items()),
        "-o", boot, ROOT / FIXTURE)
    assembly = run("objdump", "-d", boot).decode()
    if re.search(r"\b(?:iretq|iretl|iret|sysretq|sysret)\s*$", assembly, re.M):
        raise AssertionError("Observer contains a user return instruction")
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / LINKER, "-o", elf, boot, subject["object"])
    if run("nm", "-u", elf).strip():
        raise AssertionError("Unresolved native user-return import")
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, {"native_restore_user_frame": subject})
    return {"image": str(image), "elf": str(elf), "symbols": table,
            "image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
            "boot_object_sha256": sha(boot.read_bytes()), "defines": definitions,
            "assembly_iret_sites": 0, "assembly_sysret_sites": 0,
            "native_object": subject}


def decode(data):
    records = []
    while data.startswith(b"UF01T"):
        if len(data) < 549:
            raise AssertionError("Truncated actual hardware-frame receipt")
        words = struct.unpack("<68Q", data[5:549])
        records.append({"metadata": words[:8], "frame": words[8:28],
                        "shadow": words[28:48], "captured": words[48:68]})
        data = data[549:]
    return records, data


def hardware_events(trace):
    matches = list(re.finditer(
        r"^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)",
        trace, re.M | re.I))
    rows = []
    for index, match in enumerate(matches):
        vector = int(match[1], 16)
        if vector not in (1, 6, 14):
            continue
        end = matches[index + 1].start() if index + 1 < len(matches) else len(trace)
        block = trace[match.end():end]
        registers = {name.lower().strip(): int(value, 16) for name, value in re.findall(
            r"\b(RAX|RBX|RCX|RDX|RSI|RDI|RBP|RSP|R8 |R9 |R10|R11|R12|R13|R14|R15)\s*=([0-9a-f]+)", block, re.I)}
        rflags = re.search(r"\bRFL=([0-9a-f]+)", block, re.I)
        rows.append({"vector": vector, "error": int(match[2], 16), "cpl": int(match[3]),
                     "cs": int(match[4], 16), "rip": int(match[5], 16),
                     "registers": registers, "rflags": int(rflags[1], 16) if rflags else None})
    return rows


def observe(qemu, out, name, board, case, image, qualification):
    directory = out / name
    debug, trace = directory / (board + ".frames"), directory / (board + ".trace")
    if sha(Path(image["image"]).read_bytes()) != image["image_sha256"]:
        raise AssertionError("Guest image changed before execution")
    bind(Path(image["elf"]), Path(image["image"]), {"native_restore_user_frame": image["native_object"]})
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
    records, tail = decode(debug.read_bytes())
    events = hardware_events(trace.read_text(errors="strict"))
    if len(events) != len(records) or not records:
        raise AssertionError((name, board, "hardware/receipt count", len(events), len(records), tail))
    for record, event in zip(records, events):
        frame, captured, meta = record["frame"], record["captured"], record["metadata"]
        assert frame == record["shadow"], (name, "immutable frame changed")
        assert (meta[0], meta[1]) == (event["vector"], event["error"])
        assert captured[15:17] == (event["rip"], event["cs"])
        assert captured[:15] == tuple(event["registers"][reg] for reg in REGISTERS), (name, "capture differs from CPU")
        assert captured[18] == event["registers"]["rsp"]
        assert (captured[17] ^ event["rflags"]) & ~0x10000 == 0
        assert meta[3] == 0x18 and meta[7] == 0
    if "guard" in case:
        expected_ip = (image["symbols"]["native_restore_user_frame"] +
                       qualification["guard_offsets"][case["guard"]] - image["native_object"]["entry_offset"])
        assert result.returncode == 35 and tail == b"G" and len(records) == 1, (name, board, result.returncode, tail)
        assert events[0]["vector"] == 6 and events[0]["cpl"] == 0 and events[0]["rip"] == expected_ip
        assert records[0]["captured"][16] == case["caller_cs"]
        assert image["symbols"]["kernel_stack"] <= records[0]["captured"][18] < image["symbols"]["kernel_top"]
    else:
        assert result.returncode == 33 and tail == b"P", (name, board, result.returncode, tail, records)
        assert all(event["cpl"] == 3 for event in events)
        expected = CANARIES + (0x40000000, 0x43, case["flags"], case["rsp"], 0x3B)
        assert records[0]["frame"] == expected, (name, "source canary frame differs")
        for record in records:
            assert record["captured"][:15] == CANARIES
            assert record["captured"][18:] == (case["rsp"], 0x3B)
            assert (record["captured"][17] ^ case["flags"]) & ~0x10000 == 0
        final_ip = 0x40000000 + image["symbols"]["user_done"] - image["symbols"]["user_page"]
        assert events[-1]["rip"] == final_ip
        if case.get("page_fault"):
            assert len(records) == 2 and [event["vector"] for event in events] == [14, 6]
            assert records[0]["metadata"][1:3] == (6, 0x40001000)
            assert records[0]["captured"][17] & 0x10000
            assert records[1]["frame"] == records[0]["captured"]
            assert records[1]["metadata"][5] == 1
        else:
            assert len(records) == 1 and events[0]["vector"] == (1 if case["flags"] & 0x100 else 6)
    return {"name": name, "board": board, "status": "PASS", "command": command,
            "exit_code": result.returncode, "image_sha256": image["image_sha256"],
            "frames_sha256": sha(debug.read_bytes()), "trace_sha256": sha(trace.read_bytes()),
            "records": records, "hardware_events": events,
            "precommit_guard": case.get("guard"), "actual_rf_breakpoint_recovery": bool(case.get("page_fault"))}


def control_observation(qemu, out, label, board, case, image, qualification):
    try:
        observe(qemu, out, label, board, case, image, qualification)
    except AssertionError as exc:
        refusal = str(exc)[:500]
    else:
        raise AssertionError("Unchanged independent oracle accepted control: " + label)
    directory = out / label
    process = json.loads((directory / (board + ".process.json")).read_text())
    data = (directory / (board + ".frames")).read_bytes()
    records, tail = decode(data)
    events = hardware_events((directory / (board + ".trace")).read_text())
    # A crash, timeout, missing marker or emulator refusal is not a detected
    # control. The unchanged guest observer must explicitly reject it.
    assert process["returncode"] == 37 and tail == b"F", (label, process, tail)
    assert len(records) == len(events) and records
    for record, event in zip(records, events):
        assert record["captured"][:15] == tuple(event["registers"][reg] for reg in REGISTERS)
        assert record["captured"][15:17] == (event["rip"], event["cs"])
    kind = label.removeprefix("control-")
    if kind == "deleted-iret":
        assert len(events) == 1 and events[0]["vector"] == 6 and events[0]["cpl"] == 0
        assert records[0]["captured"][:15] == CANARIES
        assert records[0]["captured"][18] == image["symbols"]["live_frame"] + 120
        assert events[0]["rip"] == (image["symbols"]["native_restore_user_frame"] +
                                   qualification["sentinel_offset"] - image["native_object"]["entry_offset"])
    elif kind == "swapped-final-gprs":
        assert len(events) == 1 and events[0]["cpl"] == 3
        assert records[0]["captured"][:13] == CANARIES[:13]
        assert records[0]["captured"][13:15] == (CANARIES[14], CANARIES[13])
    elif kind in ("omitted-required-flags", "permitted-iopl-bit", "omitted-caller-if", "widened-caller-selector"):
        assert len(events) == 1 and events[0]["cpl"] == 3 and records[0]["captured"][:15] == CANARIES
    elif kind == "refused-real-rf":
        assert [(e["vector"], e["cpl"]) for e in events] == [(14, 3), (6, 0)]
        assert records[1]["frame"][17] & 0x10000
        assert records[1]["frame"] == records[0]["captured"]
        assert events[1]["rip"] == (image["symbols"]["native_restore_user_frame"] +
                                   qualification["guard_offsets"]["flags-allowed"] - image["native_object"]["entry_offset"])
    elif kind == "aligned-user-stack":
        assert len(events) == 1 and events[0]["vector"] == 6 and events[0]["cpl"] == 0
        assert records[0]["frame"][18] % 16 != 0
    elif kind == "dropped-hardware-rf":
        assert [(e["vector"], e["cpl"]) for e in events] == [(14, 3), (1, 3)]
        assert events[0]["rip"] == events[1]["rip"] == 0x40000000
        assert records[0]["captured"][17] & 0x10000 and not records[1]["frame"][17] & 0x10000
        corrected = list(records[1]["frame"])
        corrected[17] |= 0x10000
        assert tuple(corrected) == records[0]["captured"]
    else:
        raise AssertionError("Missing explicit control witness: " + kind)
    return {"name": label, "board": board, "status": "PASS", "exit_code": process["returncode"],
            "command": process["command"], "independent_oracle_refused": True, "refusal": refusal,
            "image_sha256": image["image_sha256"], "frames_sha256": sha(data),
            "trace_sha256": sha((directory / (board + ".trace")).read_bytes()),
            "records": records, "hardware_events": events}


def controls(qemu, out, upstream_root, compiler_dir, subject, qualification, report):
    original_cases = cases()
    (out / "controlled-native").mkdir()
    for name, control in CONTROLS.items():
        directory = out / "compiler-controls" / name
        output = run(sys.executable, "-B", ROOT / "tests/build_user_frame_compiler_control.py",
                     "--root", upstream_root, "--compiler-dir", compiler_dir,
                     "--output", directory, "--control", name)
        metadata = json.loads(output)
        assert metadata["status"] == "PASS" and not metadata["subject_or_compiler_binary_patched"]
        changed = compile_object(Path(metadata["compiler"]), load_overlay().program(),
                                 out / "controlled-native" / name, alias="native_restore_user_frame")
        assert changed["native_text_sha256"] != subject["native_text_sha256"]
        case = original_cases[control["case"]]
        label = "control-" + name
        image = build(out, label, case, changed, qualification)
        report["images"][label] = image
        report["compiler_controls"][name] = metadata
        for board in ("pc", "q35"):
            report["controls"].append(control_observation(qemu, out, label, board, case, image, qualification))
            print(board + "/" + label + ": DETECTED", flush=True)
    label = "control-dropped-hardware-rf"
    case = dict(original_cases["page-fault-rf-breakpoint"])
    case["defines"] = {**case["defines"], "UF_DROP_PF_RF": 1}
    image = build(out, label, case, subject, qualification)
    report["images"][label] = image
    for board in ("pc", "q35"):
        report["controls"].append(control_observation(qemu, out, label, board, case, image, qualification))
        print(board + "/" + label + ": DETECTED", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--upstream-root", type=Path,
                        help="also run eight natively compiled compiler-source controls and the RF input control")
    parser.add_argument("--controls-only", action="store_true")
    args = parser.parse_args()
    os.chdir(ROOT)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler_dir = args.compiler_dir.resolve()
    qualification = json.loads((compiler_dir / "report.json").read_text())["user_frame"]
    paths = {Path(path) for path in (
        FIXTURE, LINKER, "tests/test_x86_user_frame_return.py", "tools/hia_user_frame_overlay.py",
        "tools/bootstrap_hia_user_frame.py", "compatibility/hia-user-frame-toolchain-lock.json",
        "compatibility/hia-kernel-toolchain-lock.json", "compatibility/hia-toolchain-lock.json")}
    # Bind the actual imported object compiler/linker/trace dependencies,
    # including test_guest_native_syscall_setup and its transitive modules.
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename and (path := Path(filename).resolve()).is_relative_to(ROOT):
            paths.add(path.relative_to(ROOT))
    inputs = {str(path): sha((ROOT / path).read_bytes()) for path in sorted(paths)}
    report = {"schema": "heptakernel.native-user-frame-return.v1", "status": "FAIL",
              "compiler": validate_compiler(compiler_dir), "inputs": inputs,
              "qemu": run(args.qemu, "--version").decode().splitlines()[0],
              "cases": [], "images": {}, "controls": [], "compiler_controls": {},
              "full_linux_acceptance": "HOLD", "sysret_supported": False}
    try:
        subject = compile_object(compiler_dir / "compiler-rebuilt-2", load_overlay().program(), out / "native",
                                 alias="native_restore_user_frame")
        assert subject["native_text_sha256"] == qualification["text_sha256"]
        report["subject"] = subject
        for name, case in cases().items():
            if args.controls_only:
                continue
            if args.case and name not in args.case:
                continue
            image = build(out, name, case, subject, qualification)
            report["images"][name] = image
            for board in ("pc", "q35"):
                report["cases"].append(observe(args.qemu, out, name, board, case, image, qualification))
                print(board + "/" + name + ": PASS", flush=True)
        if args.upstream_root:
            controls(args.qemu, out, args.upstream_root.resolve(), compiler_dir, subject, qualification, report)
        if not report["cases"] and not report["controls"]:
            raise AssertionError("No requested hardware cases were executed")
        assert {path: sha((ROOT / path).read_bytes()) for path in inputs} == inputs
        assert validate_compiler(compiler_dir) == report["compiler"]
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"PASS: {len(report['cases'])} PC/Q35 original executions and {len(report['controls'])} detected controls", flush=True)


if __name__ == "__main__":
    main()
