#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise direct native SYSCALL capture from real CPL3 and exact controls."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

from test_guest_native_syscall_setup import ROOT, bind, compile_object, run, sha
from build_syscall_capture_compiler_control import CONTROLS, PROBES, EXPLORATORY_CONTROLS

sys.path.insert(0, str(ROOT))
from tools import bootstrap_hia_syscall_capture as capture_bootstrap
from tools import bootstrap_hia_kernel as kernel_bootstrap
from tools import bootstrap_hia_user_frame as user_bootstrap

FIXTURE = "tests/fixtures/x86_syscall_capture.S"
CALLBACK = "tests/fixtures/x86_syscall_capture_callback.hepta"
TERMINAL = "src/x86_native_syscall_dispatch.hepta"
LINKER = "tests/fixtures/x86_user_frame_return.ld"
USER_GS = 0x40003FF8
USER_RSP = 0x40004087
HIGH_ALIAS = 0xFFFF800000000000
REGISTERS = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
             "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax")
CANARIES = tuple(((i + 1) * 0x1111 << 48) | ((i + 1) * 0x10101010)
                 for i in range(14)) + (0x8877665544332211,)
GUARD_CANARY = 0xA5A5A5A5A5A5A5A5


def cases():
    result = {
        "roundtrip": {"defines": {}},
        "direction-flag": {"defines": {"SC_FLAGS": 0x602}},
        "arithmetic-flags": {"defines": {"SC_FLAGS": 0xAD7}},
        "alignment-check-flag": {"defines": {"SC_FLAGS": 0x40202}},
        "identification-flag": {"defines": {"SC_FLAGS": 0x200202}},
        "repeated-unmapped-stack": {"defines": {"SC_CALLS": 16, "SC_FLAGS": 0x602}},
        "selected-frame": {"defines": {"SC_MODE": 1, "SC_PATCH_VALUE": 0x0102030405060708}},
        "selected-frame-repeated": {"defines": {"SC_MODE": 1, "SC_PATCH_VALUE": 0x000000000000BEEF,
                                                  "SC_CALLS": 16, "SC_FLAGS": 0x602}},
        "mapped-unaligned-user-stack": {"defines": {"SC_USER_RSP": 0x40002FF3}},
        "pre-caller-if": {"defines": {"SC_FMASK": 0}, "guard": "pre-caller-if"},
        "pre-caller-cs": {"defines": {"SC_STAR_CS": 0x18}, "guard": "pre-caller-cs"},
        "pre-frame-alignment": {"defines": {"SC_STACK_DELTA": 8}, "guard": "pre-frame-alignment"},
        "descriptor-null": {"defines": {"SC_DESCRIPTOR_POINTER": 0}, "guard": "descriptor-null"},
        "descriptor-alignment": {"defines": {"SC_DESCRIPTOR_DELTA": 1}, "guard": "descriptor-alignment"},
        "callback-null": {"defines": {"SC_CALLBACK_VALUE": 0}, "guard": "callback-null"},
        "callback-noncanonical": {"defines": {"SC_CALLBACK_VALUE": 0x800000000000},
                                    "guard": "callback-canonical"},
        "callback-upper-half": {"defines": {"SC_CALLBACK_VALUE": 0xFFFF800000000000},
                                  "guard": "callback-canonical"},
        "post-caller-if": {"defines": {"SC_MODE": 4}, "guard": "post-caller-if"},
    }
    for name, pointer, guard in (
        ("null", 0, "frame-null"),
        ("unaligned", 1, "frame-alignment"),
        ("noncanonical", 0x800000000000, "frame-canonical"),
        ("upper-half", 0xFFFF800000000000, "frame-canonical"),
        ("end-crosses-half", 0x7FFFFFFFFF80, "frame-end"),
    ):
        result["post-pointer-" + name] = {
            "defines": {"SC_MODE": 3, "SC_RETURN_POINTER": pointer}, "guard": "post-" + guard}
    for value in (0, 0x800000000000, 0xFFFF800000000000):
        result[f"pre-user-rsp-{value:x}"] = {
            "defines": {"SC_USER_RSP": value},
            "guard": "pre-rsp-null" if value == 0 else "pre-rsp-canonical"}
    for field, offset, values in (
        ("saved-cs", 128, (0, 0x18, 0x40, 0x4B, 0x1000000000043)),
        ("saved-ss", 152, (0, 0x10, 0x38, 0x53, 0x100000000003B)),
        ("rip", 120, (0, 0x800000000000, 0xFFFF800000000000)),
        ("rsp", 144, (0, 0x800000000000, 0xFFFF800000000000)),
    ):
        for value in values:
            suffix = field if field.startswith("saved") else field + ("-null" if value == 0 else "-canonical")
            result[f"post-{field}-{value:x}"] = {
                "defines": {"SC_MODE": 2, "SC_PATCH_OFFSET": offset, "SC_PATCH_VALUE": value},
                "guard": "post-" + suffix}
    for bit in range(64):
        if not capture_bootstrap.load_overlay().ALLOWED_FLAGS & (1 << bit):
            name = "post-iopl-bit" if bit == 12 else f"post-reserved-flag-{bit}"
            result[name] = {
                "defines": {"SC_MODE": 2, "SC_PATCH_OFFSET": 136, "SC_PATCH_VALUE": 0x202 | (1 << bit)},
                "guard": "post-flags-allowed"}
    for name, value in (("one", 0x200), ("if", 2), ("both", 0)):
        result["post-required-flags-" + name] = {
            "defines": {"SC_MODE": 2, "SC_PATCH_OFFSET": 136, "SC_PATCH_VALUE": value},
            "guard": "post-flags-required"}
    return result


def frozen_inputs():
    paths = {Path(__file__).resolve(), ROOT / FIXTURE, ROOT / CALLBACK, ROOT / TERMINAL, ROOT / LINKER,
             ROOT / "src/x86_syscall_setup.hepta", ROOT / "tools/native_syscall_capture.mk",
             ROOT / "tools/hia_syscall_capture_overlay.py",
             ROOT / "tools/hia_user_frame_overlay.py",
             ROOT / "compatibility/hia-syscall-capture-toolchain-lock.json",
             ROOT / "compatibility/hia-kernel-toolchain-lock.json",
             ROOT / "compatibility/hia-user-frame-toolchain-lock.json"}
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.suffix == ".py" and ROOT in path.parents:
                paths.add(path)
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def tools_identity(qemu, binary):
    launch = Path(shutil.which(qemu) or qemu).resolve()
    if launch.read_bytes()[:4] == b"\x7fELF":
        binary = launch
    elif binary is None:
        raise AssertionError("A QEMU launcher requires --qemu-binary for its actual ELF identity")
    binary = Path(binary).resolve()
    if binary.read_bytes()[:4] != b"\x7fELF":
        raise AssertionError("QEMU binary is not an ELF")
    paths = {"qemu-launcher": launch, "qemu-elf": binary, "python": Path(sys.executable).resolve()}
    paths.update({name: Path(shutil.which(name)).resolve()
                  for name in ("cc", "as", "ld", "objcopy", "objdump", "nm")})
    return {name: {"path": str(path), "sha256": sha(path.read_bytes())} for name, path in paths.items()}


def native_modules(out, compiler, kernel, user):
    directory = out / "objects"
    directory.mkdir()
    specifications = (
        ("capture", compiler, (ROOT / TERMINAL).read_bytes(), "native_syscall_capture"),
        ("callback", kernel, (ROOT / CALLBACK).read_bytes(), "native_syscall_callback"),
        ("setup", kernel, (ROOT / "src/x86_syscall_setup.hepta").read_bytes(), "native_syscall_setup"),
        ("enter-user", user, user_bootstrap.load_overlay().program(), "native_enter_user"),
    )
    return {label: compile_object(exe, source, directory / label, alias=symbol)
            for label, exe, source, symbol in specifications}


def lowering_shape(subject, qualification):
    path = Path(subject["object"])
    _, rows = capture_bootstrap.disassemble(path)
    entry = subject["entry_offset"]
    lowered = [row for row in rows if row["address"] >= entry]
    traps = [row["address"] - entry for row in lowered if row["mnemonic"] == "ud2"]
    names = list(qualification["guard_offsets"])
    # JSON serialization sorts keys; the native guard order is its address order.
    names.sort(key=lambda name: qualification["guard_offsets"][name])
    if len(traps) != len(names) + 1:
        raise AssertionError("Control changed the guard inventory unexpectedly")
    return {"guards": dict(zip(names, traps)), "sentinel": traps[-1],
            "first": capture_bootstrap.semantics(lowered[:2])}


def build(out, label, case, modules):
    directory = out / label
    directory.mkdir()
    boot, elf, image = (directory / name for name in ("observer.o", "kernel.elf", "multiboot.elf"))
    definitions = case["defines"]
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie",
        *(f"-D{key}={value:#x}" for key, value in definitions.items()),
        "-o", boot, ROOT / FIXTURE)
    assembly = run("objdump", "-d", boot).decode()
    if re.search(r"\b(?:swapgs|iretq|iretl|iret|sysretq|sysret)\s*$", assembly, re.M):
        raise AssertionError("Assembly fixture contains an entry/return fallback")
    if len(re.findall(r"\bsyscall\s*$", assembly, re.M)) != 1:
        raise AssertionError("Fixture must contain exactly one actual user SYSCALL site")
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / LINKER, "-o", elf, boot, *(item["object"] for item in modules.values()))
    if run("nm", "-u", elf).strip():
        raise AssertionError("Unresolved native entry import")
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, modules)
    return {"image": str(image), "elf": str(elf), "symbols": table, "modules": modules,
            "image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
            "observer_object_sha256": sha(boot.read_bytes()), "defines": definitions,
            "assembly_swapgs_sites": 0, "assembly_iret_sites": 0, "assembly_sysret_sites": 0}


def decode(data):
    if not data.startswith(b"SCE01") or len(data) != 12797:
        raise AssertionError(("Hardware receipt framing", len(data), data[:16], data[-16:]))
    at = 5
    def take(count):
        nonlocal at
        chunk = data[at:at + count * 8]
        at += count * 8
        return struct.unpack("<" + "Q" * count, chunk)
    record = {"metadata": take(20), "raw_frame": take(20), "state": take(1024),
              "user": take(512), "observed": take(20), "guards": take(3)}
    assert at == len(data)
    return record


def hardware_events(trace):
    matches = list(re.finditer(
        r"^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)",
        trace, re.M | re.I))
    result = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(trace)
        block = trace[match.end():end]
        registers = {name.lower().strip(): int(value, 16) for name, value in re.findall(
            r"\b(RAX|RBX|RCX|RDX|RSI|RDI|RBP|RSP|R8 |R9 |R10|R11|R12|R13|R14|R15)\s*=([0-9a-f]+)", block, re.I)}
        flags = re.search(r"\bRFL=([0-9a-f]+)", block, re.I)
        result.append({"vector": int(match[1], 16), "error": int(match[2], 16),
                       "cpl": int(match[3]), "cs": int(match[4], 16), "rip": int(match[5], 16),
                       "registers": registers, "rflags": int(flags[1], 16) if flags else None})
    return result


def observe(qemu, out, label, board, image):
    directory = out / label
    debug, trace = directory / (board + ".frames"), directory / (board + ".trace")
    if sha(Path(image["image"]).read_bytes()) != image["image_sha256"]:
        raise AssertionError("Guest image changed before execution")
    bind(Path(image["elf"]), Path(image["image"]), image["modules"])
    command = [qemu, "-accel", "tcg", "-machine", board, "-cpu", "qemu64", "-m", "64",
               "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "file:" + str(debug),
               "-kernel", image["image"], "-d", "int", "-D", str(trace)]
    try:
        result = subprocess.run(command, capture_output=True, timeout=20)
        process = {"command": command, "returncode": result.returncode,
                   "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr)}
        (directory / (board + ".stdout")).write_bytes(result.stdout)
        (directory / (board + ".stderr")).write_bytes(result.stderr)
    except subprocess.TimeoutExpired as exc:
        process = {"command": command, "returncode": None, "status": "TIMEOUT_FAILURE"}
        (directory / (board + ".stdout")).write_bytes(exc.stdout or b"")
        (directory / (board + ".stderr")).write_bytes(exc.stderr or b"")
        (directory / (board + ".process.json")).write_text(json.dumps(process, indent=2) + "\n")
        raise
    (directory / (board + ".process.json")).write_text(json.dumps(process, indent=2, sort_keys=True) + "\n")
    if result.returncode != 33:
        raise AssertionError(("Guest observation did not complete", label, board, process))
    record = decode(debug.read_bytes())
    events = hardware_events(trace.read_text())
    if len(events) != 1:
        raise AssertionError(("Unexpected hardware event count", label, board, events))
    event = events[0]
    meta, frame = record["metadata"], record["observed"]
    assert meta[:2] == (event["vector"], event["error"])
    assert frame[:15] == tuple(event["registers"][reg] for reg in REGISTERS)
    assert frame[15:17] == (event["rip"], event["cs"])
    assert frame[18] == event["registers"]["rsp"]
    assert (frame[17] ^ event["rflags"]) & ~0x10000 == 0
    assert meta[3] == 0x18 and meta[4] == 0
    assert meta[10] == meta[15] == image["symbols"]["native_syscall_capture"] + HIGH_ALIAS
    assert meta[8] == 0x0030000000000000 | (image["defines"].get("SC_STAR_CS", 8) << 32)
    assert meta[9] == image["defines"].get("SC_FMASK", 0x200)
    assert meta[11] == 0xD01 and meta[12] & 0x10000 == 0 and meta[19] == 2
    assert meta[18] == USER_GS and meta[7] == 0x4B
    assert record["user"][1] == 0x6EADBEEF and record["user"][3] == 0x4B
    bind(Path(image["elf"]), Path(image["image"]), image["modules"])
    return {"name": label, "board": board, "exit_code": result.returncode, "command": command,
            "image_sha256": image["image_sha256"], "frames_sha256": sha(debug.read_bytes()),
            "trace_sha256": sha(trace.read_bytes()), "record": record, "hardware_event": event}


def expected_frame(case, image):
    regs = list(CANARIES)
    flags = case["defines"].get("SC_FLAGS", 0x202)
    regs[4] = flags
    regs[12] = 0x40000000 + image["symbols"]["user_after"] - image["symbols"]["user_page"]
    return tuple(regs) + (regs[12], 0x43, flags, case["defines"].get("SC_USER_RSP", USER_RSP), 0x3B)


def check_case(receipt, case, image, shape):
    record, event = receipt["record"], receipt["hardware_event"]
    meta, state, user = record["metadata"], record["state"], record["user"]
    expected = expected_frame(case, image)
    assert record["raw_frame"] == expected, ("Actual capture differs", record["raw_frame"], expected)
    guard = case.get("guard")
    top = image["symbols"]["syscall_top"] + case["defines"].get("SC_STACK_DELTA", 0)
    descriptor = case["defines"].get("SC_DESCRIPTOR_POINTER",
                                   image["symbols"]["gs_descriptor"] + case["defines"].get("SC_DESCRIPTOR_DELTA", 0))
    assert meta[13:15] == (descriptor, top)
    assert record["guards"][:2] == (GUARD_CANARY, GUARD_CANARY)
    assert record["guards"][2] == (0x3B if case["defines"].get("SC_STACK_DELTA") == 8 else GUARD_CANARY)
    if guard:
        assert event["vector"] == 6 and event["cpl"] == 0
        assert event["rip"] == meta[15] + shape["guards"][guard], (guard, event["rip"])
        assert meta[5:7] == (descriptor, USER_GS)
        assert user[0] == 0
        if guard.startswith("post-"):
            assert state[2] == 1 and state[14] == 1
            assert state[1] == state[15] == top and state[8] == top - 160
            assert state[32:52] == expected
            assert state[11:13] == (descriptor, USER_GS) and state[10] & 0x600 == 0
        else:
            assert state[2] == 0 and state[14] == 0
            restored = guard.startswith("callback-")
            assert state[1] == (top if restored else expected[18])
        receipt["guard"] = guard
    else:
        calls = case["defines"].get("SC_CALLS", 1)
        assert event["vector"] == 6 and event["cpl"] == 3 and event["rip"] == meta[17]
        assert meta[5:7] == (USER_GS, descriptor)
        assert user[0] == state[2] == calls
        assert user[1:5] == (0x6EADBEEF, 0x6EADBEEF, 0x4B, 0x4B)
        assert user[8] == expected[17] and user[9] == expected[18]
        selected = list(expected)
        alternate = case["defines"].get("SC_MODE") == 1
        if alternate:
            selected[14] ^= case["defines"]["SC_PATCH_VALUE"]
            assert state[512:532] == tuple(selected)
        assert user[16:31] == tuple(selected[:15]), ("Actual restored registers differ", user[16:31], selected[:15])
        assert state[1] == state[7] == state[15] == top
        assert state[8] == top - 160 and state[14] == 1
        assert state[9] == (descriptor + 4096 if alternate else top - 160)
        assert state[10] & 0x600 == 0 and state[11:13] == (descriptor, USER_GS)
        assert state[13] == meta[12]
        for index in range(calls):
            assert state[32 + index * 20:52 + index * 20] == expected
        receipt["actual_cpl3_syscalls"] = calls
        receipt["unmapped_user_stack"] = expected[18] >= 0x40004000
        receipt["user_mov_gs_and_restoration"] = True
        receipt["callback_selected_frame"] = alternate
    receipt["status"] = "PASS"


def check_control(receipt, kind, case, image, shape):
    try:
        check_case(receipt, case, image, shape)
    except AssertionError as exc:
        rejected = str(exc)[:500]
    else:
        raise AssertionError("Independent unchanged observer accepted control: " + kind)
    record, event = receipt["record"], receipt["hardware_event"]
    meta, state, user = record["metadata"], record["state"], record["user"]
    expected = expected_frame(case, image)
    descriptor, top = meta[13:15]
    if kind in ("deleted-entry-swapgs", "premature-user-stack-push"):
        address = USER_GS + 8 if kind == "deleted-entry-swapgs" else expected[18] - 8
        # Locked QEMU TCG faults during the initial read of the memory XCHG;
        # its observed PF error is 0. The premature PUSH is a write fault (2).
        # Both must fault at the exact raw entry, with their distinct CR2.
        error = 0 if kind == "deleted-entry-swapgs" else 2
        assert (event["vector"], event["error"], event["cpl"], event["rip"]) == (14, error, 0, meta[15])
        assert meta[2] == address and event["registers"]["rsp"] == expected[18]
        assert meta[5:7] == (USER_GS, descriptor) and state[1] == top and state[2] == 0
        assert record["raw_frame"] == (0,) * 20 and user[0] == 0
    elif kind == "deleted-return-swapgs":
        ip = 0x40000000 + image["symbols"]["user_gs_after"] - image["symbols"]["user_page"]
        assert (event["vector"], event["error"], event["cpl"], event["rip"]) == (14, 5, 3, ip)
        assert meta[2] == descriptor and meta[5:7] == (descriptor, USER_GS)
        assert state[2] == 1 and user[0] == 0 and user[2] == 0
        assert record["raw_frame"] == state[32:52] == expected
        assert user[16:31] == expected[:15] and user[8] == expected[17]
    elif kind == "forced-live-df-deleted-cld":
        assert event["vector"] == 6 and event["cpl"] == 0
        assert event["rip"] == meta[15] + shape["guards"]["post-frame-null"]
        assert state[10] & 0x600 == 0x400 and state[2] == state[14] == 0
        assert record["raw_frame"] == expected and user[0] == 0
        assert meta[5:7] == (descriptor, USER_GS)
    elif kind == "deleted-iret":
        assert event["vector"] == 6 and event["cpl"] == 0
        assert event["rip"] == meta[15] + shape["sentinel"]
        assert record["observed"][:15] == expected[:15]
        assert record["observed"][18] == top - 40
        assert state[2] == 1 and meta[5:7] == (USER_GS, descriptor)
    elif kind in ("swapped-capture-gprs", "swapped-restore-gprs"):
        changed = list(expected)
        changed[13], changed[14] = changed[14], changed[13]
        assert event["vector"] == 6 and event["cpl"] == 3 and event["rip"] == meta[17]
        assert state[2] == user[0] == 1
        assert user[16:31] == tuple(changed[:15])
        assert record["raw_frame"] == state[32:52] == (tuple(changed) if kind == "swapped-capture-gprs" else expected)
        assert meta[5:7] == (USER_GS, descriptor)
    elif kind == "permitted-iopl-bit":
        assert event["vector"] == 6 and event["cpl"] == 3 and event["rip"] == meta[17]
        assert state[2] == user[0] == 1 and user[8] == 0x1202
        assert state[529] == 0x1202 and record["raw_frame"] == expected
        assert meta[5:7] == (USER_GS, descriptor)
    else:
        raise AssertionError("No explicit control witness: " + kind)
    receipt.update(status="PASS", compiler_control=kind, independent_oracle_refused=True,
                   refusal=rejected, compiler_or_subject_binary_patched=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--kernel-compiler-dir", type=Path, required=True)
    parser.add_argument("--user-frame-compiler-dir", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--board", action="append", choices=("pc", "q35"))
    parser.add_argument("--case", action="append")
    control_source = parser.add_mutually_exclusive_group()
    control_source.add_argument("--controls-dir", type=Path)
    control_source.add_argument("--upstream-root", type=Path)
    parser.add_argument("--control", action="append",
                        choices=sorted({**CONTROLS, **PROBES, **EXPLORATORY_CONTROLS}))
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    compiler, kernel, user = (p.resolve() for p in
                              (args.compiler_dir, args.kernel_compiler_dir, args.user_frame_compiler_dir))
    identities = {"capture": capture_bootstrap.validate_compiler(compiler),
                  "kernel": kernel_bootstrap.validate_compiler(kernel),
                  "user-frame": user_bootstrap.validate_compiler(user)}
    qualification = json.loads((compiler / "report.json").read_text())["syscall_capture"]
    inputs, executables = frozen_inputs(), tools_identity(args.qemu, args.qemu_binary)
    for relative, expected in inputs.items():
        data = (ROOT / relative).read_bytes()
        assert sha(data) == expected
        destination = out / "inputs" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
    chosen = cases()
    if args.case:
        unknown = set(args.case) - chosen.keys()
        if unknown:
            raise AssertionError(("Unknown cases", sorted(unknown)))
        chosen = {name: chosen[name] for name in args.case}
    boards = args.board or ["pc", "q35"]
    report = {"schema": "heptakernel.native-syscall-capture-guest.v1", "status": "FAIL",
              "compiler_identities": identities, "frozen_inputs": inputs, "tools": executables,
              "cases": [], "controls": [], "probes": [], "paired_df_controls": [], "images": {}, "full_linux_acceptance": "HOLD",
              "mixed_irq_nmi_entry_qualified": False, "vfs_assembly_entry_replaced": False,
              "physical_hardware_execution": False,
              "df_control_scope": {
                  "direct_deleted_cld": "Not discriminating on locked QEMU TCG; exploratory FAIL retained separately",
                  "paired_positive": "Compiler-source STD after capture, followed by the production CLD",
                  "paired_negative": "Same source STD after capture, with CLD omitted",
                  "production_entry_swapgs_controls_instrumented": False}}
    try:
        modules = native_modules(out, compiler / "compiler-rebuilt-2", kernel / "compiler-rebuilt-2",
                                 user / "compiler-rebuilt-2")
        assert modules["capture"]["raw_object_sha256"] == qualification["elf_sha256"]
        shape = lowering_shape(modules["capture"], qualification)
        report["modules"], report["lowering_shape"] = modules, shape
        for name, case in chosen.items():
            image = build(out, name, case, modules)
            report["images"][name] = image
            for board in boards:
                observation = observe(args.qemu, out, name, board, image)
                check_case(observation, case, image, shape)
                report["cases"].append(observation)
        controls_dir = args.controls_dir.resolve() if args.controls_dir else None
        if args.upstream_root:
            controls_dir = out / "compiler-controls"
            for name in args.control or sorted({**CONTROLS, **PROBES}):
                result = run(sys.executable, "-B", ROOT / "tests/build_syscall_capture_compiler_control.py",
                             "--root", args.upstream_root.resolve(), "--compiler-dir", compiler,
                             "--output", controls_dir / name, "--control", name)
                (controls_dir / (name + ".stdout")).write_bytes(result)
        if controls_dir:
            for name in args.control or sorted({**CONTROLS, **PROBES}):
                directory = controls_dir / name
                metadata = json.loads((directory / "report.json").read_text())
                executable = Path(metadata["compiler"])
                assert metadata["status"] == "PASS" and metadata["control"] == name
                assert metadata["qualified_producer"] == identities["capture"]
                assert sha(executable.read_bytes()) == metadata["compiler_sha256"]
                changed = compile_object(executable, (ROOT / TERMINAL).read_bytes(),
                                         out / ("control-object-" + name), alias="native_syscall_capture")
                control_modules = {**modules, "capture": changed}
                case = cases()[{**CONTROLS, **PROBES, **EXPLORATORY_CONTROLS}[name]["case"]]
                label = "control-" + name
                image = build(out, label, case, control_modules)
                report["images"][label] = image
                control_shape = lowering_shape(changed, qualification)
                for board in boards:
                    observation = observe(args.qemu, out, label, board, image)
                    if name in PROBES:
                        check_case(observation, case, image, control_shape)
                        observation["compiler_probe"] = name
                        observation["forced_live_df_after_capture"] = True
                    else:
                        check_control(observation, name, case, image, control_shape)
                    observation["controlled_compiler"] = metadata
                    group = ("probes" if name in PROBES else
                             "paired_df_controls" if name == "forced-live-df-deleted-cld" else "controls")
                    report[group].append(observation)
                assert sha(executable.read_bytes()) == metadata["compiler_sha256"]
        if frozen_inputs() != inputs:
            raise AssertionError("Direct or indirect project input changed during campaign")
        if tools_identity(args.qemu, args.qemu_binary) != executables:
            raise AssertionError("An executing tool changed during campaign")
        if (capture_bootstrap.validate_compiler(compiler) != identities["capture"] or
                kernel_bootstrap.validate_compiler(kernel) != identities["kernel"] or
                user_bootstrap.validate_compiler(user) != identities["user-frame"]):
            raise AssertionError("A qualified compiler changed during campaign")
        report["frozen_inputs_after"] = frozen_inputs()
        report["status"] = "PASS"
    except Exception as exc:
        report["error"] = repr(exc)
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], "runs": len(report["cases"]),
                      "controls": len(report["controls"]), "probes": len(report["probes"]),
                      "paired_df_controls": len(report["paired_df_controls"]), "report_sha256": sha((out / "report.json").read_bytes())},
                     sort_keys=True))


if __name__ == "__main__":
    main()

