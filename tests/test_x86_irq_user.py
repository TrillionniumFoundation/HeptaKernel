#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify real CPL3 PIT capture and unchanged-frame native IRQ return.

The fixture's native callbacks own only their test state, PIC/PIT and a shared
data jump target. IRQ32 points directly at the native terminal. The external
observer compares CPU interrupt records with all raw words and later CPL3
snapshots; no raw frame is changed to escape the flag-preserving user loop.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from test_guest_native_syscall_setup import ROOT, bind, compile_object, run, sha
from test_x86_syscall_capture import hardware_events, tools_identity

sys.path.insert(0, str(ROOT))
from tools import bootstrap_hia_irq_user as irq_bootstrap
from tools import bootstrap_hia_kernel as kernel_bootstrap
from tools import bootstrap_hia_syscall_capture as capture_bootstrap
from tools import bootstrap_hia_user_frame as user_bootstrap

FIXTURE = "tests/fixtures/x86_irq_user.S"
LINKER = "tests/fixtures/x86_irq_user.ld"
CALLBACK = "tests/fixtures/x86_irq_user_callback.hepta"
SYSCALL_CALLBACK = "tests/fixtures/x86_irq_user_syscall_callback.hepta"
TERMINAL = "src/x86_native_irq_user.hepta"
USER_BASE = 0x40000000
USER_GS = 0x40003FF8
USER_RSP = 0x40004087
REGISTERS = ("r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
             "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax")
CANARIES = tuple(((i + 1) * 0x1111 << 48) | ((i + 1) * 0x10101010)
                 for i in range(14)) + (0x8877665544332211,)
GUARD = 0xA5A5A5A5A5A5A5A5
QEMU_SHA256 = "d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067"


def cases():
    return {
        "roundtrip": {},
        "direction-flag": {"IRQ_FLAGS": 0x602},
        "arithmetic-flags": {"IRQ_FLAGS": 0xAD7},
        "alignment-check-flag": {"IRQ_FLAGS": 0x40202},
        "identification-flag": {"IRQ_FLAGS": 0x200202},
        "repeated-syscall-irq": {"IRQ_CALLS": 16, "IRQ_FLAGS": 0x602},
        "mapped-unaligned-user-stack": {"IRQ_USER_RSP": 0x40002FF3},
        "callback-status-refusal": {"IRQ_REFUSE_CALLBACK": 1},
    }


def frozen_inputs():
    paths = {Path(__file__).resolve(), *(ROOT / p for p in
             (FIXTURE, LINKER, CALLBACK, SYSCALL_CALLBACK, TERMINAL,
              "src/x86_native_syscall_dispatch.hepta", "src/x86_syscall_setup.hepta",
              "compatibility/x86-irq-user-abi.json", "compatibility/hia-irq-user-toolchain-lock.json",
              "compatibility/hia-kernel-toolchain-lock.json",
              "compatibility/hia-syscall-capture-toolchain-lock.json",
              "compatibility/hia-user-frame-toolchain-lock.json"))}
    for module in tuple(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name:
            path = Path(name).resolve()
            if path.suffix == ".py" and ROOT in path.parents:
                paths.add(path)
    return {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}


def native_modules(out, irq, kernel, capture, user):
    directory = out / "objects"
    directory.mkdir()
    specifications = (
        ("irq", irq, (ROOT / TERMINAL).read_bytes(), "native_irq_user"),
        ("irq-callback", kernel, (ROOT / CALLBACK).read_bytes(), "native_irq_callback"),
        ("syscall-callback", kernel, (ROOT / SYSCALL_CALLBACK).read_bytes(), "native_irq_syscall_callback"),
        ("capture", capture, (ROOT / "src/x86_native_syscall_dispatch.hepta").read_bytes(), "native_syscall_capture"),
        ("setup", kernel, (ROOT / "src/x86_syscall_setup.hepta").read_bytes(), "native_syscall_setup"),
        ("enter", user, user_bootstrap.load_overlay().program(), "native_enter_user"),
    )
    return {label: compile_object(exe / "compiler-rebuilt-2", source, directory / label, alias=symbol)
            for label, exe, source, symbol in specifications}


def build(out, name, definitions, modules):
    directory = out / name
    directory.mkdir()
    observer, elf, image = (directory / p for p in ("observer.o", "kernel.elf", "multiboot.elf"))
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie",
        *(f"-D{key}={value:#x}" for key, value in definitions.items()),
        "-o", observer, ROOT / FIXTURE)
    assembly = run("objdump", "-d", observer).decode()
    assert not re.search(r"\b(?:swapgs|iretq|iretl|iret|sysretq|sysret)\s*$", assembly, re.M)
    assert len(re.findall(r"\bsyscall\s*$", assembly, re.M)) == 1
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / LINKER, "-o", elf, observer, *(m["object"] for m in modules.values()))
    assert not run("nm", "-u", elf).strip()
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, modules)
    return {"image": str(image), "elf": str(elf), "symbols": table, "modules": modules,
            "image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
            "observer_object_sha256": sha(observer.read_bytes()), "defines": definitions,
            "assembly_entry_return_fallback": False}


def decode(data):
    assert data.startswith(b"IQU01") and len(data) == 12597, ("receipt", len(data), data[:16])
    at = 5
    def take(count):
        nonlocal at
        values = struct.unpack("<" + "Q" * count, data[at:at + count * 8])
        at += count * 8
        return values
    record = {"metadata": take(8), "state": take(1024), "user": take(512),
              "observed": take(20), "descriptor": take(4), "guards": take(6)}
    assert at == len(data)
    return record


def check(record, events, image):
    d, sym = image["defines"], image["symbols"]
    calls = d.get("IRQ_CALLS", 1)
    flags = d.get("IRQ_FLAGS", 0x202)
    rsp = d.get("IRQ_USER_RSP", USER_RSP)
    spin = USER_BASE + sym["user_spin"] - sym["user_page"]
    finish = USER_BASE + sym["user_after"] - sym["user_page"]
    done = USER_BASE + sym["user_done"] - sym["user_page"]
    # The pinned emulator puts RF in the interrupt's saved frame. Its trace
    # shows the pre-entry live flags, and PUSHFQ clears RF in the user image.
    # Preserve and check the exact saved value; neither is a direct observation
    # of RF at the instant IRETQ completes.
    expected = CANARIES + (spin, 0x43, flags | 0x10000, rsp, 0x3B)
    refused = bool(d.get("IRQ_REFUSE_CALLBACK"))
    returned_calls = 0 if refused else calls
    meta, state, user = record["metadata"], record["state"], record["user"]
    irqs = [e for e in events if e["vector"] == 32]
    assert len(events) == calls + 1 and len(irqs) == calls, ("hardware events", events)
    final = events[-1]
    assert final["vector"] == 6
    if refused:
        qualification = image["irq_qualification"]
        offset = qualification["guard_offsets"]["callback-status"] - qualification["lowering_offset"]
        assert final["cpl"] == 0 and final["rip"] == sym["native_irq_user"] + offset
    else:
        assert final["cpl"] == 3 and final["rip"] == done
    observed = record["observed"]
    assert observed[:15] == tuple(final["registers"][r] for r in REGISTERS)
    assert observed[15:17] == (final["rip"], final["cs"])
    assert observed[17] == final["rflags"] | 0x10000
    assert observed[18] == final["registers"]["rsp"]
    assert observed[19] == (0 if refused else 0x3B)
    assert meta[:2] == (6, 0) and meta[3:5] == (0x18, 0)
    assert meta[5:8] == ((sym["gs_descriptor"], USER_GS, 0x4B) if refused
                         else (USER_GS, sym["gs_descriptor"], 0x4B))
    assert state[:3] == (returned_calls, calls, calls)
    assert state[3:8] == (sym["user_data"], spin, finish, sym["gs_descriptor"], sym["irq_top"] - 160)
    assert state[20:24] == (sym["irq_top"], sym["syscall_top"], 1, 0)
    assert user[:4] == (spin if refused else finish, returned_calls, returned_calls, 0x6EADBEEF)
    assert record["descriptor"] == (sym["native_irq_syscall_callback"], sym["syscall_top"],
                                    sym["native_irq_callback"], sym["irq_state"])
    assert record["guards"] == (GUARD,) * 6
    for i, event in enumerate(irqs):
        assert (event["error"], event["cpl"], event["cs"], event["rip"], event["rflags"]) == (0, 3, 0x43, spin, flags)
        assert tuple(event["registers"][r] for r in REGISTERS) == CANARIES
        assert event["registers"]["rsp"] == rsp
        raw = state[32 + i * 20:52 + i * 20]
        assert raw == expected, ("raw frame", i, raw, expected)
        metadata = state[352 + i * 6:358 + i * 6]
        assert metadata[0] == sym["irq_top"] - 160
        assert metadata[1] & 0x600 == 0
        assert metadata[2:] == (sym["gs_descriptor"], USER_GS,
                                sym["native_irq_syscall_callback"], sym["syscall_top"])
        returned = user[64 + i * 20:84 + i * 20]
        if refused:
            assert returned == (0,) * 20
        else:
            assert returned == CANARIES + (rsp, flags, 0x6EADBEEF, 0x4B, 0), ("user return", i, returned)
        syscall = state[448 + i * 20:468 + i * 20]
        assert syscall[16] == 0x43 and syscall[18:20] == (0x40003000, 0x3B)
        assert syscall[17] & 0x200
    assert state[32 + calls * 20:352] == (0,) * ((16 - calls) * 20)
    assert state[352 + calls * 6:448] == (0,) * ((16 - calls) * 6)
    assert state[448 + calls * 20:768] == (0,) * ((16 - calls) * 20)
    assert state[768:] == (0,) * 256
    assert user[64 + calls * 20:] == (0,) * (448 - calls * 20)
    return {"actual_cpl3_irqs": calls, "actual_cpl3_syscalls": calls,
            "actual_irq_user_returns": returned_calls,
            "all_15_gprs_raw_and_returned": not refused, "same_rsp_and_visible_flags_returned": not refused,
            "raw_frame_matches_cpu_event_and_pinned_saved_rf": True,
            "descriptor_prefix_preserved": True, "user_gs_restored": not refused,
            "callback_status_refusal": refused, "unmapped_user_rsp": rsp == USER_RSP}


def observer_controls(record, events, image):
    """Independent observation corruption checks; no guest/compiler mutations."""
    results = []
    for name, key, index in (("raw-gpr", "state", 32), ("raw-flags", "state", 49),
                             ("returned-gpr", "user", 64), ("returned-flags", "user", 80),
                             ("descriptor-prefix", "descriptor", 1),
                             ("final-gpr", "observed", 0), ("stack-guard", "guards", 2)):
        altered = copy.deepcopy(record)
        values = list(altered[key])
        values[index] ^= 1
        altered[key] = tuple(values)
        try:
            check(altered, events, image)
        except AssertionError:
            results.append({"name": name, "rejected": True})
        else:
            raise AssertionError("Observer accepted changed receipt: " + name)
    return results


def observe(qemu, out, name, board, image):
    directory = out / name
    debug, trace = directory / (board + ".frames"), directory / (board + ".trace")
    assert sha(Path(image["image"]).read_bytes()) == image["image_sha256"]
    bind(Path(image["elf"]), Path(image["image"]), image["modules"])
    command = [qemu, "-accel", "tcg", "-machine", board, "-cpu", "qemu64", "-m", "64",
               "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "file:" + str(debug),
               "-kernel", image["image"], "-d", "int", "-D", str(trace)]
    result = subprocess.run(command, capture_output=True, timeout=20)
    (directory / (board + ".stdout")).write_bytes(result.stdout)
    (directory / (board + ".stderr")).write_bytes(result.stderr)
    process = {"command": command, "returncode": result.returncode}
    (directory / (board + ".process.json")).write_text(json.dumps(process, indent=2) + "\n")
    assert result.returncode == 33, process
    record = decode(debug.read_bytes())
    trace_text = trace.read_text()
    events = hardware_events(trace_text)
    calls = image["defines"].get("IRQ_CALLS", 1)
    assert len(re.findall(r"^Servicing hardware INT=0x20$", trace_text, re.M)) == calls
    headers = re.findall(r"^\s*\d+: v=([0-9a-f]+) e=[0-9a-f]+ i=(\d+) cpl=(\d+)", trace_text, re.M)
    assert len(headers) == len(events) and all(origin == "0" for _, origin, _ in headers)
    assertions = check(record, events, image)
    controls = observer_controls(record, events, image) if name == "roundtrip" else []
    bind(Path(image["elf"]), Path(image["image"]), image["modules"])
    return {"name": name, "board": board, "status": "PASS", **process, **assertions,
            "image_sha256": image["image_sha256"], "frames_sha256": sha(debug.read_bytes()),
            "trace_sha256": sha(trace.read_bytes()), "record": record, "hardware_events": events,
            "hardware_irq_markers": calls, "observer_controls": controls}


def main():
    if not __debug__:
        raise SystemExit("Qualification requires Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--kernel-compiler-dir", type=Path, required=True)
    parser.add_argument("--capture-compiler-dir", type=Path, required=True)
    parser.add_argument("--user-frame-compiler-dir", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--qemu-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--board", action="append", choices=("pc", "q35"))
    parser.add_argument("--case", action="append", choices=tuple(cases()))
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    irq, kernel, capture, user = (p.resolve() for p in (args.compiler_dir, args.kernel_compiler_dir,
                                                     args.capture_compiler_dir, args.user_frame_compiler_dir))
    identities = {"irq": irq_bootstrap.validate_compiler(irq),
                  "kernel": kernel_bootstrap.validate_compiler(kernel),
                  "capture": capture_bootstrap.validate_compiler(capture),
                  "user": user_bootstrap.validate_compiler(user)}
    inputs = frozen_inputs()
    for relative in inputs:
        destination = out / "inputs" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((ROOT / relative).read_bytes())
    executables = tools_identity(args.qemu, args.qemu_binary)
    assert executables["qemu-elf"]["sha256"] == QEMU_SHA256, "Unqualified emulator for saved-RF observations"
    report = {"schema": "heptakernel.native-irq-user-guest.v1", "status": "FAIL",
              "compiler_identities": identities, "frozen_inputs": inputs,
              "tools": executables, "images": {}, "cases": [],
              "rf_evidence": "Exact saved IRQ flags include RF; trace is pre-entry live state; user PUSHFQ clears RF. No measurement of RF at the return instant.",
              "full_linux_acceptance": "HOLD", "default_runtime_adopted": False,
              "scheduler_qualified": False, "nested_nmi_smp_or_fpu_qualified": False,
              "physical_hardware_qualified": False}
    try:
        modules = native_modules(out, irq, kernel, capture, user)
        lock = json.loads((ROOT / "compatibility/hia-irq-user-toolchain-lock.json").read_text())
        assert modules["irq"]["raw_object_sha256"] == lock["terminal_elf_sha256"]
        report["modules"] = modules
        qualification = json.loads((irq / "report.json").read_text())["irq_user"]
        for name in args.case or cases():
            image = build(out, name, cases()[name], modules)
            image["irq_qualification"] = qualification
            report["images"][name] = image
            for board in args.board or ("pc", "q35"):
                observation = observe(args.qemu, out, name, board, image)
                report["cases"].append(observation)
                print(name, board, "PASS", flush=True)
        assert frozen_inputs() == inputs, "Qualification inputs changed during execution"
        assert tools_identity(args.qemu, args.qemu_binary) == executables
        assert irq_bootstrap.validate_compiler(irq) == identities["irq"]
        assert kernel_bootstrap.validate_compiler(kernel) == identities["kernel"]
        assert capture_bootstrap.validate_compiler(capture) == identities["capture"]
        assert user_bootstrap.validate_compiler(user) == identities["user"]
        report["status"] = "PASS"
        report["actual_cpl3_irqs"] = sum(r["actual_cpl3_irqs"] for r in report["cases"])
        report["actual_cpl3_syscalls"] = sum(r["actual_cpl3_syscalls"] for r in report["cases"])
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
