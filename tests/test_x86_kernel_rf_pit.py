#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe actual PIC/PIT IRQ0 capture, native dispatch, EOI and native return.

The device generates the interrupt. The IDT names the RF-preserving HIA entry
directly. An independent final exception and QEMU's CPU interrupt trace check
the complete captured frames, task registers, PIC acknowledgements and count.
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
from test_x86_user_frame_return import CANARIES, REGISTERS

sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel_rf import disassemble, validate_compiler

FIXTURE = "tests/fixtures/x86_kernel_rf_pit.S"
LINKER = "tests/fixtures/x86_user_frame_return.ld"
SOURCE = "src/x86_pic_irq0_dispatch.hepta"
OLD_ENTRY = "src/x86_native_irq_entry.hepta"
SUBJECTS = {
    "native_kernel_rf_irq": "src/x86_native_kernel_rf_irq.hepta",
    "native_pic_irq0_dispatch": SOURCE,
    "native_pic_init": "src/x86_pic_init.hepta",
    "native_pit_arm": "src/x86_pit_channel0_arm.hepta",
    "native_idt_activate": "src/x86_idt_activate.hepta",
}
SENTINEL = 0xA5A5A5A5A5A5A5A5


def cases():
    result = {
        "one-irq": {"defines": {"PIT_QUOTA": 1}, "kind": "positive"},
        "three-irqs": {"defines": {}, "kind": "positive"},
        "full-log": {"defines": {"PIT_QUOTA": 8}, "kind": "positive"},
        "short-divisor": {"defines": {"PIT_QUOTA": 8, "PIT_DIVISOR": 256}, "kind": "positive"},
        "long-divisor": {"defines": {"PIT_QUOTA": 3, "PIT_DIVISOR": 65535}, "kind": "positive"},
        "software-vector-refused": {"defines": {"PIT_SOFTWARE_ONLY": 1}, "kind": "software"},
        "wrong-eoi-control": {"defines": {"PIT_EXPECT_REFUSAL": 1}, "kind": "wrong-eoi", "mutant": "wrong-eoi"},
        "missing-rearm-control": {"defines": {}, "kind": "missing-rearm", "mutant": "missing-rearm"},
        "wrong-copy-control": {"defines": {}, "kind": "wrong-copy", "mutant": "wrong-copy"},
        "old-profile-rf-refusal": {"defines": {"PIT_EXPECT_REFUSAL": 1}, "kind": "old-profile"},
    }
    for name, key, value in (
        ("zero-quota", "PIT_STATE_QUOTA", 0),
        ("quota-over-capacity", "PIT_STATE_QUOTA", 9),
        ("quota-high-word", "PIT_STATE_QUOTA", 0x100000003),
        ("full-log-refused", "PIT_STATE_COUNT", 3),
        ("count-high-word", "PIT_STATE_COUNT", 0x100000000),
        ("zero-divisor", "PIT_STATE_DIVISOR", 0),
        ("divisor-overflow", "PIT_STATE_DIVISOR", 65536),
        ("divisor-high-word", "PIT_STATE_DIVISOR", 0x100008000),
    ):
        result[name] = {"defines": {key: value, "PIT_EXPECT_REFUSAL": 1}, "kind": "refusal"}
    return result


def hardware_events(trace):
    matches = list(re.finditer(
        r"^\s*\d+: v=([0-9a-f]+) e=([0-9a-f]+) i=([01]).*?cpl=(\d) IP=([0-9a-f]+):([0-9a-f]+)",
        trace, re.M | re.I))
    rows = []
    for index, match in enumerate(matches):
        if int(match[5], 16) != 0x18:
            continue
        end = matches[index + 1].start() if index + 1 < len(matches) else len(trace)
        block = trace[match.end():end]
        registers = {name.lower().strip(): int(value, 16) for name, value in re.findall(
            r"\b(RAX|RBX|RCX|RDX|RSI|RDI|RBP|RSP|R8 |R9 |R10|R11|R12|R13|R14|R15)\s*=([0-9a-f]+)", block, re.I)}
        flags = re.search(r"\bRFL=([0-9a-f]+)", block, re.I)
        assert set(registers) == set(REGISTERS) | {"rsp"} and flags, "incomplete CPU observation"
        rows.append({"vector": int(match[1], 16), "error": int(match[2], 16),
                     "software": bool(int(match[3])), "cpl": int(match[4]),
                     "cs": int(match[5], 16), "rip": int(match[6], 16),
                     "registers": registers, "rflags": int(flags[1], 16)})
    return rows


def build(out, name, case, subjects):
    directory = out / name
    directory.mkdir()
    boot, elf, image = (directory / f for f in ("observer.o", "kernel.elf", "multiboot.elf"))
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie",
        *(f"-D{key}={value}" for key, value in case["defines"].items()),
        "-o", boot, ROOT / FIXTURE)
    assembly = run("objdump", "-d", boot).decode()
    assert not re.search(r"\b(?:iretq|iretl|iret|sysretq|sysret|lidt)\s", assembly), \
        "assembly interrupt return or IDT activation fallback"
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", ROOT / LINKER, "-o", elf, boot, *(record["object"] for record in subjects.values()))
    assert not run("nm", "-u", elf).strip(), "unresolved native IRQ imports"
    run("objcopy", "-O", "elf32-i386", elf, image)
    table = bind(elf, image, subjects)
    return {"image": str(image), "elf": str(elf), "symbols": table,
            "image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
            "boot_object_sha256": sha(boot.read_bytes()), "defines": case["defines"],
            "assembly_irq_capture_sites": 0, "assembly_iret_sites": 0,
            "assembly_lidt_sites": 0, "native_objects": subjects}


def compare_frame(frame, event, label, *, software_return_rip=None):
    assert len(frame) == 20
    assert frame[:15] == tuple(event["registers"][r] for r in REGISTERS), (label, "GPR/CPU mismatch")
    saved_rip = event["rip"] if software_return_rip is None else software_return_rip
    if software_return_rip is not None:
        assert event["software"] and software_return_rip == event["rip"] + 2
    assert frame[15:17] == (saved_rip, event["cs"]), (label, "RIP/CS mismatch")
    assert frame[18:] == (event["registers"]["rsp"], 0x10), (label, "RSP/SS mismatch")
    # The CPU sets RF in the saved fault frame independently of active RFLAGS.
    assert (frame[17] ^ event["rflags"]) & ~0x10000 == 0, (label, "RFLAGS mismatch")


def observe(qemu, out, name, board, case, image, qualification):
    directory = out / name
    debug, trace = directory / (board + ".frames"), directory / (board + ".trace")
    elf, guest = Path(image["elf"]), Path(image["image"])
    assert sha(guest.read_bytes()) == image["image_sha256"]
    assert sha(elf.read_bytes()) == image["elf_sha256"]
    bind(elf, guest, image["native_objects"])
    command = [qemu, "-accel", "tcg", "-machine", board, "-cpu", "qemu64", "-m", "64",
               "-smp", "1", "-icount", "shift=7,align=off,sleep=off",
               "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
               "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-debugcon", "file:" + str(debug),
               "-kernel", str(guest), "-d", "int", "-D", str(trace)]
    result = subprocess.run(command, capture_output=True, timeout=20)
    (directory / (board + ".stdout")).write_bytes(result.stdout)
    (directory / (board + ".stderr")).write_bytes(result.stderr)
    (directory / (board + ".process.json")).write_text(json.dumps({
        "command": command, "returncode": result.returncode,
        "stdout_sha256": sha(result.stdout), "stderr_sha256": sha(result.stderr),
    }, indent=2, sort_keys=True) + "\n")
    data = debug.read_bytes()
    assert result.returncode == 33 and len(data) == 1814 and data[:5] == b"KP01T" and data[-1:] == b"T", \
        (name, board, result.returncode, len(data), data[:12], result.stderr.decode())
    words = struct.unpack("<226Q", data[5:-1])
    metadata, initial, guard_lo, header = words[:4], words[4:12], words[12:14], words[14:22]
    records = [words[22 + i * 20:42 + i * 20] for i in range(8)]
    guard_hi, final, raw, progress = words[182:184], words[184:204], words[204:224], words[224:226]
    assert guard_lo == (0x1122334455667788, 0) and guard_hi == (0x8877665544332211, 0)
    assert tuple(header[i] for i in (0, 1, 3, 4, 7)) == tuple(initial[i] for i in (0, 1, 3, 4, 7)), \
        (name, "immutable dispatcher fields changed")
    assert header[0] == image["symbols"]["native_pic_irq0_dispatch"]
    events = hardware_events(trace.read_text())
    assert events and events[-1]["vector"] == 6 and events[-1]["cpl"] == 0, (name, events)
    assert all(e["vector"] == 32 and e["cpl"] == 0 for e in events[:-1]), (name, events)
    assert (metadata[0], metadata[1]) == (events[-1]["vector"], events[-1]["error"])
    compare_frame(final, events[-1], name + "/final")
    irq_events = events[:-1]
    completed = case["kind"] in ("positive", "wrong-copy")
    stalled = case["kind"] == "missing-rearm"
    observed = (case["defines"].get("PIT_QUOTA", 3) if completed else 1 if stalled else 0)
    delivered = observed if completed or stalled else 1
    assert len(irq_events) == delivered, (name, "IRQ delivery count", len(irq_events), delivered)
    assert header[2] == (observed if completed or stalled else initial[2]), (name, "published count", header)
    for event in irq_events:
        assert tuple(event["registers"][reg] for reg in REGISTERS) == CANARIES, (name, "interrupted register changed")
        assert event["registers"]["rsp"] == image["symbols"]["task_top"]
        if case["kind"] == "software":
            assert event["software"] and event["rip"] == image["symbols"]["software_invoke"]
        else:
            assert not event["software"] and event["rflags"] & 0x200
            assert image["symbols"]["task_loop"] <= event["rip"] < image["symbols"]["task_end"]
    assert trace.read_text().count("Servicing hardware INT=0x20") == (0 if case["kind"] == "software" else delivered)
    copied = observed if completed or stalled else int(case["kind"] == "wrong-eoi")
    for index, record in enumerate(records):
        if index >= copied:
            assert record == (SENTINEL,) * 20, (name, "unpublished log record modified", index)
        elif case["kind"] == "wrong-copy":
            assert record == (0,) * 20 and record[:15] != CANARIES, (name, "copy control not detected")
        else:
            compare_frame(record, irq_events[index], name + "/irq-" + str(index))
            assert record[:15] == CANARIES
            assert record[17] & ~0x10AD7 == 0 and record[17] & 2
    if completed or stalled:
        target = "watchdog_fault" if stalled else "completion_fault"
        assert events[-1]["rip"] == image["symbols"][target], (name, "wrong terminal condition", events[-1])
        assert final[:15] == CANARIES and final[18:] == (image["symbols"]["task_top"], 0x10)
        assert metadata[3] == 0 and header[5:7] == (1, 0), (name, "EOI hardware readback", metadata, header)
        assert progress[0] > 0 and (progress[1] == 0 if stalled else progress[1] > 0)
    else:
        entry = image["native_objects"]["native_kernel_rf_irq"]
        guard_offset = (entry["pre_flags_guard_offset"] if case["kind"] == "old-profile"
                        else qualification["guard_offsets"]["post-frame-null"])
        expected_ip = (image["symbols"]["native_kernel_rf_irq"] +
                       guard_offset - entry["entry_offset"])
        assert events[-1]["rip"] == expected_ip, (name, "callback refusal did not reach exact raw-entry guard", events[-1], expected_ip)
        if case["kind"] == "wrong-eoi":
            assert header[5:7] == (1, 1) and metadata[3] & 1
        else:
            assert header == initial, (name, "preflight refusal changed dispatcher state")
            assert metadata[3] == (0 if case["kind"] == "software" else 1)
        # INT imm8 saves the next instruction; asynchronous IRQ0 saves the
        # interrupted instruction. QEMU reports the INT instruction itself.
        compare_frame(raw, irq_events[0], name + "/raw-capture",
                      software_return_rip=image["symbols"]["software_returned"]
                      if case["kind"] == "software" else None)
        if case["kind"] == "old-profile":
            assert raw[17] & ~0xAD7 == 0x10000, (name, "the old profile refused something besides saved RF")
    return {"case": name, "board": board, "kind": case["kind"], "status": "PASS",
            "command": command, "returncode": result.returncode,
            "hardware_irq_count": 0 if case["kind"] == "software" else delivered,
            "native_logged_frames": copied, "metadata": metadata, "initial_header": initial,
            "header": header, "log_frames": records, "final_frame": final,
            "progress": progress, "hardware_events": events,
            "saved_irq_rf_present": any(record[17] & 0x10000 for record in records[:copied]),
            "frame_receipt_sha256": sha(data), "trace_sha256": sha(trace.read_bytes()),
            "image_sha256": image["image_sha256"], "elf_sha256": image["elf_sha256"]}


def mutants(source):
    old = b'irq0_specific_eoi:u8 = const() {"value":96}'
    assert source.count(old) == 1
    result = {"wrong-eoi": source.replace(old, old.replace(b"96", b"97"))}
    old = b"  word:u32 = x86.mmio.read32(src)"
    assert source.count(old) == 1
    result["wrong-copy"] = source.replace(old, b'  word:u32 = const() {"value":0}')
    changed = source
    for line in (b"  _ = x86.io.out8(control,mode)\n", b"  _ = x86.io.out8(data,low)\n", b"  _ = x86.io.out8(data,high)\n"):
        assert changed.count(line) == 1
        changed = changed.replace(line, b"")
    result["missing-rearm"] = changed
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--case", action="append", help="run selected cases; omitted means the full campaign")
    args = parser.parse_args()
    out = args.output.resolve()
    out.mkdir(parents=True)
    compiler_dir = args.compiler_dir.resolve()
    compiler = compiler_dir / "compiler-rebuilt-2"
    qualification = json.loads((compiler_dir / "report.json").read_text())["kernel_rf"]
    suite = cases()
    if args.case:
        suite = {name: suite[name] for name in args.case}
    inputs = {Path(path) for path in (*SUBJECTS.values(), OLD_ENTRY, FIXTURE, LINKER,
                                     "compatibility/hia-kernel-rf-toolchain-lock.json",
                                     "compatibility/hia-kernel-toolchain-lock.json",
                                     "tools/hia_kernel_rf_overlay.py")}
    for module in tuple(sys.modules.values()):
        filename = getattr(module, "__file__", None)
        if filename and (path := Path(filename).resolve()).is_relative_to(ROOT):
            inputs.add(path.relative_to(ROOT))
    inputs.add(Path(__file__).resolve().relative_to(ROOT))
    identities = {str(path): sha((ROOT / path).read_bytes()) for path in sorted(inputs)}
    for path in sorted(inputs):
        target = out / "input-source" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / path).read_bytes())
        assert sha(target.read_bytes()) == identities[str(path)]
    report = {"schema": "heptakernel.native-kernel-rf-pit.v1", "status": "FAIL",
              "source_commit": run("git", "-C", ROOT, "rev-parse", "HEAD").decode().strip(),
              "compiler": validate_compiler(compiler_dir), "inputs": identities,
              "qemu": run(args.qemu, "--version").decode().splitlines()[0],
              "objects": {}, "images": {}, "cases": [],
              "scope": "single-BSP PIC IRQ0, exclusive mapped supervisor stack and eight-record owned descriptor",
              "initial_capture_stack_ownership_proved": False, "physical_hardware_qualified": False,
              "full_linux_acceptance": "HOLD", "full_campaign": not args.case}
    all_objects = []
    try:
        objects = {}
        for name, path in SUBJECTS.items():
            record = compile_object(compiler, (ROOT / path).read_bytes(), out / ("object-" + name), alias=name)
            record["source"] = path
            objects[name] = record
            all_objects.append(record)
        report["objects"]["native"] = objects
        source = (ROOT / SOURCE).read_bytes()
        refused = {"ordinary-core-profile": source.replace(b"hepta.hia.program.kernel-tlb.v1", b"hepta.hia.program.v8"),
                   "wrong-port-width": source.replace(b"command:u16", b"command:u64"),
                   "wrong-input-width": source.replace(b"isr:u64 = x86.io.in8", b"isr:u8 = x86.io.in8")}
        for effect in ("privilege", "read", "write", "trap"):
            full = "privilege,read,write,trap"
            changed = ",".join(item for item in full.split(",") if item != effect)
            refused["missing-" + effect] = source.replace(("effects(" + full + ")").encode(), ("effects(" + changed + ")").encode(), 1)
        for name, data in refused.items():
            result = subprocess.run([str(compiler)], input=data, env={"PATH": ""}, capture_output=True, timeout=40)
            (out / ("refuse-" + name + ".hepta")).write_bytes(data)
            assert result.returncode == 2 and not result.stdout and not result.stderr, name
        report["compiler_refusals"] = sorted(refused)
        controls = {}
        for name, data in mutants(source).items():
            if not any(case.get("mutant") == name for case in suite.values()):
                continue
            record = compile_object(compiler, data, out / ("control-" + name), alias="native_pic_irq0_dispatch")
            assert record["native_text_sha256"] != objects["native_pic_irq0_dispatch"]["native_text_sha256"]
            controls[name] = record
            all_objects.append(record)
        report["objects"]["controls"] = controls
        old_entry = None
        if any(case["kind"] == "old-profile" for case in suite.values()):
            old_entry = compile_object(compiler, (ROOT / OLD_ENTRY).read_bytes(),
                                       out / "object-old-profile", alias="native_kernel_rf_irq")
            preserved = qualification["old_profile_byte_identical_objects"]["x86_native_irq_entry"]
            assert old_entry["source_sha256"] == preserved["source_sha256"]
            assert old_entry["raw_object_sha256"] == preserved["elf_sha256"]
            _, rows = disassemble(Path(old_entry["object"]))
            sites = []
            for index, row in enumerate(rows):
                if row["mnemonic"] == "test" and row["operand"] == "$0xfffffffffffff528,%rdx":
                    assert rows[index + 1]["mnemonic"] == "je" and rows[index + 2]["mnemonic"] == "ud2"
                    assert int(rows[index + 1]["operand"].split()[0], 16) == rows[index + 3]["address"]
                    sites.append(rows[index + 2]["address"])
            assert len(sites) == 2
            old_entry["pre_flags_guard_offset"] = sites[0]
            old_entry["source"] = OLD_ENTRY
            report["objects"]["old_profile_entry"] = old_entry
            all_objects.append(old_entry)
        for name, case in suite.items():
            selected = dict(objects)
            if case.get("mutant"):
                selected["native_pic_irq0_dispatch"] = controls[case["mutant"]]
            if case["kind"] == "old-profile":
                selected["native_kernel_rf_irq"] = old_entry
            image = build(out, name, case, selected)
            report["images"][name] = image
            for board in ("pc", "q35"):
                observed = observe(args.qemu, out, name, board, case, image, qualification)
                report["cases"].append(observed)
                print(board + "/" + name + ": PASS", flush=True)
        assert {str(path): sha((ROOT / path).read_bytes()) for path in sorted(inputs)} == identities
        assert validate_compiler(compiler_dir) == report["compiler"]
        for record in all_objects:
            assert sha(Path(record["object"]).read_bytes()) == record["object_sha256"]
            assert sha(Path(record["raw_object"]).read_bytes()) == record["raw_object_sha256"]
        report["inputs_and_objects_revalidated_at_end"] = True
        report["status"] = "PASS"
        print(f"PASS: {len(report['cases'])} PC/Q35 external IRQ and control observations", flush=True)
    except BaseException as exc:
        report["error"] = str(exc)
        raise
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
