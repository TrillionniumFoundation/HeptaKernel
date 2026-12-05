#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Typed native PCI transaction, exact refusal/rollback and independent NIC traffic."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ipv6_support import (ROOT, CORE_SHA, QUEUE, QUEUE_NAMES, BOOT, LINKER,
    ADMIT, FINISH, REPLY, ADAPTER, sha, run, section, compile_subject,
    compile_protocol, bind_text, validate_compiler)
import test_net_ipv6_qemu as ipv6
import test_net_arp as arp
import test_net_e1000_qemu as ethernet

SOURCE = ROOT / "src/x86_e1000_pci.hepta"
OBSERVER = ROOT / "tests/fixtures/net_native_pci_observer.S"
TARGET = 0x80001800
BASE = 0xF0000000
SELECTOR = 0x8000187C


def replace(source, old, new):
    assert source.count(old) == 1, old
    return source.replace(old, new)


def compiler_refusals(compiler, directory):
    directory.mkdir()
    seed = ("hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n"
            "fn f0(port:u16,value:u16) -> (u64) effects(privilege) entry(start)\n"
            "block start(port:u16,value:u16)\n"
            "  _ = x86.io.out16(port,value)\n"
            "  observed:u64 = x86.io.in16(port)\n"
            "  ret(observed)\nend\n").encode()
    cases = {
        "ordinary-profile": seed.replace(b"hepta.hia.program.kernel-tlb.v1", b"hepta.hia.program.v8"),
        "missing-privilege": seed.replace(b"effects(privilege)", b"effects()"),
        "wrong-port-width": seed.replace(b"port:u16", b"port:u32"),
        "wrong-output-width": seed.replace(b"value:u16", b"value:u32"),
        "wrong-input-result": seed.replace(b"observed:u64", b"observed:u16"),
        "unsupported-output-width": seed.replace(b"x86.io.out16", b"x86.io.out64"),
    }
    result = []
    for name, source in cases.items():
        row = subprocess.run([str(compiler)], input=source, env={"PATH": ""},
                             capture_output=True, timeout=40)
        (directory / (name + ".hepta")).write_bytes(source)
        (directory / (name + ".stdout")).write_bytes(row.stdout)
        (directory / (name + ".stderr")).write_bytes(row.stderr)
        assert row.returncode == 2 and not row.stdout, (name, row.returncode, row.stderr)
        result.append({"case": name, "source_sha256": sha(source), "exit": row.returncode,
                       "object_bytes": len(row.stdout)})
    return result


def mutated_sources(source):
    no_disable = replace(source,
        b'  b5_disabled:u64 = call(b5_command_at,b5_zero) {"function":"write16"}\n',
        b'  b5_disabled:u64 = const() {"value":0}\n')
    no_bar = replace(source,
        b'  b6_written:u64 = call(b6_bar_at,b6_next) {"function":"write32"}\n',
        b'  b6_written:u64 = const() {"value":0}\n')
    no_enable = replace(source,
        b'  b7_written:u64 = call(b7_command_at,b7_memory_and_bus_master) {"function":"write16"}\n',
        b'  b7_written:u64 = const() {"value":0}\n')
    result = {
        "omit-disable": (no_disable, -5, "rollback"),
        "omit-bar-write": (no_bar, -5, "rollback"),
        "omit-command-enable": (no_enable, -5, "rollback"),
        "omit-memory-decode": (replace(source,
            b'b7_memory_and_bus_master:u16 = const() {"value":6}',
            b'b7_memory_and_bus_master:u16 = const() {"value":4}'), -5, "rollback"),
        "omit-bus-master": (replace(source,
            b'b7_memory_and_bus_master:u16 = const() {"value":6}',
            b'b7_memory_and_bus_master:u16 = const() {"value":2}'), -5, "rollback"),
        "ignore-if": (replace(source, b'compare.eq(b0_enabled,b0_zero)',
            b'compare.eq(b0_enabled,b0_enabled)'), 0, "detected"),
        "ignore-base": (replace(source, b'compare.eq(b1_address,b1_aperture)',
            b'compare.eq(b1_address,b1_address)'), 0, "detected"),
        "omit-selector-restore": (replace(source,
            b'  _ = x86.io.out32(b10_selector,b10_selection)\n', b''), 0, "detected"),
        "ignore-bar-readback": (replace(no_bar, b'compare.eq(b6_observed,b6_expected)',
            b'compare.eq(b6_observed,b6_observed)'), 0, "detected"),
        "ignore-command-readback": (replace(no_enable, b'compare.eq(b7_observed,b7_expected)',
            b'compare.eq(b7_observed,b7_observed)'), 0, "detected"),
        "omit-rollback-bar": (replace(no_enable,
            b'  b0_relocated:u64 = call(b0_bar_at,b0_before) {"function":"write32"}\n',
            b'  b0_relocated:u64 = const() {"value":0}\n'), -5, "detected"),
        "omit-rollback-command": (replace(no_enable,
            b'  b0_resumed:u64 = call(b0_command_at,b0_command) {"function":"write16"}\n',
            b'  b0_resumed:u64 = const() {"value":0}\n'), -5, "detected"),
    }
    return result


def inspect_native(subject, directory):
    disassembly = run(["objdump", "-d", subject["path"]]).decode()
    (directory / "pci.disassembly.txt").write_text(disassembly)
    counts = {"out16": len(re.findall(r"\bout\s+%ax,\(?%dx\)?", disassembly)),
              "out32": len(re.findall(r"\bout\s+%eax,\(?%dx\)?", disassembly)),
              "in16": len(re.findall(r"\bin\s+\(?%dx\)?,%ax", disassembly)),
              "in32": len(re.findall(r"\bin\s+\(?%dx\)?,%eax", disassembly))}
    assert counts == {"out16": 1, "out32": 6, "in16": 1, "in32": 2}, counts
    assert not re.search(r"\b(?:cli|sti|wrmsr|rdmsr)\b", disassembly)
    return {**counts, "no_cli_or_sti": True, "undefined_symbols": []}


def build_image(directory, pci, queue, protocols, adapter, *, mode, expected=0, stop=False):
    directory.mkdir(parents=True, exist_ok=False)
    boot = ethernet.BOOT if mode == "ethernet" else BOOT
    count = {"ethernet": ethernet.FRAMES, "ipv6": ipv6.FRAMES, "arp": arp.FRAMES}[mode]
    flags = ["-DHEPTAKERNEL_NATIVE_E1000_PCI", "-DNET_FRAME_COUNT=" + str(count)]
    if mode == "arp":
        flags += ["-DNET_PROTOCOL_ENTRY=net_arp_reply", "-DNET_MIN_REPLY=60"]
    if stop:
        flags += ["-DHEPTAKERNEL_NATIVE_PCI_STOP"]
    transport, observer, elf, image = (directory / name for name in
        ("transport.o", "observer.o", "guest.elf", "guest32.elf"))
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", *flags, boot, "-o", transport])
    run(["cc", "-m64", "-c", "-nostdlib", "-fno-pie", "-DNATIVE_PCI_EXPECT=" + str(expected),
         OBSERVER, "-o", observer])
    disassembly = run(["objdump", "-d", transport]).decode()
    (directory / "transport.disassembly.txt").write_text(disassembly)
    assert not re.search(r"\bout\s+%[a-z]+,\(?%dx\)?", disassembly), "assembly PCI programming remains"
    subjects = [pci, queue, *protocols]
    run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", LINKER,
         "-o", elf, transport, observer, *([adapter] if adapter is not None else []),
         *(subject["path"] for subject in subjects)])
    assert not run(["nm", "-u", elf]).strip()
    run(["objcopy", "-O", "elf32-i386", elf, image])
    assert section(elf, directory / "elf.text") == section(image, directory / "image.text")
    return image, {"image_sha256": sha(image.read_bytes()), "elf_sha256": sha(elf.read_bytes()),
                   "transport_object_sha256": sha(transport.read_bytes()),
                   "observer_object_sha256": sha(observer.read_bytes()),
                   "transport_has_no_dx_output": True,
                   "native_text": bind_text(elf, subjects, directory)}


def observe(path, expected):
    raw = path.read_bytes()
    assert raw[:4] == b"PCI1" and (len(raw) - 4) % 584 == 0, (len(raw), raw[:20])
    fixed = [(TARGET, BASE, -16, 1), (0x80002000, BASE, -22, 0),
             (TARGET, 0xE0000000, -22, 0), (TARGET, BASE + 1, -22, 0),
             (0x180001800, BASE, -22, 0), (TARGET, 0x1F0000000, -22, 0),
             (0, BASE, -22, 0), (TARGET, 0, -22, 0), (TARGET, BASE, expected, 0)]
    if expected == 0:
        fixed.append((TARGET, BASE, 0, 0))
    rows = []
    previous = None
    for offset in range(4, len(raw), 584):
        record = raw[offset:offset + 584]
        ident, wanted, actual, target, base, before_flags, after_flags, before_cf8, after_cf8 = \
            struct.unpack_from("<I4xqqQQQQII", record)
        before, after = record[64:320], record[320:576]
        verdict, enabled = struct.unpack_from("<II", record, 576)
        assert ident == len(rows) + 1 <= len(fixed)
        assert (target, base, wanted, enabled) == fixed[ident - 1]
        assert before_flags & 512 == enabled * 512
        assert before_cf8 == SELECTOR
        if previous is not None:
            assert before == previous, "state changed between observed calls"
        previous = after
        permitted = bytearray(before)
        if wanted == 0:
            struct.pack_into("<H", permitted, 4, 6)
            struct.pack_into("<I", permitted, 16, BASE)
        errors = []
        if actual != wanted:
            errors.append("return-code")
        if (before_flags ^ after_flags) & 512:
            errors.append("IF-changed")
        if before_cf8 != after_cf8:
            errors.append("selector-changed")
        if after != permitted:
            errors.append("configuration-footprint")
        assert verdict == bool(errors), (ident, verdict, errors)
        rows.append({"call": ident, "target": target, "base": base,
                     "expected_result": wanted, "actual_result": actual,
                     "flags_before": before_flags, "flags_after": after_flags,
                     "selector_before": before_cf8, "selector_after": after_cf8,
                     "configuration_before_hex": before.hex(), "configuration_after_hex": after.hex(),
                     "expected_after_sha256": sha(permitted), "actual_after_sha256": sha(after),
                     "mismatches": errors})
    assert rows
    return {"raw_sha256": sha(raw), "expected_calls": len(fixed), "calls": rows,
            "mismatches": sum(bool(row["mismatches"]) for row in rows)}


def wire_traffic(rng):
    return [("valid", ethernet.packet(rng, index)) for index in range(ethernet.FRAMES)]


def wire_oracle(frame, capacity):
    assert capacity >= len(frame)
    return len(frame), ethernet.response(frame)


def run_case(qemu, image, machine, mode, *, expected=0, kind="traffic", model="e1000", address=3):
    receipt = image.parent / (machine + ".pci.bin")
    factories = {"ethernet": (wire_traffic, wire_oracle, ethernet.FRAMES, ethernet.FRAMES),
                 "ipv6": (ipv6.traffic, ipv6.oracle, ipv6.FRAMES, ipv6.PAIRS + 1),
                 "arp": (arp.traffic, arp.oracle, arp.FRAMES, arp.PAIRS + 1)}
    traffic, oracle, received, replied = factories[mode]
    row = ipv6.run_peer(qemu, image, machine, image.parent, traffic_factory=traffic,
        response_oracle=oracle, device_model=model, device_address=address,
        extra_args=("-chardev", "file,id=pci-observer,path=" + str(receipt),
                    "-device", "isa-debugcon,iobase=0xea,chardev=pci-observer"))
    assert not row["timed_out"], "timeouts are failures"
    row["pci"] = observe(receipt, expected)
    (image.parent / (machine + ".observation.json")).write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")
    calls = row["pci"]["calls"]
    device_id = struct.unpack_from("<I", bytes.fromhex(calls[0]["configuration_before_hex"]))[0]
    assert device_id == (0xFFFFFFFF if address != 3 else 0x100E8086 if model == "e1000" else 0x813910EC)
    if kind == "detected":
        assert row["exit"] == 35 and row["pci"]["mismatches"] >= 1, row
        assert len(calls) <= row["pci"]["expected_calls"]
    else:
        assert row["exit"] == 33 and row["pci"]["mismatches"] == 0, row
        assert len(calls) == row["pci"]["expected_calls"]
    if kind == "traffic":
        assert row["fully_sent_frames"] == row["completed_RX_frames"] == received
        assert row["received_frames"] == row["matching_frames"] == replied
        assert row["seed_after_guest_ready"] is not None
        assert row["serial"][9:] == ("R" + "." * received + "P" if mode == "ethernet"
                                      else "R." + "d." * ((received - 1) // 2) + "P")
    else:
        assert row["fully_sent_frames"] == row["received_frames"] == 0
        assert row["seed_after_guest_ready"] is None
        if kind == "rollback":
            before = bytes.fromhex(calls[-1]["configuration_before_hex"])
            assert struct.unpack_from("<I", before, 16)[0] != BASE
            assert struct.unpack_from("<H", before, 4)[0] != 0
    assert row["truncated_wire_bytes"] == 0
    row["status"] = "PASS"
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", required=True, type=Path)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--qemu", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    out, core, compiler_dir = args.output.resolve(), args.core_compiler.resolve(), args.compiler_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    compiler = compiler_dir / "compiler-rebuilt-2"
    paths = (SOURCE, OBSERVER, QUEUE, BOOT, LINKER, ADMIT, FINISH, REPLY, ADAPTER,
        ROOT / "src/net_e1000_queue.hepta", ROOT / "src/net_ethernet_arp.hepta", ethernet.ECHO,
        ethernet.BOOT, ROOT / "tests/net_ipv6_support.py", ROOT / "tests/test_net_ipv6_qemu.py",
        ROOT / "tests/test_net_e1000_qemu.py", ROOT / "tests/test_net_arp.py",
        ROOT / "tests/net_arp_support.py", ROOT / "tools/bootstrap_hia_kernel.py",
        ROOT / "compatibility/hia-kernel-toolchain-lock.json", ROOT / "tools/net_native_pci.mk",
        Path(__file__).resolve())
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {"schema": "heptakernel.native-e1000-pci.v1", "status": "FAIL",
              "full_linux_acceptance": "HOLD", "source_sha256": identities,
              "core_compiler_sha256": CORE_SHA, "device_cases": []}
    try:
        report["kernel_compiler"] = validate_compiler(compiler_dir)
        report["kernel_compiler_sha256"] = sha(compiler.read_bytes())
        report["qemu"] = run([args.qemu, "--version"]).decode().splitlines()[0]
        report["compiler_refusals"] = compiler_refusals(compiler, out / "compiler-refusals")
        original = SOURCE.read_bytes()
        pci = compile_subject(compiler, original, out / "pci", {"f0": "native_e1000_pci"})
        report["instruction_widths"] = inspect_native(pci, out)
        queue = compile_subject(compiler, QUEUE.read_bytes(), out / "queue", QUEUE_NAMES)
        arp_subject = compile_subject(core, (ROOT / "src/net_ethernet_arp.hepta").read_bytes(),
                                      out / "arp", {"f0": "net_arp_reply"})
        protocol, adapter = compile_protocol(core, out / "ipv6")
        ether_queue = compile_subject(compiler, (ROOT / "src/net_e1000_queue.hepta").read_bytes(),
            out / "ether-queue", {"f0": "net_init", "f1": "net_poll", "f2": "net_submit", "f3": "net_recycle"})
        echo = compile_subject(core, ethernet.ECHO.read_bytes(), out / "ether-echo", {"f0": "net_echo"})
        cases = [("native-ethernet", pci, "ethernet", ether_queue, [echo], None, 0, "traffic", "e1000", 3),
                 ("native-ipv6", pci, "ipv6", queue, protocol, adapter, 0, "traffic", "e1000", 3),
                 ("native-arp", pci, "arp", queue, [arp_subject], None, 0, "traffic", "e1000", 3)]
        if not args.smoke:
            cases += [("wrong-device", pci, "arp", queue, [arp_subject], None, -19, "refusal", "rtl8139", 3),
                      ("absent-device", pci, "arp", queue, [arp_subject], None, -19, "refusal", "e1000", 4)]
            for name, (source, expected, kind) in mutated_sources(original).items():
                mutant = compile_subject(compiler, source, out / (name + "-subject"), {"f0": "native_e1000_pci"})
                cases.append((name, mutant, "arp", queue, [arp_subject], None, expected, kind, "e1000", 3))
        for name, subject, mode, q, subjects, view, expected, kind, model, address in cases:
            image, binding = build_image(out / (name + "-image"), subject, q, subjects, view,
                                         mode=mode, expected=expected, stop=kind != "traffic")
            for machine in ("pc", "q35"):
                row = {"case": name, "mode": mode, "kind": kind, **binding, "status": "FAIL"}
                report["device_cases"].append(row)
                row.update(run_case(args.qemu, image, machine, mode, expected=expected,
                                    kind=kind, model=model, address=address))
                assert sha(image.read_bytes()) == binding["image_sha256"]
                print(name, machine, "PASS", flush=True)
        for path, digest in identities.items():
            assert sha((ROOT / path).read_bytes()) == digest, path
        assert sha(core.read_bytes()) == CORE_SHA
        assert sha(compiler.read_bytes()) == report["kernel_compiler_sha256"]
        report["summary"] = {"device_executions": len(report["device_cases"]),
            "observed_native_calls": sum(len(row["pci"]["calls"]) for row in report["device_cases"]),
            "externally_sent_frames": sum(row["fully_sent_frames"] for row in report["device_cases"]),
            "externally_matched_replies": sum(row["matching_frames"] for row in report["device_cases"]),
            "compiler_refusals": len(report["compiler_refusals"])}
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"status": report["status"], **report["summary"]}))


if __name__ == "__main__":
    main()
