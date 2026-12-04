#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute typed native HIA IRQ0 EOI in the existing PIT/CPL3/CR3 guests.

The older hardware observers still own ISR readback, task/GPR comparisons,
private-leaf checks and rejection markers. Both missing and wrong-IRQ native
EOI subjects must fail those observers. There is no assembly EOI fallback in
any image built by this runner.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.bootstrap_hia_kernel import validate_compiler
import test_guest_pit_irq as irq
import test_guest_pit_cpl3 as cpl3
import test_guest_pit_cr3 as cr3

SOURCE = ROOT / "src/x86_pic_irq0_eoi.hepta"
PIC_SOURCE = ROOT / "src/x86_pic_init.hepta"
PIT_SOURCE = ROOT / "src/x86_pit_channel0_arm.hepta"
IDT_SOURCE = ROOT / "src/x86_idt_activate.hepta"
TSS_SOURCE = ROOT / "src/x86_tss_activate.hepta"
CR3_SOURCE = ROOT / "src/x86_cr3_switch.hepta"
COMMON = ["kernel", "e820-boot", "arena-boot", "owner-boot", "reservation-boot",
          "pte-boot", "pt-commit-boot", "pf-gate-boot", "idt-gate-boot",
          "user-gdt-boot", "tss-gdt-boot", "tss-state-boot"]
USER = ["pde-2m-boot", "upper-user-boot", "x86-iret-user-admit"]
FLAGS = {
    "no-eoi": "HEPTAKERNEL_TEST_PIT_DROP_EOI",
    "no-wake": "HEPTAKERNEL_TEST_PIT_DROP_WAKE",
    "lost-gpr": "HEPTAKERNEL_TEST_PC3_LOST_GPR",
    "restart-a": "HEPTAKERNEL_TEST_PC3_RESTART_A",
    "bad-frame": "HEPTAKERNEL_TEST_PC3_BAD_FRAME",
    "skip-root": "HEPTAKERNEL_TEST_PC3_SKIP_ROOT",
    "shared-leaf": "HEPTAKERNEL_TEST_PC3_SHARED_LEAF",
    "bad-root": "HEPTAKERNEL_TEST_PC3_BAD_ROOT",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, **kwargs):
    return subprocess.run([str(x) for x in args], check=True,
                          capture_output=True, timeout=40, **kwargs).stdout


def text(path, output):
    before = path.read_bytes()
    run(["objcopy", "-O", "binary", "--only-section=.text", path, output])
    assert path.read_bytes() == before, "object text extraction changed input"
    return output.read_bytes()


def symbol(path, name):
    rows = [x.split() for x in run(["nm", path]).decode().splitlines()
            if x.split()[-1:] == [name]]
    assert len(rows) == 1, (path, name)
    return int(rows[0][0], 16)


def compile_subject(compiler, source, directory, exported="native_pic_irq0_eoi"):
    directory.mkdir()
    (directory / "source.hepta").write_bytes(source)
    first = run([compiler], input=source, env={"PATH": ""})
    assert first == run([compiler], input=source, env={"PATH": ""})
    raw, linked = directory / "subject.o", directory / "subject-link.o"
    raw.write_bytes(first)
    assert not run(["nm", "-u", raw]).strip()
    machine = text(raw, directory / "subject.text")
    run(["objcopy", "--redefine-sym", "f0=" + exported, raw, linked])
    assert text(linked, directory / "subject-link.text") == machine
    assert raw.read_bytes() == first
    return linked, machine, {"source_sha256": sha(source), "object_sha256": sha(first),
                             "text_sha256": sha(machine), "empty_PATH_reproducible": True}


def nop_instruction_subject(original, directory, exported, instruction):
    """Controlled negative artifact: replace one native instruction with NOPs."""
    original_object, original_text, identity = original
    raw = (original_object.parent / "subject.o").read_bytes()
    assert original_text.count(instruction) == 1
    assert raw.count(original_text) == 1
    offset = original_text.index(instruction)
    replacement = b"\x90" * len(instruction)
    mutant_text = original_text[:offset] + replacement + original_text[offset + len(instruction):]
    position = raw.index(original_text)
    mutant = raw[:position] + mutant_text + raw[position + len(original_text):]
    assert len(mutant) == len(raw) and mutant != raw
    directory.mkdir()
    raw_path, linked = directory / "subject.o", directory / "subject-link.o"
    raw_path.write_bytes(mutant)
    run(["objcopy", "--redefine-sym", "f0=" + exported, raw_path, linked])
    assert not run(["nm", "-u", linked]).strip()
    assert text(raw_path, directory / "subject.text") == mutant_text
    assert text(linked, directory / "subject-link.text") == mutant_text
    assert raw_path.read_bytes() == mutant
    assert (original_object.parent / "subject.o").read_bytes() == raw
    return linked, mutant_text, {
        "source_sha256": identity["source_sha256"],
        "object_sha256": sha(mutant), "text_sha256": sha(mutant_text),
        "artifact_producer": "controlled-machine-code-mutation",
        "original_object_sha256": identity["object_sha256"],
        "original_text_sha256": identity["text_sha256"],
        "mutation": {"text_offset": offset, "before_hex": instruction.hex(),
                     "after_hex": replacement.hex()}}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compiler-dir", type=Path, required=True)
    ap.add_argument("--legacy-compiler", required=True)
    ap.add_argument("--qemu", required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--native-init", action="store_true",
                    help="also execute typed native HIA PIC and PIT initialization")
    ap.add_argument("--native-idt", action="store_true",
                    help="also activate the HIA-built IDT through native LIDT")
    ap.add_argument("--native-tss", action="store_true",
                    help="also activate the HIA-built TSS through native LTR")
    ap.add_argument("--native-cr3", action="store_true",
                    help="also perform actual private-root switching through native CR3 writes")
    a = ap.parse_args()
    if a.native_idt and not a.native_init:
        ap.error("--native-idt requires --native-init")
    if a.native_tss and not a.native_idt:
        ap.error("--native-tss requires --native-idt")
    if a.native_cr3 and not a.native_tss:
        ap.error("--native-cr3 requires --native-tss")
    out = a.output.resolve()
    out.mkdir(parents=True)
    compiler_dir = a.compiler_dir.resolve()
    compiler = compiler_dir / "compiler-rebuilt-2"
    legacy_compiler = Path(shutil.which(a.legacy_compiler) or a.legacy_compiler).resolve()
    source = SOURCE.read_bytes()
    report = {"schema": "heptakernel.native-pic-eoi.v1", "status": "FAIL",
              "compiler": validate_compiler(compiler_dir), "subjects": {}, "cases": [],
              "qemu": run([a.qemu, "--version"]).decode().splitlines()[0],
              "observer_sources": {name: sha((ROOT / name).read_bytes()) for name in (
                  "arch/x86_64/boot.S", "arch/x86_64/guest_pit_irq.inc",
                  "arch/x86_64/guest_pit_cpl3.inc", "arch/x86_64/native_pic_eoi.inc",
                  "arch/x86_64/linker.ld", "tests/test_guest_native_pic_eoi.py",
                  "tests/test_guest_pit_irq.py", "tests/test_guest_pit_cpl3.py",
                  "tests/test_guest_pit_cr3.py")},
              "legacy_prerequisite_objects": {name: sha((ROOT / "build" / (name + ".o")).read_bytes())
                  for name in COMMON + USER + ["guest-pit-dispatch-ok-src",
                                               "guest-pit-dispatch-wrong-order-src", "cr3-boot"]},
              "full_linux_acceptance": "HOLD", "all_privileged_bridges_removed": False,
              "native_pic_pit_initialization": a.native_init,
              "native_idt_activation": a.native_idt,
              "native_tss_activation": a.native_tss,
              "native_cr3_switch": a.native_cr3}
    try:
        core_lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_text())
        assert sha(legacy_compiler.read_bytes()) == core_lock["compiler_sha256"]
        rejected = subprocess.run([str(legacy_compiler)], input=source,
                                  capture_output=True, timeout=10, env={"PATH": ""})
        assert rejected.returncode == 2 and not rejected.stdout and not rejected.stderr
        report["ordinary_core_profile_refused_privileged_source"] = True
        report["ordinary_core_compiler_sha256"] = core_lock["compiler_sha256"]
        for name, malformed in {
            "missing-privilege": source.replace(b"effects(privilege)", b"effects()"),
            "legacy-profile": source.replace(b"hepta.hia.program.kernel-tlb.v1", b"hepta.hia.program.v8"),
            "wrong-port-width": source.replace(b"port:u16", b"port:u64"),
            "wrong-byte-width": source.replace(b"irq0_specific_eoi:u8", b"irq0_specific_eoi:u64"),
        }.items():
            r = subprocess.run([str(compiler)], input=malformed, capture_output=True,
                               timeout=10, env={"PATH": ""})
            assert r.returncode == 2 and not r.stdout and not r.stderr, name
        report["typed_profile_refusals"] = 4
        subjects = {
            "native": source,
            "missing-eoi": source.replace(b"  _ = x86.io.out8(port,irq0_specific_eoi)\n", b""),
            "wrong-irq": source.replace(b'{"value":96}', b'{"value":97}'),
        }
        compiled = {}
        for name, subject in subjects.items():
            obj, machine, receipt = compile_subject(compiler, subject, out / name)
            compiled[name] = (obj, machine)
            report["subjects"][name] = receipt
        cases = [(kind, case, expected, marker, "native")
                 for kind, base in (("irq", irq.CASES), ("cpl3", cpl3.CASES), ("cr3", cr3.CASES))
                 for case, expected, marker in base]
        for mutant in ("missing-eoi", "wrong-irq"):
            cases.extend([
                ("irq", "mutant-" + mutant, 55, irq.CASES[1][2], mutant),
                ("cpl3", "mutant-" + mutant, 55, b"HIA PIT CPL3 HARDWARE FRAME REFUSED", mutant),
            ])
        setup = {}
        setup_flags = {}
        setup_sources = {}
        if a.native_init:
            pic_source, pit_source = PIC_SOURCE.read_bytes(), PIT_SOURCE.read_bytes()
            setup_sources = {str(PIC_SOURCE.relative_to(ROOT)): pic_source,
                             str(PIT_SOURCE.relative_to(ROOT)): pit_source}
            report["setup_subjects"] = {}
            report["observer_sources"]["arch/x86_64/native_pic_pit.inc"] = sha(
                (ROOT / "arch/x86_64/native_pic_pit.inc").read_bytes())
            for label, subject in (("pic", pic_source), ("pit", pit_source)):
                refused = {
                    "ordinary-compiler": (legacy_compiler, subject),
                    "missing-privilege": (compiler, subject.replace(b"privilege,", b"").replace(
                        b"effects(privilege)", b"effects()")),
                    "wrong-port-width": (compiler, subject.replace(b":u16 = const()", b":u64 = const()")),
                }
                for reason, (producer, malformed) in refused.items():
                    r = subprocess.run([str(producer)], input=malformed, capture_output=True,
                                       timeout=10, env={"PATH": ""})
                    assert r.returncode == 2 and not r.stdout and not r.stderr, (label, reason)
            report["setup_profile_refusals"] = 6
            variants = {"native": (pic_source, pit_source)}
            variants["pic-no-writes"] = (re.sub(rb"^  _ = x86.io.out8[^\n]*\n", b"", pic_source,
                                                flags=re.M), pit_source)
            variants["pic-wrong-master-mask"] = (pic_source.replace(b'{"value":254}', b'{"value":252}'), pit_source)
            variants["pic-wrong-slave-mask"] = (pic_source.replace(b'{"value":255}', b'{"value":254}'), pit_source)
            variants["pit-no-writes"] = (pic_source, re.sub(rb"^  _ = x86.io.out8[^\n]*\n", b"", pit_source,
                                                          flags=re.M))
            variants["pit-wrong-mode"] = (pic_source, pit_source.replace(b'{"value":48}', b'{"value":54}'))
            variants["pit-missing-high"] = (pic_source, pit_source.replace(b"  _ = x86.io.out8(data,high)\n", b""))
            variants["pit-reversed-bytes"] = (pic_source, pit_source.replace(
                b"  _ = x86.io.out8(data,low)\n  _ = x86.io.out8(data,high)\n",
                b"  _ = x86.io.out8(data,high)\n  _ = x86.io.out8(data,low)\n"))
            for label in list(variants)[1:]:
                assert variants[label] != variants["native"], label
                cases.append(("irq", label, 59, b"HIA NATIVE PIC/PIT SETUP REFUSED", "native"))
            for name, flag in (("pic-if", "HEPTAKERNEL_TEST_NATIVE_PIC_IF"),
                               ("pit-if", "HEPTAKERNEL_TEST_NATIVE_PIT_IF"),
                               ("pit-zero", "HEPTAKERNEL_TEST_NATIVE_PIT_ZERO")):
                setup_flags[name] = setup_flags[name + "-bypass"] = flag
                variants[name] = variants["native"]
                if name == "pic-if":
                    variants[name + "-bypass"] = (pic_source.replace(
                        b"quiescent:bool = compare.eq(enabled,zero)",
                        b"quiescent:bool = compare.eq(zero,zero)"), pit_source)
                elif name == "pit-if":
                    variants[name + "-bypass"] = (pic_source, pit_source.replace(
                        b"quiescent:bool = compare.eq(enabled,zero)",
                        b"quiescent:bool = compare.eq(zero,zero)"))
                else:
                    variants[name + "-bypass"] = (pic_source, pit_source.replace(
                        b"valid:bool = compare.ne(count,z)", b"valid:bool = compare.eq(count,count)"))
                assert variants[name + "-bypass"] != variants["native"]
                cases.append(("irq", name, 61, b"HIA NATIVE PIC/PIT INPUT REFUSAL PASS", "native"))
                cases.append(("irq", name + "-bypass", 59, b"HIA NATIVE PIC/PIT SETUP REFUSED", "native"))
            cache = {}
            for name, (pic, pit) in variants.items():
                setup[name] = []
                report["setup_subjects"][name] = {}
                for label, subject, exported in (("pic", pic, "native_pic_init"),
                                                  ("pit", pit, "native_pit_channel0_arm")):
                    key = (label, sha(subject))
                    if key not in cache:
                        cache[key] = compile_subject(compiler, subject,
                                                     out / ("setup-" + name + "-" + label), exported)
                    obj, machine, identity = cache[key]
                    setup[name].append((exported, obj, machine))
                    report["setup_subjects"][name][label] = identity
        idt_objects = {}
        if a.native_idt:
            idt_source = IDT_SOURCE.read_bytes()
            setup_sources[str(IDT_SOURCE.relative_to(ROOT))] = idt_source
            report["observer_sources"]["arch/x86_64/native_idt_load.inc"] = sha(
                (ROOT / "arch/x86_64/native_idt_load.inc").read_bytes())
            report["idt_subjects"] = {}
            for label, producer, subject in (
                ("ordinary-compiler", legacy_compiler, idt_source),
                ("missing-privilege", compiler, idt_source.replace(b"privilege,", b"")),
                ("missing-read", compiler, idt_source.replace(b",read,", b",")),
                ("missing-trap", compiler, idt_source.replace(b",trap)", b")")),
                ("wrong-address-type", compiler, idt_source.replace(b"pointer:u64", b"pointer:u32")),
            ):
                r = subprocess.run([str(producer)], input=subject, capture_output=True,
                                   timeout=10, env={"PATH": ""})
                assert r.returncode == 2 and not r.stdout and not r.stderr, label
            report["idt_profile_refusals"] = 5
            load_line = b"  _ = x86.idtr.load(pointer)\n"
            assert idt_source.count(load_line) == 1
            idt_variants = {"native": idt_source,
                            "idt-no-load": idt_source.replace(load_line, b""),
                            "idt-if-bypass": idt_source.replace(
                                b"quiescent:bool = compare.eq(enabled,zero)",
                                b"quiescent:bool = compare.eq(zero,zero)")}
            for name, offset in (("idt-wrong-base", 16), ("idt-wrong-limit", 32)):
                replacement = (f'  offset:u64 = const() {{"value":{offset}}}\n'
                               '  shifted:u64 = int.add.wrap(pointer,offset)\n'
                               '  _ = x86.idtr.load(shifted)\n').encode()
                idt_variants[name] = idt_source.replace(load_line, replacement)
            for name, subject in idt_variants.items():
                if name != "native":
                    assert subject != idt_source
                obj, machine, identity = compile_subject(compiler, subject,
                    out / ("idt-" + name), "native_idt_activate")
                idt_objects[name] = ("native_idt_activate", obj, machine)
                report["idt_subjects"][name] = identity
            for name in ("idt-no-load", "idt-wrong-base", "idt-wrong-limit", "idt-if-bypass"):
                cases.append(("irq", name, 63, b"HIA NATIVE IDT ACTIVATION REFUSED", "native"))
            setup_flags["idt-if-bypass"] = "HEPTAKERNEL_TEST_NATIVE_IDT_IF"
            for name, flag in (("idt-if", "HEPTAKERNEL_TEST_NATIVE_IDT_IF"),
                               ("idt-unaligned", "HEPTAKERNEL_TEST_NATIVE_IDT_UNALIGNED"),
                               ("idt-null", "HEPTAKERNEL_TEST_NATIVE_IDT_NULL"),
                               ("idt-high", "HEPTAKERNEL_TEST_NATIVE_IDT_HIGH")):
                setup_flags[name] = flag
                cases.append(("irq", name, 65, b"HIA NATIVE IDT INPUT REFUSAL PASS", "native"))
        tss_objects = {}
        if a.native_tss:
            tss_source = TSS_SOURCE.read_bytes()
            setup_sources[str(TSS_SOURCE.relative_to(ROOT))] = tss_source
            report["observer_sources"]["arch/x86_64/native_tss_load.inc"] = sha(
                (ROOT / "arch/x86_64/native_tss_load.inc").read_bytes())
            report["tss_subjects"] = {}
            for label, producer, subject in (
                ("ordinary-compiler", legacy_compiler, tss_source),
                ("missing-privilege", compiler, tss_source.replace(b"privilege,", b"")),
                ("missing-trap", compiler, tss_source.replace(b",trap)", b")")),
                ("wrong-selector-type", compiler, tss_source.replace(b"accepted:u16", b"accepted:u64")),
            ):
                r = subprocess.run([str(producer)], input=subject, capture_output=True,
                                   timeout=10, env={"PATH": ""})
                assert r.returncode == 2 and not r.stdout and not r.stderr, label
            report["tss_profile_refusals"] = 4
            tss_variants = {"native": tss_source,
                            "tss-if-bypass": tss_source.replace(
                                b"quiescent:bool = compare.eq(enabled,zero)",
                                b"quiescent:bool = compare.eq(zero,zero)")}
            normal_tss = None
            for name, subject in tss_variants.items():
                if name != "native":
                    assert subject != tss_source
                compiled_tss = compile_subject(compiler, subject,
                    out / ("tss-" + name), "native_tss_activate")
                obj, machine, identity = compiled_tss
                tss_objects[name] = ("native_tss_activate", obj, machine)
                report["tss_subjects"][name] = identity
                if name == "native":
                    normal_tss = compiled_tss
            assert normal_tss is not None
            obj, machine, identity = nop_instruction_subject(normal_tss, out / "tss-ltr-nops",
                "native_tss_activate", bytes.fromhex("0f00d8"))
            tss_objects["tss-ltr-nops"] = ("native_tss_activate", obj, machine)
            report["tss_subjects"]["tss-ltr-nops"] = identity
            for name in ("tss-ltr-nops", "tss-if-bypass"):
                cases.append(("irq", name, 67, b"HIA NATIVE TSS ACTIVATION REFUSED", "native"))
            setup_flags["tss-if-bypass"] = "HEPTAKERNEL_TEST_NATIVE_TSS_IF"
            for name, flag in (("tss-if", "HEPTAKERNEL_TEST_NATIVE_TSS_IF"),
                               ("tss-selector", "HEPTAKERNEL_TEST_NATIVE_TSS_SELECTOR"),
                               ("tss-null", "HEPTAKERNEL_TEST_NATIVE_TSS_NULL"),
                               ("tss-ldt", "HEPTAKERNEL_TEST_NATIVE_TSS_LDT"),
                               ("tss-repeat", "HEPTAKERNEL_TEST_NATIVE_TSS_REPEAT")):
                setup_flags[name] = flag
                cases.append(("irq", name, 69, b"HIA NATIVE TSS INPUT REFUSAL PASS", "native"))
        cr3_objects = {}
        if a.native_cr3:
            cr3_source = CR3_SOURCE.read_bytes()
            setup_sources[str(CR3_SOURCE.relative_to(ROOT))] = cr3_source
            report["observer_sources"]["arch/x86_64/native_cr3_switch.inc"] = sha(
                (ROOT / "arch/x86_64/native_cr3_switch.inc").read_bytes())
            report["cr3_subjects"] = {}
            for label, producer, subject in (
                ("ordinary-compiler", legacy_compiler, cr3_source),
                ("missing-privilege", compiler, cr3_source.replace(b"privilege,", b"")),
                ("missing-trap", compiler, cr3_source.replace(b",trap)", b")")),
                ("wrong-root-type", compiler, cr3_source.replace(b"accepted:u64", b"accepted:u32")),
            ):
                r = subprocess.run([str(producer)], input=subject, capture_output=True,
                                   timeout=10, env={"PATH": ""})
                assert r.returncode == 2 and not r.stdout and not r.stderr, label
            report["cr3_profile_refusals"] = 4
            cr3_variants = {"native": cr3_source,
                           "cr3-if-bypass": cr3_source.replace(
                               b"quiescent:bool = compare.eq(enabled,zero)",
                               b"quiescent:bool = compare.eq(zero,zero)"),
                           "cr3-old-bypass": cr3_source.replace(
                               b"matches:bool = compare.eq(current,prior)",
                               b"matches:bool = compare.eq(current,current)")}
            normal_cr3 = None
            for name, subject in cr3_variants.items():
                if name != "native":
                    assert subject != cr3_source
                compiled_cr3 = compile_subject(compiler, subject,
                    out / ("cr3-subject-" + name), "native_cr3_switch")
                obj, machine, identity = compiled_cr3
                assert machine.count(bytes.fromhex("0f22d8")) == 1
                cr3_objects[name] = ("native_cr3_switch", obj, machine)
                report["cr3_subjects"][name] = identity
                if name == "native":
                    normal_cr3 = compiled_cr3
            assert normal_cr3 is not None
            obj, machine, identity = nop_instruction_subject(normal_cr3, out / "cr3-subject-write-nops",
                "native_cr3_switch", bytes.fromhex("0f22d8"))
            cr3_objects["cr3-write-nops"] = ("native_cr3_switch", obj, machine)
            report["cr3_subjects"]["cr3-write-nops"] = identity
            for name in ("cr3-write-nops", "cr3-if-bypass", "cr3-old-bypass"):
                cases.append(("cr3", name, 71, b"HIA NATIVE CR3 SWITCH REFUSED", "native"))
            setup_flags["cr3-if-bypass"] = "HEPTAKERNEL_TEST_NATIVE_CR3_IF"
            setup_flags["cr3-old-bypass"] = "HEPTAKERNEL_TEST_NATIVE_CR3_OLD_FLAGS"
            for name, flag in (("cr3-if", "HEPTAKERNEL_TEST_NATIVE_CR3_IF"),
                               ("cr3-stale", "HEPTAKERNEL_TEST_NATIVE_CR3_STALE"),
                               ("cr3-old-flags", "HEPTAKERNEL_TEST_NATIVE_CR3_OLD_FLAGS"),
                               ("cr3-null", "HEPTAKERNEL_TEST_NATIVE_CR3_NULL"),
                               ("cr3-unaligned", "HEPTAKERNEL_TEST_NATIVE_CR3_UNALIGNED"),
                               ("cr3-high", "HEPTAKERNEL_TEST_NATIVE_CR3_HIGH"),
                               ("cr3-width-low", "HEPTAKERNEL_TEST_NATIVE_CR3_WIDTH_LOW"),
                               ("cr3-width-high", "HEPTAKERNEL_TEST_NATIVE_CR3_WIDTH_HIGH")):
                setup_flags[name] = flag
                cases.append(("cr3", name, 73, b"HIA NATIVE CR3 INPUT REFUSAL PASS", "native"))
        for kind, case, expected, marker, subject_name in cases:
            directory = out / (kind + "-" + case)
            directory.mkdir()
            flags = ["-DHEPTAKERNEL_NATIVE_PIC_EOI=1"]
            if a.native_init:
                flags.append("-DHEPTAKERNEL_NATIVE_PIC_PIT_INIT=1")
            if a.native_idt:
                flags.append("-DHEPTAKERNEL_NATIVE_IDT_LOAD=1")
            if a.native_tss:
                flags.append("-DHEPTAKERNEL_NATIVE_TSS_LOAD=1")
            if a.native_cr3 and kind == "cr3":
                flags.append("-DHEPTAKERNEL_NATIVE_CR3_SWITCH=1")
            if case in setup_flags:
                flags.append("-D" + setup_flags[case] + "=1")
            names = list(COMMON)
            if kind == "irq":
                flags.append("-DHEPTAKERNEL_TEST_PIT_IRQ=1")
            else:
                flags += ["-DHEPTAKERNEL_TEST_RSP0_RING3=1", "-DHEPTAKERNEL_TEST_PIT_CPL3=1"]
                names += USER + ["guest-pit-dispatch-wrong-order-src" if case == "wrong-order"
                                 else "guest-pit-dispatch-ok-src"]
            if kind == "cr3":
                flags.append("-DHEPTAKERNEL_TEST_PIT_CR3=1")
                names.append("cr3-boot")
            if case in FLAGS:
                flags.append("-D" + FLAGS[case] + "=1")
            boot, guest, image = (directory / n for n in ("boot.o", "guest.elf", "guest32.elf"))
            run(["cc", "-c", "-m64", "-nostdlib", "-fno-pie", *flags,
                 "-o", boot, ROOT / "arch/x86_64/boot.S"], cwd=ROOT)
            obj, machine = compiled[subject_name]
            setup_objects = list(setup.get(case, setup.get("native", [])))
            if a.native_idt:
                setup_objects.append(idt_objects.get(case, idt_objects["native"]))
            if a.native_tss:
                setup_objects.append(tss_objects.get(case, tss_objects["native"]))
            if a.native_cr3 and kind == "cr3":
                setup_objects.append(cr3_objects.get(case, cr3_objects["native"]))
            run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                 "-T", ROOT / "arch/x86_64/linker.ld", "-o", guest, boot,
                 *(ROOT / "build" / (n + ".o") for n in names), obj,
                 *(path for _, path, _ in setup_objects)])
            assert not run(["nm", "-u", guest]).strip()
            run(["objcopy", "-O", "elf32-i386", guest, image])
            raw_text = text(guest, directory / "guest.text")
            assert text(image, directory / "guest32.text") == raw_text
            row = next(x.split() for x in run(["objdump", "-h", guest]).decode().splitlines()
                       if len(x.split()) >= 6 and x.split()[1] == ".text")
            offset = symbol(guest, "native_pic_irq0_eoi") - int(row[3], 16) - symbol(obj, "native_pic_irq0_eoi")
            assert raw_text[offset:offset + len(machine)] == machine
            for exported, setup_obj, setup_text in setup_objects:
                start = symbol(guest, exported) - int(row[3], 16) - symbol(setup_obj, exported)
                assert raw_text[start:start + len(setup_text)] == setup_text
            assembly = run(["objdump", "-d", guest]).decode()
            direct_calls = len(re.findall(r"\bcall\s+[^\n]*<guest_native_pic_eoi64>", assembly))
            assert direct_calls == (0 if case == "no-eoi" else 1), (kind, case, direct_calls)
            if a.native_init:
                assert re.search(r"\bcall\s+[^\n]*<native_pic_init>", assembly)
                if setup_flags.get(case) != "HEPTAKERNEL_TEST_NATIVE_PIC_IF":
                    assert re.search(r"\bcall\s+[^\n]*<native_pit_channel0_arm>", assembly)
            if a.native_idt:
                assert re.search(r"\bcall\s+[^\n]*<native_idt_activate>", assembly)
                assert len(re.findall(r"\blidt\s", assembly)) == (0 if case == "idt-no-load" else 1)
            if a.native_tss:
                assert re.search(r"\bcall\s+[^\n]*<native_tss_activate>", assembly)
                assert len(re.findall(r"\bltr\s", assembly)) == (0 if case == "tss-ltr-nops" else 1)
            if a.native_cr3 and kind == "cr3":
                assert re.search(r"\bcall\s+[^\n]*<native_cr3_switch>", assembly)
                switch = assembly.split("<pit_cpl3_switch_root64>:", 1)[1].split(
                    "<pit_cpl3_root_policy_bad64>:", 1)[0]
                assert len(re.findall(r"\bcall\s+[^\n]*<guest_native_cr3_switch64>", switch)) == 1
                assert not re.search(r"\bmov\w*\s+[^\n]*,\s*%cr3\b", switch)
            for board in ("pc", "q35"):
                log, trace = directory / (board + ".log"), directory / (board + ".trace")
                command = [a.qemu, "-accel", "tcg", "-machine", board, "-cpu", "max",
                           "-smp", "1", "-m", "128M", "-icount",
                           "shift=0,align=off,sleep=off" if kind == "irq" else "shift=3,align=off,sleep=off",
                           "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot",
                           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-kernel", str(image)]
                if kind == "cr3" and case == "ok":
                    command += ["-d", "int", "-D", str(trace)]
                result = subprocess.run(command, capture_output=True, timeout=20)
                log.write_bytes(result.stdout + result.stderr)
                prefix = (b"HIA NATIVE CR3" if marker.startswith(b"HIA NATIVE CR3") else
                          b"HIA NATIVE TSS" if marker.startswith(b"HIA NATIVE TSS") else
                          b"HIA NATIVE IDT" if marker.startswith(b"HIA NATIVE IDT") else
                          b"HIA NATIVE PIC/PIT" if marker.startswith(b"HIA NATIVE PIC/PIT") else
                          b"HIA IDT PIT IRQ0" if kind == "irq" else b"HIA PIT ")
                markers = [x for x in result.stdout.splitlines() if x.startswith(prefix)]
                receipt = {"kind": kind, "case": case, "subject": subject_name, "machine": board,
                           "expected_exit": expected, "exit": result.returncode,
                           "expected_marker": marker.decode(), "markers": [x.decode() for x in markers],
                           "image_sha256": sha(image.read_bytes()), "log_sha256": sha(log.read_bytes()),
                           "native_text_retained": True, "native_adapter_call_count": direct_calls,
                           "native_cr3_switch_selected": a.native_cr3 and kind == "cr3",
                           "status": "FAIL"}
                report["cases"].append(receipt)
                assert (result.returncode, markers) == (expected, [marker]), receipt
                if kind == "cr3" and case == "ok":
                    cr3.verify_trace(trace)
                    receipt["independent_cpl3_cr3_trace"] = True
                receipt["status"] = "PASS"
                print(kind, case, board, result.returncode, marker.decode(), flush=True)
        assert SOURCE.read_bytes() == source
        for path, subject in setup_sources.items():
            assert (ROOT / path).read_bytes() == subject
        for path, identity in report["observer_sources"].items():
            assert sha((ROOT / path).read_bytes()) == identity, ("observer changed during run", path)
        for name, identity in report["legacy_prerequisite_objects"].items():
            assert sha((ROOT / "build" / (name + ".o")).read_bytes()) == identity, (
                "prerequisite object changed during run", name)
        assert validate_compiler(compiler_dir) == report["compiler"]
        report["status"] = "PASS"
    finally:
        (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
