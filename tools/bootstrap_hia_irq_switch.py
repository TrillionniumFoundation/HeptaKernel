#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bootstrap the separate IRQ selected-frame compiler from the pinned Hepta author.

The original upstream B0/B1/B2/B3 bootstrap and two native empty-PATH rebuilds
remain the producer. GNU as supplies only an independent mnemonic oracle.
The IRQ-user compiler, source, ABI and lock remain immutable predecessors.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/hia-irq-switch-toolchain-lock.json"
BASE_LOCK = ROOT / "compatibility/hia-kernel-toolchain-lock.json"
PREDECESSOR_LOCK = ROOT / "compatibility/hia-irq-user-toolchain-lock.json"
OVERLAY = ROOT / "tools/hia_irq_switch_overlay.py"
ABI = ROOT / "compatibility/x86-irq-switch-abi.json"
ENTRY = ROOT / "src/x86_native_irq_switch.hepta"
OLD_SUBJECTS = ("x86_native_irq_entry", "x86_native_kernel_frame", "x86_native_percpu_irq",
    "x86_native_generation_irq_entry", "x86_native_bound_irq_entry",
    "x86_native_slab_irq_entry", "x86_native_frame_slab_entry", "x86_iret_user")
FROZEN_PATHS = (
    "tools/bootstrap_hia_irq_switch.py", "tools/hia_irq_switch_overlay.py",
    "compatibility/x86-irq-switch-abi.json", "src/x86_native_irq_switch.hepta",
    "tools/bootstrap_hia_irq_user.py", "tools/hia_irq_user_overlay.py",
    "compatibility/hia-irq-user-toolchain-lock.json", "compatibility/x86-irq-user-abi.json",
    "src/x86_native_irq_user.hepta", "compatibility/hia-kernel-toolchain-lock.json",
    *("src/" + name + ".hepta" for name in OLD_SUBJECTS))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def legacy_helpers():
    return load(ROOT / "tools/bootstrap_hia_irq_user.py", "irq_switch_predecessor_bootstrap")


def source_inputs():
    return {name: digest((ROOT / name).read_bytes()) for name in FROZEN_PATHS}


def inventory(directory):
    excluded = {"report.json", "irq-switch-bootstrap-report.json"}
    return {str(p.relative_to(directory)): digest(p.read_bytes())
            for p in sorted(directory.rglob("*"))
            if p.is_file() and str(p.relative_to(directory)) not in excluded}


def validate_compiler(directory):
    """Read-only release admission; it does not compile or execute native code."""
    directory = Path(directory)
    lock = json.loads(LOCK.read_bytes())
    if lock["schema"] != "heptakernel.hia-irq-switch-toolchain-lock.v1":
        raise RuntimeError("Unexpected IRQ-switch toolchain lock schema")
    report = json.loads((directory / "report.json").read_bytes())
    subject = report.get("irq_switch", {})
    if (report.get("status") != "PASS" or report.get("native_generations") != 3
            or report.get("empty_path_rebuilds") != 2
            or report.get("compiler_sha256") != lock["compiler_sha256"]
            or report.get("source_sha256") != lock["compiler_source_sha256"]
            or subject.get("profile") != lock["profile"]
            or subject.get("text_sha256") != lock["terminal_text_sha256"]
            or digest(json.dumps(subject, sort_keys=True).encode()) != lock["subject_qualification_sha256"]
            or subject.get("callback_selected_frame_supported") is not True
            or len(subject.get("refusals", [])) != lock["source_refusal_cases"]
            or len(subject.get("guard_offsets", {})) != 39):
        raise RuntimeError("IRQ-switch qualification differs from release contract")
    expected_inputs = source_inputs()
    if report.get("frozen_inputs") != expected_inputs:
        raise RuntimeError("IRQ-switch frozen source closure changed or is incomplete")
    for name, field in (("tools/bootstrap_hia_irq_switch.py", "bootstrap_sha256"),
                        ("tools/hia_irq_switch_overlay.py", "overlay_sha256"),
                        ("compatibility/x86-irq-switch-abi.json", "abi_sha256"),
                        ("src/x86_native_irq_switch.hepta", "entry_source_sha256"),
                        ("compatibility/hia-kernel-toolchain-lock.json", "base_lock_sha256"),
                        ("compatibility/hia-irq-user-toolchain-lock.json", "predecessor_lock_sha256")):
        if expected_inputs[name] != lock[field]:
            raise RuntimeError("IRQ-switch release source identity changed: " + name)
    artifacts = {lock["compiler_source"]: lock["compiler_source_sha256"],
        **{name: lock["compiler_sha256"] for name in
           ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")},
        **{f"B{i}.image.bin": lock["B1_B2_B3_sha256"] for i in (1, 2, 3)},
        **{name: lock["terminal_elf_sha256"] for name in
           ("irq-switch-1.stdout", "irq-switch-2.stdout", "irq-switch.o")},
        "irq-switch.text": lock["terminal_text_sha256"],
        "irq-switch-oracle.S": lock["oracle_source_sha256"]}
    for name, expected in artifacts.items():
        if digest((directory / name).read_bytes()) != expected:
            raise RuntimeError("IRQ-switch artifact changed: " + name)
    if set(subject["old_profile_byte_identical_objects"]) != set(OLD_SUBJECTS):
        raise RuntimeError("Incomplete original-profile comparison")
    for name, row in subject["old_profile_byte_identical_objects"].items():
        if row["source_sha256"] != expected_inputs["src/" + name + ".hepta"]:
            raise RuntimeError("Original-profile comparison source changed")
        for label in ("base-", "extended-"):
            if digest((directory / (label + name + ".stdout")).read_bytes()) != row["elf_sha256"]:
                raise RuntimeError("Original-profile comparison object changed")
    if inventory(directory) != report.get("output_files"):
        raise RuntimeError("IRQ-switch complete retained output inventory changed")
    return {"profile": lock["profile"], "compiler_sha256": lock["compiler_sha256"],
            "terminal_text_sha256": lock["terminal_text_sha256"],
            "qualification_report_sha256": digest((directory / "report.json").read_bytes()),
            "lock_sha256": digest(LOCK.read_bytes()), "artifacts": artifacts}


def malformed_sources(overlay, upstream):
    subject = overlay.program()
    other = "fn f1() -> () effects() entry(b0)\nblock b0()\n  ret()\nend\n"
    bad = {name + "-profile": overlay.program(profile=profile) for name, profile in (
        ("core", upstream.LEGACY), ("kernel", upstream.PROFILE),
        ("kernel-rf", "hepta.hia.program.kernel-rf.v1"),
        ("user-frame", "hepta.hia.program.user-frame.v1"),
        ("syscall", "hepta.hia.program.syscall.v1"),
        ("pf-user", "hepta.hia.program.pf-user.v1"),
        ("irq-user", "hepta.hia.program.irq-user.v1"))}
    bad.update({
        "pf-operation": overlay.program(operation="  _ = x86.pf.dispatch_user()\n"),
        "irq-user-operation": overlay.program(operation="  _ = x86.irq.dispatch_user()\n"),
        "selfhost-module": overlay.program(module="selfhost"),
        "executable-module": overlay.program(module="selfhost_exec"),
        "missing-export": overlay.program(exports=None),
        "result": overlay.program(operation=f"  v0:u64 = {overlay.WORD}()\n"),
        "attribute": overlay.program(operation=f'  _ = {overlay.WORD}() {{"trust_me":true}}\n'),
        "ordinary-return": overlay.program(terminator="ret()"),
        "wrong-trap": overlay.program(terminator="trap bounds"),
        "return-value": overlay.program(returns="u64"),
        "extra-function": overlay.program(extra=other),
        "extra-export": overlay.program(exports="f0,f1", extra=other),
        "extra-block": subject.replace(b"end\n", b"block b1()\n  trap user\nend\n", 1),
        "preceding-op": overlay.program(operation='  v0:u64 = const() {"value":1}\n' + f"  _ = {overlay.WORD}()\n"),
        "following-op": overlay.program(operation=f"  _ = {overlay.WORD}()\n" + '  v0:u64 = const() {"value":1}\n'),
        "no-terminal": overlay.program(operation="", terminator="ret()"),
        "initial-iret": upstream.iretq.program(overlay.PROFILE),
        "kernel-frame": upstream.kernel_frame.program(overlay.PROFILE),
        "old-kernel-irq": overlay.program(operation="  _ = x86.irq.dispatch_kernel_frame()\n"),
    })
    for typ in ("u8", "u16", "u32", "u64", "i64", "usize", "bool", "readbuf"):
        bad["parameter-" + typ] = overlay.program(params="v0:" + typ)
        bad["operand-" + typ] = overlay.program(params="v0:" + typ, operation=f"  _ = {overlay.WORD}(v0)\n")
    for missing in overlay.EFFECTS:
        bad["missing-" + missing] = overlay.program(effects=tuple(e for e in overlay.EFFECTS if e != missing))
    for extra in ("alloc", "atomic", "read", "write", "privilege", "trap"):
        bad["extra-effect-" + extra] = overlay.program(effects=(*overlay.EFFECTS, extra))
    return bad


def qualify_switch(upstream, overlay, exe, output, base_exe, old_irq_exe):
    helper = legacy_helpers()
    subject = overlay.program()
    if subject != ENTRY.read_bytes():
        raise RuntimeError("Published IRQ-switch entry differs from the qualified subject")
    first = upstream.compile_cli(exe, subject, output, "irq-switch-1")
    if first != upstream.compile_cli(exe, subject, output, "irq-switch-2"):
        raise RuntimeError("Repeated IRQ-switch native compilation differs")
    machine = upstream.text_bytes(output, "irq-switch", first)
    asm, oracle = output / "irq-switch-oracle.S", output / "irq-switch-oracle.o"
    asm.write_text(overlay.ORACLE)
    subprocess.run(["as", "--64", "-o", str(oracle), str(asm)], check=True)
    oracle_text, oracle_rows = helper.disassemble(oracle)
    actual_text, actual_rows = helper.disassemble(output / "irq-switch.o")
    (output / "irq-switch-oracle.disassembly").write_text(oracle_text)
    (output / "irq-switch.disassembly").write_text(actual_text)
    expected, actual = helper.semantics(oracle_rows), helper.semantics(actual_rows)
    positions = [i for i in range(len(actual) - len(expected) + 1)
                 if actual[i:i + len(expected)] == expected]
    if len(positions) != 1:
        raise RuntimeError("Independent selected-frame mnemonic oracle differs from native lowering")
    lowered = actual_rows[positions[0]:positions[0] + len(expected)]
    capture = [("push", "%" + name) for name in overlay._REGISTERS] + [("cld", "")]
    restore = [("mov", "%rax,%rsp")] + [("pop", "%" + name) for name in reversed(overlay._REGISTERS)]
    restore += [("swapgs", ""), ("iretq", ""), ("ud2", "")]
    if helper.semantics(lowered[:16]) != capture or helper.semantics(lowered[-19:]) != restore:
        raise RuntimeError("GPR capture or selected-frame restore order differs")
    frame = ("frame-null", "frame-alignment", "frame-canonical", "frame-end",
             "caller-if", "caller-cs", "caller-ss", "saved-cs", "saved-ss",
             "rip-null", "rip-canonical", "rsp-null", "rsp-canonical", "flags-allowed", "flags-required")
    guards = (tuple("pre-" + n for n in frame) +
        ("descriptor-null", "descriptor-alignment", "descriptor-canonical", "descriptor-end",
         "state-null", "state-alignment", "state-canonical", "callback-null", "callback-canonical") +
        tuple("selected-" + n for n in frame))
    traps = [row["address"] for row in lowered if row["mnemonic"] == "ud2"]
    if len(traps) != len(guards) + 1:
        raise RuntimeError("Selected-frame return guard count differs")
    symbols = subprocess.check_output(["nm", "--defined-only", str(output / "irq-switch.o")], text=True)
    starts = [line.split() for line in symbols.splitlines() if line.split()[-1] == "f0"]
    if len(starts) != 1 or int(starts[0][0], 16) != lowered[0]["address"]:
        raise RuntimeError("Export does not start at native GPR capture")
    bad = malformed_sources(overlay, upstream)
    for name, source in bad.items():
        if upstream.compile_cli(exe, source, output, "irq-switch-refuse-" + name, expected=2):
            raise RuntimeError("Refused source emitted object bytes: " + name)
    for name, compiler in (("base", base_exe), ("irq-user", old_irq_exe)):
        if upstream.compile_cli(compiler, subject, output, "irq-switch-refuse-" + name + "-compiler", expected=2):
            raise RuntimeError("Original compiler accepted the new profile")
    old_source = (ROOT / "src/x86_native_irq_user.hepta").read_bytes()
    old_object = upstream.compile_cli(old_irq_exe, old_source, output, "original-irq-user")
    old_lock = json.loads(PREDECESSOR_LOCK.read_bytes())
    if digest(old_object) != old_lock["terminal_elf_sha256"]:
        raise RuntimeError("Original IRQ-user terminal differs from its unchanged lock")
    unchanged = {}
    for name in OLD_SUBJECTS:
        data = (ROOT / "src" / (name + ".hepta")).read_bytes()
        old = upstream.compile_cli(base_exe, data, output, "base-" + name)
        new = upstream.compile_cli(exe, data, output, "extended-" + name)
        if old != new:
            raise RuntimeError("Original kernel profile object changed: " + name)
        unchanged[name] = {"source_sha256": digest(data), "elf_sha256": digest(new)}
    data = upstream.program(profile=upstream.LEGACY, effect="", op="")
    old = upstream.compile_cli(base_exe, data, output, "base-legacy-scalar")
    new = upstream.compile_cli(exe, data, output, "extended-legacy-scalar")
    if old != new:
        raise RuntimeError("Original Core scalar object changed")
    return {"profile": "hia-asm.v1 " + overlay.PROFILE + " selfhost_elf", "operation": overlay.WORD,
        "source_sha256": digest(subject), "elf_sha256": digest(first), "text_sha256": digest(machine),
        "oracle_source_sha256": digest(asm.read_bytes()), "independent_mnemonic_oracle": expected,
        "guard_offsets": dict(zip(guards, traps)), "sentinel_offset": traps[-1],
        "lowering_offset": lowered[0]["address"], "selected_stack_switch_offset": lowered[-19]["address"],
        "refusals": sorted(bad), "old_compilers_refuse_new_profile": True,
        "old_profile_byte_identical_objects": unchanged, "old_irq_user_elf_sha256": digest(old_object),
        "old_core_scalar": {"source_sha256": digest(data), "elf_sha256": digest(new)},
        "callback_selected_frame_supported": True, "raw_frame_bytes": 160, "selected_frame_bytes": 160,
        "callback_entry_rsp_below_original_rsp0": 168, "selected_frame_checked_before_stack_change": True,
        "all_fifteen_gprs_restored": True, "hardware_irq_execution": "NOT_RUN",
        "physical_frame_ownership_proved": False, "default_runtime_adopted": False}


def main():
    if not __debug__:
        raise SystemExit("Qualification requires Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--base-compiler-dir", required=True, type=Path)
    parser.add_argument("--irq-user-compiler-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--qualification-only", action="store_true")
    args = parser.parse_args()
    root, output = args.root.resolve(), args.output.resolve()
    if output.exists():
        raise SystemExit("Use a fresh output directory; previous evidence is retained")
    if any(name.startswith("HEPTA_HIA_") for name in os.environ):
        raise SystemExit("Run without HEPTA_HIA_ owner selectors")
    helper = legacy_helpers()
    base_lock = json.loads(BASE_LOCK.read_bytes())
    identity = helper.source_identity(root, base_lock["commit"])
    base_exe = args.base_compiler_dir.resolve() / base_lock["compiler"]
    if digest(base_exe.read_bytes()) != base_lock["compiler_sha256"]:
        raise RuntimeError("Base compiler differs from its unchanged lock")
    predecessor = helper.validate_compiler(args.irq_user_compiler_dir.resolve())
    old_lock = json.loads(PREDECESSOR_LOCK.read_bytes())
    old_irq_exe = args.irq_user_compiler_dir.resolve() / old_lock["compiler"]
    overlay = load(OVERLAY, "heptakernel_irq_switch_overlay")
    frozen = source_inputs()
    # Use the original pinned upstream package only; this module loaded the
    # local reusable helpers by file path without importing a tools package.
    sys.path.insert(0, str(root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    source, shape = overlay.candidate_source(upstream)
    output.parent.mkdir(parents=True, exist_ok=True)
    receipt = {"schema": "heptakernel.hia-irq-switch-bootstrap.v1", "status": "FAIL",
        "source": identity, "shape": shape, "frozen_inputs": frozen,
        "predecessor": predecessor, "hardware_irq_executions": 0,
        "full_linux_acceptance": "HOLD"}
    try:
        with (output.parent / (output.name + ".bootstrap.log")).open("w") as stream, \
                contextlib.redirect_stdout(stream), \
                patch.object(upstream, "candidate_source", lambda: (source, shape)), \
                patch.object(upstream, "CANDIDATE_INSTRUCTIONS", overlay.INSTRUCTION_CAPACITY):
            upstream.run(output)
        report = json.loads((output / "report.json").read_bytes())
        report["status"] = "FAIL"
        write_json(output / "report.json", report)
        report["irq_switch"] = qualify_switch(upstream, overlay, output / "compiler-rebuilt-2",
                                               output, base_exe, old_irq_exe)
        if source_inputs() != frozen or helper.source_identity(root, base_lock["commit"]) != identity:
            raise RuntimeError("Bootstrap source inputs changed during qualification")
        if helper.validate_compiler(args.irq_user_compiler_dir.resolve()) != predecessor:
            raise RuntimeError("Original IRQ-user compiler qualification changed")
        for name in frozen:
            target = output / "inputs/heptakernel" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        upstream_inputs = {}
        for path in sorted(root.rglob("*.py")):
            if ".git" in path.relative_to(root).parts:
                continue
            name = str(path.relative_to(root)); raw = path.read_bytes()
            target = output / "inputs/hepta" / name
            target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(raw)
            upstream_inputs[name] = digest(raw)
        report.update(status="PASS", frozen_inputs=frozen, upstream_inputs=upstream_inputs,
                      base_source=identity, extension_profile=overlay.PROFILE,
                      predecessor=predecessor, output_files=inventory(output))
        write_json(output / "report.json", report)
        if not args.qualification_only:
            receipt["release"] = validate_compiler(output)
        else:
            receipt["release_lock_checked"] = False
        receipt.update(status="PASS", report_sha256=digest((output / "report.json").read_bytes()))
    except BaseException as error:
        receipt["error"] = repr(error)
        raise
    finally:
        output.mkdir(parents=True, exist_ok=True)
        write_json(output / "irq-switch-bootstrap-report.json", receipt)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
