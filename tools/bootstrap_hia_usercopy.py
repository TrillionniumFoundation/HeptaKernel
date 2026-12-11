#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce and qualify the separate bounded supervisor user-copy compiler.

The Hepta checkout is read-only and must match the existing kernel pin. The
HeptaKernel-owned overlay authors Core HIA source, and the pinned upstream
bootstrap performs B0 -> B1 -> B2 -> B3 plus two empty-PATH native rebuilds.
The original compiler lock and default kernel profile remain separate.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "compatibility/hia-usercopy-toolchain-lock.json"
BASE_LOCK = ROOT / "compatibility/hia-kernel-toolchain-lock.json"
OVERLAY = ROOT / "tools/hia_usercopy_overlay.py"
SOURCE = ROOT / "src/x86_native_usercopy.hepta"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def input_paths():
    """Exact qualification inputs, independent of fields supplied by a report.

    The new release lock is deliberately excluded: it commits to this set and
    therefore cannot participate in its own digest.
    """
    return (
        Path(__file__).resolve(), OVERLAY, SOURCE, BASE_LOCK,
        ROOT / "compatibility/hia-kernel-rf-toolchain-lock.json",
        ROOT / "compatibility/hia-user-frame-toolchain-lock.json",
        ROOT / "tools/hia_kernel_rf_overlay.py",
        ROOT / "tools/hia_user_frame_overlay.py",
        ROOT / "tools/hia_syscall_capture_overlay.py",
        ROOT / "compatibility/hia-syscall-capture-toolchain-lock.json",
    )


def input_identities():
    return {str(path.relative_to(ROOT)): digest(path.read_bytes())
            for path in input_paths()}


def input_digest(identities):
    return digest(json.dumps(identities, sort_keys=True, separators=(",", ":")).encode())


def subject_identity(overlay):
    source = SOURCE.read_bytes()
    if source != overlay.program():
        raise RuntimeError("Usercopy source differs from the qualified canonical terminal")
    return digest(source)


def load_overlay():
    spec = importlib.util.spec_from_file_location("heptakernel_usercopy_overlay", OVERLAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_compiler(directory: Path) -> dict:
    directory = Path(directory)
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    if lock["schema"] != "heptakernel.hia-usercopy-toolchain-lock.v1":
        raise RuntimeError("Unexpected usercopy toolchain lock schema")
    report_bytes = (directory / "report.json").read_bytes()
    report = json.loads(report_bytes)
    frozen = input_identities()
    source_sha = subject_identity(load_overlay())
    inputs_sha = input_digest(frozen)
    if (lock.get("qualification_script") != "tools/bootstrap_hia_usercopy.py"
            or lock.get("qualification_script_sha256") != frozen["tools/bootstrap_hia_usercopy.py"]
            or lock.get("frozen_inputs_sha256") != inputs_sha
            or report.get("frozen_inputs") != frozen
            or report.get("frozen_inputs_sha256") != inputs_sha):
        raise RuntimeError("Usercopy qualification inputs differ from the released source closure")
    if (lock.get("terminal_source_sha256") != source_sha
            or report.get("terminal_source_sha256") != source_sha
            or report["usercopy"]["source_sha256"] != source_sha):
        raise RuntimeError("Usercopy terminal source differs from the released qualification")
    if (report["status"] != "PASS"
            or report["compiler_sha256"] != lock["compiler_sha256"]
            or report["source_sha256"] != lock["compiler_source_sha256"]
            or report["native_generations"] != 3 or report["empty_path_rebuilds"] != 2
            or report["usercopy"]["profile"] != lock["profile"]
            or report["usercopy"]["text_sha256"] != lock["terminal_text_sha256"]):
        raise RuntimeError("Usercopy native qualification does not match its lock")
    identities = {}
    for name, expected in (
        (lock["compiler_source"], lock["compiler_source_sha256"]),
        *((name, lock["compiler_sha256"])
          for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")),
        *((f"B{i}.image.bin", lock["B1_B2_B3_sha256"]) for i in (1, 2, 3)),
    ):
        observed = digest((directory / name).read_bytes())
        if observed != expected:
            raise RuntimeError("Usercopy compiler identity mismatch: " + name)
        identities[name] = observed
    if digest(OVERLAY.read_bytes()) != lock["overlay_sha256"]:
        raise RuntimeError("Usercopy compiler overlay differs from the qualified lock")
    if digest(BASE_LOCK.read_bytes()) != lock["base_lock_sha256"]:
        raise RuntimeError("The separate base compiler lock changed")
    return {"lock_sha256": digest(lock_bytes), "commit": lock["commit"],
            "profile": lock["profile"], "artifacts": identities,
            "qualification_report_sha256": digest(report_bytes),
            "overlay_sha256": lock["overlay_sha256"],
            "terminal_source_sha256": source_sha,
            "frozen_inputs_sha256": inputs_sha,
            "frozen_inputs": frozen}


def source_identity(root: Path, commit: str):
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args],
                                       text=True, timeout=30).strip()
    if Path(git("rev-parse", "--show-toplevel")).resolve() != root:
        raise RuntimeError("--root must identify the pinned Hepta checkout")
    if git("rev-parse", "HEAD") != commit:
        raise RuntimeError("Hepta source does not match the separate kernel pin")
    if git("status", "--porcelain", "--untracked-files=all"):
        raise RuntimeError("Upstream source checkout must remain clean")
    return {"commit": commit, "tree": git("rev-parse", "HEAD^{tree}"),
            "worktree_clean": True}



def disassemble(path):
    text = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", str(path)], text=True)
    rows = []
    for line in text.splitlines():
        match = re.fullmatch(r"\s*([0-9a-f]+):\s+(\S+)(?:\s+(.*?))?\s*", line)
        if match:
            operand = match[3] or ""
            target = None
            if "#" in operand:
                target = int(operand.split("#", 1)[1].strip().split()[0], 16)
            rows.append({"address": int(match[1], 16), "mnemonic": match[2],
                         "operand": operand.split("#", 1)[0].strip(), "target": target})
    return text, rows


def symbols(path):
    return {parts[2]: int(parts[0], 16) for line in subprocess.check_output(
        ["nm", "--defined-only", str(path)], text=True).splitlines()
        if len(parts := line.split()) == 3}


def semantics(rows):
    indices = {row["address"]: i for i, row in enumerate(rows)}
    result = []
    for row in rows:
        operand = row["operand"].replace("0x0(", "(")
        if row["mnemonic"].startswith("j"):
            target = int(operand.split()[0], 16)
            if target not in indices:
                raise AssertionError("Branch escapes the qualified entry")
            operand = "instruction:" + str(indices[target])
        elif "(%rip)" in operand:
            if row["target"] not in indices:
                raise AssertionError("RIP-relative address escapes the qualified entry")
            operand = "instruction:" + str(indices[row["target"]]) + "," + operand.split(",")[-1]
        result.append((row["mnemonic"], operand))
    return result


def qualify_usercopy(upstream, overlay, exe, output, pinned_compiler):
    subject_identity(overlay)
    subject = SOURCE.read_bytes()
    first = upstream.compile_cli(exe, subject, output, "usercopy")
    if first != upstream.compile_cli(exe, subject, output, "usercopy-repeat"):
        raise AssertionError("Repeated native user-copy ELF differs")
    machine = upstream.text_bytes(output, "usercopy", first)
    asm, oracle = output / "usercopy-oracle.S", output / "usercopy-oracle.o"
    asm.write_text(overlay.ORACLE)
    subprocess.run(["as", "--64", "-o", str(oracle), str(asm)], check=True)
    oracle_text, oracle_rows = disassemble(oracle)
    actual_text, actual_rows = disassemble(output / "usercopy.o")
    (output / "usercopy-oracle.disassembly").write_text(oracle_text)
    (output / "usercopy.disassembly").write_text(actual_text)
    start = symbols(output / "usercopy.o")["f0"]
    lowered = [r for r in actual_rows if r["address"] >= start]
    expected, actual = semantics(oracle_rows), semantics(lowered)
    if expected != actual:
        mismatches = [(i, a, b) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
        raise AssertionError(("Native user-copy differs from independent mnemonic oracle",
                              len(expected), len(actual), mismatches[:12]))
    oracle_indices = {r["address"]: i for i, r in enumerate(oracle_rows)}
    offsets = {name: lowered[oracle_indices[address]]["address"] - start
               for name, address in symbols(oracle).items() if name in (
                   "from_load", "from_store", "to_load", "to_store", "pf", "fixup",
                   "query", "invalid", "bad_user", "repair", "to_case")}
    traps = [r["address"] - start for r in lowered if r["mnemonic"] == "ud2"]
    if len(traps) != len(overlay.GUARD_NAMES) + 1:
        raise AssertionError("Unexpected user-copy guard count")
    other = "fn f1() -> () effects() entry(b0)\nblock b0()\n  ret()\nend\n"
    bad = {
        "core-profile": overlay.program(profile=upstream.LEGACY),
        "kernel-profile": overlay.program(profile=upstream.PROFILE),
        "pf-user-profile": overlay.program(profile="hepta.hia.program.pf-user.v1"),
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
        "initial-iret-in-new-profile": upstream.iretq.program(overlay.PROFILE),
        "kernel-frame-in-new-profile": upstream.kernel_frame.program(overlay.PROFILE),
    }
    for typ in ("u8", "u16", "u32", "u64", "i64", "usize", "bool", "readbuf"):
        bad["parameter-" + typ] = overlay.program(params="v0:" + typ)
        bad["operand-" + typ] = overlay.program(params="v0:" + typ, operation=f"  _ = {overlay.WORD}(v0)\n")
    for missing in overlay.EFFECTS:
        bad["missing-" + missing] = overlay.program(effects=tuple(e for e in overlay.EFFECTS if e != missing))
    for extra in ("alloc", "atomic", "read", "write", "privilege", "trap"):
        bad["extra-effect-" + extra] = overlay.program(effects=(*overlay.EFFECTS, extra))
    for key, malformed in bad.items():
        upstream.compile_cli(exe, malformed, output, "usercopy-refuse-" + key, expected=2)
    upstream.compile_cli(pinned_compiler, subject, output, "usercopy-old-compiler", expected=2)
    unchanged = {}
    for name in ("x86_native_irq_entry", "x86_native_kernel_frame", "x86_native_percpu_irq",
                 "x86_native_generation_irq_entry", "x86_native_bound_irq_entry",
                 "x86_native_slab_irq_entry", "x86_native_frame_slab_entry", "x86_iret_user"):
        data = (ROOT / "src" / (name + ".hepta")).read_bytes()
        old = upstream.compile_cli(pinned_compiler, data, output, "base-" + name)
        new = upstream.compile_cli(exe, data, output, "extended-" + name)
        if old != new:
            raise AssertionError("Original profile ELF changed: " + name)
        unchanged[name] = {"source_sha256": digest(data), "elf_sha256": digest(new)}
    return {"profile": "hia-asm.v1 " + overlay.PROFILE + " selfhost_elf",
            "operation": overlay.WORD, "source_sha256": digest(subject),
            "elf_sha256": digest(first), "text_sha256": digest(machine),
            "lowering_offset": start, "sentinel_offset": traps[-1], "offsets": offsets,
            "guard_offsets": dict(zip(overlay.GUARD_NAMES, traps)),
            "offset_origin": "exported f0", "independent_mnemonic_oracle": expected,
            "oracle_source_sha256": digest(asm.read_bytes()), "refusals": sorted(bad),
            "old_compiler_refuses_new_profile": True, "old_profile_byte_identical_objects": unchanged,
            "user_base": overlay.USER_BASE, "user_limit": overlay.USER_LIMIT,
            "maximum_count": overlay.MAX_COUNT, "raw_frame_bytes": 168,
            "captured_and_restored_gprs": list(reversed(overlay.REGISTERS)),
            "raw_error_offset": 120, "raw_rip_offset": 128,
            "allowed_pf_error_mask": 3, "gs_unchanged": True,
            "same_code_alias_precondition": True, "resident_kernel_buffer_precondition": True,
            "physical_non_alias_precondition": True, "nested_entry_proved": False,
            "general_task_ownership_proved": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--base-compiler-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--qualification-only", action="store_true",
                        help="retain a new candidate receipt without asserting the release lock")
    args = parser.parse_args()
    root, output = args.root.resolve(), args.output.resolve()
    base = args.base_compiler_dir.resolve()
    if output.exists():
        raise SystemExit("Use a new output directory; previous evidence is retained")
    if any(key.startswith("HEPTA_HIA_") for key in os.environ):
        raise SystemExit("Run without HEPTA_HIA_ owner selectors")
    base_lock_bytes = BASE_LOCK.read_bytes()
    base_lock = json.loads(base_lock_bytes)
    identity = source_identity(root, base_lock["commit"])
    pinned_compiler = base / base_lock["compiler"]
    if digest(pinned_compiler.read_bytes()) != base_lock["compiler_sha256"]:
        raise RuntimeError("Wrong base compiler executable")
    overlay = load_overlay()
    terminal_source_sha = subject_identity(overlay)
    before = digest(OVERLAY.read_bytes())
    frozen = input_identities()
    # This fresh subprocess has not imported any HeptaKernel tools package;
    # only the pinned upstream's author and bootstrap are placed on sys.path.
    sys.path.insert(0, str(root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    source, shape = overlay.candidate_source(upstream)
    output.parent.mkdir(parents=True, exist_ok=True)
    log = output.parent / (output.name + ".bootstrap.log")
    receipt = {"schema": "heptakernel.hia-usercopy-bootstrap.v1", "status": "FAIL",
               "source": identity, "overlay_sha256": before,
               "base_lock_sha256": digest(base_lock_bytes), "shape": shape,
               "frozen_inputs": frozen}
    try:
        with log.open("w") as stream, contextlib.redirect_stdout(stream), \
                patch.object(upstream, "candidate_source", lambda: (source, shape)), \
                patch.object(upstream, "CANDIDATE_INSTRUCTIONS", overlay.INSTRUCTION_CAPACITY):
            upstream.run(output)
        exe = output / "compiler-rebuilt-2"
        report = json.loads((output / "report.json").read_text())
        report["usercopy"] = qualify_usercopy(upstream, overlay, exe, output, pinned_compiler)
        report["extension_profile"] = overlay.PROFILE
        report["overlay_sha256"] = before
        report["base_source"] = identity
        report["base_lock_sha256"] = digest(base_lock_bytes)
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if source_identity(root, base_lock["commit"]) != identity \
                or digest(OVERLAY.read_bytes()) != before or BASE_LOCK.read_bytes() != base_lock_bytes:
            raise RuntimeError("Qualification inputs changed during bootstrap")
        for relative, expected in frozen.items():
            if digest((ROOT / relative).read_bytes()) != expected:
                raise RuntimeError("Frozen bootstrap input changed: " + relative)
        report["frozen_inputs"] = frozen
        report["frozen_inputs_sha256"] = input_digest(frozen)
        report["terminal_source_sha256"] = terminal_source_sha
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if not args.qualification_only:
            receipt["compiler"] = validate_compiler(output)
        else:
            receipt["release_lock_checked"] = False
        receipt["report_sha256"] = digest((output / "report.json").read_bytes())
        receipt["status"] = "PASS"
    except Exception as exc:
        receipt["error"] = str(exc)
        raise
    finally:
        output.mkdir(parents=True, exist_ok=True)
        (output / "usercopy-bootstrap-report.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()

