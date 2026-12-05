#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce and qualify the separate typed user-frame return compiler.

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
LOCK = ROOT / "compatibility/hia-user-frame-toolchain-lock.json"
BASE_LOCK = ROOT / "compatibility/hia-kernel-toolchain-lock.json"
OVERLAY = ROOT / "tools/hia_user_frame_overlay.py"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_overlay():
    spec = importlib.util.spec_from_file_location("heptakernel_user_frame_overlay", OVERLAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_compiler(directory: Path) -> dict:
    directory = Path(directory)
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    if lock["schema"] != "heptakernel.hia-user-frame-toolchain-lock.v1":
        raise RuntimeError("Unexpected user-frame toolchain lock schema")
    report_bytes = (directory / "report.json").read_bytes()
    report = json.loads(report_bytes)
    if (report["status"] != "PASS"
            or report["compiler_sha256"] != lock["compiler_sha256"]
            or report["source_sha256"] != lock["compiler_source_sha256"]
            or report["native_generations"] != 3 or report["empty_path_rebuilds"] != 2
            or report["user_frame"]["profile"] != lock["profile"]
            or report["user_frame"]["text_sha256"] != lock["terminal_text_sha256"]):
        raise RuntimeError("User-frame native qualification does not match its lock")
    identities = {}
    for name, expected in (
        (lock["compiler_source"], lock["compiler_source_sha256"]),
        *((name, lock["compiler_sha256"])
          for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")),
        *((f"B{i}.image.bin", lock["B1_B2_B3_sha256"]) for i in (1, 2, 3)),
    ):
        observed = digest((directory / name).read_bytes())
        if observed != expected:
            raise RuntimeError("User-frame compiler identity mismatch: " + name)
        identities[name] = observed
    if digest(OVERLAY.read_bytes()) != lock["overlay_sha256"]:
        raise RuntimeError("User-frame compiler overlay differs from the qualified lock")
    if digest(BASE_LOCK.read_bytes()) != lock["base_lock_sha256"]:
        raise RuntimeError("The separate base compiler lock changed")
    return {"lock_sha256": digest(lock_bytes), "commit": lock["commit"],
            "profile": lock["profile"], "artifacts": identities,
            "qualification_report_sha256": digest(report_bytes),
            "overlay_sha256": lock["overlay_sha256"]}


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
            address = int(match[1], 16)
            mnemonic = match[2]
            operand = (match[3] or "").split(" #", 1)[0].strip()
            rows.append({"address": address, "mnemonic": mnemonic, "operand": operand})
    return text, rows


def semantics(rows):
    result = []
    for index, row in enumerate(rows):
        operand = row["operand"]
        if row["mnemonic"] in ("je", "jne"):
            target = int(operand.split()[0], 16)
            if index + 2 >= len(rows) or rows[index + 1]["mnemonic"] != "ud2" \
                    or rows[index + 2]["address"] != target:
                operand = "NON_GUARD_BRANCH:" + operand
            else:
                operand = "skip-one-ud2"
        result.append((row["mnemonic"], operand))
    return result


def qualify_user_frame(upstream, overlay, exe, output, pinned_compiler):
    subject = overlay.program()
    first = upstream.compile_cli(exe, subject, output, "user-frame-1")
    if first != upstream.compile_cli(exe, subject, output, "user-frame-2"):
        raise AssertionError("User-frame repeated native ELF differs")
    machine = upstream.text_bytes(output, "user-frame", first)
    asm, oracle = output / "user-frame-oracle.S", output / "user-frame-oracle.o"
    asm.write_text(overlay.ORACLE)
    subprocess.run(["as", "--64", "-o", str(oracle), str(asm)], check=True)
    oracle_text, oracle_rows = disassemble(oracle)
    actual_text, actual_rows = disassemble(output / "user-frame.o")
    (output / "user-frame-oracle.disassembly").write_text(oracle_text)
    (output / "user-frame.disassembly").write_text(actual_text)
    expected, actual = semantics(oracle_rows), semantics(actual_rows)
    positions = [i for i in range(len(actual) - len(expected) + 1)
                 if actual[i:i + len(expected)] == expected]
    if len(positions) != 1:
        raise AssertionError("Independent user-frame mnemonic oracle differs from native lowering")
    start = positions[0]
    lowered = actual_rows[start:start + len(expected)]
    guard_names = ("frame-null", "frame-alignment", "frame-canonical", "frame-end",
                   "caller-if", "caller-cs", "caller-ss", "saved-cs", "saved-ss",
                   "rip-null", "rip-canonical", "rsp-null", "rsp-canonical",
                   "flags-allowed", "flags-required")
    traps = [row["address"] for row in lowered if row["mnemonic"] == "ud2"]
    if len(traps) != len(guard_names) + 1:
        raise AssertionError("Unexpected typed return guard count")
    other = "fn f1() -> () effects() entry(b0)\nblock b0()\n  ret()\nend\n"
    bad = {
        "core-profile": overlay.program(profile=upstream.LEGACY),
        "kernel-profile": overlay.program(profile=upstream.PROFILE),
        "selfhost-module": overlay.program(module="selfhost"),
        "executable-module": overlay.program(module="selfhost_exec"),
        "missing-export": overlay.program(exports=None),
        "zero-operand": overlay.program(operation=f"  _ = {overlay.WORD}()\n"),
        "extra-operand": overlay.program(operation=f"  _ = {overlay.WORD}(v0,v0)\n"),
        "result": overlay.program(operation=f"  v1:u64 = {overlay.WORD}(v0)\n"),
        "attribute": overlay.program(operation=f'  _ = {overlay.WORD}(v0) {{"trust_me":true}}\n'),
        "ordinary-return": overlay.program(terminator="ret()"),
        "wrong-trap": overlay.program(terminator="trap bounds"),
        "return-value": overlay.program(returns="u64"),
        "extra-function": overlay.program(extra=other),
        "extra-export": overlay.program(exports="f0,f1", extra=other),
        "extra-block": subject.replace(b"end\n", b"block b1()\n  trap user\nend\n", 1),
        "preceding-op": overlay.program(operation='  v1:u64 = const() {"value":1}\n' + f"  _ = {overlay.WORD}(v0)\n"),
        "following-op": overlay.program(operation=f"  _ = {overlay.WORD}(v0)\n" + '  v1:u64 = const() {"value":1}\n'),
        "no-terminal": overlay.program(operation="", terminator="ret()"),
        "initial-iret-in-new-profile": upstream.iretq.program(overlay.PROFILE),
        "kernel-frame-in-new-profile": upstream.kernel_frame.program(overlay.PROFILE),
    }
    for typ in ("u8", "u16", "u32", "i64", "usize", "bool", "readbuf"):
        bad["type-" + typ] = overlay.program(typ=typ)
    for missing in overlay.EFFECTS:
        bad["missing-" + missing] = overlay.program(effects=tuple(e for e in overlay.EFFECTS if e != missing))
    for extra in ("alloc", "write", "atomic", "read"):
        bad["extra-effect-" + extra] = overlay.program(effects=(*overlay.EFFECTS, extra))
    for key, malformed in bad.items():
        upstream.compile_cli(exe, malformed, output, "user-frame-refuse-" + key, expected=2)
    upstream.compile_cli(pinned_compiler, subject, output, "user-frame-old-compiler", expected=2)
    return {"profile": "hia-asm.v1 " + overlay.PROFILE + " selfhost_elf",
            "operation": overlay.WORD, "source_sha256": digest(subject),
            "elf_sha256": digest(first), "text_sha256": digest(machine),
            "lowering_offset": lowered[0]["address"],
            "sentinel_offset": traps[-1], "guard_offsets": dict(zip(guard_names, traps)),
            "independent_mnemonic_oracle": expected,
            "oracle_source_sha256": digest(asm.read_bytes()),
            "refusals": sorted(bad), "old_compiler_refuses_new_profile": True,
            "frame_bytes": 160, "frame_alignment": 16, "saved_rsp_alignment_required": False,
            "allowed_rflags": overlay.ALLOWED_FLAGS, "required_rflags": overlay.REQUIRED_FLAGS,
            "restored_gprs": ["r15", "r14", "r13", "r12", "r11", "r10", "r9", "r8",
                              "rbp", "rdi", "rsi", "rdx", "rcx", "rbx", "rax"],
            "caller_cs": [0x08, 0x18], "caller_ss": [0, 0x10], "saved_cs": 0x43, "saved_ss": 0x3b,
            "caller_frame_ownership_proved": False, "sysret_supported": False}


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
    before = digest(OVERLAY.read_bytes())
    # This fresh subprocess has not imported any HeptaKernel tools package;
    # only the pinned upstream's author and bootstrap are placed on sys.path.
    sys.path.insert(0, str(root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    source, shape = overlay.candidate_source(upstream)
    output.parent.mkdir(parents=True, exist_ok=True)
    log = output.parent / (output.name + ".bootstrap.log")
    receipt = {"schema": "heptakernel.hia-user-frame-bootstrap.v1", "status": "FAIL",
               "source": identity, "overlay_sha256": before,
               "base_lock_sha256": digest(base_lock_bytes), "shape": shape}
    try:
        with log.open("w") as stream, contextlib.redirect_stdout(stream), \
                patch.object(upstream, "candidate_source", lambda: (source, shape)), \
                patch.object(upstream, "CANDIDATE_INSTRUCTIONS", overlay.INSTRUCTION_CAPACITY):
            upstream.run(output)
        exe = output / "compiler-rebuilt-2"
        report = json.loads((output / "report.json").read_text())
        report["user_frame"] = qualify_user_frame(upstream, overlay, exe, output, pinned_compiler)
        report["extension_profile"] = overlay.PROFILE
        report["overlay_sha256"] = before
        report["base_source"] = identity
        report["base_lock_sha256"] = digest(base_lock_bytes)
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        if source_identity(root, base_lock["commit"]) != identity \
                or digest(OVERLAY.read_bytes()) != before or BASE_LOCK.read_bytes() != base_lock_bytes:
            raise RuntimeError("Qualification inputs changed during bootstrap")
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
        (output / "user-frame-bootstrap-report.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
