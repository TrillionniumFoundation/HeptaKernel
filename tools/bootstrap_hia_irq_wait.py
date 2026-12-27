#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce and qualify the separate typed interrupt wait compiler.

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
LOCK = ROOT / "compatibility/hia-irq-wait-toolchain-lock.json"
BASE_LOCK = ROOT / "compatibility/hia-kernel-toolchain-lock.json"
OVERLAY = ROOT / "tools/hia_irq_wait_overlay.py"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_overlay():
    spec = importlib.util.spec_from_file_location("heptakernel_irq_wait_overlay", OVERLAY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_compiler(directory: Path) -> dict:
    directory = Path(directory)
    lock_bytes = LOCK.read_bytes()
    lock = json.loads(lock_bytes)
    if lock["schema"] != "heptakernel.hia-irq-wait-toolchain-lock.v1":
        raise RuntimeError("Unexpected irq-wait toolchain lock schema")
    report_bytes = (directory / "report.json").read_bytes()
    report = json.loads(report_bytes)
    if (report["status"] != "PASS"
            or report["compiler_sha256"] != lock["compiler_sha256"]
            or report["source_sha256"] != lock["compiler_source_sha256"]
            or report["native_generations"] != 3 or report["empty_path_rebuilds"] != 2
            or report["irq_wait"]["profile"] != lock["profile"]
            or report["irq_wait"]["text_sha256"] != lock["wait_text_sha256"]):
        raise RuntimeError("IRQ wait native qualification does not match its lock")
    identities = {}
    for name, expected in (
        (lock["compiler_source"], lock["compiler_source_sha256"]),
        *((name, lock["compiler_sha256"])
          for name in ("compiler", "compiler-rebuilt-1", "compiler-rebuilt-2")),
        *((f"B{i}.image.bin", lock["B1_B2_B3_sha256"]) for i in (1, 2, 3)),
    ):
        observed = digest((directory / name).read_bytes())
        if observed != expected:
            raise RuntimeError("IRQ wait compiler identity mismatch: " + name)
        identities[name] = observed
    if digest(OVERLAY.read_bytes()) != lock["overlay_sha256"]:
        raise RuntimeError("IRQ wait compiler overlay differs from the qualified lock")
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


def qualify_irq_wait(upstream, overlay, exe, output, pinned_compiler):
    subject = overlay.program()
    first = upstream.compile_cli(exe, subject, output, "irq-wait-1")
    if first != upstream.compile_cli(exe, subject, output, "irq-wait-2"):
        raise AssertionError("Unstable interrupt wait object")
    machine = upstream.text_bytes(output, "irq-wait", first)
    obj = output / "irq-wait-observed.o"
    obj.write_bytes(first)
    _, rows = disassemble(obj)
    opcodes = [r["mnemonic"] for r in rows]
    if opcodes.count("sti") != 1 or opcodes.count("cli") != 1 or opcodes.count("hlt") != 1:
        raise AssertionError(opcodes)
    pos = opcodes.index("sti")
    if opcodes[pos:pos + 3] != ["sti", "hlt", "cli"] or machine.count(bytes((251, 244, 250))) != 1:
        raise AssertionError("Interrupt wait must use consecutive instructions")
    # The current compiler's ordinary function envelope must stay unchanged.
    baseline = subject.replace(b"x86.irq.wait()", b"x86.irq.enable()")
    base = upstream.compile_cli(pinned_compiler, baseline, output, "irq-wait-base")
    if upstream.compile_cli(exe, baseline, output, "irq-wait-compat") != base:
        raise AssertionError("Existing interrupt operation changed")
    # The longer procedure moves the only relative call two bytes forward.
    # Check the target in both texts before comparing every other byte.
    baseline_text = upstream.text_bytes(output, "irq-wait-base", base)
    calls = [r["address"] for r in rows if r["mnemonic"] == "call"]
    if len(calls) != 1 or calls[0] <= rows[pos + 2]["address"]:
        raise AssertionError("Unexpected wrapper call")
    call = calls[0]
    def relative(address):
        return b"\xe8" + (-address - 5).to_bytes(4, "little", signed=True)
    if machine[call:call + 5] != relative(call) or baseline_text[call-2:call+3] != relative(call-2):
        raise AssertionError("Wrapper must call the local entry at offset zero")
    aligned = machine[:call] + relative(call - 2) + machine[call + 5:]
    if aligned.replace(bytes((251, 244, 250)), bytes((251,))) != baseline_text:
        raise AssertionError("Unexpected instructions outside interrupt wait")
    invalid = {
        "legacy": subject.replace(overlay.PROFILE.encode(), upstream.LEGACY.encode()),
        "missing-privilege": subject.replace(b"privilege,trap", b"trap"),
        "missing-trap": subject.replace(b"privilege,trap", b"privilege"),
        "duplicate": subject.replace(b"privilege,trap", b"privilege,privilege,trap"),
        "result": subject.replace(b"  _ =", b"  x:u64 ="),
        "operand": subject.replace(b"  _ =", b'  x:u64 = const() {"value":1}\n  _ =').replace(b"wait()", b"wait(x)"),
        "attribute": subject.replace(b"wait()", b'wait() {"value":1}'),
        "misspelled": subject.replace(b"wait()", b"waits()"),
    }
    for label, bad in invalid.items():
        upstream.compile_cli(exe, bad, output, "irq-wait-refuse-" + label, expected=2)
    upstream.compile_cli(pinned_compiler, subject, output, "irq-wait-base-refusal", expected=2)
    return {"profile": "hia-asm.v1 " + overlay.PROFILE + " selfhost_elf",
            "instruction": overlay.WORD, "text_sha256": digest(machine),
            "object_sha256": digest(first), "refusals": len(invalid) + 1}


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
    receipt = {"schema": "heptakernel.hia-irq-wait-bootstrap.v1", "status": "FAIL",
               "source": identity, "overlay_sha256": before,
               "base_lock_sha256": digest(base_lock_bytes), "shape": shape}
    try:
        with log.open("w") as stream, contextlib.redirect_stdout(stream), \
                patch.object(upstream, "candidate_source", lambda: (source, shape)), \
                patch.object(upstream, "CANDIDATE_INSTRUCTIONS", overlay.INSTRUCTION_CAPACITY):
            upstream.run(output)
        exe = output / "compiler-rebuilt-2"
        report = json.loads((output / "report.json").read_text())
        report["irq_wait"] = qualify_irq_wait(upstream, overlay, exe, output, pinned_compiler)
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
        (output / "irq-wait-bootstrap-report.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
