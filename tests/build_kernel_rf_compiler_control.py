#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile an explicit verifier/lowering source control using the locked compiler.

These are intentionally incorrect native compilers used only by the negative
campaign. Neither a released compiler nor a compiled subject is byte-patched.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

CONTROLS = {
    "deleted-iret": {
        "old": "    emit(o, w, 0xcf)\n", "new": "    emit(o, w, 0x90)\n",
        "case": "integer-frame", "meaning": "The final native IRETQ becomes NOP, reaching its sentinel.",
    },
    "swapped-capture-gprs": {
        "old": "    kernel_rf_stack_reg(o, w, 0x50, 0)\n    kernel_rf_stack_reg(o, w, 0x50, 3)\n",
        "new": "    kernel_rf_stack_reg(o, w, 0x50, 3)\n    kernel_rf_stack_reg(o, w, 0x50, 0)\n",
        "case": "integer-frame", "meaning": "Capture exchanges the original RAX and RBX values.",
    },
    "swapped-restore-gprs": {
        "old": "    kernel_rf_stack_reg(o, w, 0x58, 3)\n    kernel_rf_stack_reg(o, w, 0x58, 0)\n",
        "new": "    kernel_rf_stack_reg(o, w, 0x58, 0)\n    kernel_rf_stack_reg(o, w, 0x58, 3)\n",
        "case": "integer-frame", "meaning": "Return exchanges the saved RAX and RBX values.",
    },
    "refused-real-rf": {
        "old": "    kernel_rf_imm(o, w, 0xf7, 0, 2, 0xfffef528, 4)\n",
        "new": "    kernel_rf_imm(o, w, 0xf7, 0, 2, 0xfffff528, 4)\n",
        "case": "rf-breakpoint", "meaning": "An otherwise admitted frame with RF is refused.",
    },
    "cleared-rf-before-iret": {
        "old": "    kernel_rf_frame_check(o, w)\n    kernel_rf_reg(o, w, 0x89, 0, 4)\n",
        "new": "    kernel_rf_frame_check(o, w)\n"
               "    mem(o, w, 0x8b, 2, 0, 136)\n"
               "    kernel_rf_imm(o, w, 0x81, 4, 2, 0xfffeffff, 4)\n"
               "    mem(o, w, 0x89, 2, 0, 136)\n"
               "    kernel_rf_reg(o, w, 0x89, 0, 4)\n",
        "case": "rf-breakpoint", "meaning": "RF is cleared in the original frame after validation, causing real #DB.",
    },
    "permitted-iopl-bit": {
        "old": "    kernel_rf_imm(o, w, 0xf7, 0, 2, 0xfffef528, 4)\n",
        "new": "    kernel_rf_imm(o, w, 0xf7, 0, 2, 0xfffee528, 4)\n",
        "case": "pre-reserved-rflags-12", "meaning": "An excluded IOPL bit passes both validators and reaches IRETQ.",
    },
    "omitted-caller-if": {
        "old": "    kernel_rf_imm(o, w, 0xf7, 0, 2, 0x200, 4)\n    kernel_rf_guard(o, w, 4)\n",
        "new": "    kernel_rf_imm(o, w, 0xf7, 0, 2, 0x200, 4)\n",
        "case": "pre-caller-if", "meaning": "An interruptible caller reaches the frame commit.",
    },
    "widened-caller-selector": {
        "old": "    kernel_rf_selector(o, w, 1, 0x18)\n",
        "new": "    kernel_rf_selector(o, w, 1, 0x20)\n",
        "case": "pre-caller-cs", "meaning": "Current CS 0x20 is incorrectly admitted by pre/post guards.",
    },
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--control", required=True, choices=sorted(CONTROLS))
    args = parser.parse_args()
    root, directory = args.root.resolve(), args.output.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location("kernel_rf_bootstrap", ROOT / "tools/bootstrap_hia_kernel_rf.py")
    bootstrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bootstrap)
    compiler_dir = args.compiler_dir.resolve()
    qualified = bootstrap.validate_compiler(compiler_dir)
    identity = bootstrap.source_identity(root, qualified["commit"])
    overlay = bootstrap.load_overlay()
    control = CONTROLS[args.control]
    original = overlay.LOWERING
    if original.count(control["old"]) != 1:
        raise AssertionError("Compiler-source control anchor is not unique")
    overlay.LOWERING = original.replace(control["old"], control["new"], 1)
    (directory / "control-lowering.core.txt").write_text(overlay.LOWERING)
    sys.path.insert(0, str(root))
    from tools import qualify_hia_kernel_selfhost_invlpg as upstream
    source, shape = overlay.candidate_source(upstream)
    (directory / "control-compiler.hepta").write_bytes(source)
    executable_source = upstream.HEADER.replace(b"selfhost\n", b"selfhost_exec\n") + source[len(upstream.HEADER):]
    (directory / "control-compiler-executable.hepta").write_bytes(executable_source)
    compiler = compiler_dir / "compiler-rebuilt-2"
    produced = []
    for attempt in (1, 2):
        result = subprocess.run([str(compiler)], input=executable_source, capture_output=True,
                                env={"PATH": ""}, cwd=directory, timeout=90)
        (directory / f"compile-{attempt}.stderr").write_bytes(result.stderr)
        if result.returncode or result.stderr or not result.stdout.startswith(b"\x7fELF"):
            raise AssertionError(("Native compiler-source control failed", result.returncode))
        produced.append(result.stdout)
    if produced[0] != produced[1]:
        raise AssertionError("Controlled native compiler is not reproducible")
    executable = directory / "compiler-control"
    executable.write_bytes(produced[0])
    executable.chmod(0o755)
    if bootstrap.validate_compiler(compiler_dir) != qualified:
        raise AssertionError("Qualified producer changed")
    if bootstrap.source_identity(root, qualified["commit"]) != identity:
        raise AssertionError("Upstream source changed")
    report = {"schema": "heptakernel.kernel-rf-compiler-source-control.v1",
              "status": "PASS", "control": args.control, "description": control,
              "source_identity": identity, "qualified_producer": qualified,
              "producer_sha256": digest(compiler.read_bytes()),
              "compiler": str(executable), "compiler_sha256": digest(produced[0]),
              "compiler_source_sha256": digest(source),
              "executable_source_sha256": digest(executable_source),
              "lowering_source_sha256": digest(overlay.LOWERING.encode()), "shape": shape,
              "empty_path_identical_compiles": 2,
              "subject_or_compiler_binary_patched": False}
    (directory / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
