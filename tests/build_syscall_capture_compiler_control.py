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
    "deleted-entry-swapgs": {
        "old": "    # No GPR or memory access precedes SWAPGS. Trusted GS comes from KGS_BASE.\n    syscall_capture_swapgs(o, w)\n",
        "new": "    # Deliberately wrong: use active user GS without the entry exchange.\n",
        "case": "roundtrip", "meaning": "First XCHG faults on the actual user GS guard page.",
    },
    "deleted-return-swapgs": {
        "old": "    syscall_capture_stack_reg(o, w, 0x58, 0)\n    syscall_capture_swapgs(o, w)\n",
        "new": "    syscall_capture_stack_reg(o, w, 0x58, 0)\n",
        "case": "roundtrip", "meaning": "A real CPL3 GS load faults on the supervisor descriptor page.",
    },
    "premature-user-stack-push": {
        "old": "    # No GPR or memory access precedes SWAPGS. Trusted GS comes from KGS_BASE.\n    syscall_capture_swapgs(o, w)\n",
        "new": "    syscall_capture_stack_reg(o, w, 0x50, 0)\n    syscall_capture_swapgs(o, w)\n",
        "case": "roundtrip", "meaning": "A forbidden first PUSH faults on the unmapped incoming user stack.",
    },
    "forced-live-df-deleted-cld": {
        "old": "    emit(o, w, 0xfc)\n",
        "new": "    emit(o, w, 0xfd)\n",
        "case": "direction-flag", "meaning": "Paired source probe forces live DF after capture and omits its CLD.",
    },
    "deleted-iret": {
        "old": "    emit(o, w, 0xcf)\n",
        "new": "    emit(o, w, 0x90)\n",
        "case": "roundtrip", "meaning": "The native restore reaches its exact CPL0 sentinel after restoring GPRs.",
    },
    "swapped-capture-gprs": {
        "old": "    syscall_capture_stack_reg(o, w, 0x50, 0)\n    syscall_capture_stack_reg(o, w, 0x50, 3)\n",
        "new": "    syscall_capture_stack_reg(o, w, 0x50, 3)\n    syscall_capture_stack_reg(o, w, 0x50, 0)\n",
        "case": "roundtrip", "meaning": "Native capture exchanges actual RAX and RBX before callback observation.",
    },
    "swapped-restore-gprs": {
        "old": "    syscall_capture_stack_reg(o, w, 0x58, 3)\n    syscall_capture_stack_reg(o, w, 0x58, 0)\n",
        "new": "    syscall_capture_stack_reg(o, w, 0x58, 0)\n    syscall_capture_stack_reg(o, w, 0x58, 3)\n",
        "case": "roundtrip", "meaning": "Correct capture is followed by an incorrect actual user register return.",
    },
    "permitted-iopl-bit": {
        "old": "    syscall_capture_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)\n",
        "new": "    syscall_capture_imm(o, w, 0xf7, 0, 2, 0xffdae028, 4)\n",
        "case": "post-iopl-bit", "meaning": "An excluded IOPL bit reaches actual CPL3 RFLAGS.",
    },
}


PROBES = {
    "forced-live-df": {
        "old": "    emit(o, w, 0xfc)\n",
        "new": "    emit(o, w, 0xfd)\n    emit(o, w, 0xfc)\n",
        "case": "direction-flag", "meaning": "Positive paired source probe forces live DF then executes the production CLD.",
    },
}

# On the locked QEMU TCG build, SYSCALL clears live DF independently of FMASK.
# This real non-detection is retained separately, never counted as a negative pass.
EXPLORATORY_CONTROLS = {
    "deleted-cld": {
        "old": "    emit(o, w, 0xfc)\n",
        "new": "",
        "case": "direction-flag", "meaning": "The locked QEMU TCG oracle currently does not distinguish deletion of production CLD; an explicit exploratory run must remain FAIL.",
    },
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--compiler-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--control", required=True, choices=sorted({**CONTROLS, **PROBES, **EXPLORATORY_CONTROLS}))
    args = parser.parse_args()
    root, directory = args.root.resolve(), args.output.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    spec = importlib.util.spec_from_file_location("syscall_capture_bootstrap", ROOT / "tools/bootstrap_hia_syscall_capture.py")
    bootstrap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bootstrap)
    compiler_dir = args.compiler_dir.resolve()
    qualified = bootstrap.validate_compiler(compiler_dir)
    identity = bootstrap.source_identity(root, qualified["commit"])
    overlay = bootstrap.load_overlay()
    control = {**CONTROLS, **PROBES, **EXPLORATORY_CONTROLS}[args.control]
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
    report = {"schema": "heptakernel.syscall-capture-compiler-source-control.v1",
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

