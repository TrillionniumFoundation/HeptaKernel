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
    "wrong-cr2-register": {
        "old": "    emit(o, w, 0x0f)\n    emit(o, w, 0x20)\n    emit(o, w, 0xd0)\n",
        "new": "    emit(o, w, 0x0f)\n    emit(o, w, 0x20)\n    emit(o, w, 0xd8)\n",
        "case": "read-write", "meaning": "The native capture saves actual CR3 in the CR2 slot and the fault callback refuses it.",
    },
    "swapped-capture-gprs": {
        "old": "    pf_user_stack_reg(o, w, 0x50, 0)\n    pf_user_stack_reg(o, w, 0x50, 3)\n",
        "new": "    pf_user_stack_reg(o, w, 0x50, 3)\n    pf_user_stack_reg(o, w, 0x50, 0)\n",
        "case": "read-write", "meaning": "Actual RAX/RBX are exchanged in the native raw capture.",
    },
    "swapped-restore-gprs": {
        "old": "    pf_user_stack_reg(o, w, 0x58, 3)\n    pf_user_stack_reg(o, w, 0x58, 0)\n",
        "new": "    pf_user_stack_reg(o, w, 0x58, 0)\n    pf_user_stack_reg(o, w, 0x58, 3)\n",
        "case": "read-write", "meaning": "Correct raw capture is followed by an actual swapped user RAX/RBX return.",
    },
    "deleted-cld": {
        "old": "    emit(o, w, 0xfc)\n", "new": "",
        "case": "read-write", "meaning": "The actual incoming user DF remains live and the callback refuses before writing its records.",
    },
    "deleted-iret": {
        "old": "    emit(o, w, 0xcf)\n", "new": "    emit(o, w, 0x90)\n",
        "case": "read-write", "meaning": "The exact native sentinel traps after all GPRs and user GS have been restored.",
    },
    "reject-raw-rf": {
        "old": "    pf_user_imm(o, w, 0xf7, 0, 2, 0xffdaf028, 4)\n",
        "new": "    pf_user_imm(o, w, 0xf7, 0, 2, 0xffdbf028, 4)\n",
        "case": "read-write", "meaning": "The real hardware saved RF flag is incorrectly rejected at the exact pre-flags guard.",
    },
    "wrong-error-offset": {
        "old": "    mem(o, w, 0x8b, 2, 0, 128)\n",
        "new": "    mem(o, w, 0x8b, 2, 0, 120)\n",
        "case": "read-write", "meaning": "Using the captured RAX slot as the error code fails the exact incoming error guard.",
    },
    "deleted-return-swapgs": {
        "old": "    pf_user_stack_reg(o, w, 0x58, 0)\n    pf_user_swapgs(o, w)\n",
        "new": "    pf_user_stack_reg(o, w, 0x58, 0)\n",
        "case": "one-fault-gs-probe", "meaning": "The actual final GS/KGS MSRs remain reversed in a bounded one-fault CPL3 completion probe.",
    },
}
PROBES = {}
EXPLORATORY_CONTROLS = {}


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
    spec = importlib.util.spec_from_file_location("pf_user_bootstrap", ROOT / "tools/bootstrap_hia_pf_user.py")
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
    report = {"schema": "heptakernel.pf-user-compiler-source-control.v1",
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

