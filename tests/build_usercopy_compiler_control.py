#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile a result/register-restoration control using the locked compiler.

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

CONTROLS = {'swapped-restore-gprs': {'case': 'from-cross-missing',
                          'meaning': 'The native PF IRET path restores RAX and RBX into opposite '
                                     'registers.',
                          'new': '    usercopy_stack(o, w, 0x58, 0)\n    usercopy_stack(o, w, 0x58, 3)\n',
                          'old': '    usercopy_stack(o, w, 0x58, 3)\n    usercopy_stack(o, w, 0x58, 0)\n'},
 'wrong-prefix': {'case': 'from-cross-missing',
                  'meaning': 'Returns requested count rather than the actual hardware-copied prefix.',
                  'new': '    fixup = get(w, 56)\n    usercopy_reg(o, w, 0x89, 2, 0)\n',
                  'old': '    fixup = get(w, 56)\n    usercopy_reg(o, w, 0x89, 8, 0)\n'}}
CONTROLS["swapped-volatile-restore"] = {
    "old": "    while reg >= 8:\n        usercopy_stack(o, w, 0x58, reg)\n        reg = reg - 1\n",
    "new": "    while reg >= 8:\n        if reg == 11:\n            usercopy_stack(o, w, 0x58, 10)\n        else:\n            if reg == 10:\n                usercopy_stack(o, w, 0x58, 11)\n            else:\n                usercopy_stack(o, w, 0x58, reg)\n        reg = reg - 1\n",
    "case": "from-cross-missing",
    "meaning": "Native PF return exchanges interrupted R10/R11; prefix and callee-saved registers stay correct.",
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
    spec = importlib.util.spec_from_file_location("usercopy_bootstrap", ROOT / "tools/bootstrap_hia_usercopy.py")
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
    report = {"schema": "heptakernel.usercopy-compiler-source-control.v1",
              "status": "PASS", "control": args.control, "description": control,
              "source_identity": identity, "qualified_producer": qualified,
              "producer_sha256": digest(compiler.read_bytes()),
              "compiler": str(executable), "compiler_sha256": digest(produced[0]),
              "compiler_source_sha256": digest(source),
              "executable_source_sha256": digest(executable_source),
              "lowering_source_sha256": digest(overlay.LOWERING.encode()), "shape": shape,
              "empty_path_identical_compiles": 2,
              "subject_or_compiler_binary_patched": False,
              "admission_guards_modified": False,
              "builder_sha256": digest(Path(__file__).read_bytes())}
    (directory / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()

