#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source contracts and explicit native/readback qualification for IRQ switching.

Default execution runs the finite source-contract suite. --compiler-dir and
--output additionally compile the real entry twice, reject a wrong profile,
and exercise the read-only release validator with substituted input bytes.
Those substitutions never alter or execute any original artifact.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


qualification = load("tools/bootstrap_hia_irq_switch.py", "irq_switch_release_test")
overlay = load("tools/hia_irq_switch_overlay.py", "irq_switch_overlay_test")


class SourceContracts(unittest.TestCase):
    def test_predecessor_source_identities(self):
        lock = json.loads(qualification.PREDECESSOR_LOCK.read_bytes())
        for path, field in (("tools/hia_irq_user_overlay.py", "overlay_sha256"),
                           ("tools/bootstrap_hia_irq_user.py", "bootstrap_sha256"),
                           ("src/x86_native_irq_user.hepta", "entry_source_sha256"),
                           ("compatibility/x86-irq-user-abi.json", "abi_sha256")):
            self.assertEqual(qualification.digest((ROOT / path).read_bytes()), lock[field])

    def test_distinct_entry(self):
        self.assertEqual(qualification.ENTRY.read_bytes(), overlay.program())
        self.assertNotEqual(overlay.PROFILE, overlay._base.PROFILE)
        self.assertNotEqual(overlay.WORD, overlay._base.WORD)
        self.assertLessEqual(len(overlay.PROFILE), 32)

    def test_preserved_raw_frame_layout(self):
        new = json.loads(qualification.ABI.read_bytes())
        old = json.loads((ROOT / "compatibility/x86-irq-user-abi.json").read_bytes())
        self.assertEqual(new["raw_frame"]["layout"], old["raw_frame"]["layout"])
        self.assertEqual(new["raw_frame"]["bytes"], 160)
        self.assertEqual(new["descriptor"], old["descriptor"])

    def test_callback_stack_contract(self):
        abi = json.loads(qualification.ABI.read_bytes())
        self.assertEqual(abi["callback"]["entry_rsp"], "original TSS.RSP0 - 168")
        self.assertFalse(abi["callback"]["status_only_callback_accepted"])
        self.assertTrue(abi["callback"]["same_frame_return_permitted"])

    def test_independent_oracle_selects_before_pops(self):
        oracle = overlay.ORACLE
        self.assertEqual(oracle.count("movq %rax,%rsp\n"), 1)
        self.assertIn("movq %rax,%rsp\npopq %r15\n", oracle)
        self.assertEqual(oracle.count("call *%rax\n"), 1)
        self.assertLess(oracle.index("call *%rax\n"), oracle.index("movq %rax,%rsp\n"))
        self.assertNotIn("call *%rax\ntestq %rax,%rax\nguard jz\n", oracle)

    def test_complete_capture_and_restore_oracle(self):
        restore = overlay.ORACLE.split("movq %rax,%rsp\n", 1)[1]
        for register in overlay._REGISTERS:
            self.assertEqual(overlay.ORACLE.count("pushq %" + register + "\n"), 1)
            self.assertEqual(restore.count("popq %" + register + "\n"), 1)
        self.assertTrue(overlay.ORACLE.endswith("swapgs\niretq\nud2\n"))

    def test_all_pre_and_selected_frame_guards(self):
        for marker in ("leaq 159(%rax),%rdx", "movq 128(%rax),%rdx", "movq 152(%rax),%rdx",
                       "movq 120(%rax),%rdx", "movq 144(%rax),%rdx", "movq 136(%rax),%rdx"):
            self.assertEqual(overlay.ORACLE.count(marker), 2)
        self.assertEqual(overlay.ORACLE.count("guard ") - 1, 39)

    def test_predecessor_return_stays_unchanged(self):
        self.assertIn("call *%rax\ntestq %rax,%rax\nguard jz\nmovq %rsp,%rax\n", overlay._base.ORACLE)
        self.assertNotIn("movq %rax,%rsp\n", overlay._base.ORACLE)


def altered_read_refused(directory, path, replacement, label):
    original_reader = Path.read_bytes
    requested = Path(path).resolve()
    reads = 0

    def read(current):
        nonlocal reads
        if current.resolve() == requested:
            reads += 1
            return replacement
        return original_reader(current)

    try:
        with patch.object(Path, "read_bytes", read):
            qualification.validate_compiler(directory)
    except (RuntimeError, ValueError, KeyError) as error:
        if not reads:
            raise AssertionError("Mutation was not read: " + label)
        return {"case": label, "status": "PASS", "substituted_reads": reads,
                "rejection": str(error), "original_files_changed": False}
    raise AssertionError("Altered read was admitted: " + label)


def qualify_readback(directory, output):
    directory, output = directory.resolve(), output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "heptakernel.irq-switch-toolchain-readback.v1", "status": "FAIL",
        "compiler_directory": str(directory), "guest_executions": 0,
        "mutation_method": "substituted reads into the original read-only validator",
        "altered_executables_launched": False, "original_files_changed": False,
        "full_linux_acceptance": "HOLD"}
    try:
        before = qualification.validate_compiler(directory)
        lock = json.loads(qualification.LOCK.read_bytes())
        evidence = json.loads((directory / "report.json").read_bytes())
        source = qualification.ENTRY.read_bytes()
        cases = (("native-1", source, 0), ("native-2", source, 0),
                 ("wrong-profile", source.replace(b"program.irq-switch.v1", b"program.irq-user.v1"), 2))
        compilations = []
        for name, program, expected in cases:
            (output / (name + ".hepta")).write_bytes(program)
            run = subprocess.run([str(directory / lock["compiler"])], input=program,
                capture_output=True, env={"PATH": ""}, timeout=30, check=False)
            (output / (name + ".stdout")).write_bytes(run.stdout)
            (output / (name + ".stderr")).write_bytes(run.stderr)
            if run.returncode != expected or (expected and run.stdout):
                raise RuntimeError("Unexpected native result: " + name)
            if expected == 0 and qualification.digest(run.stdout) != lock["terminal_elf_sha256"]:
                raise RuntimeError("Native selected-frame terminal differs from its lock")
            compilations.append({"case": name, "exit_code": run.returncode,
                "stdout_bytes": len(run.stdout), "stdout_sha256": qualification.digest(run.stdout)})
        mutations = []
        paths = [(directory / name, "artifact:" + name) for name in before["artifacts"]]
        paths += [(ROOT / name, "source:" + name) for name in qualification.FROZEN_PATHS]
        for path, label in paths:
            data = path.read_bytes()
            changed = bytes((data[0] ^ 1,)) + data[1:]
            mutations.append(altered_read_refused(directory, path, changed, label))
        variants = {
            "failed": {"status": "FAIL"}, "fewer-generations": {"native_generations": 2},
            "missing-rebuild": {"empty_path_rebuilds": 1}, "missing-source-closure": {"frozen_inputs": {}},
            "incomplete-output-inventory": {"output_files": {}},
            "wrong-compiler": {"compiler_sha256": "0" * 64},
            "wrong-source": {"source_sha256": "0" * 64},
            "same-frame-only": {"irq_switch": {**evidence["irq_switch"], "callback_selected_frame_supported": False}},
            "missing-selected-guard": {"irq_switch": {**evidence["irq_switch"], "guard_offsets": {}}},
            "forged-selected-offset": {"irq_switch": {**evidence["irq_switch"], "selected_stack_switch_offset": 0}},
        }
        for name, change in variants.items():
            altered = deepcopy(evidence); altered.update(change)
            mutations.append(altered_read_refused(directory, directory / "report.json",
                json.dumps(altered, sort_keys=True).encode(), "report:" + name))
        if qualification.validate_compiler(directory) != before:
            raise RuntimeError("Original release changed during readback")
        report.update(status="PASS", release=before, native_compilations=compilations,
                      mutation_refusals=mutations, mutation_refusal_count=len(mutations),
                      original_inputs_reread=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        qualification.write_json(output / "report.json", report)
    print(json.dumps({k: report[k] for k in ("status", "mutation_refusal_count", "original_inputs_reread")}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    args, remaining = parser.parse_known_args()
    if args.compiler_dir is None and args.output is None:
        unittest.main(argv=[sys.argv[0], *remaining])
    elif args.compiler_dir is not None and args.output is not None and not remaining:
        qualify_readback(args.compiler_dir, args.output)
    else:
        parser.error("Native readback requires both --compiler-dir and --output")


if __name__ == "__main__":
    main()
