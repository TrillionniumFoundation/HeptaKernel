#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the released IRQ compiler and reject altered qualification inputs.

Only the original, locked compiler is executed. Mutation checks operate on
private copies and call the read-only release validator; altered executables
are never launched. This campaign does not qualify hardware IRQ behavior.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import bootstrap_hia_irq_user as qualification


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def rejected(directory: Path, case: str) -> dict:
    try:
        qualification.validate_compiler(directory)
    except RuntimeError as error:
        return {"case": case, "status": "PASS", "rejection": str(error)}
    raise RuntimeError("Altered release input was accepted: " + case)


def changed_file(directory: Path, path: Path, case: str) -> dict:
    original = path.read_bytes()
    if not original:
        raise RuntimeError("Mutation requires a nonempty qualification input")
    changed = bytes((original[0] ^ 1,)) + original[1:]
    path.write_bytes(changed)
    try:
        result = rejected(directory, case)
        result.update(original_sha256=hashlib.sha256(original).hexdigest(),
                      changed_sha256=hashlib.sha256(changed).hexdigest())
        return result
    finally:
        path.write_bytes(original)


def qualify_mutation_refusals(directory: Path, lock: dict, evidence: dict) -> list:
    """Preserve every original input while testing stale/altered readback."""
    files = {"report.json", lock["compiler_source"], "compiler",
             "compiler-rebuilt-1", "compiler-rebuilt-2",
             "B1.image.bin", "B2.image.bin", "B3.image.bin",
             "irq-user-1.stdout", "irq-user-2.stdout", "irq-user.o", "irq-user.text"}
    legacy = evidence["irq_user"]["old_profile_byte_identical_objects"]
    for name in legacy:
        files.update(("base-" + name + ".stdout", "extended-" + name + ".stdout"))
    sources = set(evidence["frozen_inputs"])
    sources.add("compatibility/hia-irq-user-toolchain-lock.json")
    sources.update("src/" + name + ".hepta" for name in legacy)
    results = []
    with tempfile.TemporaryDirectory(prefix="heptakernel-irq-release-") as temporary:
        temporary = Path(temporary)
        copied, source = temporary / "compiler", temporary / "source"
        copied.mkdir()
        for name in sorted(files):
            shutil.copy2(directory / name, copied / name)
        for name in sorted(sources):
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
        with patch.multiple(qualification, ROOT=source,
                            LOCK=source / "compatibility/hia-irq-user-toolchain-lock.json",
                            BASE_LOCK=source / "compatibility/hia-kernel-toolchain-lock.json",
                            OVERLAY=source / "tools/hia_irq_user_overlay.py"):
            qualification.validate_compiler(copied)
            for name in sorted(files - {"report.json"}):
                results.append(changed_file(copied, copied / name, "artifact:" + name))
            for name in sorted(sources - {"compatibility/hia-irq-user-toolchain-lock.json"}):
                results.append(changed_file(copied, source / name, "source:" + name))
            report_path = copied / "report.json"
            report_bytes = report_path.read_bytes()
            altered_reports = {
                "failed-qualification": {"status": "FAIL"},
                "incomplete-generations": {"native_generations": 2},
                "missing-native-rebuild": {"empty_path_rebuilds": 1},
                "stale-compiler": {"compiler_sha256": "0" * 64},
                "stale-compiler-source": {"source_sha256": "0" * 64},
                "wrong-profile": {"irq_user": {**evidence["irq_user"], "profile": "other"}},
                "stale-terminal": {"irq_user": {**evidence["irq_user"], "text_sha256": "0" * 64}},
                "parent-path-input": {"frozen_inputs": {"../outside": "0" * 64}},
                "absolute-path-input": {"frozen_inputs": {"/outside": "0" * 64}},
            }
            try:
                for name, updates in altered_reports.items():
                    altered = deepcopy(evidence)
                    altered.update(updates)
                    write_json(report_path, altered)
                    results.append(rejected(copied, "report:" + name))
            finally:
                report_path.write_bytes(report_bytes)
            qualification.validate_compiler(copied)
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    directory, output = args.compiler_dir.resolve(), args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = {"schema": "heptakernel.irq-user-toolchain-readback.v1", "status": "FAIL",
              "output": str(output), "compiler_directory": str(directory),
              "hardware_external_irq_qualified": False,
              "syscall_irq_composition_qualified": False, "full_linux_acceptance": "HOLD"}
    try:
        before = qualification.validate_compiler(directory)
        lock = json.loads(qualification.LOCK.read_bytes())
        evidence = json.loads((directory / "report.json").read_bytes())
        sources = {str(path.relative_to(ROOT)): digest(path) for path in (
            Path(__file__).resolve(), qualification.LOCK, qualification.BASE_LOCK,
            qualification.OVERLAY, ROOT / "tools/bootstrap_hia_irq_user.py",
            ROOT / lock["abi"], ROOT / lock["entry_source"])}
        for name, expected in sources.items():
            raw = (ROOT / name).read_bytes()
            if hashlib.sha256(raw).hexdigest() != expected:
                raise RuntimeError("Source changed during snapshot: " + name)
            target = output / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        source = (ROOT / lock["entry_source"]).read_bytes()
        compiler = directory / lock["compiler"]
        compilations = []
        subjects = (("native-1", source, 0), ("native-2", source, 0),
                    ("wrong-profile", source.replace(b"program.irq-user.v1", b"program.kernel-tlb.v1"), 2))
        for name, subject, status in subjects:
            (output / (name + ".hepta")).write_bytes(subject)
            result = subprocess.run([str(compiler)], input=subject, capture_output=True,
                                    env={"PATH": ""}, timeout=30, check=False)
            (output / (name + ".stdout")).write_bytes(result.stdout)
            (output / (name + ".stderr")).write_bytes(result.stderr)
            if result.returncode != status:
                raise RuntimeError(f"{name}: expected exit {status}, got {result.returncode}")
            if status == 0 and hashlib.sha256(result.stdout).hexdigest() != lock["terminal_elf_sha256"]:
                raise RuntimeError("Native IRQ ELF differs from release lock")
            if status != 0 and result.stdout:
                raise RuntimeError("Refused profile emitted object bytes")
            compilations.append({"case": name, "exit_code": result.returncode,
                                 "stdout_bytes": len(result.stdout),
                                 "stdout_sha256": hashlib.sha256(result.stdout).hexdigest()})
        mutations = qualify_mutation_refusals(directory, lock, evidence)
        if qualification.validate_compiler(directory) != before:
            raise RuntimeError("Original compiler qualification changed")
        for name, expected in sources.items():
            if digest(ROOT / name) != expected:
                raise RuntimeError("Release source changed: " + name)
        report.update(status="PASS", release=before, source_inputs=sources,
                      native_compilations=compilations, mutation_refusals=mutations,
                      mutation_refusal_count=len(mutations), original_inputs_reread=True,
                      altered_executables_launched=False, temporary_copies_removed=True)
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in
                      ("status", "mutation_refusal_count", "original_inputs_reread")}))


if __name__ == "__main__":
    main()
