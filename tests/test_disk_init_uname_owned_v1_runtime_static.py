#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read a saved owned-uname static composition and reject altered binding claims."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import ExitStack
import copy
import ctypes
import json
from pathlib import Path
import shutil
import subprocess
import sys
from unittest import mock

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static binding checks require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_uname_owned_v1_runtime as binding

def run(report_path, output):
    report_path, output = Path(report_path).resolve(), Path(output).resolve()
    assert not output.exists(), "Use a fresh readback output"
    saved = json.loads(report_path.read_bytes())
    expected_tools = {str(Path(saved["tools"][name]["path"]).resolve()) for name in ("nm", "objdump")}
    original_popen = subprocess.Popen
    static_readers = Counter()
    def deny(*args, **kwargs):
        raise AssertionError("Subject compilation, loading, or execution is forbidden in static readback")
    def guarded_popen(args, *positional, **kwargs):
        assert isinstance(args, (list, tuple)) and args and not kwargs.get("shell"), "Shell execution forbidden"
        first = str(args[0])
        selected = first if Path(first).is_absolute() else shutil.which(first)
        assert selected, "Unknown static reader"
        actual = str(Path(selected).resolve())
        assert actual in expected_tools, ("Nonreader executable forbidden", actual)
        assert kwargs.get("executable") in (None, args[0], actual), "Executable override forbidden"
        static_readers[actual] += 1
        return original_popen(args, *positional, **kwargs)
    rejected = []
    def expect_rejection(name, action):
        try:
            action()
        except (AssertionError, ValueError, KeyError) as error:
            rejected.append(dict(name=name, rejected=True, exception=type(error).__name__, detail=str(error)))
        else:
            raise AssertionError("Altered binding was accepted: " + name)
    with ExitStack() as scope:
        scope.enter_context(mock.patch.object(subprocess, "Popen", guarded_popen))
        for name in ("CDLL", "PyDLL", "CFUNCTYPE"):
            scope.enter_context(mock.patch.object(ctypes, name, deny))
        scope.enter_context(mock.patch.object(binding, "build", deny))
        scope.enter_context(mock.patch.object(binding.caller_build, "build", deny))
        scope.enter_context(mock.patch.object(binding.caller_build, "compile_source", deny))
        actual = binding.verify(report_path)
        assert actual == saved
        inventory = saved["inventory"]
        final = binding.native.image_elf(binding.read_receipt(saved["linked"]))
        for key, value, label in (
            ("guest_qualified", True, "invented_guest_qualification"),
            ("default_runtime_adopted", True, "invented_default_adoption"),
            ("guest_executions", 1, "invented_guest_execution"),
            ("full_linux_acceptance", "PASS", "invented_linux_acceptance"),
        ):
            changed = copy.deepcopy(saved)
            changed[key] = value
            expect_rejection(label, lambda changed=changed: binding.verify(changed))
        for key, value, label in (
            ("native_seals", 0, "unsealed_native_inputs"),
            ("candidate_descriptor", saved["sealed_inputs"]["owner_descriptor"], "wrong_caller_descriptor"),
            ("candidate_selector", "/proc/self/fd/*", "nonexclusive_metadata_selector"),
        ):
            changed = copy.deepcopy(saved["sealed_inputs"])
            changed[key] = value
            expect_rejection(label, lambda changed=changed: binding.descriptor_binding(
                changed, inventory, binding.read_receipt(saved["linker"])))
        changed = copy.deepcopy(final)
        section = changed["sections"][binding.author.OWNED_SECTION]
        section["data"] = bytes([section["data"][0] ^ 1]) + section["data"][1:]
        expect_rejection("changed_owned_metadata_byte", lambda: binding.metadata_binding(inventory, changed))
        changed = copy.deepcopy(final)
        changed["sections"][".hia.abi.wrong_owner"] = changed["sections"].pop(binding.author.OWNER_SECTION)
        expect_rejection("renamed_identity_metadata_owner", lambda: binding.metadata_binding(inventory, changed))
        for export, label in ((binding.EXPORT, "changed_caller_text_byte"), (binding.OWNER, "changed_owner_text_byte")):
            changed = copy.deepcopy(final)
            text = changed["sections"][".text"]
            offset = changed["symbols"][export]["value"] - text["address"]
            data = bytearray(text["data"])
            data[offset] ^= 1
            text["data"] = bytes(data)
            expect_rejection(label, lambda changed=changed: binding.added_text_binding(inventory, changed))
        changed = copy.deepcopy(final)
        changed["symbols"][binding.OWNER]["value"] += 1
        expect_rejection("retargeted_identity_provider", lambda: binding.added_text_binding(inventory, changed))
        rows = saved["executable_binding"]["images"][0]["native"]
        expect_rejection("missing_appended_native_owner", lambda: binding.native_ranges(rows[:-1], final, inventory))
        changed_inventory = copy.deepcopy(inventory)
        changed_inventory["object_paths"][0], changed_inventory["object_paths"][1] = (
            changed_inventory["object_paths"][1], changed_inventory["object_paths"][0])
        expect_rejection("reordered_original_native_inputs", lambda: binding.native_ranges(rows, final, changed_inventory))
        changed = copy.deepcopy(saved)
        changed["commands"][2]["command"][-1] = changed["commands"][2]["command"][-2]
        expect_rejection("changed_saved_linker_command", lambda: binding.command_binding(changed))
    assert len(rejected) == 15
    result = dict(schema="heptakernel.disk-init-uname-owned-static-readback.v1", status="PASS",
        reader=binding.identity(__file__), composition=binding.identity(report_path),
        complete_runtime101_verifier_reexecuted=True, complete_runtime103_static_binding_reexecuted=True,
        altered_binding_controls=rejected, altered_binding_controls_rejected=len(rejected),
        allowed_static_reader_processes=dict(sorted(static_readers.items())),
        subject_execution_blockers_installed=True, new_hia_compiler_invocations=0,
        new_native_calls=0, new_guest_executions=0, new_links=0,
        runtime_qualified=False, default_runtime_adopted=False, full_linux_acceptance="HOLD")
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-report", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = run(args.runtime_report, args.output)
    print(json.dumps(dict(status=result["status"], output=str(args.output.resolve()),
        altered_binding_controls_rejected=result["altered_binding_controls_rejected"],
        new_native_calls=0, new_guest_executions=0, runtime_qualified=False), sort_keys=True))

if __name__ == "__main__":
    main()
