#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native admission/link object identity and sealed-input regression checks."""
from __future__ import annotations

import argparse
import ctypes as C
import errno
import json
import os
from pathlib import Path
import struct
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_hia_vfs_linked_io as build
import test_hia_link_scalar as scalar
from hia_object_snapshot import sealed_objects
from vfs_linked_io_support import load_checked, routing_probe_source


def call(report):
    library, function, identity = load_checked(Path(report["linked"]["path"]))
    request = C.create_string_buffer(struct.pack("<Q", 0) + bytes(120))
    user = C.create_string_buffer(4096)
    state = C.create_string_buffer(9024)
    result = function(C.addressof(request), 128, C.addressof(user), 4096,
                      C.addressof(state), 9024)
    assert result == 11, result
    return dict(result=result, identity=identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-dir", type=Path, required=True)
    parser.add_argument("--core-compiler", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve(); output.mkdir(parents=True, exist_ok=False)
    compiler = args.compiler_dir.resolve() / "compiler-rebuilt-2"
    core = args.core_compiler.resolve()
    qualification = build.bootstrap.validate_compiler(compiler.parent)
    lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    assert build.sha(core.read_bytes()) == lock["compiler_sha256"]
    report = dict(schema="heptakernel.hia-object-snapshot.v1", status="FAIL",
                  compiler_qualification=qualification, observations=[],
                  routing_probes_are_not_file_semantics=True,
                  full_linux_acceptance="HOLD")
    def save():
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    paths = [ROOT / name for name in (
        "tools/hia_object_snapshot.py", "tools/build_hia_vfs_linked_io.py",
        "tests/test_hia_link_scalar.py", "tests/test_hia_object_snapshot.py",
        "tests/vfs_linked_io_support.py", "tests/hia_link_scalar_support.py",
        "tests/hia_link_views_support.py", "src/hia_view_prelink.hepta",
        "src/x86_vfs_linked_io_dispatch.hepta")]
    frozen = {str(p.relative_to(ROOT)): build.sha(p.read_bytes()) for p in paths}
    report["inputs"] = frozen
    for path in paths:
        target = output / "inputs" / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True); target.write_bytes(path.read_bytes())
    try:
        source_dir = output / "objects"; source_dir.mkdir()
        sources = {
            "router": build.SOURCE.read_bytes(),
            "sequential": build.provider_source(routing_probe_source("vfs_exec_io_syscalls", 11), "vfs_exec_io_syscalls"),
            "positional": build.provider_source(routing_probe_source("vfs_exec_pio_syscalls", 22), "vfs_exec_pio_syscalls"),
            "replacement": build.provider_source(routing_probe_source("vfs_exec_io_syscalls", 99), "vfs_exec_io_syscalls"),
        }
        metadata = {name: build.compile_twice(compiler, source_dir, name, data) for name, data in sources.items()}
        objects = [Path(metadata[name]["path"]) for name in ("router", "sequential", "positional")]
        identities = [metadata[name]["object_sha256"] for name in ("router", "sequential", "positional")]
        original = objects[1].read_bytes(); replacement = Path(metadata["replacement"]["path"]).read_bytes()
        assert original != replacement
        report["compiled_objects"] = metadata

        def link(name):
            destination = output / name; destination.mkdir()
            return build.admit_and_link(core, destination, objects,
                                        expected_object_sha256=identities)

        normal = link("normal")
        report["observations"].append(dict(case="normal", status="PASS", build=normal, native=call(normal)))
        with sealed_objects(objects, identities) as snapshot:
            assert snapshot["payloads"] == [path.read_bytes() for path in snapshot["paths"]]
            refused = 0
            for descriptor in snapshot["descriptors"]:
                for operation in (lambda: os.pwrite(descriptor, b"x", 0),
                                  lambda: os.ftruncate(descriptor, 0)):
                    try:
                        operation()
                    except OSError as error:
                        assert error.errno == errno.EPERM
                        refused += 1
                    else:
                        raise AssertionError("Sealed input unexpectedly accepted a change")
            report["observations"].append(dict(case="sealed-inputs", status="PASS", refused_operations=refused))

        objects[1].write_bytes(replacement)
        try:
            try:
                link("changed-before-snapshot")
            except RuntimeError as error:
                assert "recorded compiler outputs" in str(error)
                assert not (output / "changed-before-snapshot" / "bundle.bin").exists()
                report["observations"].append(dict(case="changed-before-snapshot", status="REFUSED", reason=str(error)))
            else:
                raise AssertionError("Changed compiler output accepted")
        finally:
            objects[1].write_bytes(original)

        native_gate_call = build.gate_call
        def changed_after_gate(*args, **kwargs):
            result = native_gate_call(*args, **kwargs)
            assert result[0] == 0
            objects[1].write_bytes(replacement)
            return result
        try:
            with patch.object(build, "gate_call", changed_after_gate):
                try:
                    link("changed-after-gate")
                except RuntimeError as error:
                    assert "evidence changed" in str(error)
                    assert not (output / "changed-after-gate" / "linked").exists()
                    report["observations"].append(dict(case="changed-after-gate", status="REFUSED", reason=str(error)))
                else:
                    raise AssertionError("Changed evidence after native admission accepted")
        finally:
            objects[1].write_bytes(original)

        original_run = scalar.subprocess.run
        def link_with_changed_path(command, *args, **kwargs):
            inputs = [value for value in command if str(value).startswith("/proc/self/fd/")]
            if command[0] != "ld" or not inputs:
                return original_run(command, *args, **kwargs)
            assert len(inputs) == len(objects) and len(kwargs["pass_fds"]) == len(objects)
            objects[1].write_bytes(replacement)
            try:
                return original_run(command, *args, **kwargs)
            finally:
                objects[1].write_bytes(original)
        with patch.object(scalar.subprocess, "run", link_with_changed_path):
            changed = link("path-change-during-ld")
        assert changed["prelink"]["admitted_object_sha256"] == identities
        assert [row["object_sha256"] for row in changed["linked"]["bindings"]] == identities
        report["observations"].append(dict(case="path-change-during-ld", status="PASS", build=changed, native=call(changed),
                                           replacement_probe_result=99, linked_original_probe_result=11))
        assert frozen == {str(p.relative_to(ROOT)): build.sha(p.read_bytes()) for p in paths}
        assert [build.sha(path.read_bytes()) for path in objects] == identities
        assert qualification == build.bootstrap.validate_compiler(compiler.parent)
        report.update(status="PASS", native_gate_calls=3, actual_linked_calls=2,
                      all_source_and_object_inputs_reread=True)
    except Exception as error:
        report["error"] = repr(error)
        raise
    finally:
        save()
    print(json.dumps(dict(status=report["status"], observations=len(report["observations"]),
                          native_gate_calls=report["native_gate_calls"], actual_linked_calls=report["actual_linked_calls"])))


if __name__ == "__main__":
    main()
