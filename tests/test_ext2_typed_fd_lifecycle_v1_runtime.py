#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Keep the frozen loader audit gate active across Python subprocess backends."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import types

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_ext2_typed_fd_lifecycle_v1_native as native


def wrapper_controls(loader):
    """Reject loader substitutions without altering original source bytes."""
    frozen, binding = loader.frozen_library, loader.loaded_file_binding
    generator = frozen.__wrapped__
    foreign_wrapper = types.FunctionType(frozen.__code__, dict(frozen.__globals__),
                                         frozen.__name__, frozen.__defaults__, frozen.__closure__)
    foreign_wrapper.__wrapped__ = generator
    foreign_generator = types.FunctionType(generator.__code__, dict(generator.__globals__),
                                           generator.__name__, generator.__defaults__, generator.__closure__)
    replacement_generator = types.FunctionType(generator.__code__, generator.__globals__,
                                               generator.__name__, generator.__defaults__, generator.__closure__)
    mismatched = contextlib.contextmanager(generator)
    mismatched.__wrapped__ = replacement_generator
    missing_closure = types.SimpleNamespace(__code__=frozen.__code__,
                                            __globals__=frozen.__globals__,
                                            __wrapped__=generator, __closure__=None)
    foreign_binding = types.FunctionType(binding.__code__, dict(binding.__globals__),
                                         binding.__name__, binding.__defaults__, binding.__closure__)
    variants = (
        ("wrapper-code", lambda: None, binding),
        ("wrapper-globals", foreign_wrapper, binding),
        ("generator-globals", contextlib.contextmanager(foreign_generator), binding),
        ("missing-wrapper-closure", missing_closure, binding),
        ("closure-wrapped-mismatch", mismatched, binding),
        ("loaded-binding-globals", frozen, foreign_binding),
    )
    detected = []
    try:
        for label, replacement, replacement_binding in variants:
            loader.frozen_library = replacement
            loader.loaded_file_binding = replacement_binding
            try:
                native.original_loader()
            except AssertionError:
                detected.append(label)
            else:
                raise AssertionError("Loader substitution accepted: " + label)
    finally:
        loader.frozen_library, loader.loaded_file_binding = frozen, binding
    assert len(detected) == len(variants) == 6
    assert native.original_loader() is loader
    return detected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(status="FAIL", new_subject_calls=0, new_subject_library_loads=0,
                  new_hia_compilers=0, new_guests=0,
                  source=native.identity(__file__), runner=native.identity(native.__file__),
                  python=native.identity(sys.executable), python_version=sys.version)
    names = ("F_ADD_SEALS", "F_GET_SEALS", "F_SEAL_WRITE", "F_SEAL_GROW", "F_SEAL_SHRINK", "F_SEAL_SEAL")
    report["sealing_constants"] = {name: getattr(fcntl, name, None) for name in names}
    assert all(type(value) is int for value in report["sealing_constants"].values())
    # Select the subprocess path admitted by the unchanged loader. Direct
    # process APIs remain forbidden by its installed audit hook below.
    subprocess._USE_POSIX_SPAWN = False
    report["subprocess_posix_spawn"] = subprocess._USE_POSIX_SPAWN
    loader = native.original_loader()
    report["loader_substitution_controls"] = wrapper_controls(loader)
    loader.AUDIT_PHASE = "graph-verification"
    result = subprocess.run(["/usr/bin/objdump", "--version"], capture_output=True, check=True)
    (output / "decoder.stdout").write_bytes(result.stdout)
    (output / "decoder.stderr").write_bytes(result.stderr)
    assert not result.stderr and len(loader.PROCESS_EVENTS) == 1
    assert loader.PROCESS_EVENTS[0]["executable"] == "/usr/bin/objdump"
    detected = []
    for name, phase, operation in (
            ("direct-posix-spawn", "graph-verification",
             lambda: os.posix_spawn("/usr/bin/true", ["/usr/bin/true"], os.environ)),
            ("unapproved-executable", "graph-verification",
             lambda: subprocess.run(["/usr/bin/true"], check=True)),
            ("decoder-outside-verification", "saved-replay",
             lambda: subprocess.run(["/usr/bin/objdump", "--version"], check=True))):
        loader.AUDIT_PHASE = phase
        try:
            operation()
        except AssertionError:
            detected.append(name)
        else:
            raise AssertionError("Unapproved execution accepted: " + name)
    assert detected == ["direct-posix-spawn", "unapproved-executable", "decoder-outside-verification"]
    assert not loader.NATIVE_EVENTS
    report.update(status="PASS", refused_execution_controls=detected,
                  approved_decoder_processes=1, process_events=loader.PROCESS_EVENTS,
                  native_library_events=loader.NATIVE_EVENTS,
                  original_loader=native.identity(ROOT / native.LOADER_REL))
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "approved_decoder_processes",
                     "refused_execution_controls", "loader_substitution_controls",
                     "new_subject_calls", "new_subject_library_loads")}, sort_keys=True))


if __name__ == "__main__":
    main()
