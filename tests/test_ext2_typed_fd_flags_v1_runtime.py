#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the permitted decoder backend and retain original audit refusals."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import test_ext2_typed_fd_flags_v1_native as native


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert __debug__ and not sys.flags.optimize
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    output = args.output.resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    report = dict(status="FAIL", native_runtime=native.native_runtime(),
                  process_backend=native.audited_process_backend(),
                  new_subject_calls=0, new_subject_library_loads=0,
                  source=native.identity(__file__), runner=native.identity(native.__file__))
    loader = native.original_loader()
    loader.AUDIT_PHASE = "graph-verification"
    result = subprocess.run(["/usr/bin/objdump", "--version"], capture_output=True, check=True)
    (output / "decoder.stdout").write_bytes(result.stdout)
    (output / "decoder.stderr").write_bytes(result.stderr)
    assert not result.stderr and len(loader.PROCESS_EVENTS) == 1
    assert Path(loader.PROCESS_EVENTS[0]["executable"]).resolve() == Path("/usr/bin/objdump").resolve()
    detected = []
    for name, phase, operation in (
        ("unapproved-executable", "graph-verification",
         lambda: subprocess.run(["/usr/bin/true"], check=True)),
        ("direct-posix-spawn", "graph-verification",
         lambda: os.posix_spawn("/usr/bin/true", ["/usr/bin/true"], os.environ)),
        ("decoder-outside-verification", "native",
         lambda: subprocess.run(["/usr/bin/objdump", "--version"], check=True)),
    ):
        loader.AUDIT_PHASE = phase
        try:
            operation()
        except AssertionError:
            detected.append(name)
        else:
            raise AssertionError("Unapproved execution accepted: " + name)
    assert len(detected) == 3 and not loader.NATIVE_EVENTS
    report.update(status="PASS", approved_decoder_processes=1,
                  refused_execution_controls=detected, process_events=loader.PROCESS_EVENTS,
                  original_loader=native.identity(ROOT / native.LOADER_REL))
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "approved_decoder_processes",
                     "refused_execution_controls", "new_subject_calls", "new_subject_library_loads")}, sort_keys=True))


if __name__ == "__main__":
    main()
