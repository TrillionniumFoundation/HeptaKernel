#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject substitutions at the unchanged sealed-loader function boundary."""
from __future__ import annotations
import argparse
import contextlib
import json
from pathlib import Path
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
    loader = native.original_loader()
    frozen, binding = loader.frozen_library, loader.loaded_file_binding
    generator = frozen.__wrapped__
    native.validate_loader_exports(loader)

    def foreign_generator(*args, **kwargs):
        yield None

    def foreign_wrapper(*args, **kwargs):
        return frozen(*args, **kwargs)

    foreign_wrapper.__wrapped__ = generator
    mismatched_wrapped = contextlib.contextmanager(generator)
    mismatched_wrapped.__wrapped__ = foreign_generator
    mismatched_closed = contextlib.contextmanager(foreign_generator)
    mismatched_closed.__wrapped__ = generator
    variants = [
        ("undecorated-generator", generator, binding),
        ("foreign-generator", contextlib.contextmanager(foreign_generator), binding),
        ("foreign-wrapper", foreign_wrapper, binding),
        ("mismatched-wrapped-generator", mismatched_wrapped, binding),
        ("mismatched-closed-generator", mismatched_closed, binding),
        ("foreign-loaded-file-binding", frozen, lambda *args: None),
    ]
    detected = []
    for name, candidate, candidate_binding in variants:
        loader.frozen_library, loader.loaded_file_binding = candidate, candidate_binding
        try:
            native.validate_loader_exports(loader)
        except (AssertionError, AttributeError):
            detected.append(name)
        else:
            raise AssertionError("Substituted loader function accepted: " + name)
        finally:
            loader.frozen_library, loader.loaded_file_binding = frozen, binding
        native.validate_loader_exports(loader)
    assert len(detected) == 6 and not loader.NATIVE_EVENTS and not loader.PROCESS_EVENTS
    report = dict(status="PASS", detected=detected, baseline_accepted=True,
                  new_subject_calls=0, new_subject_library_loads=0, new_processes=0,
                  original_loader=native.identity(ROOT / native.LOADER_REL),
                  runner=native.identity(native.__file__), source=native.identity(__file__))
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
