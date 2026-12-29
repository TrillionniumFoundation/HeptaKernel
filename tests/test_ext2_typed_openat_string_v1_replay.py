#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay saved complete roots, with native loads and compilation forbidden."""
from __future__ import annotations
import argparse
import copy
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
if sys.flags.optimize or not __debug__:
    raise SystemExit("Replay requires assertions")
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_ext2_typed_openat_string_v1_native as subject

def refuse(*args, **kwargs):
    raise AssertionError("Saved replay attempted subject execution or compilation")

def reject(report, edit):
    changed = copy.deepcopy(report)
    edit(changed)
    try:
        subject.verify_report(changed)
    except (AssertionError, ValueError, KeyError, StopIteration):
        return
    raise AssertionError("Altered execution claim was accepted")

def replay(report_path, output):
    report = json.loads(report_path.read_bytes())
    with patch.object(subject.C, "CDLL", side_effect=refuse), \
         patch.object(subject.native, "Loaded", side_effect=refuse), \
         patch.object(subject.native, "build", side_effect=refuse), \
         patch.object(subject.native, "command", side_effect=refuse), \
         patch.object(subject.native.prelink, "load_gate", side_effect=refuse):
        checked = subject.verify_report(report)
        controls = [
            ("subject-count", lambda r: r.update(native_subject_calls=r["native_subject_calls"] + 1)),
            ("original-count", lambda r: r.update(native_original_calls=r["native_original_calls"] - 1)),
            ("protected-count", lambda r: r.update(protected_subject_calls=0)),
            ("total-count", lambda r: r.update(total_subject_calls=r["total_subject_calls"] + 1)),
            ("invented-guest", lambda r: r.update(guest_calls=1)),
            ("invented-kernel-completion", lambda r: r.update(complete_kernel_rewrite=True)),
            ("missing-differential", lambda r: r.update(original_v2_differential_equal=False)),
        ]
        for name, edit in controls:
            reject(report, edit)
        rows = [json.loads(line) for line in Path(report["calls"]["path"]).read_text().splitlines()]
        with tempfile.TemporaryDirectory(prefix="openat-string-saved-controls-") as directory:
            for name, edit in (
                ("changed-return", lambda r: r[0]["candidate"].update(actual=r[0]["candidate"]["actual"] ^ 1)),
                ("missing-root", lambda r: r[0]["candidate"]["roots"].pop()),
                ("changed-complete-mapping", lambda r: r[0]["candidate"]["roots"][0].update(
                    complete_mapping_sha256="0" * 64)),
            ):
                changed = copy.deepcopy(rows)
                edit(changed)
                path = Path(directory) / (name + ".jsonl")
                path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in changed))
                reject(report, lambda r, receipt=subject.identity(path): r.update(calls=receipt))
                controls.append((name, None))
    result = dict(schema=subject.SCHEMA + ".replay", source_report=subject.identity(report_path),
        **checked, rejected_altered_claims=[name for name, edit in controls],
        compiler_and_native_loader_entrypoints_blocked=True,
        scope="Saved native observations and present artifacts; no fresh subject or guest execution")
    if output is not None:
        assert not output.exists()
        subject.write_json(output, result)
    print(json.dumps(result, sort_keys=True))
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    replay(args.report.resolve(), args.output.resolve() if args.output is not None else None)

if __name__ == "__main__":
    main()
